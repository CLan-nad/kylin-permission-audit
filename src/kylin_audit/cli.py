from __future__ import annotations

import json
import os
import pkgutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import click

from kylin_audit.baseline.loader import (
    iter_audit_rules,
    iter_content_rules,
    load_baseline,
    summarize,
)
from kylin_audit.checkers.capabilities import check_capabilities
from kylin_audit.checkers.dac import check_dac
from kylin_audit.checkers.device_nodes import check_device_nodes
from kylin_audit.checkers.suid import check_suid
from kylin_audit.checkers.systemd_service import check_systemd_service
from kylin_audit.checkers.udev import check_udev
from kylin_audit.collector.collect import (
    CAPABILITY_COMMAND,
    DEVICE_COMMAND,
    SUID_COMMAND,
    SYSTEM_COMMAND,
    SYSTEMD_COMMAND,
    UDEV_COMMAND,
    collect,
    parse_system_info,
)
from kylin_audit.collector.runner import LocalRunner, SSHRunner
from kylin_audit.models import BaselineRule, Finding, Status
from kylin_audit.profiles import PROFILE_CHOICES, ProfileDetectionError, resolve_profile
from kylin_audit.report.html_report import write_html
from kylin_audit.report.json_report import build_summary, write_json

EMBEDDED_BASELINE = "kylin-permission-baseline.json"


def _resolve_baseline(baseline: str | None) -> tuple[Path, str]:
    if baseline:
        path = Path(baseline)
        return path, str(path)

    project_candidate = Path(__file__).resolve().parents[2] / "baselines" / EMBEDDED_BASELINE
    cwd_candidate = Path.cwd() / "baselines" / EMBEDDED_BASELINE
    for candidate in (cwd_candidate, project_candidate):
        if candidate.is_file():
            return candidate, str(candidate)

    data = pkgutil.get_data("kylin_audit", f"baselines/{EMBEDDED_BASELINE}")
    if data is None:
        raise click.ClickException("未找到内置 JSON 基线，请用 --baseline 指定基线文件")
    target = Path(tempfile.gettempdir()) / f"kylin-audit-{EMBEDDED_BASELINE}"
    target.write_bytes(data)
    return target, f"内置基线 {EMBEDDED_BASELINE}"


def _summary(findings: list[Finding]) -> dict[str, int]:
    summary = {status.value: 0 for status in Status}
    for finding in findings:
        summary[finding.status.value] += 1
    return summary


def _finding_to_dict(finding: Finding) -> dict[str, object]:
    return {
        "checker": finding.checker,
        "reference": finding.reference,
        "resource": finding.resource,
        "baseline": finding.baseline,
        "actual": finding.actual,
        "status": finding.status.value,
        "message": finding.message,
        "evidence": finding.evidence,
    }


def _evidence_to_dict(evidence) -> dict[str, object]:
    return {
        "command": evidence.command,
        "exit_code": evidence.exit_code,
        "stdout": evidence.stdout,
        "stderr": evidence.stderr,
        "duration_ms": evidence.duration_ms,
    }


def _command_checker(command: str) -> str:
    if command == SYSTEM_COMMAND:
        return "system"
    if command == SUID_COMMAND:
        return "suid_sgid"
    if command == CAPABILITY_COMMAND:
        return "capabilities"
    if command.startswith(DEVICE_COMMAND):
        return "device_nodes"
    if command.startswith(UDEV_COMMAND):
        return "udev"
    if command.startswith(SYSTEMD_COMMAND):
        return "systemd_service"
    if command.startswith("LC_ALL=C; shopt -s globstar"):
        return "dac"
    return command.split(None, 1)[0] if command else "unknown"


_COLLECTION_RESOURCE_LABELS = {
    "system": "系统信息采集",
    "dac": "文件属主与权限位采集",
    "suid_sgid": "SUID/SGID 全盘扫描",
    "capabilities": "文件 capability 全盘扫描",
    "device_nodes": "设备节点权限采集",
    "udev": "udev 特殊指令采集",
    "systemd_service": "systemd 服务配置采集",
}


def _collection_finding(item, reference: str) -> Finding | None:
    if item.exit_code == 0:
        return None
    checker = _command_checker(item.command)
    detail = item.stderr.strip() or "命令未提供错误详情。"
    status = Status.COLLECT_ERROR
    message = f"采集失败（退出码 {item.exit_code}）：{detail}"
    return Finding(
        checker=checker,
        reference=reference,
        resource=_COLLECTION_RESOURCE_LABELS.get(checker, item.command),
        baseline={},
        actual={},
        status=status,
        message=message,
    )


def _rules_by_checker(rules: list[BaselineRule]) -> dict[str, list[BaselineRule]]:
    grouped = {
        "dac": [],
        "suid_sgid": [],
        "capabilities": [],
        "device_nodes": [],
        "udev": [],
    }
    for rule in rules:
        grouped[rule.checker].append(rule)
    return grouped


@click.group()
def cli() -> None:
    """Kylin permission baseline audit toolkit."""


@cli.command("validate-baseline")
@click.option("--baseline", default=None, type=click.Path(exists=True, dir_okay=False))
def validate_baseline(baseline: str | None) -> None:
    """Validate and summarize the JSON baseline."""
    baseline_path, label = _resolve_baseline(baseline)
    loaded = load_baseline(baseline_path)
    click.echo(f"Baseline: {label}")
    click.echo(f"SHA256: {loaded.sha256}")
    click.echo(f"Version: {loaded.baseline_version}")
    click.echo(f"Rules: {len(loaded.rules)}")
    for name, profile in loaded.profiles.items():
        click.echo(f"Profile {name}: {profile.reference} ({profile.label})")
    click.echo(f"Implemented sheets: {', '.join(loaded.implemented_sheets)}")
    click.echo(f"Deferred sheets: {', '.join(loaded.deferred_sheets) or 'none'}")
    for key, count in summarize(loaded).items():
        click.echo(f"  {key}: {count}")


@cli.command()
@click.option("--baseline", default=None, type=click.Path(exists=True, dir_okay=False))
@click.option("--host", default=None)
@click.option("--port", default=22, show_default=True)
@click.option("--user", default="root", show_default=True)
@click.option("--password-env", default="KYLIN_AUDIT_PASSWORD", show_default=True)
@click.option("--ssh-key", default=None, type=click.Path(exists=True, dir_okay=False))
@click.option("--local", is_flag=True)
@click.option(
    "--profile",
    type=click.Choice(PROFILE_CHOICES),
    default="auto",
    show_default=True,
    help="System profile. auto detects desktop/server from os-release.",
)
@click.option("--output-dir", default=None)
@click.option("--timeout", default=120, show_default=True)
def scan(
    baseline: str | None,
    host: str | None,
    port: int,
    user: str,
    password_env: str,
    ssh_key: str | None,
    local: bool,
    profile: str,
    output_dir: str | None,
    timeout: int,
) -> None:
    """Scan a local or remote host and write JSON/HTML reports."""
    if not local and not host:
        raise click.ClickException("Either --host or --local is required")
    if local and host:
        raise click.ClickException("--local and --host cannot be combined")
    if not local and not ssh_key and not os.environ.get(password_env):
        raise click.ClickException(f"Password environment variable is not set: {password_env}")

    baseline_path, baseline_label = _resolve_baseline(baseline)
    loaded = load_baseline(baseline_path)
    if local:
        runner = LocalRunner(timeout=timeout)
    else:
        password = os.environ.get(password_env) if not ssh_key else None
        runner = SSHRunner(
            host=host or "",
            user=user,
            password=password,
            key_path=ssh_key,
            port=port,
            timeout=timeout,
        )

    try:
        system_evidence = runner.run(SYSTEM_COMMAND)
    except Exception as exc:
        raise click.ClickException(f"System information collection failed: {exc}") from exc
    if system_evidence.exit_code != 0 and profile == "auto":
        detail = system_evidence.stderr.strip() or "no error output"
        raise click.ClickException(
            f"System information collection failed, cannot auto-detect profile: {detail}. "
            "Use --profile desktop or --profile server to continue."
        )

    system_info = parse_system_info(system_evidence.stdout)
    try:
        resolved = resolve_profile(profile, system_info, loaded.profiles)
    except (ProfileDetectionError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc

    applicable_rules = list(iter_audit_rules(loaded, resolved.reference))
    content_rules = list(iter_content_rules(loaded, [resolved.reference]))
    grouped_rules = _rules_by_checker(applicable_rules)
    try:
        system_info, actual, evidence = collect(
            runner,
            applicable_rules,
            system_evidence=system_evidence,
            content_rules=content_rules,
        )
    except Exception as exc:
        raise click.ClickException(f"Collection failed: {exc}") from exc

    findings = []
    findings.extend(check_dac(grouped_rules["dac"], actual["dac"]))
    findings.extend(
        check_suid(grouped_rules["suid_sgid"], actual["suid_sgid"], resolved.reference)
    )
    findings.extend(
        check_capabilities(
            grouped_rules["capabilities"],
            actual["capabilities"],
            resolved.reference,
        )
    )
    findings.extend(
        check_device_nodes(grouped_rules["device_nodes"], actual["device_nodes"])
    )
    findings.extend(check_udev(grouped_rules["udev"], actual["udev"]))
    findings.extend(
        check_systemd_service(content_rules, actual["systemd_service"])
    )

    for item in evidence:
        collection_finding = _collection_finding(item, resolved.reference)
        if collection_finding is not None:
            findings.append(collection_finding)

    scan_time = datetime.now(timezone.utc).isoformat()
    output = Path(output_dir or f"outputs/scan-{datetime.now().strftime('%Y%m%d-%H%M%S')}")
    host_info = dict(system_info)
    host_info["ip"] = host or "local"
    result = {
        "schema_version": "1",
        "scan_time": scan_time,
        "host": host_info,
        "baseline": {
            "path": baseline_label,
            "sha256": loaded.sha256,
            "schema_version": loaded.schema_version,
            "version": loaded.baseline_version,
            "source_workbook": loaded.source_workbook,
        },
        "reference": resolved.reference,
        "profile": resolved.as_report(),
        "summary": _summary(findings),
        "findings": [_finding_to_dict(finding) for finding in findings],
        "evidence": [_evidence_to_dict(item) for item in evidence],
    }
    json_path = write_json(result, output / "result.json")
    summary_path = write_json(build_summary(result), output / "summary.json")
    html_path = write_html(result, output / "report.html")
    click.echo(
        f"Profile: {resolved.system_type_label} -> {resolved.reference_label} ({resolved.reference})"
    )
    click.echo(f"JSON report: {json_path}")
    click.echo(f"Summary report: {summary_path}")
    click.echo(f"HTML report: {html_path}")
    click.echo(
        "Summary: "
        + ", ".join(f"{key}={value}" for key, value in result["summary"].items())
    )


@cli.command()
@click.option("--result", required=True, type=click.Path(exists=True, dir_okay=False))
@click.option("--format", "output_format", type=click.Choice(["html"]), default="html")
@click.option("--output", default=None)
def report(result: str, output_format: str, output: str | None) -> None:
    """Regenerate a report from an existing JSON result."""
    payload = json.loads(Path(result).read_text(encoding="utf-8"))
    if output_format == "html":
        target = Path(output or Path(result).with_suffix(".html"))
        path = write_html(payload, target)
        click.echo(f"HTML report: {path}")


if __name__ == "__main__":
    cli()
