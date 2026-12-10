from __future__ import annotations

import json
import os
import pkgutil
import sys
import tempfile
import time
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
from kylin_audit.checkers.cron import check_cron
from kylin_audit.checkers.dac import check_dac
from kylin_audit.checkers.device_nodes import check_device_nodes
from kylin_audit.checkers.polkit import check_polkit
from kylin_audit.checkers.suid import check_suid
from kylin_audit.checkers.systemd_service import check_systemd_service
from kylin_audit.checkers.udev import check_udev
from kylin_audit.collector.collect import (
    CAPABILITY_COMMAND,
    CRON_COMMAND,
    DEVICE_COMMAND,
    POLKIT_COMMAND,
    SUID_COMMAND,
    SYSTEM_COMMAND,
    SYSTEMD_COMMAND,
    UDEV_COMMAND,
    collect,
    parse_system_info,
)
from kylin_audit.collector.runner import LocalRunner, SSHRunner
from kylin_audit.models import BaselineRule, ContentRule, Finding, Status
from kylin_audit.profiles import PROFILE_CHOICES, ProfileDetectionError, resolve_profile
from kylin_audit.report.gate import evaluate_gate
from kylin_audit.report.html_report import write_html
from kylin_audit.report.json_report import (
    compact_result,
    read_json,
    split_evidence,
    write_gzip_json,
    write_json,
)
from kylin_audit.report.query import (
    build_stats,
    count_findings,
    format_text,
    normalize_filters,
    select_findings,
)

EMBEDDED_BASELINE = "kylin-permission-baseline.json"


def _resolve_baseline(baseline: str | None) -> tuple[Path, str]:
    if baseline:
        path = Path(baseline)
        return path, str(path)

    project_candidate = Path(__file__).resolve().parents[2] / "baselines" / EMBEDDED_BASELINE
    package_candidate = Path(__file__).resolve().parent / "baselines" / EMBEDDED_BASELINE
    cwd_candidate = Path.cwd() / "baselines" / EMBEDDED_BASELINE
    for candidate in (cwd_candidate, project_candidate, package_candidate):
        if candidate.is_file():
            return candidate, str(candidate)

    data = pkgutil.get_data("kylin_audit", f"baselines/{EMBEDDED_BASELINE}")
    if data is None:
        raise click.ClickException("未找到内置 JSON 基线，请用 --baseline 指定基线文件")
    target = Path(tempfile.gettempdir()) / f"kylin-audit-{EMBEDDED_BASELINE}"
    target.write_bytes(data)
    return target, f"内置基线 {EMBEDDED_BASELINE}"


def _report_content_rules(payload: dict[str, object]) -> tuple[ContentRule, ...]:
    """Load matching content-rule metadata for report-only baseline context."""
    baseline = payload.get("baseline")
    meta = baseline if isinstance(baseline, dict) else {}
    expected = str(meta.get("sha256") or "").lower()
    candidates: list[Path] = []
    recorded = str(meta.get("path") or "")
    if recorded:
        candidate = Path(recorded)
        if candidate.is_file():
            candidates.append(candidate)
    try:
        embedded, _ = _resolve_baseline(None)
    except click.ClickException:
        pass
    else:
        if embedded not in candidates:
            candidates.append(embedded)
    for candidate in candidates:
        try:
            loaded = load_baseline(candidate)
        except (OSError, ValueError):
            continue
        if not expected or loaded.sha256.lower() == expected:
            return loaded.content_rules
    return ()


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
    if command.startswith(CRON_COMMAND):
        return "cron"
    if command.startswith(POLKIT_COMMAND):
        return "polkit"
    if command.startswith("LC_ALL=C; shopt -s globstar"):
        return "dac"
    return command.split(None, 1)[0] if command else "unknown"


_PARTIAL_ASSET_CHECKERS = {"suid_sgid", "capabilities"}


def _has_usable_asset_output(checker: str, stdout: str) -> bool:
    """Recognize valid partial output from whole-filesystem asset scans."""
    field_count = 4 if checker == "suid_sgid" else 5
    for line in stdout.splitlines():
        if line.count("\t") + 1 >= field_count:
            return True
    return False


_COLLECTION_RESOURCE_LABELS = {
    "system": "系统信息采集",
    "dac": "文件属主与权限位采集",
    "suid_sgid": "SUID/SGID 全盘扫描",
    "capabilities": "文件 capability 全盘扫描",
    "device_nodes": "设备节点权限采集",
    "udev": "udev 特殊指令采集",
    "systemd_service": "systemd 服务配置采集",
    "cron": "cron 定时任务配置采集",
    "polkit": "polkit 策略与规则文件采集",
}


def _collection_finding(item, reference: str) -> Finding | None:
    if item.exit_code == 0:
        return None
    checker = _command_checker(item.command)
    if (
        checker in _PARTIAL_ASSET_CHECKERS
        and item.exit_code == 1
        and _has_usable_asset_output(checker, item.stdout)
    ):
        # Whole-filesystem find/getcap runs can hit isolated unreadable paths
        # while returning otherwise complete evidence.  The stderr remains in
        # evidence.json.gz, but this is not a global collection failure.
        return None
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


def _format_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f} 秒"
    minutes = int(seconds // 60)
    remainder = int(seconds % 60)
    return f"{minutes} 分 {remainder} 秒"


def _emit_scan_progress(message: str, heartbeat: bool = False) -> None:
    """Render scan progress without filling the terminal with heartbeat lines."""
    prefix = "      "
    stream = sys.stdout
    if heartbeat:
        if not stream.isatty():
            return
        click.echo(f"\r\033[2K{prefix}{message}", nl=False, color=True)
        return
    if stream.isatty():
        click.echo(f"\r\033[2K{prefix}{message}", color=True)
    else:
        click.echo(f"{prefix}{message}")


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
@click.option("--output-dir", default=None, help="输出目录，默认使用当前目录下的 output/。")
@click.option("--timeout", default=120, show_default=True)
@click.option(
    "--keep-pass",
    is_flag=True,
    help="Keep every PASS finding in result.json (full audit trail, much larger file).",
)
@click.option(
    "--inline-evidence",
    is_flag=True,
    help="Keep raw command output inside result.json instead of evidence.json.gz.",
)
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
    keep_pass: bool,
    inline_evidence: bool,
) -> None:
    """Scan a local or remote host and write JSON/HTML reports."""
    if not local and not host:
        raise click.ClickException("必须指定 --host 或 --local")
    if local and host:
        raise click.ClickException("不能同时使用 --local 和 --host")
    if not local and not ssh_key and not os.environ.get(password_env):
        raise click.ClickException(f"密码环境变量未设置：{password_env}")

    scan_started = time.monotonic()
    click.echo("开始权限基线检查。大型系统全盘扫描可能需要数分钟，期间会持续显示步骤和耗时。")

    click.echo("[1/5] 正在加载基线规则...")
    phase_started = time.monotonic()
    baseline_path, baseline_label = _resolve_baseline(baseline)
    loaded = load_baseline(baseline_path)
    click.echo(
        f"      基线版本 {loaded.baseline_version}，{len(loaded.rules)} 条规则；"
        f"耗时 {_format_duration(time.monotonic() - phase_started)}"
    )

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

    click.echo("[2/5] 正在读取系统信息并识别系统类型...")
    phase_started = time.monotonic()
    try:
        system_evidence = runner.run(SYSTEM_COMMAND)
    except Exception as exc:
        raise click.ClickException(f"读取系统信息失败：{exc}") from exc
    if system_evidence.exit_code != 0 and profile == "auto":
        detail = system_evidence.stderr.strip() or "无错误输出"
        raise click.ClickException(
            f"读取系统信息失败，无法自动识别系统类型：{detail}。"
            "请使用 --profile desktop 或 --profile server 显式指定后重试。"
        )

    system_info = parse_system_info(system_evidence.stdout)
    uid = system_info.get("uid")
    if uid is not None and str(uid) != "0":
        click.echo(
            "警告：当前采集进程不是 root，部分路径可能无法读取，"
            "报告可能不完整；门禁结论仍按已采集证据判断。"
        )
    try:
        resolved = resolve_profile(profile, system_info, loaded.profiles)
    except (ProfileDetectionError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc

    applicable_rules = list(iter_audit_rules(loaded, resolved.reference))
    content_rules = list(iter_content_rules(loaded, [resolved.reference]))
    grouped_rules = _rules_by_checker(applicable_rules)
    click.echo(
        f"      系统类型 {resolved.system_type_label} -> "
        f"{resolved.reference_label} ({resolved.reference})；"
        f"耗时 {_format_duration(time.monotonic() - phase_started)}"
    )

    click.echo("[3/5] 正在采集系统资源...")
    phase_started = time.monotonic()
    try:
        system_info, actual, evidence = collect(
            runner,
            applicable_rules,
            system_evidence=system_evidence,
            content_rules=content_rules,
            progress=_emit_scan_progress,
        )
    except Exception as exc:
        raise click.ClickException(f"采集系统资源失败：{exc}") from exc
    click.echo(
        f"      采集完成，共 {len(evidence)} 项；"
        f"耗时 {_format_duration(time.monotonic() - phase_started)}"
    )

    click.echo("[4/5] 正在执行规则判定和门禁评估...")
    phase_started = time.monotonic()
    account_context = actual.pop("account_context", {"users": {}, "groups": {}, "errors": []})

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
        check_device_nodes(
            grouped_rules["device_nodes"],
            actual["device_nodes"],
            account_context,
        )
    )
    findings.extend(check_udev(grouped_rules["udev"], actual["udev"]))
    findings.extend(
        check_systemd_service(
            content_rules, actual["systemd_service"], grouped_rules["dac"]
        )
    )
    findings.extend(check_cron(content_rules, actual["cron"]))
    findings.extend(check_polkit(content_rules, actual["polkit"]))

    for item in evidence:
        collection_finding = _collection_finding(item, resolved.reference)
        if collection_finding is not None:
            findings.append(collection_finding)

    findings_dicts = [_finding_to_dict(finding) for finding in findings]
    gate_result = evaluate_gate(findings_dicts, account_context)
    click.echo(
        f"      判定完成，共 {len(findings)} 条结果，门禁 {gate_result.get('decision', 'UNKNOWN')}；"
        f"耗时 {_format_duration(time.monotonic() - phase_started)}"
    )

    scan_time = datetime.now(timezone.utc).isoformat()
    output = Path(output_dir or "output")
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
        "account_context": account_context,
        "summary": _summary(findings),
        "findings": findings_dicts,
        "gate": gate_result,
        "evidence": [_evidence_to_dict(item) for item in evidence],
    }

    click.echo("[5/5] 正在写入结果文件与 HTML 报告...")
    phase_started = time.monotonic()
    compacted = compact_result(result, keep_pass=keep_pass)
    evidence_path: Path | None = None
    if not inline_evidence:
        compacted, evidence_payload = split_evidence(compacted)
        evidence_path = write_gzip_json(evidence_payload, output / "evidence.json.gz")
    json_path = write_json(compacted, output / "result.json")
    full_path: Path | None = None
    if not keep_pass:
        # Regeneration source: compressed, never read as text, keeps PASS rows
        # so `kylin-audit report` can rebuild a byte-identical HTML report.
        full = compact_result(result, keep_pass=True)
        if not inline_evidence:
            full, _ = split_evidence(full)
        full_path = write_gzip_json(full, output / "result.full.json.gz")
    html_path = write_html(
        result, output / "report.html", content_rules=content_rules
    )
    click.echo(f"      文件写入完成，耗时 {_format_duration(time.monotonic() - phase_started)}")

    click.echo(f"系统类型: {resolved.system_type_label} -> {resolved.reference_label} ({resolved.reference})")
    click.echo(f"输出目录: {output}")
    click.echo(f"JSON 结果: {json_path}")
    if evidence_path is not None:
        click.echo(f"采集证据: {evidence_path}")
    if full_path is not None:
        click.echo(f"完整结果: {full_path}")
    click.echo(f"HTML 报告: {html_path}")
    click.echo(
        "统计: "
        + ", ".join(f"{key}={value}" for key, value in result["summary"].items())
    )
    click.echo(f"门禁结论: {gate_result.get('decision', 'UNKNOWN')}")
    click.echo(f"总耗时: {_format_duration(time.monotonic() - scan_started)}")


@cli.command("gate")
@click.option("--result", required=True, type=click.Path(exists=True, dir_okay=False))
def gate(result: str) -> None:
    """Print binary PASS/FAIL gate decision for CI integration."""
    payload = read_json(result)
    findings = payload.get("findings") or []
    account_context = payload.get("account_context") or {}
    gate_result = evaluate_gate(findings, account_context)
    decision = gate_result["decision"]
    click.echo(json.dumps(gate_result, ensure_ascii=False, indent=1))
    if decision == "FAIL":
        raise click.ClickException("Gate: FAIL")
    click.echo("Gate: PASS")

@cli.command()
@click.option("--result", required=True, type=click.Path(exists=True, dir_okay=False))
@click.option("--format", "output_format", type=click.Choice(["html"]), default="html")
@click.option("--output", default=None)
def report(result: str, output_format: str, output: str | None) -> None:
    """Regenerate a report from an existing JSON result."""
    source = Path(result)
    payload = read_json(source)
    full_source = source.with_name("result.full.json.gz")
    if full_source.exists() and full_source != source:
        full_payload = read_json(full_source)
        if full_payload.get("scan_time") == payload.get("scan_time"):
            click.echo(f"Using full result: {full_source}")
            payload = full_payload
        else:
            click.echo(
                "忽略旧的 result.full.json.gz：scan_time 与 result.json 不一致。"
            )
    # Re-evaluate the gate so regenerated reports never show a stale policy
    # decision after gate rules change.
    findings = payload.get("findings")
    payload["gate"] = evaluate_gate(
        findings if isinstance(findings, list) else [],
        payload.get("account_context") if isinstance(payload.get("account_context"), dict) else None,
    )
    if output_format == "html":
        target = Path(output or Path(result).with_suffix(".html"))
        path = write_html(
            payload,
            target,
            content_rules=_report_content_rules(payload),
        )
        click.echo(f"HTML report: {path}")


@cli.command()
@click.option("--result", required=True, type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--status",
    "statuses",
    multiple=True,
    help="Filter by status; repeatable or comma-separated (FAIL,NEED_REVIEW,...).",
)
@click.option(
    "--checker",
    "checkers",
    multiple=True,
    help="Filter by checker; repeatable or comma-separated.",
)
@click.option(
    "--match",
    default=None,
    help="Case-insensitive substring match on resource, message, baseline id or actual value.",
)
@click.option("--limit", default=50, show_default=True, help="Max rows; 0 means unlimited (avoid).")
@click.option("--offset", default=0, show_default=True)
@click.option("--json", "as_json", is_flag=True, help="Emit JSON rows instead of text lines.")
@click.option("--stats", "stats_only", is_flag=True, help="Bounded overview only: totals, per-checker, top messages.")
@click.option("--top", default=10, show_default=True, help="Row cap for --stats sections.")
def query(
    result: str,
    statuses: tuple[str, ...],
    checkers: tuple[str, ...],
    match: str | None,
    limit: int,
    offset: int,
    as_json: bool,
    stats_only: bool,
    top: int,
) -> None:
    """Inspect a result file with bounded output (do not dump it whole)."""
    payload = read_json(result)
    findings = payload.get("findings") or []
    status_list = normalize_filters(statuses)
    checker_list = normalize_filters(checkers)
    if stats_only:
        for line in build_stats(payload, top=top):
            click.echo(line)
        return
    selected = select_findings(
        findings,
        statuses=status_list,
        checkers=checker_list,
        match=match,
        limit=limit,
        offset=offset,
    )
    total = count_findings(
        findings, statuses=status_list, checkers=checker_list, match=match
    )
    if as_json:
        click.echo(json.dumps(selected, ensure_ascii=False, indent=1))
    else:
        for finding in selected:
            click.echo(format_text(finding))
    click.echo(f"# shown={len(selected)} matched={total} offset={offset}")


if __name__ == "__main__":
    cli()
