from __future__ import annotations

import json
import os
import pkgutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import click

from kylin_audit.baseline.loader import load_baseline, summarize
from kylin_audit.checkers.capabilities import check_capabilities
from kylin_audit.checkers.dac import check_dac
from kylin_audit.checkers.suid import check_suid
from kylin_audit.collector.collect import collect
from kylin_audit.collector.runner import LocalRunner, SSHRunner
from kylin_audit.models import Finding, Status
from kylin_audit.report.html_report import write_html
from kylin_audit.report.json_report import write_json

EMBEDDED_BASELINE = "kylin-permission-baseline.xlsx"


def _resolve_baseline(baseline: str | None) -> tuple[Path, str]:
    if baseline:
        return Path(baseline), baseline
    data = pkgutil.get_data("kylin_audit", f"baselines/{EMBEDDED_BASELINE}")
    if data is None:
        raise click.ClickException("未找到内置基线，请用 --baseline 指定 Excel 基线文件")
    target = Path(tempfile.gettempdir()) / "kylin-audit-baseline.xlsx"
    target.write_bytes(data)
    return target, f"内置基线 {EMBEDDED_BASELINE}"


def _reference_set(reference: str) -> set[str]:
    if reference == "all":
        return {"common", "ubuntu", "centos"}
    return {"common", reference}


def _rules_for(baseline, references: set[str], sheet_keyword: str):
    return [
        rule
        for rule in baseline.rules
        if rule.reference in references
        and sheet_keyword in rule.sheet.lower()
    ]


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


@click.group()
def cli() -> None:
    """Kylin permission baseline audit toolkit."""


@cli.command("validate-baseline")
@click.option("--baseline", default=None, type=click.Path(exists=True, dir_okay=False))
def validate_baseline(baseline: str | None) -> None:
    """Validate and summarize the Excel baseline workbook."""
    baseline_path, label = _resolve_baseline(baseline)
    loaded = load_baseline(baseline_path)
    click.echo(f"Baseline: {label}")
    click.echo(f"SHA256: {loaded.sha256}")
    click.echo(f"Rules: {len(loaded.rules)}")
    click.echo(f"Ignored sheets: {', '.join(loaded.ignored_sheets) or 'none'}")
    for key, count in summarize(loaded).items():
        click.echo(f"  {key}: {count}")
    if loaded.warnings:
        click.echo("Warnings:")
        for warning in loaded.warnings:
            click.echo(f"  {warning}")


@cli.command()
@click.option("--baseline", default=None, type=click.Path(exists=True, dir_okay=False))
@click.option("--host", default=None)
@click.option("--port", default=22, show_default=True)
@click.option("--user", default="root", show_default=True)
@click.option("--password-env", default="KYLIN_AUDIT_PASSWORD", show_default=True)
@click.option("--ssh-key", default=None, type=click.Path(exists=True, dir_okay=False))
@click.option("--local", is_flag=True)
@click.option("--reference", type=click.Choice(["all", "ubuntu", "centos"]), default="all")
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
    reference: str,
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
    references = _reference_set(reference)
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
        system_info, actual, evidence = collect(runner, loaded, references)
    except Exception as exc:
        raise click.ClickException(f"Collection failed: {exc}") from exc

    dac_rules = _rules_for(loaded, references, "文件属主")
    suid_rules = _rules_for(loaded, references, "suid")
    capability_rules = _rules_for(loaded, references, "capabilit")

    findings = []
    findings.extend(check_dac(dac_rules, actual["dac"]))
    findings.extend(check_suid(suid_rules, actual["suid_sgid"]))
    findings.extend(check_capabilities(capability_rules, actual["capabilities"]))

    for item in evidence:
        if item.exit_code != 0:
            findings.append(
                Finding(
                    checker=item.command.split()[0],
                    reference=reference,
                    resource=item.command,
                    baseline={},
                    actual={},
                    status=Status.COLLECT_ERROR,
                    message=item.stderr or "Collector command failed.",
                )
            )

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
        },
        "reference": reference,
        "summary": _summary(findings),
        "findings": [_finding_to_dict(finding) for finding in findings],
        "evidence": [_evidence_to_dict(item) for item in evidence],
    }
    json_path = write_json(result, output / "result.json")
    html_path = write_html(result, output / "report.html")
    click.echo(f"JSON report: {json_path}")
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
