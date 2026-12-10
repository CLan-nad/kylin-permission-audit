from __future__ import annotations

from typing import Any

from kylin_audit.checkers.utils import baseline_dict
from kylin_audit.models import ActualResource, BaselineRule, Finding, Status


_DIRECTIVE_KINDS = {
    "TAG+=uaccess": {"tag_uaccess"},
    "RUN{builtin}+=uaccess": {"run_builtin_uaccess"},
    "RUN+=external": {"run_external"},
    "IMPORT{program}=external": {"import_program"},
}

_EMPTY_ACTUAL = {
    "count": 0,
    "file_count": 0,
    "risk_file_count": 0,
    "problem_count": 0,
    "review_count": 0,
    "files": [],
    "entries": [],
}


def _matching_entries(
    rule: BaselineRule,
    actual_resources: list[ActualResource],
) -> list[ActualResource]:
    kinds: set[str] = set()
    for directive in rule.directives:
        kinds.update(_DIRECTIVE_KINDS.get(directive, set()))
    return [
        resource
        for resource in actual_resources
        if resource.attributes.get("kind") in kinds
    ]


def _entry_issues(entry: ActualResource) -> tuple[list[str], list[str]]:
    problems = entry.attributes.get("problems")
    reviews = entry.attributes.get("reviews")
    return (
        [str(item) for item in problems] if isinstance(problems, list) else [],
        [str(item) for item in reviews] if isinstance(reviews, list) else [],
    )


def _line_number(entry: ActualResource) -> int:
    try:
        return int(entry.attributes.get("line") or 0)
    except (TypeError, ValueError):
        return 0


def _issue_item(entry: ActualResource, level: str, messages: list[str]) -> dict[str, Any]:
    return {
        "line": entry.attributes.get("line"),
        "directive": entry.attributes.get("directive"),
        "condition": entry.attributes.get("condition"),
        "program": entry.attributes.get("program"),
        "level": level,
        "problem": "；".join(dict.fromkeys(messages)),
    }


def _path_finding(
    rule: BaselineRule,
    path: str,
    entries: list[ActualResource],
) -> Finding | None:
    issues: list[dict[str, Any]] = []
    problem_count = 0
    review_count = 0
    for entry in sorted(entries, key=_line_number):
        problems, reviews = _entry_issues(entry)
        if problems:
            problem_count += len(problems)
            issues.append(_issue_item(entry, "problem", problems))
        elif reviews:
            review_count += len(reviews)
            issues.append(_issue_item(entry, "review", reviews))
    if not issues:
        return None

    if problem_count:
        status = Status.FAIL
        message = "规则文件引用的外部程序或依赖可被普通用户替换，设备事件触发时可执行被篡改的程序。"
    else:
        status = Status.NEED_REVIEW
        message = "规则文件的匹配条件可能覆盖范围过宽，需要结合设备暴露面复核。"

    return Finding(
        checker="udev",
        reference=rule.reference,
        resource=path,
        baseline=baseline_dict(rule),
        actual={
            "path": path,
            "checked_count": len(entries),
            "problem_count": problem_count,
            "review_count": review_count,
            "issues": issues,
        },
        status=status,
        message=message,
    )


def check_udev(
    rules: list[BaselineRule],
    actual_resources: list[ActualResource],
) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules:
        entries = _matching_entries(rule, actual_resources)
        if not entries:
            findings.append(
                Finding(
                    checker="udev",
                    reference=rule.reference,
                    resource="、".join(rule.directives),
                    baseline=baseline_dict(rule),
                    actual=dict(_EMPTY_ACTUAL),
                    status=Status.NOT_APPLICABLE,
                    message="系统未发现该类 udev 指令。",
                )
            )
            continue

        by_path: dict[str, list[ActualResource]] = {}
        for entry in entries:
            by_path.setdefault(entry.path, []).append(entry)

        risk_findings = [
            finding
            for finding in (
                _path_finding(rule, path, path_entries)
                for path, path_entries in sorted(by_path.items())
            )
            if finding is not None
        ]
        if risk_findings:
            findings.extend(risk_findings)
            continue

        findings.append(
            Finding(
                checker="udev",
                reference=rule.reference,
                resource=f"{len(by_path)} 个 udev 规则文件",
                baseline=baseline_dict(rule),
                actual={
                    "checked_count": len(entries),
                    "file_count": len(by_path),
                    "problem_count": 0,
                    "review_count": 0,
                    "issues": [],
                },
                status=Status.PASS,
                message="已核查 udev 指令，未发现引用的外部程序或依赖可被非 root 用户替换。",
            )
        )
    return findings
