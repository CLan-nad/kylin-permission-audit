from __future__ import annotations

from typing import Any

from kylin_audit.checkers.utils import actual_dict, baseline_dict
from kylin_audit.models import ActualResource, BaselineRule, Finding, Status


_DIRECTIVE_KINDS = {
    "TAG+=uaccess": {"tag_uaccess"},
    "RUN{builtin}+=uaccess": {"run_builtin_uaccess"},
    "RUN+=external": {"run_external"},
    "IMPORT{program}=external": {"import_program"},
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


def _location(entry: ActualResource) -> str:
    line = entry.attributes.get("line")
    return f"{entry.path}:{line}" if line else entry.path


def _summarize(items: list[tuple[ActualResource, str]]) -> str:
    shown = [f"{_location(entry)}（{message}）" for entry, message in items[:5]]
    if len(items) > len(shown):
        shown.append(f"另有 {len(items) - len(shown)} 条")
    return "；".join(shown)


def _actual_summary(entries: list[ActualResource]) -> dict[str, Any]:
    return {
        "count": len(entries),
        "entries": [
            {
                "path": entry.path,
                "line": entry.attributes.get("line"),
                "condition": entry.attributes.get("condition"),
                "directive": entry.attributes.get("directive"),
                "program": entry.attributes.get("program"),
            }
            for entry in entries[:20]
        ],
    }


def check_udev(
    rules: list[BaselineRule],
    actual_resources: list[ActualResource],
) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules:
        entries = _matching_entries(rule, actual_resources)
        resource = "、".join(rule.directives)
        if not entries:
            findings.append(
                Finding(
                    checker="udev",
                    reference=rule.reference,
                    resource=resource,
                    baseline=baseline_dict(rule),
                    actual={"count": 0, "entries": []},
                    status=Status.NOT_APPLICABLE,
                    message="系统未发现该类 udev 指令。",
                )
            )
            continue

        problems: list[tuple[ActualResource, str]] = []
        reviews: list[tuple[ActualResource, str]] = []
        for entry in entries:
            entry_problems, entry_reviews = _entry_issues(entry)
            problems.extend((entry, message) for message in entry_problems)
            reviews.extend((entry, message) for message in entry_reviews)

        if problems:
            status = Status.FAIL
            message = "指令执行的外部程序可被非 root 用户替换：" + _summarize(problems)
        elif reviews:
            status = Status.NEED_REVIEW
            message = "指令存在动态解析或匹配过宽，需人工确认：" + _summarize(reviews)
        else:
            status = Status.PASS
            message = f"检测到 {len(entries)} 条指令，未发现执行程序可被非 root 用户替换。"
        findings.append(
            Finding(
                checker="udev",
                reference=rule.reference,
                resource=resource,
                baseline=baseline_dict(rule),
                actual=_actual_summary(entries),
                status=status,
                message=message,
            )
        )
    return findings
