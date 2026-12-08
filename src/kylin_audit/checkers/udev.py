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


_SUMMARY_FILE_LIMIT = 20
_SUMMARY_ENTRY_LIMIT = 10


def _actual_summary(entries: list[ActualResource]) -> dict[str, Any]:
    file_stats: dict[str, dict[str, int]] = {}
    problem_count = 0
    review_count = 0
    for entry in entries:
        problems, reviews = _entry_issues(entry)
        problem_count += len(problems)
        review_count += len(reviews)
        stats = file_stats.setdefault(
            entry.path,
            {"count": 0, "problem_count": 0, "review_count": 0},
        )
        stats["count"] += 1
        stats["problem_count"] += len(problems)
        stats["review_count"] += len(reviews)

    files = [{"path": path, **stats} for path, stats in file_stats.items()]
    files.sort(
        key=lambda item: (
            -(item["problem_count"] + item["review_count"]),
            -item["problem_count"],
            -item["count"],
            item["path"],
        )
    )
    risk_file_count = sum(
        1
        for item in files
        if item["problem_count"] + item["review_count"] > 0
    )
    ranked_entries = sorted(
        entries,
        key=lambda entry: (
            -(len(_entry_issues(entry)[0]) + len(_entry_issues(entry)[1])),
            -len(_entry_issues(entry)[0]),
            entry.path,
            str(entry.attributes.get("line") or ""),
        ),
    )
    return {
        "count": len(entries),
        "file_count": len(files),
        "risk_file_count": risk_file_count,
        "problem_count": problem_count,
        "review_count": review_count,
        "files": files[:_SUMMARY_FILE_LIMIT],
        "entries": [
            {
                "path": entry.path,
                "line": entry.attributes.get("line"),
                "condition": entry.attributes.get("condition"),
                "directive": entry.attributes.get("directive"),
                "program": entry.attributes.get("program"),
            }
            for entry in ranked_entries[:_SUMMARY_ENTRY_LIMIT]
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
                    actual={
                        "count": 0,
                        "file_count": 0,
                        "risk_file_count": 0,
                        "problem_count": 0,
                        "review_count": 0,
                        "files": [],
                        "entries": [],
                    },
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
