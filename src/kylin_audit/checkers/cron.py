from __future__ import annotations

import posixpath
import re
from typing import Any

from kylin_audit.models import ContentRule, Finding, Status


FORBIDDEN_ENV = (
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "PYTHONPATH",
    "PERL5LIB",
    "RUBYLIB",
    "BASH_ENV",
    "IFS",
    "ENV",
    "GLOBIGNORE",
)
SHARED_PATH = re.compile(r"(?:^|[\s=:'\"(])(?:/tmp/|/var/tmp/|/home/)")
SHELL_BUILTINS = {
    "[",
    "[[",
    "test",
    "true",
    "false",
    ":",
    "cd",
    "echo",
    "printf",
    "exit",
    "export",
    "set",
    "unset",
    "if",
    "then",
    "else",
    "fi",
    "for",
    "while",
    "case",
    "esac",
}
DETAIL_LIMIT = 20
COMMAND_LIMIT = 160


def _baseline_dict(rule: ContentRule) -> dict[str, object]:
    return {
        "id": rule.id,
        "checker": rule.checker,
        "sheet": rule.sheet,
        "category": rule.category,
        "check": rule.check,
        "reference": rule.reference,
        "description": rule.description,
        "row_number": rule.row_number,
    }


def _files(inventory: dict[str, object]) -> list[dict[str, Any]]:
    raw = inventory.get("files")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]


def _path_dirs(inventory: dict[str, object]) -> list[dict[str, Any]]:
    raw = inventory.get("path_dirs")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]


def _as_chain(raw: object) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]


def _chain(entry: dict[str, Any]) -> list[dict[str, Any]]:
    return _as_chain(entry.get("chain"))


def _root_controlled(entry: dict[str, Any]) -> bool:
    """Return True for cron files whose jobs execute as root."""
    if entry.get("kind") != "user_crontab":
        return True
    return posixpath.basename(str(entry.get("path") or "")) == "root"


def _exists(entry: dict[str, Any]) -> bool:
    chain = _chain(entry)
    return bool(chain) and chain[-1].get("type") == "file"


def _mode(value: object) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _chain_problems(chain: list[dict[str, Any]]) -> list[str]:
    problems: list[str] = []
    for hop in chain:
        path = str(hop.get("path") or "")
        kind = hop.get("type")
        if kind == "missing":
            problems.append("%s 不存在" % path)
            break
        if kind == "loop":
            problems.append("%s 符号链接解析异常" % path)
            break
        if hop.get("uid") != 0:
            problems.append("%s 属主为 uid=%s" % (path, hop.get("uid")))
        if kind not in {"file", "dir"}:
            continue
        mode = _mode(hop.get("mode"))
        if mode & 0o002:
            problems.append("%s 权限 %04o 其他用户可写" % (path, mode))
        elif mode & 0o020 and hop.get("gid") != 0:
            problems.append("%s 权限 %04o 属组可写" % (path, mode))
    return problems


def _root_jobs(files: list[dict[str, Any]]):
    for entry in files:
        jobs = entry.get("jobs")
        if not isinstance(jobs, list):
            continue
        for job in jobs:
            if isinstance(job, dict) and job.get("user") == "root":
                yield entry, job


def _job_summary(item: dict[str, str]) -> str:
    command = item.get("command") or item.get("identifier") or ""
    source = item.get("source") or ""
    line = item.get("line") or ""
    if source:
        location = source + ((":" + line) if line else "")
        return "%s（来源：%s）" % (command, location)
    return command


def _summarize(items: list[str], limit: int = 5) -> str:
    shown = items[:limit]
    if len(items) > len(shown):
        shown = shown + ["另有 %d 项" % (len(items) - len(shown))]
    return "；".join(shown)


def _shorten(value: object, limit: int = COMMAND_LIMIT) -> str:
    text = str(value or "")
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _finding(
    rule: ContentRule,
    resource: str,
    actual: dict[str, object],
    status: Status,
    message: str,
) -> Finding:
    return Finding(
        checker="cron",
        reference=rule.reference,
        resource=resource,
        baseline=_baseline_dict(rule),
        actual=actual,
        status=status,
        message=message,
    )


def _inventory_errors(inventory: dict[str, object]) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    raw_errors = inventory.get("errors")
    if isinstance(raw_errors, list):
        for raw in raw_errors:
            if isinstance(raw, dict):
                errors.append(
                    {
                        "kind": str(raw.get("kind") or "inventory"),
                        "path": str(raw.get("path") or ""),
                        "message": str(raw.get("message") or "cron 采集失败"),
                    }
                )
            else:
                errors.append(
                    {
                        "kind": "invalid_payload",
                        "path": "",
                        "message": "cron 采集错误条目不是对象：%s" % raw,
                    }
                )
    elif raw_errors is not None:
        errors.append(
            {
                "kind": "invalid_payload",
                "path": "",
                "message": "cron 采集结果字段 errors 不是数组",
            }
        )

    for entry in _files(inventory):
        if not entry.get("error"):
            continue
        errors.append(
            {
                "kind": "file_read",
                "path": str(entry.get("path") or ""),
                "message": str(entry.get("error")),
            }
        )

    unique: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in errors:
        key = (item["kind"], item["path"], item["message"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def _error_findings(
    rules: list[ContentRule],
    errors: list[dict[str, str]],
) -> list[Finding]:
    reference = rules[0].reference if rules else "common"
    findings: list[Finding] = []
    for error in errors:
        message = _shorten(error["message"], 240) or "cron 采集失败但未提供错误详情。"
        findings.append(
            Finding(
                checker="cron",
                reference=reference,
                resource=error["path"] or "cron 配置采集",
                baseline={},
                actual={
                    "kind": error["kind"],
                    "path": error["path"] or None,
                    "issue": message,
                },
                status=Status.COLLECT_ERROR,
                message="cron 采集错误：%s" % message,
            )
        )
    return findings


def _check_exec_chain(rule: ContentRule, files: list[dict[str, Any]]) -> Finding:
    existing = [
        entry for entry in files if _exists(entry) and _root_controlled(entry)
    ]
    if not existing:
        return _finding(
            rule,
            "cron 配置文件与 run-parts 脚本",
            {"files": 0, "root_jobs": 0, "problems": []},
            Status.NOT_APPLICABLE,
            "系统未发现可读取的 cron 配置文件。",
        )

    problems: list[str] = []
    for entry in existing:
        problems.extend(_chain_problems(_chain(entry)))
        if entry.get("kind") == "run_parts_script":
            shebang = str(entry.get("shebang") or "")
            if shebang:
                interpreter = shebang.split()[0]
                if not interpreter.startswith("/"):
                    problems.append(
                        "%s 的解释器 %s 不是绝对路径"
                        % (entry.get("path"), interpreter)
                    )
                interpreter_chain = _as_chain(entry.get("interpreter_chain"))
                if interpreter_chain:
                    problems.extend(_chain_problems(interpreter_chain))
            includes = entry.get("includes")
            if isinstance(includes, list):
                for include in includes:
                    if not isinstance(include, dict):
                        continue
                    target = str(include.get("path") or "")
                    if not target.startswith("/"):
                        problems.append(
                            "%s source 目标 %s 不是绝对路径"
                            % (entry.get("path"), _shorten(target))
                        )
                    problems.extend(_chain_problems(_chain(include)))

    root_jobs = 0
    for _entry, job in _root_jobs(existing):
        root_jobs += 1
        identifier = str(job.get("identifier") or "")
        if identifier and not identifier.startswith("/"):
            if identifier not in SHELL_BUILTINS:
                problems.append(
                    "任务命令不是绝对路径：%s" % _shorten(job.get("command"))
                )
        elif identifier:
            job_chain = _chain(job)
            if job_chain:
                problems.extend(_chain_problems(job_chain))
        interpreter = str(job.get("interpreter") or "")
        if interpreter:
            if not interpreter.startswith("/"):
                problems.append(
                    "任务解释器不是绝对路径：%s" % _shorten(interpreter, 80)
                )
            interpreter_chain = _as_chain(job.get("interpreter_chain"))
            if interpreter_chain:
                problems.extend(_chain_problems(interpreter_chain))
        if job.get("kind") == "run_parts_script":
            shebang = str(job.get("shebang") or "")
            if shebang and not shebang.split()[0].startswith("/"):
                problems.append(
                    "%s 的解释器不是绝对路径：%s"
                    % (identifier, _shorten(shebang, 80))
                )

    problems = list(dict.fromkeys(problems))
    if problems:
        return _finding(
            rule,
            "cron 配置文件与 run-parts 脚本",
            {
                "files": len(existing),
                "root_jobs": root_jobs,
                "problem_count": len(problems),
                "problems": problems[:DETAIL_LIMIT],
            },
            Status.FAIL,
            "cron 执行链存在可被非 root 用户替换的环节：" + _summarize(problems),
        )
    return _finding(
        rule,
        "cron 配置文件与 run-parts 脚本",
        {"files": len(existing), "root_jobs": root_jobs, "problems": []},
        Status.PASS,
        "检查 %d 个 cron 文件与 run-parts 脚本，属主、权限位和解释器路径均符合要求。"
        % len(existing),
    )


def _check_referenced_objects(rule: ContentRule, files: list[dict[str, Any]]) -> Finding:
    existing = [entry for entry in files if _exists(entry)]
    reviews: list[str] = []
    root_jobs = 0
    for _entry, job in _root_jobs(existing):
        root_jobs += 1
        command = str(job.get("command") or "")
        if SHARED_PATH.search(command):
            reviews.append(
                "%s:%s 引用了共享可写路径：%s"
                % (job.get("source"), job.get("line"), _shorten(command))
            )
    for entry in existing:
        if entry.get("kind") != "run_parts_script":
            continue
        includes = entry.get("includes")
        if not isinstance(includes, list):
            continue
        for include in includes:
            if isinstance(include, dict) and SHARED_PATH.search(
                str(include.get("path") or "")
            ):
                reviews.append(
                    "%s source 了共享路径：%s"
                    % (entry.get("path"), _shorten(include.get("path")))
                )

    if root_jobs == 0:
        return _finding(
            rule,
            "root 任务引用的配置与插件",
            {"root_jobs": 0, "reviews": []},
            Status.NOT_APPLICABLE,
            "未发现 root 定时任务。",
        )
    if reviews:
        return _finding(
            rule,
            "root 任务引用的配置与插件",
            {
                "root_jobs": root_jobs,
                "review_count": len(reviews),
                "reviews": reviews[:DETAIL_LIMIT],
            },
            Status.NEED_REVIEW,
            "root 任务引用了共享或用户可写路径，需确认目标对象权限："
            + _summarize(reviews),
        )
    return _finding(
        rule,
        "root 任务引用的配置与插件",
        {"root_jobs": root_jobs, "reviews": []},
        Status.PASS,
        "检查 %d 个 root 任务，未发现引用 /tmp、/var/tmp 或用户家目录固定路径。"
        % root_jobs,
    )


def _check_environment(
    rule: ContentRule,
    files: list[dict[str, Any]],
    path_dirs: list[dict[str, Any]],
) -> Finding:
    existing = [
        entry for entry in files if _exists(entry) and _root_controlled(entry)
    ]
    if not existing:
        return _finding(
            rule,
            "cron 环境变量",
            {"files": 0, "problems": []},
            Status.NOT_APPLICABLE,
            "系统未发现可读取的 cron 配置文件。",
        )

    directory_facts = {
        str(item.get("path")): _chain(item) for item in path_dirs if isinstance(item, dict)
    }
    problems: list[str] = []
    seen_env = 0
    for entry in existing:
        env = entry.get("env")
        if not isinstance(env, dict):
            continue
        seen_env += len(env)
        path = entry.get("path")
        for name in FORBIDDEN_ENV:
            if name in env:
                problems.append("%s 设置了 %s" % (path, name))
        if "PATH" not in env:
            continue
        value = str(env.get("PATH") or "")
        for item in value.split(":"):
            if item == "" or item == ".":
                problems.append("%s 的 PATH 含空项或 ." % path)
                continue
            if not item.startswith("/"):
                problems.append("%s 的 PATH 含相对目录 %s" % (path, item))
                continue
            chain = directory_facts.get(item) or []
            if not chain or chain[-1].get("type") != "dir":
                problems.append("%s 的 PATH 目录 %s 不存在" % (path, item))
                continue
            for hop in chain:
                if hop.get("uid") != 0:
                    problems.append(
                        "PATH 目录 %s 属主为 uid=%s" % (item, hop.get("uid"))
                    )
                if hop.get("type") not in {"file", "dir"}:
                    continue
                mode = _mode(hop.get("mode"))
                if mode & 0o022:
                    problems.append(
                        "PATH 目录 %s 权限 %04o 组或其他用户可写" % (item, mode)
                    )

    problems = list(dict.fromkeys(problems))
    if problems:
        return _finding(
            rule,
            "cron 环境变量",
            {
                "files": len(existing),
                "env_entries": seen_env,
                "problem_count": len(problems),
                "problems": problems[:DETAIL_LIMIT],
            },
            Status.FAIL,
            "cron 环境变量存在可被利用的配置：" + _summarize(problems),
        )
    return _finding(
        rule,
        "cron 环境变量",
        {"files": len(existing), "env_entries": seen_env, "problems": []},
        Status.PASS,
        "检查 %d 个 cron 文件的 %d 项环境变量，未发现可劫持的 PATH 或动态加载变量。"
        % (len(existing), seen_env),
    )


def _mode_from_text(value: object) -> int:
    text = str(value or "").strip().lower()
    if text.startswith("0o"):
        text = text[2:]
    try:
        return int(text, 8)
    except ValueError:
        return -1


def _check_user_crontab_permissions(
    rule: ContentRule, files: list[dict[str, Any]]
) -> Finding:
    params = rule.params or {}
    root = str(params.get("root") or "")
    expected_group = str(params.get("group") or "")
    expected_mode = _mode_from_text(params.get("mode"))
    entries = [
        entry
        for entry in files
        if entry.get("kind") == "user_crontab"
        and _exists(entry)
        and posixpath.dirname(str(entry.get("path"))) == root
    ]
    if not entries:
        return _finding(
            rule,
            "用户 crontab 文件权限",
            {"root": root, "files": 0, "problems": []},
            Status.NOT_APPLICABLE,
            "未发现用户 crontab 文件。",
        )

    problems: list[str] = []
    for entry in entries:
        path = str(entry.get("path"))
        final = _chain(entry)[-1]
        expected_user = posixpath.basename(path)
        owner = str(entry.get("owner") or final.get("uid") or "")
        group = str(entry.get("group") or final.get("gid") or "")
        mode = _mode(final.get("mode"))
        direct_risk = expected_user == "root"

        if owner != expected_user:
            prefix = "FAIL" if direct_risk else "REVIEW"
            problems.append(
                "%s %s 属主为 %s，按文件名应为 %s"
                % (prefix, path, owner or "-", expected_user)
            )
        if group != expected_group and mode & 0o070:
            prefix = "FAIL" if direct_risk and mode & 0o020 else "REVIEW"
            problems.append(
                "%s %s 属组为 %s，基线为 %s，且属组具有权限"
                % (prefix, path, group or "-", expected_group or "-")
            )
        if mode != expected_mode:
            extra = mode & ~expected_mode if expected_mode >= 0 else 0
            if extra & 0o022:
                prefix = "FAIL" if direct_risk else "REVIEW"
            else:
                prefix = "REVIEW"
            problems.append(
                "%s %s 权限为 %04o，基线为 %s"
                % (prefix, path, mode, params.get("mode") or "-")
            )

    if any(item.startswith("FAIL ") for item in problems):
        status = Status.FAIL
    elif problems:
        status = Status.NEED_REVIEW
    else:
        status = Status.PASS
    actual = {
        "root": root,
        "files": len(entries),
        "problem_count": len(problems),
        "problems": problems[:DETAIL_LIMIT],
    }
    if status is Status.PASS:
        message = "检查 %d 个用户 crontab 文件，属主、属组与权限位符合基线。" % len(entries)
    else:
        message = "用户 crontab 文件存在偏离基线的权限配置：" + _summarize(problems)
    return _finding(rule, "用户 crontab 文件权限", actual, status, message)


def _check_root_whitelist(rule: ContentRule, files: list[dict[str, Any]]) -> Finding:
    params = rule.params or {}
    whitelist = params.get("whitelist")
    allowed: set[str] = set()
    if isinstance(whitelist, list):
        for item in whitelist:
            if isinstance(item, dict) and item.get("path"):
                allowed.add(str(item["path"]))

    entries: list[str] = []
    jobs: list[dict[str, str]] = []
    for entry in files:
        if not _exists(entry):
            continue
        if entry.get("kind") == "run_parts_script":
            path = str(entry.get("path"))
            entries.append(path)
            jobs.append({"identifier": path, "command": path, "source": path, "line": ""})
        for _entry, job in _root_jobs([entry]):
            identifier = str(job.get("identifier") or "")
            if not identifier:
                continue
            entries.append(identifier)
            jobs.append(
                {
                    "identifier": identifier,
                    "command": _shorten(job.get("command") or identifier, 240),
                    "source": str(job.get("source") or entry.get("path") or ""),
                    "line": str(job.get("line") or ""),
                }
            )

    entries = list(dict.fromkeys(entries))
    if not entries:
        return _finding(
            rule,
            "root 定时任务白名单",
            {"entries": 0, "unlisted": []},
            Status.NOT_APPLICABLE,
            "未发现 root 定时任务入口。",
        )

    seen: set[tuple[str, str, str, str]] = set()
    unique_jobs: list[dict[str, str]] = []
    for item in jobs:
        key = (item["identifier"], item["command"], item["source"], item["line"])
        if key in seen:
            continue
        seen.add(key)
        unique_jobs.append(item)

    unlisted = [item for item in unique_jobs if item["identifier"] not in allowed]
    if unlisted:
        return _finding(
            rule,
            "root 定时任务白名单",
            {
                "entries": len(entries),
                "unlisted_count": len(unlisted),
                "unlisted": unlisted[:DETAIL_LIMIT],
            },
            Status.NEED_REVIEW,
            "存在未纳入审批白名单的 root 定时任务，需确认来源："
            + _summarize([_job_summary(item) for item in unlisted]),
        )
    return _finding(
        rule,
        "root 定时任务白名单",
        {"entries": len(entries), "unlisted": []},
        Status.PASS,
        "检查 %d 个 root 定时任务入口，均在审批白名单内。" % len(entries),
    )


def check_cron(
    rules: list[ContentRule],
    inventory: dict[str, object],
) -> list[Finding]:
    applicable = [rule for rule in rules if rule.checker == "cron"]
    if not applicable:
        return []

    findings = _error_findings(applicable, _inventory_errors(inventory))
    files = _files(inventory)
    path_dirs = _path_dirs(inventory)
    for rule in applicable:
        if rule.check == "cron_exec_chain":
            findings.append(_check_exec_chain(rule, files))
        elif rule.check == "cron_referenced_objects":
            findings.append(_check_referenced_objects(rule, files))
        elif rule.check == "cron_environment":
            findings.append(_check_environment(rule, files, path_dirs))
        elif rule.check == "cron_root_whitelist":
            findings.append(_check_root_whitelist(rule, files))
        elif rule.check == "user_crontab_permissions":
            findings.append(_check_user_crontab_permissions(rule, files))
    return findings
