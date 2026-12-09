from __future__ import annotations

from typing import Any

from kylin_audit.models import ContentRule, Finding, Status


AUTH_FIELDS = ("any", "inactive", "active")
AUTH_RANK = {
    "yes": 0,
    "auth_self_keep": 1,
    "auth_self": 2,
    "auth_admin_keep": 3,
    "auth_admin": 4,
    "no": 5,
}
DETAIL_LIMIT = 20
PERMISSIVE_ANY = frozenset({"yes", "auth_self", "auth_self_keep"})
DANGEROUS_EXEC_BASENAMES = frozenset({
    "awk", "bash", "chmod", "chown", "chgrp", "cp", "cpio", "crontab",
    "dash", "dd", "env", "find", "gawk", "install", "kill", "ksh",
    "ln", "mawk", "mount", "mv", "perl", "php", "pkill", "python",
    "python2", "python3", "rm", "rsync", "ruby", "sed", "sh", "systemctl",
    "tar", "tee", "umount", "xargs", "zsh",
})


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


def _finding(
    rule: ContentRule,
    resource: str,
    actual: dict[str, object],
    status: Status,
    message: str,
) -> Finding:
    return Finding(
        checker="polkit",
        reference=rule.reference,
        resource=resource,
        baseline=_baseline_dict(rule),
        actual=actual,
        status=status,
        message=message,
    )


def _summarize(items: list[str], limit: int = 5) -> str:
    shown = items[:limit]
    if len(items) > len(shown):
        shown.append("另有 %d 项" % (len(items) - len(shown)))
    return "；".join(shown)


def _shorten(value: object, limit: int = 240) -> str:
    text = str(value or "")
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _chain(entry: dict[str, Any]) -> list[dict[str, Any]]:
    raw = entry.get("chain")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]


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
        try:
            mode = int(hop.get("mode") or 0)
        except (TypeError, ValueError):
            mode = 0
        if mode & 0o022:
            problems.append("%s 权限 %04o 组或其他用户可写" % (path, mode))
    return problems


def _chain_facts(chain: list[dict[str, Any]]) -> list[dict[str, object]]:
    facts: list[dict[str, object]] = []
    for hop in chain:
        try:
            mode = int(hop.get("mode") or 0)
        except (TypeError, ValueError):
            mode = 0
        facts.append(
            {
                "path": str(hop.get("path") or ""),
                "type": str(hop.get("type") or "unknown"),
                "uid": hop.get("uid"),
                "mode": "%04o" % mode,
            }
        )
    return facts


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
                        "message": str(raw.get("message") or "polkit 采集失败"),
                    }
                )
            else:
                errors.append(
                    {
                        "kind": "invalid_payload",
                        "path": "",
                        "message": "polkit 采集错误条目不是对象：%s" % raw,
                    }
                )
    elif raw_errors is not None:
        errors.append(
            {
                "kind": "invalid_payload",
                "path": "",
                "message": "polkit 采集结果字段 errors 不是数组",
            }
        )

    raw_rules = inventory.get("rules")
    if isinstance(raw_rules, list):
        for raw in raw_rules:
            if not isinstance(raw, dict) or not raw.get("error"):
                continue
            errors.append(
                {
                    "kind": "file_read",
                    "path": str(raw.get("path") or ""),
                    "message": str(raw.get("error")),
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


_LOCAL_ERROR_KINDS = frozenset({"policy_parse", "file_read"})


def _error_findings(
    rules: list[ContentRule],
    errors: list[dict[str, str]],
) -> list[Finding]:
    reference = rules[0].reference if rules else "common"
    findings: list[Finding] = []
    for error in errors:
        message = error["message"] or "polkit 采集失败但未提供错误详情。"
        local = error["kind"] in _LOCAL_ERROR_KINDS
        findings.append(
            Finding(
                checker="polkit",
                reference=reference,
                resource=error["path"] or "polkit 策略采集",
                baseline={},
                actual={
                    "kind": error["kind"],
                    "path": error["path"] or None,
                    "issue": message,
                },
                status=Status.NEED_REVIEW if local else Status.COLLECT_ERROR,
                message=(
                    "polkit 局部采集告警：%s" if local else "polkit 采集错误：%s"
                ) % message,
            )
        )
    return findings


def _actions(inventory: dict[str, object]) -> dict[str, dict[str, Any]]:
    raw = inventory.get("actions")
    if not isinstance(raw, dict):
        return {}
    actions: dict[str, dict[str, Any]] = {}
    for action_id, record in raw.items():
        if not isinstance(action_id, str) or not action_id or not isinstance(record, dict):
            continue
        normalized: dict[str, Any] = {
            field: (
                record.get(field)
                if record.get(field) is None or isinstance(record.get(field), str)
                else str(record.get(field))
            )
            for field in AUTH_FIELDS
        }
        exec_path = record.get("exec_path")
        if isinstance(exec_path, str) and exec_path:
            normalized["exec_path"] = exec_path
        raw_argv = record.get("exec_argv")
        if isinstance(raw_argv, list):
            normalized["exec_argv"] = [str(item) for item in raw_argv]
        policy_path = record.get("policy_path")
        if isinstance(policy_path, str) and policy_path:
            normalized["policy_path"] = policy_path
        actions[action_id] = normalized
    return actions


def _rules(inventory: dict[str, object]) -> list[dict[str, Any]]:
    raw = inventory.get("rules")
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]


def _compare(expected: str, actual: str | None) -> tuple[Status, str]:
    if actual is None:
        return Status.FAIL, "字段缺失"
    if expected == "auth_admin*":
        if actual in {"auth_admin", "auth_admin_keep"}:
            return Status.PASS, ""
        if actual == "no":
            return Status.STRICTER, ""
        return Status.FAIL, ""
    if actual == expected:
        return Status.PASS, ""
    expected_rank = AUTH_RANK.get(expected)
    actual_rank = AUTH_RANK.get(actual)
    if expected_rank is None or actual_rank is None:
        return Status.FAIL, "未知授权值"
    if actual_rank > expected_rank:
        return Status.STRICTER, ""
    return Status.FAIL, ""


def _check_action_defaults(
    rule: ContentRule,
    actions: dict[str, dict[str, str | None]],
) -> Finding:
    params = rule.params or {}
    component = str(params.get("component") or "unknown")
    expected_actions = params.get("actions")
    if not isinstance(expected_actions, list):
        expected_actions = []

    checked = 0
    present = 0
    skipped = 0
    missing: list[str] = []
    optional_missing: list[str] = []
    violations: list[dict[str, object]] = []
    stricter: list[dict[str, object]] = []

    for item in expected_actions:
        if not isinstance(item, dict):
            continue
        action_id = str(item.get("id") or "")
        expected = item.get("expected")
        if not action_id or not isinstance(expected, dict):
            continue
        actual = actions.get(action_id)
        if actual is None:
            if item.get("optional") is True:
                optional_missing.append(action_id)
            else:
                missing.append(action_id)
            continue
        present += 1
        for field in AUTH_FIELDS:
            if field not in expected:
                continue
            expected_value = expected.get(field)
            if expected_value is None:
                skipped += 1
                continue
            checked += 1
            status, issue = _compare(str(expected_value), actual.get(field))
            detail = {
                "action": action_id,
                "context": field,
                "expected": expected_value,
                "actual": actual.get(field),
            }
            if issue:
                detail["issue"] = issue
            if status is Status.FAIL:
                violations.append(detail)
            elif status is Status.STRICTER:
                stricter.append(detail)

    actual_facts: dict[str, object] = {
        "component": component,
        "actions": len(expected_actions),
        "present": present,
        "checked": checked,
        "skipped": skipped,
        "violation_count": len(violations),
        "missing_count": len(missing),
        "optional_missing_count": len(optional_missing),
        "stricter_count": len(stricter),
        "violations": violations[:DETAIL_LIMIT],
        "missing": missing[:DETAIL_LIMIT],
        "optional_missing": optional_missing[:DETAIL_LIMIT],
        "stricter": stricter[:DETAIL_LIMIT],
    }
    resource = "polkit 默认授权：%s" % component

    if present == 0 and missing:
        return _finding(
            rule,
            resource,
            actual_facts,
            Status.NOT_APPLICABLE,
            "基线涉及的 %d 个 polkit action 均未安装。" % len(missing),
        )
    if violations:
        names = [
            "%s/%s" % (item.get("action"), item.get("context"))
            for item in violations
        ]
        return _finding(
            rule,
            resource,
            actual_facts,
            Status.FAIL,
            "polkit 默认授权比基线更宽松：" + _summarize(names),
        )
    if stricter:
        return _finding(
            rule,
            resource,
            actual_facts,
            Status.STRICTER,
            "polkit 默认授权比基线更严格。",
        )
    if checked == 0:
        return _finding(
            rule,
            resource,
            actual_facts,
            Status.NOT_APPLICABLE,
            "基线未对该组 polkit action 形成可比较约束。",
        )
    message = "已检查 %d 个 action 的 %d 项默认授权，符合基线。" % (present, checked)
    if missing:
        message += "另有 %d 个 action 未安装。" % len(missing)
    return _finding(
        rule,
        resource,
        actual_facts,
        Status.PASS,
        message,
    )


def _permissive_exec_candidates(
    rule: ContentRule,
    actions: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    params = rule.params or {}
    raw_dangerous = params.get("dangerous_execs")
    if isinstance(raw_dangerous, list):
        dangerous = {
            str(item).strip().lower()
            for item in raw_dangerous
            if isinstance(item, str) and item.strip()
        }
    else:
        dangerous = set(DANGEROUS_EXEC_BASENAMES)

    permissive_exec: list[dict[str, object]] = []
    matches: list[dict[str, object]] = []
    for action_id in sorted(actions):
        info = actions[action_id]
        contexts = [
            field
            for field in AUTH_FIELDS
            if str(info.get(field) or "").strip().lower() in PERMISSIVE_ANY
        ]
        exec_path = str(info.get("exec_path") or "").strip()
        if not contexts or not exec_path:
            continue
        raw_argv = info.get("exec_argv")
        exec_argv = (
            [str(item) for item in raw_argv]
            if isinstance(raw_argv, list)
            else []
        )
        item = {
            "action": action_id,
            "contexts": contexts,
            "any": info.get("any"),
            "inactive": info.get("inactive"),
            "active": info.get("active"),
            "exec_path": exec_path,
            "exec_argv": exec_argv,
            "policy_path": info.get("policy_path"),
        }
        permissive_exec.append(item)
        basename = exec_path.rstrip("/").rsplit("/", 1)[-1].lower()
        if basename in dangerous and not exec_argv:
            matches.append(item)
    return permissive_exec, matches


def _check_permissive_exec(
    rule: ContentRule,
    actions: dict[str, dict[str, Any]],
) -> Finding:
    params = rule.params or {}
    component = str(params.get("component") or "unknown")
    permissive_exec, matches = _permissive_exec_candidates(rule, actions)
    actual: dict[str, object] = {
        "component": component,
        "actions": len(actions),
        "permissive_exec_count": len(permissive_exec),
        "match_count": len(matches),
        "matches": matches[:DETAIL_LIMIT],
        "gate_eligible": bool(matches),
    }
    resource = "polkit 宽松 action：通用命令执行"
    if not actions:
        return _finding(
            rule,
            resource,
            actual,
            Status.NOT_APPLICABLE,
            "未取得 polkit action 清单，无法判断宽松 action 的执行目标。",
        )
    if matches:
        names = [
            "%s -> %s" % (item.get("action"), item.get("exec_path"))
            for item in matches
        ]
        return _finding(
            rule,
            resource,
            actual,
            Status.FAIL,
            "发现 %d 个 action 允许普通用户无需认证执行可传任意参数的通用命令：%s"
            % (len(matches), _summarize(names)),
        )
    if permissive_exec:
        message = (
            "发现 %d 个宽松 action 配置了 exec.path，但其目标均非可传任意参数的通用命令。"
            % len(permissive_exec)
        )
    else:
        message = "未发现同时具备宽松授权与通用命令 exec.path 的 polkit action。"
    return _finding(rule, resource, actual, Status.PASS, message)


def _check_action_inventory(
    rule: ContentRule,
    actions: dict[str, dict[str, Any]],
    known_actions: set[str],
    collection_failed: bool = False,
    excluded_actions: set[str] | None = None,
) -> list[Finding]:
    params = rule.params or {}
    component = str(params.get("component") or "unknown")
    approved = set(known_actions)
    extra = params.get("known_actions")
    if isinstance(extra, list):
        approved.update(str(item) for item in extra if isinstance(item, str))
    excluded = excluded_actions or set()

    unlisted = {
        action_id: info
        for action_id, info in actions.items()
        if action_id not in approved and action_id not in excluded
    }
    auth_self_only = [
        action_id
        for action_id, info in unlisted.items()
        if str(info.get("any") or "").strip().lower()
        in {"auth_self", "auth_self_keep"}
    ]
    flagged: list[dict[str, object]] = []
    for action_id in sorted(unlisted):
        info = unlisted[action_id] or {}
        any_value = str(info.get("any") or "").strip().lower()
        if any_value != "yes":
            continue
        item: dict[str, object] = {
            "action": action_id,
            "any": any_value,
            "inactive": info.get("inactive"),
            "active": info.get("active"),
        }
        for field in ("exec_path", "exec_argv", "policy_path"):
            if field in info:
                item[field] = info[field]
        flagged.append(item)

    actual_counts: dict[str, object] = {
        "component": component,
        "actions": len(actions),
        "known": len([action_id for action_id in actions if action_id in approved]),
        "excluded": len(set(excluded) & set(actions)),
        "unlisted": len(unlisted),
        "auth_self_only": len(auth_self_only),
        "flagged_count": len(flagged),
    }
    resource = "polkit action 盘点"
    if not actions:
        message = (
            "pkaction 未返回任何 action，采集失败详情见 COLLECT_ERROR 结果。"
            if collection_failed
            else "系统未提供任何 polkit action。"
        )
        return [
            _finding(
                rule,
                resource,
                actual_counts,
                Status.NOT_APPLICABLE,
                message,
            )
        ]
    if flagged:
        return [
            _finding(
                rule,
                str(item["action"]),
                item,
                Status.NEED_REVIEW,
                "未列入基线且默认免认证，需确认来源与授权用途。",
            )
            for item in flagged
        ]
    message = "未发现未列入基线且 allow_any=yes 的 action。"
    if unlisted:
        message += "另有 %d 个未列入基线，但 allow_any 不放宽。" % len(unlisted)
    return [
        _finding(
            rule,
            resource,
            actual_counts,
            Status.PASS,
            message,
        )
    ]


def _rule_index(inventory: dict[str, object]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for entry in _rules(inventory):
        path = str(entry.get("path") or "")
        if path and path not in index:
            index[path] = entry
    return index


def _check_rule_path(rule: ContentRule, path: str, entry: dict[str, Any]) -> Finding:
    chain = _chain(entry)
    actual: dict[str, object] = {
        "path": path,
        "chain": _chain_facts(chain),
        "problems": [],
    }
    resource = "polkit 规则文件：%s" % path
    if not chain or chain[-1].get("type") == "missing":
        actual["exists"] = False
        return _finding(
            rule,
            resource,
            actual,
            Status.NOT_APPLICABLE,
            "指定 polkit 规则文件不存在。",
        )
    actual["exists"] = True
    actual["resolved"] = str(chain[-1].get("path") or "")
    problems = _chain_problems(chain)
    if chain[-1].get("type") != "file":
        problems.append("%s 最终类型为 %s，不是普通文件" % (
            chain[-1].get("path"),
            chain[-1].get("type"),
        ))
    problems = list(dict.fromkeys(problems))
    actual["problems"] = problems[:DETAIL_LIMIT]
    actual["problem_count"] = len(problems)
    if problems:
        return _finding(
            rule,
            resource,
            actual,
            Status.FAIL,
            "polkit 规则文件或其符号链接链权限不安全：" + _summarize(problems),
        )
    return _finding(
        rule,
        resource,
        actual,
        Status.PASS,
        "polkit 规则文件符号链接链属主为 root 且组/其他用户不可写。",
    )


def _check_inventory(
    rule: ContentRule,
    inventory_paths: list[str],
    known_paths: set[str],
    permission_paths: set[str],
    index: dict[str, dict[str, Any]],
) -> Finding:
    additional = [path for path in inventory_paths if path not in known_paths]
    unchecked = sorted(
        path
        for path in inventory_paths
        if path in known_paths and path not in permission_paths
    )
    problems: list[str] = []
    for path in unchecked:
        entry = index.get(path) or {}
        chain = _chain(entry)
        if not chain or chain[-1].get("type") == "missing":
            continue
        for problem in _chain_problems(chain):
            problems.append("%s: %s" % (path, problem))
        if chain[-1].get("type") != "file":
            problems.append(
                "%s 最终类型为 %s，不是普通文件"
                % (path, chain[-1].get("type"))
            )
    problems = list(dict.fromkeys(problems))
    actual: dict[str, object] = {
        "rules": len(inventory_paths),
        "known": len([path for path in inventory_paths if path in known_paths]),
        "additional_count": len(additional),
        "additional": additional[:DETAIL_LIMIT],
        "unchecked_known_count": len(unchecked),
        "unchecked_known_problem_count": len(problems),
        "unchecked_known_problems": problems[:DETAIL_LIMIT],
    }
    resource = "polkit 规则文件盘点"
    if not inventory_paths:
        return _finding(
            rule,
            resource,
            actual,
            Status.NOT_APPLICABLE,
            "系统未发现 polkit 规则文件。",
        )
    if problems:
        return _finding(
            rule,
            resource,
            actual,
            Status.FAIL,
            "已审批 polkit 规则文件或其符号链接链权限不安全：" + _summarize(problems),
        )
    if additional:
        return _finding(
            rule,
            resource,
            actual,
            Status.NEED_REVIEW,
            "发现 %d 个未纳入基线的 polkit 规则文件，需确认来源和内容。"
            % len(additional),
        )
    message = "系统内 polkit 规则文件均已纳入基线清单。"
    if unchecked:
        message += "已校验 %d 个仅盘点文件的权限。" % len(unchecked)
    return _finding(
        rule,
        resource,
        actual,
        Status.PASS,
        message,
    )


def check_polkit(
    rules: list[ContentRule],
    inventory: dict[str, object],
) -> list[Finding]:
    applicable = [rule for rule in rules if rule.checker == "polkit"]
    if not applicable:
        return []

    inventory_errors = _inventory_errors(inventory)
    findings = _error_findings(applicable, inventory_errors)
    collection_failed = any(
        error["kind"] not in _LOCAL_ERROR_KINDS for error in inventory_errors
    )
    actions = _actions(inventory)
    index = _rule_index(inventory)
    inventory_paths = list(index)

    known_actions: set[str] = set()
    for rule in applicable:
        if rule.check != "polkit_action_defaults":
            continue
        raw_actions = (rule.params or {}).get("actions")
        if not isinstance(raw_actions, list):
            continue
        for item in raw_actions:
            if not isinstance(item, dict):
                continue
            action_id = item.get("id")
            if isinstance(action_id, str) and action_id:
                known_actions.add(action_id)

    known_paths: set[str] = set()
    permission_paths: set[str] = set()
    for rule in applicable:
        if rule.check != "polkit_rule_files":
            continue
        params = rule.params or {}
        raw_paths = params.get("paths")
        if not isinstance(raw_paths, list):
            continue
        paths = {str(path) for path in raw_paths if isinstance(path, str)}
        known_paths.update(paths)
        if params.get("inventory") is not True:
            permission_paths.update(paths)

    # The permissive-exec rule (0045) already reports these actions with
    # concrete gate evidence.  Keep the generic action inventory from emitting
    # the same action a second time under a different rule id.
    duplicate_exec_actions: set[str] = set()
    for rule in applicable:
        if rule.check != "polkit_permissive_exec":
            continue
        _, matches = _permissive_exec_candidates(rule, actions)
        duplicate_exec_actions.update(
            action_id
            for item in matches
            if (action_id := str(item.get("action") or "").strip())
        )

    for rule in applicable:
        params = rule.params or {}
        if rule.check == "polkit_action_defaults":
            findings.append(_check_action_defaults(rule, actions))
            continue
        if rule.check == "polkit_permissive_exec":
            findings.append(_check_permissive_exec(rule, actions))
            continue
        if rule.check == "polkit_action_inventory":
            findings.extend(
                _check_action_inventory(
                    rule,
                    actions,
                    known_actions,
                    collection_failed=collection_failed,
                    excluded_actions=duplicate_exec_actions,
                )
            )
            continue
        if rule.check == "polkit_rule_files":
            if params.get("inventory") is True:
                findings.append(
                    _check_inventory(
                        rule,
                        inventory_paths,
                        known_paths,
                        permission_paths,
                        index,
                    )
                )
                continue
            raw_paths = params.get("paths")
            paths = (
                [str(path) for path in raw_paths if isinstance(path, str)]
                if isinstance(raw_paths, list)
                else []
            )
            unique_paths = list(dict.fromkeys(paths))
            if not unique_paths:
                findings.append(
                    _finding(
                        rule,
                        "polkit 规则文件",
                        {"paths": 0, "findings": 0},
                        Status.NOT_APPLICABLE,
                        "该规则未配置需要检查的 polkit 规则文件路径。",
                    )
                )
                continue
            for path in unique_paths:
                entry = index.get(path)
                if entry is None:
                    findings.append(
                        _finding(
                            rule,
                            "polkit 规则文件：%s" % path,
                            {
                                "path": path,
                                "exists": False,
                                "chain": [],
                                "problems": [],
                            },
                            Status.NOT_APPLICABLE,
                            "指定 polkit 规则文件不存在。",
                        )
                    )
                    continue
                findings.append(_check_rule_path(rule, path, entry))
    return findings
