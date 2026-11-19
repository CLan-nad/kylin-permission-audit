from __future__ import annotations

import re

from fnmatch import fnmatchcase

from kylin_audit.models import ActualResource, BaselineRule, ModeSpec, Status


def path_matches(path: str, patterns: tuple[str, ...]) -> bool:
    return any(_path_matches(path, pattern) for pattern in patterns)


def _path_matches(path: str, pattern: str) -> bool:
    path_parts = path.split("/")
    pattern_parts = pattern.split("/")
    return _segments_match(path_parts, pattern_parts)


def _segments_match(path_parts: list[str], pattern_parts: list[str]) -> bool:
    if not pattern_parts:
        return not path_parts
    if path_parts and pattern_parts[0] == "**":
        return any(
            _segments_match(path_parts[index:], pattern_parts[1:])
            for index in range(len(path_parts) + 1)
        )
    if not path_parts:
        return False
    if not fnmatchcase(path_parts[0], pattern_parts[0]):
        return False
    return _segments_match(path_parts[1:], pattern_parts[1:])


def mode_result(actual: int, expected: int) -> Status:
    actual &= 0o7777
    expected &= 0o7777
    if actual == expected:
        return Status.PASS
    if actual & ~expected:
        return Status.FAIL
    return Status.STRICTER


def parse_capabilities(text: str) -> tuple[str, ...]:
    capabilities: list[str] = []
    for segment in re.split(r"[\n;；]", text):
        pending: list[str] = []
        for token in re.split(r"[\s,，、]+", segment):
            token = token.replace("=", "+", 1)
            if not token.startswith("cap_"):
                continue
            if "+" in token:
                name, flags = token.split("+", 1)
                capabilities.extend(f"{item}+{flags}" for item in pending)
                capabilities.append(f"{name}+{flags}")
                pending = []
            else:
                pending.append(token)
        capabilities.extend(pending)
    return tuple(dict.fromkeys(capabilities))


def choose_mode_spec(kind: str, specs: tuple[ModeSpec, ...]) -> ModeSpec | None:
    candidates = [spec for spec in specs if spec.kind == "any" or spec.kind == kind]
    if not candidates:
        return None
    return candidates[0]


def mode_specs_result(actual: int, kind: str, specs: tuple[ModeSpec, ...]) -> Status:
    candidates = [spec for spec in specs if spec.kind == "any" or spec.kind == kind]
    if not candidates:
        return Status.NEED_REVIEW
    statuses = [mode_result(actual, spec.mode) for spec in candidates]
    if Status.PASS in statuses:
        return Status.PASS
    if all(status is Status.FAIL for status in statuses):
        return Status.FAIL
    return Status.STRICTER


def actual_dict(resource: ActualResource) -> dict[str, object]:
    return {
        "path": resource.path,
        "owner": resource.owner,
        "group": resource.group,
        "mode": format(resource.mode, "04o"),
        "kind": resource.kind,
        "capabilities": list(resource.capabilities),
    }


def baseline_dict(rule: BaselineRule) -> dict[str, object]:
    return {
        "id": rule.id,
        "checker": rule.checker,
        "sheet": rule.sheet,
        "category": rule.category,
        "reference": rule.reference,
        "patterns": list(rule.patterns),
        "owner": rule.owner,
        "group": rule.group,
        "modes": [
            {
                "kind": spec.kind,
                "mode": format(spec.mode, "04o"),
            }
            for spec in rule.modes
        ],
        "capabilities": list(rule.capabilities),
        "note": rule.note,
        "row_number": rule.row_number,
    }
