from __future__ import annotations

import posixpath
import re

from collections.abc import Iterable
from fnmatch import fnmatchcase

from kylin_audit.models import ActualResource, BaselineRule, ModeSpec, Status


_SHARED_OBJECT_NAME = re.compile(r"\.so(?:\.\d+)*$")


def is_shared_object_path(path: str) -> bool:
    """Return True only for real shared-library filenames.

    ``ld.so.preload`` and ``ld.so.conf`` contain ``.so.`` but are loader
    configuration files, not shared objects.  They must remain gate-relevant.
    """
    return bool(_SHARED_OBJECT_NAME.search(posixpath.basename(path)))


def path_matches(path: str, patterns: tuple[str, ...]) -> bool:
    return any(_path_matches(path, pattern) for pattern in patterns)


def join_messages(messages: Iterable[str]) -> str:
    """Join finding clauses with '；', dropping redundant clause periods."""
    cleaned: list[str] = []
    for message in messages:
        text = str(message or "").strip().strip("；")
        if text:
            cleaned.append(text)
    joined = "；".join(dict.fromkeys(cleaned))
    if "；" in joined:
        joined = joined.replace("。；", "；").rstrip("。")
    return joined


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


def mode_result(actual: int, expected: int, *, allow_extra_exec: bool = False) -> Status:
    actual &= 0o7777
    expected &= 0o7777
    if allow_extra_exec:
        actual &= ~(0o111 & ~expected)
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


def mode_specs_result(
    actual: int,
    kind: str,
    specs: tuple[ModeSpec, ...],
    *,
    allow_file_extra_exec: bool = False,
) -> Status:
    candidates = [spec for spec in specs if spec.kind == "any" or spec.kind == kind]
    if not candidates:
        return Status.NOT_APPLICABLE
    statuses = [
        mode_result(
            actual,
            spec.mode,
            allow_extra_exec=(
                spec.allow_extra_exec
                or (allow_file_extra_exec and kind == "file")
            ),
        )
        for spec in candidates
    ]
    if Status.PASS in statuses:
        return Status.PASS
    if all(status is Status.FAIL for status in statuses):
        return Status.FAIL
    return Status.STRICTER


def extra_bits_owner_only(actual: int, expected: int) -> bool:
    """Return True when actual exceeds expected only in owner permission bits."""
    extra = (actual & 0o7777) & ~(expected & 0o7777)
    return bool(extra) and (extra & ~0o700) == 0


def actual_dict(resource: ActualResource) -> dict[str, object]:
    return {
        "path": resource.path,
        "owner": resource.owner,
        "group": resource.group,
        "mode": format(resource.mode, "04o"),
        "kind": resource.kind,
        "capabilities": list(resource.capabilities),
        "target": resource.target,
        "attributes": dict(resource.attributes),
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
        "group_policy": rule.group_policy,
        "managed_targets": [
            {
                "path": target.path,
                "owner": target.owner,
                "group": target.group,
            }
            for target in rule.managed_targets
        ],
        "modes": [
            {
                "kind": spec.kind,
                "mode": format(spec.mode, "04o"),
                "allow_extra_exec": spec.allow_extra_exec,
            }
            for spec in rule.modes
        ],
        "capabilities": list(rule.capabilities),
        "selector": rule.selector,
        "directives": list(rule.directives),
        "note": rule.note,
        "row_number": rule.row_number,
    }
