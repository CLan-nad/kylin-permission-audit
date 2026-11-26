from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class Status(str, Enum):
    PASS = "PASS"
    STRICTER = "STRICTER"
    FAIL = "FAIL"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NEED_REVIEW = "NEED_REVIEW"
    COLLECT_ERROR = "COLLECT_ERROR"


@dataclass(frozen=True)
class ModeSpec:
    kind: str  # any, file, dir, char, block
    mode: int
    allow_extra_exec: bool = False


@dataclass(frozen=True)
class ProfileSpec:
    reference: str
    label: str


@dataclass(frozen=True)
class ManagedTarget:
    path: str
    owner: str
    group: str


@dataclass(frozen=True)
class BaselineRule:
    id: str
    checker: str
    sheet: str
    category: str
    reference: str  # common, ubuntu, centos
    patterns: tuple[str, ...]
    owner: str | None
    group: str | None
    modes: tuple[ModeSpec, ...]
    capabilities: tuple[str, ...]
    note: str
    row_number: int
    group_policy: str = "exact"  # exact, no_write
    managed_targets: tuple[ManagedTarget, ...] = ()
    selector: dict[str, Any] | None = None
    directives: tuple[str, ...] = ()


@dataclass(frozen=True)
class ContentRule:
    id: str
    checker: str
    sheet: str
    category: str
    reference: str  # common, ubuntu, centos
    check: str
    description: str
    services: tuple[str, ...]
    row_number: int
    params: dict[str, Any] | None = None


@dataclass(frozen=True)
class Baseline:
    path: Path
    sha256: str
    schema_version: int
    baseline_version: str
    source_workbook: str
    profiles: dict[str, ProfileSpec]
    rules: tuple[BaselineRule, ...]
    content_rules: tuple[ContentRule, ...]
    implemented_sheets: tuple[str, ...]
    deferred_sheets: tuple[str, ...]
    warnings: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ActualResource:
    path: str
    owner: str
    group: str
    mode: int
    kind: str
    capabilities: tuple[str, ...] = ()
    target: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Evidence:
    command: str
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int


@dataclass(frozen=True)
class Finding:
    checker: str
    reference: str
    resource: str
    baseline: dict[str, Any]
    actual: dict[str, Any]
    status: Status
    message: str
    evidence: dict[str, Any] | None = None
