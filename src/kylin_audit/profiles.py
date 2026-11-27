from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from kylin_audit.models import ProfileSpec


PROFILE_CHOICES = ("auto", "desktop", "server")
SYSTEM_TYPE_LABELS = {"desktop": "桌面", "server": "服务器"}
_DESKTOP_MARKERS = ("desktop", "桌面")
_SERVER_MARKERS = ("server", "服务器")
_DISTRO_FALLBACKS = (
    ("ubuntu", "desktop"),
    ("centos", "server"),
)
_IDENTITY_FIELDS = (
    "NAME",
    "VERSION",
    "VERSION_US",
    "VERSION_ID",
    "FULL_NAME",
    "PRETTY_NAME",
    "ID_LIKE",
)


class ProfileDetectionError(ValueError):
    pass


@dataclass(frozen=True)
class ResolvedProfile:
    requested: str
    selection: str
    detected: str | None
    system_type: str
    reference: str
    reference_label: str

    @property
    def system_type_label(self) -> str:
        return SYSTEM_TYPE_LABELS[self.system_type]

    def as_report(self) -> dict[str, object]:
        return {
            "requested": self.requested,
            "selection": self.selection,
            "detected": self.detected,
            "system_type": self.system_type,
            "system_type_label": self.system_type_label,
            "reference": self.reference,
            "reference_label": self.reference_label,
        }


def detect_profile(system_info: Mapping[str, str]) -> str:
    values = {
        field: str(system_info.get(field, "")).casefold()
        for field in _IDENTITY_FIELDS
    }
    desktop_fields = [
        field
        for field, value in values.items()
        if any(marker in value for marker in _DESKTOP_MARKERS)
    ]
    server_fields = [
        field
        for field, value in values.items()
        if any(marker in value for marker in _SERVER_MARKERS)
    ]
    if desktop_fields and server_fields:
        fields = ", ".join(sorted(set(desktop_fields + server_fields)))
        raise ProfileDetectionError(
            f"系统标识同时包含桌面和服务器特征（{fields}），请用 --profile 显式指定 desktop 或 server。"
        )
    if desktop_fields:
        return "desktop"
    if server_fields:
        return "server"
    identity = " ".join(values.values())
    for marker, profile in _DISTRO_FALLBACKS:
        if marker in identity:
            return profile
    raise ProfileDetectionError(
        "无法从 os-release 判断系统类型，请用 --profile 显式指定 desktop 或 server。"
    )


def resolve_profile(
    requested: str,
    system_info: Mapping[str, str],
    profiles: Mapping[str, ProfileSpec],
) -> ResolvedProfile:
    selection = requested.strip().lower()
    if selection not in PROFILE_CHOICES:
        raise ValueError(f"Unsupported profile: {requested}")

    detected = detect_profile(system_info) if selection == "auto" else None
    system_type = detected or selection
    spec = profiles.get(system_type)
    if spec is None:
        raise ValueError(f"Baseline does not define profile: {system_type}")
    return ResolvedProfile(
        requested=selection,
        selection="auto" if detected is not None else "explicit",
        detected=detected,
        system_type=system_type,
        reference=spec.reference,
        reference_label=spec.label,
    )
