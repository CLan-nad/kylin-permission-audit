import pytest

from kylin_audit.models import ProfileSpec
from kylin_audit.profiles import ProfileDetectionError, detect_profile, resolve_profile


PROFILES = {
    "desktop": ProfileSpec(reference="ubuntu", label="Ubuntu 26.04"),
    "server": ProfileSpec(reference="centos", label="CentOS 8.2"),
}


def test_detects_desktop_from_version_fields() -> None:
    info = {
        "NAME": "Kylin",
        "VERSION": "银河麒麟桌面操作系统V11",
        "VERSION_US": "Kylin Linux Desktop V11",
    }
    assert detect_profile(info) == "desktop"


def test_detects_server_from_name() -> None:
    info = {
        "NAME": "Kylin Linux Advanced Server",
        "VERSION": "银河麒麟高级服务器操作系统V11",
    }
    assert detect_profile(info) == "server"


def test_ambiguous_identity_requires_explicit_profile() -> None:
    with pytest.raises(ProfileDetectionError, match="同时包含桌面和服务器特征"):
        detect_profile({"NAME": "Kylin Desktop Server"})


def test_unknown_identity_requires_explicit_profile() -> None:
    with pytest.raises(ProfileDetectionError, match="无法从 os-release"):
        detect_profile({"NAME": "Kylin"})


def test_auto_resolution_selects_reference() -> None:
    resolved = resolve_profile(
        "auto",
        {"VERSION_US": "Kylin Linux Desktop V11"},
        PROFILES,
    )
    assert resolved.system_type == "desktop"
    assert resolved.reference == "ubuntu"
    assert resolved.selection == "auto"
    assert resolved.detected == "desktop"


def test_explicit_resolution_skips_detection() -> None:
    resolved = resolve_profile("server", {"NAME": "Desktop"}, PROFILES)
    assert resolved.system_type == "server"
    assert resolved.reference == "centos"
    assert resolved.selection == "explicit"
    assert resolved.detected is None


def test_invalid_profile_is_rejected() -> None:
    with pytest.raises(ValueError, match="Unsupported profile"):
        resolve_profile("workstation", {}, PROFILES)


def test_detects_ubuntu_reference_as_desktop() -> None:
    info = {
        "NAME": "Ubuntu",
        "VERSION_ID": "24.04",
        "PRETTY_NAME": "Ubuntu 24.04.2 LTS",
    }
    assert detect_profile(info) == "desktop"


def test_detects_centos_reference_as_server() -> None:
    info = {
        "NAME": "CentOS Linux",
        "VERSION_ID": "8.2",
        "PRETTY_NAME": "CentOS Linux 8.2.2004 (Core)",
    }
    assert detect_profile(info) == "server"
