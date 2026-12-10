from __future__ import annotations

"""Binary PASS/FAIL gate for factory release decisions.

The gate is deliberately narrower than the audit report.  A FAIL finding is
blocking only when the audited object exists, its actual permission is known,
and a confirmed non-root login subject can access it (or every local account
can through other-write).

Policy ``direct-privilege-v7``:

* DAC and systemd findings must involve a path/field writable by a non-root
  login account (including sudo/wheel accounts) or by every local account
  through the other-write bit.  Group-write checks keep the narrower
  unprivileged-interactive rule; owner-write checks do not exempt sudo/wheel.
* systemd findings only apply to services running as root.
* polkit action defaults block only when the actual authorization is ``yes``,
  ``auth_self`` or ``auth_self_keep``.  A violation of an auth_admin baseline
  is still reported, but is not automatically a factory blocker.
* polkit-0045 blocks only the verified pattern where a permissive action lets
  an unprivileged account run a general-purpose command with arbitrary args
  (for example ``/usr/bin/rm`` with no argv annotation).
* device nodes block only for data-plane interfaces that grant direct kernel or
  DMA access: ``/dev/vhost-net`` and numeric ``/dev/vfio/<group>`` nodes.  The
  VFIO control node ``/dev/vfio/vfio`` is explicitly excluded.  The same
  other/group/owner-write subject checks as DAC apply.
* capability findings block when an executable general-purpose command carries
  any file capability.  Every local user who runs it receives that capability,
  so tools such as ``find`` or ``python3`` must not be capability-elevated.
  Dedicated helpers and non-executable repository objects are not blocked.
* shared object files (``*.so`` and versioned variants) are not gate blockers:
  writability alone does not prove that a privileged process loads the library.
  Loader configuration such as ``ld.so.preload`` is not a shared object and
  remains gate-relevant.
* SUID/SGID files block when an ordinary user controls the file through
  ownership or write permission.  An unapproved but root-owned, non-writable
  SUID/SGID binary remains a review signal, not an automatic blocker.
* Other FAIL findings remain valuable review signals and are intentionally not
  promoted to the binary gate.
"""

from typing import Any

from kylin_audit.checkers.polkit import DANGEROUS_EXEC_BASENAMES as GENERAL_PURPOSE_COMMANDS
from kylin_audit.checkers.utils import is_shared_object_path

DIRECT_PRIVILEGE_ALLOWLIST = {
    # DAC: writable privileged paths
    ("dac", "dac-0004"),
    ("dac", "dac-0005"),
    ("dac", "dac-0006"),
    ("dac", "dac-0007"),
    ("dac", "dac-0010"),
    ("dac", "dac-0011"),
    ("dac", "dac-0012"),
    ("dac", "dac-0014"),
    ("dac", "dac-0015"),
    ("dac", "dac-0016"),
    ("dac", "dac-0018"),
    ("dac", "dac-0021"),
    ("dac", "dac-0024"),
    ("dac", "dac-0025"),
    ("dac", "dac-0026"),
    ("dac", "dac-0027"),
    ("dac", "dac-0028"),
    ("dac", "dac-0029"),
    ("dac", "dac-0031"),
    ("dac", "dac-0032"),
    ("dac", "dac-0033"),
    ("dac", "dac-0034"),
    ("dac", "dac-0036"),
    ("dac", "dac-0060"),
    ("dac", "dac-0065"),
    # systemd: root service Exec*/EnvironmentFile writable
    ("systemd_service", "systemd-0001"),
    ("systemd_service", "systemd-0002"),
    ("systemd_service", "systemd-0004"),
    # cron: exec chain / environment problems
    ("cron", "cron-0001"),
    ("cron", "cron-0002"),
    ("cron", "cron-0003"),
    # udev: external program replaceable
    ("udev", "udev-0003"),
    ("udev", "udev-0004"),
}

# systemd-0004 covers EnvironmentFile and WorkingDirectory.  WorkingDirectory
# is often a shared system directory such as / or /tmp; only EnvironmentFile
# has a direct root-code-execution path for this gate.
_SYSTEMD_GATE_FIELDS = {"EnvironmentFile"}

# Authorization values that let an unprivileged session act without an
# administrative password.  These are direct gate candidates regardless of
# which polkit action-default baseline rule produced the finding.
_POLKIT_DIRECT_PERMISSIVE_VALUES = {"yes", "auth_self", "auth_self_keep"}

_VFIO_PREFIX = "/dev/vfio/"


def _is_interactive_unprivileged(user_info: object) -> bool:
    """Return True only for a login-capable unprivileged account."""
    if not isinstance(user_info, dict):
        return False
    if str(user_info.get("class") or "") != "interactive_unprivileged":
        return False
    # Older account inventories may omit is_login; keep compatibility.
    if "is_login" in user_info and not bool(user_info.get("is_login")):
        return False
    return True


def _is_nonroot_login_user(user_info: object) -> bool:
    """Return True for a login-capable non-root human account.

    sudo/wheel membership does not make the account root.  A compromised
    session can still write root-managed configuration without knowing the
    account password, so owner-write checks must not exempt it.
    """
    if not isinstance(user_info, dict):
        return False
    if str(user_info.get("class") or "") not in {
        "interactive_unprivileged", "admin"
    }:
        return False
    if "is_login" in user_info and not bool(user_info.get("is_login")):
        return False
    return True


def _owner_is_nonroot_login(
    owner: object,
    account_context: dict[str, Any] | None,
) -> bool:
    """Return True only for a confirmed non-root login account."""
    owner_str = str(owner or "")
    if not owner_str or owner_str in ("root", "0"):
        return False
    if account_context is None:
        return False
    users = account_context.get("users") or {}
    user_info = users.get(owner_str)
    return _is_nonroot_login_user(user_info)


def _group_contains_unprivileged(
    group_name: object,
    account_context: dict[str, Any] | None,
) -> bool:
    """Return True if a group has a confirmed interactive unprivileged member."""
    name = str(group_name or "")
    if not name or name in ("root", "0"):
        return False
    if account_context is None:
        return False

    groups = account_context.get("groups") or {}
    users = account_context.get("users") or {}
    group_info = groups.get(name)
    member_names: set[str] = set()
    if isinstance(group_info, dict):
        raw_members = group_info.get("members") or []
        if isinstance(raw_members, list):
            member_names.update(str(member) for member in raw_members)
    # Some accounts use the group as their primary group.  Such users do not
    # appear in /etc/group gr_mem, so merge the per-user group lists as well.
    for member, user_info in users.items():
        if not isinstance(user_info, dict):
            continue
        user_groups = user_info.get("groups") or []
        if isinstance(user_groups, list) and name in user_groups:
            member_names.add(str(member))

    for member in member_names:
        user_info = users.get(member)
        if _is_interactive_unprivileged(user_info):
            return True
    return False


def _suid_has_direct_write_path(
    actual: dict[str, Any],
    account_context: dict[str, Any] | None,
) -> bool:
    """Return True when a SUID/SGID object is controlled by an ordinary user."""
    try:
        mode = int(str(actual.get("mode") or ""), 8)
    except (TypeError, ValueError):
        return False
    if not mode & 0o6000:
        return False
    if _owner_is_nonroot_login(actual.get("owner"), account_context):
        return True
    return _is_sensitive_write(actual, account_context)


def _is_sensitive_write(
    actual: dict[str, Any],
    account_context: dict[str, Any] | None,
) -> bool:
    """Return True when a non-root login account can write the audited object."""
    mode_str = str(actual.get("mode") or "")
    if not mode_str:
        return False
    try:
        mode = int(mode_str, 8)
    except (TypeError, ValueError):
        return False

    # Other-write is directly exploitable by every local account.
    if mode & 0o002:
        return True

    # Group-write is exploitable only if the group has a confirmed interactive
    # unprivileged member.  Privileged groups do not block the factory gate.
    if mode & 0o020 and _group_contains_unprivileged(
        actual.get("group"), account_context
    ):
        return True

    # Owner-write matters for any non-root human account.  sudo/wheel
    # membership is not a reason to treat the path as root-owned.
    if mode & 0o200 and _owner_is_nonroot_login(
        actual.get("owner"), account_context
    ):
        return True

    return False


def _capability_names(raw: object) -> set[str]:
    """Return bare capability names from strings such as ``cap_x+ep``."""
    if not isinstance(raw, list):
        return set()
    names: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            continue
        name = item.split("+", 1)[0].strip().lower()
        if name.startswith("cap_"):
            names.add(name)
    return names


def _mode_has_execute(actual: dict[str, Any]) -> bool:
    try:
        mode = int(str(actual.get("mode") or ""), 8)
    except (TypeError, ValueError):
        return False
    return bool(mode & 0o111)


def _is_shared_library_path(path: str) -> bool:
    """Return True for shared object names such as libfoo.so.1."""
    name = path.rstrip("/").rsplit("/", 1)[-1].lower()
    return name.endswith(".so") or ".so." in name


def _device_gate_path(path: str) -> bool:
    """Return True only for device nodes that expose a data-plane interface.

    ``/dev/vfio/vfio`` is the container control node and does not by itself
    grant DMA access, so it is intentionally excluded.
    """
    if path == "/dev/vhost-net":
        return True
    if path.startswith(_VFIO_PREFIX):
        suffix = path[len(_VFIO_PREFIX):]
        return suffix.isdigit()
    return False


def _polkit_has_direct_permissive_violation(actual: dict[str, Any]) -> bool:
    violations = actual.get("violations")
    if not isinstance(violations, list):
        return False
    for item in violations:
        if not isinstance(item, dict):
            continue
        if str(item.get("actual") or "") in _POLKIT_DIRECT_PERMISSIVE_VALUES:
            return True
    return False


def _gate_explanation(finding: dict[str, Any]) -> str:
    """Return clause text without the awkward '。；' join in old results."""
    text = str(finding.get("message") or "")
    if "；" in text:
        text = text.replace("。；", "；").rstrip("。")
    return text


def _systemd_issue_actuals(actual: dict[str, Any]) -> list[dict[str, Any]]:
    raw_issues = actual.get("issues")
    if isinstance(raw_issues, list):
        issues = [item for item in raw_issues if isinstance(item, dict)]
        if issues:
            return issues
    return [actual]


def evaluate_gate(
    findings: list[dict[str, Any]],
    account_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a binary release gate decision and bounded reasons."""
    reasons: list[dict[str, Any]] = []
    gate_findings = [
        f for f in findings
        if isinstance(f, dict) and (
            f.get("status") == "FAIL"
            or (
                f.get("checker") in {"capabilities", "suid_sgid"}
                and f.get("status") == "NEED_REVIEW"
            )
        )
    ]

    for finding in gate_findings:
        checker = str(finding.get("checker") or "")
        baseline = finding.get("baseline") or {}
        baseline_id = str(baseline.get("id") or "")
        actual = finding.get("actual") or {}
        if not isinstance(actual, dict):
            continue

        audited_path = str(
            actual.get("path") or finding.get("resource") or ""
        )
        if is_shared_object_path(audited_path):
            continue

        if checker == "suid_sgid":
            if _suid_has_direct_write_path(actual, account_context):
                reasons.append({
                    "checker": checker,
                    "rule": baseline_id,
                    "resource": str(finding.get("resource") or ""),
                    "explanation": "SUID/SGID 文件可被普通用户控制，存在直接替换后以特权身份执行的路径。",
                })
            continue

        # polkit action defaults are judged by the actual authorization value,
        # not by a fixed baseline id.  This covers all action-default rules,
        # including components added after the original allowlist.
        if checker == "polkit":
            gate_match = _polkit_has_direct_permissive_violation(actual)
            if baseline_id == "polkit-0045" and actual.get("gate_eligible") is True:
                gate_match = True
            if gate_match:
                reasons.append({
                    "checker": checker,
                    "rule": baseline_id,
                    "resource": str(finding.get("resource") or ""),
                    "explanation": _gate_explanation(finding),
                })
            continue

        if checker == "capabilities":
            caps = _capability_names(actual.get("capabilities"))
            path = str(actual.get("path") or finding.get("resource") or "")
            basename = path.rstrip("/").rsplit("/", 1)[-1].lower()
            if (
                caps
                and str(actual.get("kind") or "") == "file"
                and _mode_has_execute(actual)
                and basename in GENERAL_PURPOSE_COMMANDS
            ):
                reasons.append({
                    "checker": checker,
                    "rule": baseline_id,
                    "resource": str(finding.get("resource") or ""),
                    "explanation": "通用命令 %s 带文件权能 %s；本地用户执行即获得该权能。"
                    % (path, ", ".join(sorted(caps))),
                })
            continue

        if checker == "device_nodes":
            path = str(actual.get("path") or finding.get("resource") or "")
            if _device_gate_path(path) and _is_sensitive_write(
                actual, account_context
            ):
                reasons.append({
                    "checker": checker,
                    "rule": baseline_id,
                    "resource": str(finding.get("resource") or ""),
                    "explanation": _gate_explanation(finding),
                })
            continue

        if (checker, baseline_id) not in DIRECT_PRIVILEGE_ALLOWLIST:
            continue

        if checker == "dac":
            if not _is_sensitive_write(actual, account_context):
                continue

        if checker == "systemd_service":
            if actual.get("root") is not True:
                continue
            direct_issue = False
            for issue in _systemd_issue_actuals(actual):
                field = str(issue.get("field") or "")
                if baseline_id == "systemd-0004" and field not in _SYSTEMD_GATE_FIELDS:
                    continue
                if _is_sensitive_write(issue, account_context):
                    direct_issue = True
                    break
            if not direct_issue:
                continue

        reasons.append({
            "checker": checker,
            "rule": baseline_id,
            "resource": str(finding.get("resource") or ""),
            "explanation": _gate_explanation(finding),
        })

    return {
        "decision": "FAIL" if reasons else "PASS",
        "policy_version": "direct-privilege-v7",
        "reason_count": len(reasons),
        "reasons": reasons[:50],
        "truncated": len(reasons) > 50,
    }
