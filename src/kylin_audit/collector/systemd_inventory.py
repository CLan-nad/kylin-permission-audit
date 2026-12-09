"""Inventory script embedded into scans of systemd service units.

The script is intentionally dependency-free: target systems may only have the
Python 3.8 standard library.  It emits facts and structured collection issues;
baseline decisions are made by the checker on the auditing host.
"""

SYSTEMD_SCRIPT = r'''
import grp
import json
import os
import posixpath
import pwd
import shlex
import stat
import subprocess


EXEC_FIELDS = (
    "ExecStart",
    "ExecStartPre",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPost",
    "ExecCondition",
)
MULTI_FIELDS = set(EXEC_FIELDS)
MULTI_FIELDS.update(field + "Ex" for field in EXEC_FIELDS)
MULTI_FIELDS.update(
    {
        "AmbientCapabilities",
        "EnvironmentFile",
        "ReadWritePaths",
        "StateDirectory",
        "RuntimeDirectory",
        "CacheDirectory",
        "LogsDirectory",
        "SupplementaryGroups",
    }
)
SINGLE_FIELDS = {
    "User",
    "Group",
    "DynamicUser",
    "WorkingDirectory",
    "UMask",
    "RootDirectory",
    "RootImage",
}
WANTED_FIELDS = MULTI_FIELDS | SINGLE_FIELDS
DIRECTORY_FIELDS = (
    ("StateDirectory", "/var/lib"),
    ("RuntimeDirectory", "/run"),
    ("CacheDirectory", "/var/cache"),
    ("LogsDirectory", "/var/log"),
)
SHELLS = {"sh", "bash", "dash", "ksh", "zsh"}
INTERPRETER_NAMES = SHELLS | {
    "python",
    "python3",
    "python3.8",
    "python3.9",
    "python3.10",
    "python3.11",
    "python3.12",
    "perl",
    "ruby",
    "node",
    "nodejs",
    "php",
}
SEARCH_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def empty_error(unit="", field="", role="", path="", kind="inventory", message=""):
    return {
        "unit": unit,
        "field": field,
        "role": role,
        "path": path,
        "kind": kind,
        "message": message,
    }


def systemctl(args):
    try:
        return subprocess.run(
            ["systemctl"] + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            env=dict(os.environ, LC_ALL="C"),
            check=False,
        )
    except OSError as error:
        raise RuntimeError("无法执行 systemctl：%s" % error)


def systemctl_ok(args):
    process = systemctl(args)
    if process.returncode != 0:
        detail = process.stderr.strip() or process.stdout.strip()
        raise RuntimeError(detail or "systemctl %s 执行失败" % " ".join(args))
    return process.stdout


def load_unit_states():
    states = {}
    output = systemctl_ok(
        ["list-unit-files", "--type=service", "--no-legend", "--plain"]
    )
    for line in output.splitlines():
        fields = line.split()
        if not fields or not fields[0].endswith(".service"):
            continue
        states[fields[0]] = fields[1] if len(fields) > 1 else ""
    return states


def load_active_units():
    active = {}
    output = systemctl_ok(
        ["list-units", "--type=service", "--all", "--no-legend", "--plain"]
    )
    for line in output.splitlines():
        fields = line.split()
        unit_index = next(
            (index for index, value in enumerate(fields) if value.endswith(".service")),
            None,
        )
        if unit_index is None or len(fields) < unit_index + 4:
            continue
        unit = fields[unit_index]
        active[unit] = (fields[unit_index + 2], fields[unit_index + 3])
    return active


def parse_show_output(output):
    values = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key] = value
    return values


def parse_cat_paths(output):
    fragment = ""
    dropins = []
    for line in output.splitlines():
        if not line.startswith("# "):
            continue
        path = line[2:].strip()
        if not path.startswith("/"):
            continue
        if not fragment:
            fragment = path
        elif path not in dropins:
            dropins.append(path)
    return fragment, dropins


def template_properties(unit):
    output = systemctl_ok(["cat", unit])
    fragment, dropins = parse_cat_paths(output)
    if not fragment:
        raise RuntimeError("systemctl cat 未返回 unit 文件路径")
    return {
        "Id": unit,
        "Names": unit,
        "FragmentPath": fragment,
        "DropInPaths": " ".join(dropins),
        "LoadState": "loaded",
        "ActiveState": "",
        "SubState": "",
        "UnitFileState": "",
        "_Template": "1",
    }


def show_unit(unit):
    try:
        output = systemctl_ok(
            [
                "show",
                unit,
                "--no-page",
                "--property=Id,Names,FragmentPath,DropInPaths,LoadState,"
                "ActiveState,SubState,UnitFileState",
            ]
        )
    except Exception as show_error:
        if not unit.endswith("@.service"):
            raise
        try:
            return template_properties(unit)
        except Exception as cat_error:
            raise RuntimeError(
                "systemctl show 失败：%s；systemctl cat 回退失败：%s"
                % (show_error, cat_error)
            )
    return parse_show_output(output)


def _ends_with_continuation(line):
    count = 0
    for character in reversed(line):
        if character != "\\":
            break
        count += 1
    return count % 2 == 1


def logical_lines(text):
    result = []
    buffer = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if buffer:
            line = buffer + " " + line.lstrip()
        if _ends_with_continuation(line):
            buffer = line[:-1]
            continue
        result.append(line)
        buffer = ""
    if buffer:
        result.append(buffer)
    return result


def parse_unit_file(path):
    assignments = []
    section = ""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for raw in logical_lines(handle.read()):
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip()
                continue
            if section not in {"Unit", "Service"} or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if key in WANTED_FIELDS:
                assignments.append((key, value.strip()))
    return assignments


def merge_fields(paths):
    fields = {}
    errors = []
    for path in paths:
        if not path or path == "/dev/null":
            continue
        try:
            assignments = parse_unit_file(path)
        except OSError as error:
            errors.append((path, str(error)))
            continue
        for key, value in assignments:
            if key in MULTI_FIELDS:
                if value == "":
                    fields.pop(key, None)
                else:
                    fields.setdefault(key, []).append(value)
            elif key in SINGLE_FIELDS:
                if value == "":
                    fields.pop(key, None)
                else:
                    fields[key] = [value]
    return fields, errors


def last_value(fields, key, default=""):
    values = fields.get(key)
    return values[-1] if values else default


def is_true(value):
    return str(value).strip().lower() in {"1", "yes", "true", "on"}


def canonical_name(name):
    if "@" in name:
        prefix, _separator, _suffix = name.partition("@")
        return prefix + "@.service"
    return name


SAFE_DYNAMIC_FRAGMENTS = (
    "$(basename $(cat /etc/X11/default-display-manager 2>/dev/null))",
    "$(cat /etc/X11/default-display-manager 2>/dev/null)",
    "$(id -u)",
    "$(id -g)",
)


def has_dynamic(value):
    # These fixed, read-only probes are common in distribution units and
    # cannot be influenced by a non-root user.  Strip only exact known-safe
    # fragments; any remaining shell/variable/specifier syntax stays dynamic.
    normalized = str(value)
    for fragment in SAFE_DYNAMIC_FRAGMENTS:
        normalized = normalized.replace(fragment, "")
    return any(marker in normalized for marker in ("$", "%", "`"))


def has_glob(value):
    return any(marker in value for marker in ("*", "?", "["))


def norm_path(path):
    if not path or not path.startswith("/"):
        return path
    # POSIX defines exactly two leading slashes as implementation-defined;
    # posixpath.normpath("//") therefore preserves it.  In systemd unit
    # directives "//" is just another spelling of "/", so collapse it.
    path = "/" + path.lstrip("/")
    return posixpath.normpath(path)


def ancestors(path):
    current = posixpath.dirname(norm_path(path))
    while current:
        yield current
        if current == "/":
            break
        parent = posixpath.dirname(current)
        if parent == current:
            break
        current = parent


def resolve_bare_executable(name):
    for directory in SEARCH_PATH.split(":"):
        candidate = posixpath.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def add_ref(record, field, path, role, scope, optional=False, privileged=False):
    path = norm_path(path)
    if not path:
        return
    for item in record["path_refs"]:
        if (
            item["path"] == path
            and item["field"] == field
            and item["role"] == role
            and item["scope"] == scope
        ):
            item["optional"] = bool(item.get("optional") or optional)
            item["privileged"] = bool(item.get("privileged") or privileged)
            return
    record["path_refs"].append(
        {
            "path": path,
            "field": field,
            "role": role,
            "scope": scope,
            "optional": bool(optional),
            "privileged": bool(privileged),
        }
    )


def add_issue(record, field, kind, value, message, role=""):
    issue = {
        "field": field,
        "kind": kind,
        "value": value,
        "message": message,
    }
    if role:
        issue["role"] = role
    for existing in record["issues"]:
        if existing == issue:
            return
    record["issues"].append(issue)


def first_shebang(path):
    try:
        with open(path, "rb") as handle:
            head = handle.read(512)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    line = head[2:].splitlines()[0].decode("utf-8", errors="replace").strip()
    return line or None


def shebang_paths(shebang):
    if not shebang:
        return []
    try:
        parts = shlex.split(shebang)
    except ValueError:
        return []
    if not parts:
        return []
    result = []
    interpreter = parts[0]
    resolved = interpreter if interpreter.startswith("/") else resolve_bare_executable(interpreter)
    if not resolved:
        return [interpreter]
    result.append(resolved)
    if posixpath.basename(resolved) == "env":
        for item in parts[1:]:
            if item.startswith("-") or "=" in item:
                continue
            target = item if item.startswith("/") else resolve_bare_executable(item)
            if target:
                result.append(target)
            break
    return result


def strip_exec_prefix(command):
    while command and command[0] in "-@+!:":
        command = command[1:]
    if command.startswith("ex-"):
        command = command[3:]
    return command


def parse_command(value, field, scope, record, working_directory=None):
    result = {
        "field": field,
        "base_field": field[:-2] if field.endswith("Ex") else field,
        "scope": scope,
        "value": value,
        "command": "",
        "arguments": [],
        "shell": False,
        "shell_c": False,
        "dynamic_shell": False,
        "script": None,
        "issues": [],
    }
    try:
        parts = shlex.split(value)
    except ValueError as error:
        issue = {
            "field": field,
            "kind": "unparsed_command",
            "value": value,
            "message": "命令无法解析：%s" % error,
        }
        result["issues"].append(issue)
        add_issue(record, field, "unparsed_command", value, issue["message"])
        return result
    if not parts:
        issue = {
            "field": field,
            "kind": "empty_command",
            "value": value,
            "message": "执行项为空",
        }
        result["issues"].append(issue)
        add_issue(record, field, "empty_command", value, issue["message"])
        return result

    raw_command = parts[0]
    prefix_length = len(raw_command) - len(raw_command.lstrip("-@+!:"))
    privileged = any(character in "+!" for character in raw_command[:prefix_length])
    result["privileged"] = privileged
    command = strip_exec_prefix(parts[0])
    arguments = list(parts[1:])
    if not command:
        issue = {
            "field": field,
            "kind": "unresolved_path",
            "value": value,
            "message": "执行项未给出可执行文件",
        }
        result["issues"].append(issue)
        add_issue(record, field, "unresolved_path", value, issue["message"])
        return result

    if has_dynamic(command):
        issue = {
            "field": field,
            "kind": "dynamic_path",
            "value": command,
            "message": "可执行文件路径含变量、说明符或命令替换，无法静态确认",
        }
        result["issues"].append(issue)
        add_issue(record, field, "dynamic_path", command, issue["message"], "executable")
        return result

    resolved = command if command.startswith("/") else resolve_bare_executable(command)
    if not resolved:
        issue = {
            "field": field,
            "kind": "unresolved_path",
            "value": command,
            "message": "可执行文件不是绝对路径，且在固定 PATH 中未找到",
        }
        result["issues"].append(issue)
        add_issue(record, field, "unresolved_path", command, issue["message"], "executable")
        return result

    command = norm_path(resolved)
    env_interpreter = None
    if posixpath.basename(command) == "env":
        env_interpreter = command
        env_index = 0
        while env_index < len(arguments):
            item = arguments[env_index]
            if item in {"-i", "--ignore-environment", "-0", "--null"}:
                env_index += 1
                continue
            if item in {"-u", "--unset", "-C", "--chdir"}:
                env_index += 2
                continue
            if item.startswith("--unset=") or item.startswith("--chdir="):
                env_index += 1
                continue
            if item.startswith("-") or "=" in item:
                env_index += 1
                continue
            break
        if env_index >= len(arguments):
            issue = {
                "field": field,
                "kind": "unresolved_path",
                "value": value,
                "message": "env 未给出实际执行目标",
            }
            result["issues"].append(issue)
            add_issue(record, field, "unresolved_path", value, issue["message"], "executable")
            return result
        target = arguments[env_index]
        target_args = arguments[env_index + 1 :]
        if has_dynamic(target):
            issue = {
                "field": field,
                "kind": "dynamic_path",
                "value": target,
                "message": "env 的实际执行目标含动态内容，无法静态确认",
            }
            result["issues"].append(issue)
            add_issue(record, field, "dynamic_path", target, issue["message"], "executable")
            return result
        resolved_target = target if target.startswith("/") else resolve_bare_executable(target)
        if not resolved_target:
            issue = {
                "field": field,
                "kind": "unresolved_path",
                "value": target,
                "message": "env 的实际执行目标无法解析",
            }
            result["issues"].append(issue)
            add_issue(record, field, "unresolved_path", target, issue["message"], "executable")
            return result
        command = norm_path(resolved_target)
        arguments = target_args

    result["command"] = command
    result["arguments"] = arguments
    add_ref(record, field, command, "executable", scope, privileged=privileged)
    if env_interpreter:
        add_ref(record, field, env_interpreter, "interpreter", scope, privileged=privileged)

    for interpreter in shebang_paths(first_shebang(command) or ""):
        if has_dynamic(interpreter):
            issue = {
                "field": field,
                "kind": "dynamic_interpreter",
                "value": interpreter,
                "message": "脚本解释器路径含动态内容，无法静态确认",
            }
            result["issues"].append(issue)
            add_issue(record, field, "dynamic_interpreter", interpreter, issue["message"], "interpreter")
        elif interpreter.startswith("/"):
            add_ref(record, field, interpreter, "interpreter", scope, privileged=privileged)
        else:
            issue = {
                "field": field,
                "kind": "unresolved_path",
                "value": interpreter,
                "message": "脚本解释器无法解析为绝对路径",
            }
            result["issues"].append(issue)
            add_issue(record, field, "unresolved_path", interpreter, issue["message"], "interpreter")

    basename = posixpath.basename(command)
    is_shell = basename in SHELLS
    result["shell"] = is_shell
    if is_shell and "-c" in arguments:
        index = arguments.index("-c")
        result["shell_c"] = True
        if index + 1 < len(arguments):
            script_text = arguments[index + 1]
            if has_dynamic(script_text):
                result["dynamic_shell"] = True
                issue = {
                    "field": field,
                    "kind": "shell_interpolation",
                    "value": value,
                    "message": "shell -c 命令包含动态插值，需确认插值来源",
                }
                result["issues"].append(issue)
                add_issue(record, field, "shell_interpolation", value, issue["message"], "shell")

    if basename in INTERPRETER_NAMES and not result["shell_c"]:
        script_index = None
        for index, item in enumerate(arguments):
            if item.startswith("-"):
                continue
            script_index = index
            break
        if script_index is not None:
            script = arguments[script_index]
            result["script"] = script
            if has_dynamic(script):
                issue = {
                    "field": field,
                    "kind": "dynamic_script",
                    "value": script,
                    "message": "解释器脚本路径含动态内容，无法静态确认",
                }
                result["issues"].append(issue)
                add_issue(record, field, "dynamic_script", script, issue["message"], "script")
            elif has_glob(script):
                issue = {
                    "field": field,
                    "kind": "dynamic_script",
                    "value": script,
                    "message": "解释器脚本路径含通配符，无法静态确认",
                }
                result["issues"].append(issue)
                add_issue(record, field, "dynamic_script", script, issue["message"], "script")
            elif script.startswith("/"):
                add_ref(record, field, script, "script", scope, privileged=privileged)
            elif working_directory:
                script = norm_path(posixpath.join(working_directory, script))
                result["script"] = script
                add_ref(record, field, script, "script", scope, privileged=privileged)
            else:
                issue = {
                    "field": field,
                    "kind": "unresolved_path",
                    "value": script,
                    "message": "解释器脚本不是绝对路径，且未配置可静态确认的工作目录",
                }
                result["issues"].append(issue)
                add_issue(record, field, "unresolved_path", script, issue["message"], "script")
    return result


def collect_exec(record, fields):
    executions = []
    working_directory, _, _, _ = resolve_working_directory(fields)
    for base_field in EXEC_FIELDS:
        extended = base_field + "Ex"
        if fields.get(extended):
            field = extended
            values = fields[extended]
        elif fields.get(base_field):
            field = base_field
            values = fields[base_field]
        else:
            continue
        scope = "main" if base_field == "ExecStart" else "auxiliary"
        for value in values:
            if not value:
                continue
            executions.append(
                parse_command(
                    value,
                    field,
                    scope,
                    record,
                    working_directory=working_directory,
                )
            )
    record["exec"] = executions
    return executions


def resolve_working_directory(fields):
    working_directory = last_value(fields, "WorkingDirectory")
    if not working_directory:
        return None, False, "", ""
    optional = working_directory.startswith("-")
    path = working_directory[1:] if optional else working_directory
    if path == "~":
        path = "/root"
    elif path.startswith("~/"):
        path = "/root/" + path[2:]
    elif path.startswith("~"):
        user = path[1:].split("/", 1)[0]
        suffix = path[len(user) + 1 :]
        try:
            path = pwd.getpwnam(user).pw_dir + suffix
        except KeyError:
            return (
                None,
                optional,
                "unresolved_path",
                "工作目录使用了无法解析的用户家目录",
            )
    if has_dynamic(path) or has_glob(path) or not path.startswith("/"):
        return (
            None,
            optional,
            "dynamic_path",
            "工作目录不是可静态确认的绝对路径",
        )
    return norm_path(path), optional, "", ""


def collect_field_refs(record, fields):
    for value in fields.get("EnvironmentFile", []):
        try:
            items = shlex.split(value)
        except ValueError:
            items = value.split()
        for item in items:
            optional = item.startswith("-")
            path = item[1:] if optional else item
            if not path:
                continue
            if has_dynamic(path) or has_glob(path):
                add_issue(
                    record,
                    "EnvironmentFile",
                    "dynamic_path",
                    path,
                    "环境文件路径含变量或通配符，无法静态确认",
                    "environment_file",
                )
                continue
            if not path.startswith("/"):
                add_issue(
                    record,
                    "EnvironmentFile",
                    "unresolved_path",
                    path,
                    "环境文件不是绝对路径",
                    "environment_file",
                )
                continue
            add_ref(record, "EnvironmentFile", path, "environment_file", "environment", optional)

    working_directory = last_value(fields, "WorkingDirectory")
    if working_directory:
        path, optional, issue_kind, issue_message = resolve_working_directory(fields)
        if issue_kind:
            add_issue(
                record,
                "WorkingDirectory",
                issue_kind,
                working_directory.lstrip("-"),
                issue_message,
                "working_directory",
            )
        elif path:
            add_ref(
                record,
                "WorkingDirectory",
                path,
                "working_directory",
                "environment",
                optional,
            )

    for field, base in DIRECTORY_FIELDS:
        for value in fields.get(field, []):
            try:
                items = shlex.split(value)
            except ValueError:
                items = value.split()
            for item in items:
                name = item.split(":", 1)[0].strip()
                if not name:
                    continue
                if has_dynamic(name) or has_glob(name):
                    add_issue(
                        record,
                        field,
                        "dynamic_path",
                        item,
                        "服务生成目录名含说明符或通配符，无法静态确认",
                        "directory",
                    )
                    continue
                path = name if name.startswith("/") else posixpath.join(base, name)
                add_ref(record, field, path, "directory", "directories_umask")

    for value in fields.get("ReadWritePaths", []):
        try:
            items = shlex.split(value)
        except ValueError:
            items = value.split()
        for item in items:
            path = item
            while path.startswith(("-", "+")):
                path = path[1:]
            if not path:
                continue
            if has_dynamic(path) or has_glob(path):
                add_issue(
                    record,
                    "ReadWritePaths",
                    "dynamic_path",
                    path,
                    "可写路径含变量或通配符，无法静态确认",
                    "read_write_path",
                )
                continue
            if not path.startswith("/"):
                add_issue(
                    record,
                    "ReadWritePaths",
                    "unresolved_path",
                    path,
                    "可写路径不是绝对路径",
                    "read_write_path",
                )
                continue
            add_ref(record, "ReadWritePaths", path, "read_write_path", "directories_umask")

    root_directory = last_value(fields, "RootDirectory")
    root_image = last_value(fields, "RootImage")
    if (root_directory and root_directory != "-") or (root_image and root_image != "-"):
        add_issue(
            record,
            "RootDirectory/RootImage",
            "filesystem_view",
            root_directory or root_image,
            "服务使用 RootDirectory/RootImage，文件系统视图与主机不同，需人工确认",
            "filesystem",
        )

    umask = last_value(fields, "UMask")
    if umask:
        try:
            int(umask, 8)
        except ValueError:
            add_issue(
                record,
                "UMask",
                "unresolved_value",
                umask,
                "UMask 无法解析为八进制值",
                "umask",
            )


def name_for_uid(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return str(uid)


def name_for_gid(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except (KeyError, OverflowError):
        return str(gid)


def resource_entry(path):
    info = os.lstat(path)
    if stat.S_ISREG(info.st_mode):
        kind = "file"
    elif stat.S_ISDIR(info.st_mode):
        kind = "dir"
    elif stat.S_ISLNK(info.st_mode):
        kind = "symlink"
    else:
        kind = "other"
    target = os.readlink(path) if kind == "symlink" else None
    return {
        "path": path,
        "owner": name_for_uid(info.st_uid),
        "group": name_for_gid(info.st_gid),
        "mode": stat.S_IMODE(info.st_mode),
        "kind": kind,
        "target": target,
        "refs": [],
    }


def add_resource_ref(resource, record, field, role, scope, relation):
    ref = {
        "unit": record["id"],
        "field": field,
        "role": role,
        "scope": scope,
        "relation": relation,
    }
    for existing in resource["refs"]:
        if existing == ref:
            return
    resource["refs"].append(ref)


def store_resource(path, record, field, role, scope, relation, resources, errors):
    path = norm_path(path)
    if not path:
        return None
    resource = resources.get(path)
    if resource is None:
        try:
            resource = resource_entry(path)
        except FileNotFoundError:
            add_issue(
                record,
                field,
                "path_missing",
                path,
                "路径当前不存在；未据此判定权限失败",
                role,
            )
            return None
        except OSError as error:
            errors.append(
                empty_error(
                    record["id"],
                    field,
                    role,
                    path,
                    "stat_error",
                    str(error),
                )
            )
            return None
        resources[path] = resource
    add_resource_ref(resource, record, field, role, scope, relation)
    return resource


def _follow_symlink(
    resource,
    record,
    field,
    role,
    scope,
    resources,
    errors,
    seen_links,
    final_relation,
    ancestor_relation,
):
    source = str(resource["path"])
    if source in seen_links:
        return
    target = str(resource["target"])
    resolved_target = (
        norm_path(target)
        if target.startswith("/")
        else norm_path(posixpath.join(posixpath.dirname(source), target))
    )
    if not resolved_target:
        return
    seen_links.add(source)
    _inspect_path(
        resolved_target,
        record,
        field,
        role,
        scope,
        resources,
        errors,
        seen_links,
        final_relation,
        ancestor_relation,
    )


def _inspect_path(
    path,
    record,
    field,
    role,
    scope,
    resources,
    errors,
    seen_links,
    final_relation,
    ancestor_relation,
):
    path = norm_path(path)
    if not path:
        return
    resource = store_resource(
        path,
        record,
        field,
        role,
        scope,
        final_relation,
        resources,
        errors,
    )
    if resource is None:
        return
    for ancestor in ancestors(path):
        ancestor_resource = store_resource(
            ancestor,
            record,
            field,
            role,
            scope,
            ancestor_relation,
            resources,
            errors,
        )
        if (
            ancestor_resource is not None
            and ancestor_resource["kind"] == "symlink"
            and ancestor_resource["target"]
        ):
            _follow_symlink(
                ancestor_resource,
                record,
                field,
                role,
                scope,
                resources,
                errors,
                seen_links,
                "ancestor_symlink_target",
                "ancestor_symlink_target_ancestor",
            )
    if resource["kind"] == "symlink" and resource["target"]:
        _follow_symlink(
            resource,
            record,
            field,
            role,
            scope,
            resources,
            errors,
            seen_links,
            "symlink_target",
            "symlink_target_ancestor",
        )


def inspect_reference(path, record, field, role, scope, resources, errors, seen_links):
    _inspect_path(
        path,
        record,
        field,
        role,
        scope,
        resources,
        errors,
        seen_links,
        "self",
        "ancestor",
    )


def unit_root(fields):
    user = last_value(fields, "User").strip().lower()
    dynamic_user = last_value(fields, "DynamicUser").strip().lower()
    return user in {"", "root", "0"} and dynamic_user not in {"1", "yes", "true", "on"}


def build_unit(unit, props, states, active):
    fragment = props.get("FragmentPath", "")
    dropins = [item for item in props.get("DropInPaths", "").split() if item]
    names = [item for item in props.get("Names", "").split() if item]
    if unit not in names:
        names.insert(0, unit)
    canonical = canonical_name(unit)
    if canonical not in names:
        names.append(canonical)
    state = props.get("UnitFileState") or states.get(unit, "")
    active_state = props.get("ActiveState") or active.get(unit, ("", ""))[0]
    sub_state = props.get("SubState") or active.get(unit, ("", ""))[1]
    masked = fragment == "/dev/null" or state.startswith("masked")
    record = {
        "id": unit,
        "template": unit.endswith("@.service"),
        "canonical": canonical,
        "names": names,
        "fragment_path": fragment,
        "dropin_paths": dropins,
        "active_state": active_state,
        "sub_state": sub_state,
        "unit_file_state": state,
        "masked": masked,
        "root": False,
        "fields": {},
        "exec": [],
        "issues": [],
        "path_refs": [],
    }
    if masked:
        return record, []

    fields, parse_errors = merge_fields([fragment] + dropins)
    record["fields"] = fields
    record["root"] = unit_root(fields)
    add_ref(record, "FragmentPath", fragment, "unit_file", "config")
    for index, path in enumerate(dropins, start=1):
        add_ref(record, "DropInPaths", path, "dropin", "config")
    collect_exec(record, fields)
    collect_field_refs(record, fields)
    return record, parse_errors


def main():
    output = {"units": [], "resources": [], "errors": []}
    errors = output["errors"]
    states = {}
    active = {}
    try:
        states = load_unit_states()
    except Exception as error:
        errors.append(empty_error(kind="inventory", message="列出 unit 文件失败：%s" % error))
    try:
        active = load_active_units()
    except Exception as error:
        errors.append(empty_error(kind="inventory", message="列出已加载 unit 失败：%s" % error))

    selected = set(states) | set(active)
    records = []
    resources = {}
    for unit in sorted(selected):
        try:
            props = show_unit(unit)
        except Exception as error:
            errors.append(
                empty_error(
                    unit,
                    kind="metadata",
                    message="读取 unit 属性失败：%s" % error,
                )
            )
            props = {}
        record, parse_errors = build_unit(unit, props, states, active)
        for path, message in parse_errors:
            errors.append(
                empty_error(
                    unit,
                    kind="unit_file",
                    path=path,
                    message="读取 unit 配置文件失败：%s" % message,
                )
            )
        records.append(record)

    for record in records:
        if record["masked"]:
            output["units"].append(record)
            continue
        for ref in record["path_refs"]:
            inspect_reference(
                ref["path"],
                record,
                ref["field"],
                ref["role"],
                ref["scope"],
                resources,
                errors,
                set(),
            )
        output["units"].append(record)

    output["resources"] = sorted(resources.values(), key=lambda item: item["path"])
    print(json.dumps(output, ensure_ascii=False))


try:
    main()
except Exception as error:
    print(
        json.dumps(
            {
                "units": [],
                "resources": [],
                "errors": [
                    empty_error(
                        kind="unhandled",
                        message="systemd 采集脚本异常：%s" % error,
                    )
                ],
            },
            ensure_ascii=False,
        )
    )
'''
