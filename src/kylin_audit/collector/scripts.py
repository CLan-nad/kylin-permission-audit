from __future__ import annotations

from kylin_audit.collector.systemd_inventory import SYSTEMD_SCRIPT


DEVICE_SCRIPT = r"""
import grp
import json
import os
import pwd
import stat

SKIP_DIRS = ("/dev/pts", "/dev/shm", "/dev/mqueue")
SKIP_PATHS = {
    "/dev/fuse",
    "/dev/net/tun",
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/ptmx",
}
ENV_KEYS = {
    "SUBSYSTEM": "subsystem",
    "KERNEL": "kernel",
    "DEVTYPE": "devtype",
    "PRODUCT": "product",
}


def name_for_uid(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def name_for_gid(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def read_udev_data(kind, major, minor):
    attributes = {"major": str(major), "minor": str(minor)}
    prefix = "c" if kind == "char" else "b"
    path = "/run/udev/data/%s%s:%s" % (prefix, major, minor)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if not line.startswith("E:"):
                    continue
                key, separator, value = line[2:].rstrip("\n").partition("=")
                if not separator:
                    continue
                target = ENV_KEYS.get(key)
                if target:
                    attributes[target] = value
    except OSError:
        pass
    return attributes


def read_sysfs_data(kind, major, minor, root="/sys/dev"):
    attributes = {}
    node = os.path.join(root, kind, "%s:%s" % (major, minor))
    devname = None
    try:
        with open(os.path.join(node, "uevent"), "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                key, separator, value = line.rstrip("\n").partition("=")
                if not separator:
                    continue
                target = ENV_KEYS.get(key)
                if target:
                    attributes[target] = value
                elif key == "DEVNAME":
                    devname = value
    except OSError:
        pass
    subsystem_path = os.path.join(node, "subsystem")
    if os.path.islink(subsystem_path):
        subsystem = os.path.basename(os.path.realpath(subsystem_path))
        if subsystem and subsystem != "subsystem":
            attributes.setdefault("subsystem", subsystem)
    if devname:
        attributes["kernel"] = os.path.basename(devname.rstrip("/"))
    return attributes


items = []
for root, dirs, files in os.walk("/dev"):
    dirs[:] = [
        name
        for name in dirs
        if os.path.join(root, name) not in SKIP_DIRS
    ]
    for name in files:
        path = os.path.join(root, name)
        if path in SKIP_PATHS:
            continue
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISCHR(info.st_mode):
            kind = "char"
        elif stat.S_ISBLK(info.st_mode):
            kind = "block"
        else:
            continue
        major = os.major(info.st_rdev)
        minor = os.minor(info.st_rdev)
        attributes = read_udev_data(kind, major, minor)
        for key, value in read_sysfs_data(kind, major, minor).items():
            if not attributes.get(key):
                attributes[key] = value
        items.append(
            {
                "path": path,
                "owner": name_for_uid(info.st_uid),
                "group": name_for_gid(info.st_gid),
                "mode": format(stat.S_IMODE(info.st_mode), "04o"),
                "kind": kind,
                "attributes": attributes,
            }
        )

print(json.dumps(sorted(items, key=lambda item: item["path"]), ensure_ascii=False))
"""


UDEV_SCRIPT = r"""
import json
import os
import re
import shlex
import stat

PRIORITY_DIRS = (
    "/etc/udev/rules.d",
    "/run/udev/rules.d",
    "/usr/lib/udev/rules.d",
    "/lib/udev/rules.d",
)
SHELLS = {"sh", "bash", "dash", "ksh", "zsh"}
PROGRAM_DIRS = (
    "/usr/lib/udev",
    "/lib/udev",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
)
VALUE = r'(?:"([^"]*)"|\'([^\']*)\'|([^\s,]+))'
OPERATOR = r"(?:==|:=|\+=|=)"
BUILTIN_RE = re.compile(r"RUN\{builtin\}\s*" + OPERATOR + r"\s*" + VALUE)
TAG_RE = re.compile(r"(?<![\w])TAG\s*" + OPERATOR + r"\s*" + VALUE)
IMPORT_RE = re.compile(r"IMPORT\{program\}\s*" + OPERATOR + r"\s*" + VALUE)
RUN_RE = re.compile(r"(?<![\w])RUN(?!\{builtin\})\s*" + OPERATOR + r"\s*" + VALUE)


def strip_comment(line):
    quote = None
    index = 0
    while index < len(line):
        char = line[index]
        if char == "\\":
            index += 2
            continue
        if quote:
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == "#":
            return line[:index]
        index += 1
    return line


def logical_lines(text):
    result = []
    buffer = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not buffer:
            start = number
        line = raw.rstrip()
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        buffer += line
        result.append((start, buffer))
        buffer = ""
    if buffer:
        result.append((start, buffer))
    return result


def rule_files():
    chosen = []
    seen_names = set()
    seen_real = set()
    for directory in PRIORITY_DIRS:
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            continue
        for name in names:
            if not name.endswith(".rules") or name in seen_names:
                continue
            path = os.path.join(directory, name)
            if not os.path.isfile(path):
                continue
            real = os.path.realpath(path)
            seen_names.add(name)
            if real in seen_real:
                continue
            seen_real.add(real)
            chosen.append(path)
    return chosen


def value_of(match):
    return next(group for group in match.groups() if group is not None)


def add_file_issues(path, problems, reviews, depth=0, label=""):
    prefix = (label + "：") if label else ""
    if "$" in path or "`" in path:
        reviews.append(prefix + "路径含变量或命令替换：" + path)
        return
    real = os.path.realpath(path)
    try:
        info = os.stat(real)
    except OSError:
        reviews.append(prefix + "文件不存在或无法解析：" + path)
        return
    if not stat.S_ISREG(info.st_mode):
        problems.append(prefix + "不是普通文件：" + path)
        return
    if info.st_uid != 0:
        problems.append(prefix + "属主不是 root：" + real)
    if stat.S_IMODE(info.st_mode) & 0o022:
        problems.append(prefix + "组或其他用户可写：" + real)
    parent = os.path.dirname(real)
    while parent not in ("", "/"):
        try:
            parent_info = os.stat(parent)
        except OSError:
            break
        if (
            stat.S_IMODE(parent_info.st_mode) & 0o022
            and not stat.S_IMODE(parent_info.st_mode) & 0o1000
        ):
            problems.append(prefix + "父目录可被非 root 写入：" + parent)
        parent = os.path.dirname(parent)
    if depth >= 2:
        return
    try:
        with open(real, "rb") as handle:
            head = handle.read(65536)
    except OSError:
        reviews.append(prefix + "无法读取内容：" + real)
        return
    text = head.decode("utf-8", errors="replace")
    first = text.splitlines()[0] if text.splitlines() else ""
    script = False
    if first.startswith("#!"):
        script = True
        try:
            parts = shlex.split(first[2:].strip())
        except ValueError:
            reviews.append(prefix + "shebang 无法解析：" + real)
            parts = []
        if parts:
            interpreter = parts[0]
            if os.path.basename(interpreter) == "env":
                reviews.append(prefix + "shebang 通过 env 间接解析解释器：" + real)
            elif not interpreter.startswith("/"):
                problems.append(prefix + "shebang 解释器不是绝对路径：" + real)
            else:
                add_file_issues(interpreter, problems, reviews, depth + 1, "解释器")
    if script or real.endswith(".sh"):
        for number, line in enumerate(text.splitlines(), 1):
            stripped = strip_comment(line).strip()
            match = re.match(r"^(?:source|\.)\s+(.+)$", stripped)
            if not match:
                continue
            try:
                arguments = shlex.split(match.group(1))
            except ValueError:
                reviews.append(prefix + "source 语句无法解析：" + real + ":%d" % number)
                continue
            if not arguments:
                continue
            dependency = arguments[0]
            if "$" in dependency or "`" in dependency:
                reviews.append(prefix + "动态 source 依赖：" + real + ":%d" % number)
            elif not dependency.startswith("/"):
                reviews.append(prefix + "source 使用相对路径：" + real + ":%d" % number)
            else:
                add_file_issues(dependency, problems, reviews, depth + 1, "source 依赖")


def evaluate_command(command):
    problems = []
    reviews = []
    try:
        parts = shlex.split(command)
    except ValueError:
        return problems, ["命令引号无法解析：" + command]
    if not parts:
        return problems, ["命令为空"]
    program = parts[0]
    if "$" in program or "`" in program:
        reviews.append("程序路径含变量或命令替换：" + program)
        return problems, reviews

    resolved = program
    if not program.startswith("/"):
        resolved = None
        for directory in PROGRAM_DIRS:
            candidate = os.path.join(directory, program)
            if os.path.isfile(candidate):
                resolved = candidate
                break
        if not resolved:
            reviews.append("无法在标准 udev 或系统目录中解析外部程序：" + program)
            return problems, reviews

    if os.path.basename(resolved) in SHELLS and "-c" in parts:
        reviews.append("通过 shell -c 执行动态命令：" + command)
    add_file_issues(resolved, problems, reviews)
    return problems, reviews


def broad_condition(condition):
    if not condition.strip():
        return "匹配条件为空，覆盖所有设备"
    if (
        "KERNEL==" not in condition
        and "ATTR" not in condition
        and "ENV{" not in condition
        and "TEST" not in condition
    ):
        return "匹配条件仅限定子系统，可能覆盖整类设备"
    return None


entries = []
for path in rule_files():
    try:
        text = open(path, "r", encoding="utf-8", errors="replace").read()
    except OSError:
        continue
    for line_number, logical in logical_lines(text):
        clean = strip_comment(logical).strip()
        if not clean:
            continue
        matches = []
        for kind, regex in (
            ("run_builtin", BUILTIN_RE),
            ("tag", TAG_RE),
            ("import", IMPORT_RE),
            ("run", RUN_RE),
        ):
            for match in regex.finditer(clean):
                value = value_of(match).strip()
                if kind == "tag":
                    if value != "uaccess":
                        continue
                    directive_kind = "tag_uaccess"
                elif kind == "run_builtin":
                    if value != "uaccess":
                        continue
                    directive_kind = "run_builtin_uaccess"
                elif kind == "import":
                    directive_kind = "import_program"
                else:
                    directive_kind = "run_external"
                matches.append((match.start(), match.end(), directive_kind, value))
        if not matches:
            continue
        matches.sort(key=lambda item: item[0])
        condition = clean
        for start, end, _, _ in reversed(matches):
            condition = condition[:start] + condition[end:]
        condition = re.sub(r"\s*,\s*", ", ", condition).strip().strip(",").strip()
        for _, _, directive_kind, value in matches:
            problems = []
            reviews = []
            if directive_kind in {"tag_uaccess", "run_builtin_uaccess"}:
                if path.startswith(("/etc/udev/rules.d/", "/run/udev/rules.d/")):
                    broad = broad_condition(condition)
                    if broad:
                        reviews.append(broad)
                program = None
                directive = (
                    'TAG+="uaccess"'
                    if directive_kind == "tag_uaccess"
                    else 'RUN{builtin}+="uaccess"'
                )
            else:
                program = value
                problems, reviews = evaluate_command(value)
                directive = (
                    'IMPORT{program}="%s"' % value
                    if directive_kind == "import_program"
                    else 'RUN+="%s"' % value
                )
            entries.append(
                {
                    "path": path,
                    "line": line_number,
                    "condition": condition,
                    "directive": directive,
                    "kind": directive_kind,
                    "program": program,
                    "problems": problems,
                    "reviews": reviews,
                }
            )

print(json.dumps(entries, ensure_ascii=False))
"""


CAPABILITY_SCRIPT = r"""
import grp
import os
import pwd
import stat
import subprocess
import sys

SKIP_PATHS = {"/proc", "/sys", "/dev", "/run", "/sysroot"}
BATCH_SIZE = 256
failed = False


def name_for_uid(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def name_for_gid(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def walk_errors(error):
    global failed
    failed = True
    print(str(error), file=sys.stderr)


def emit_batch(paths):
    global failed
    if not paths:
        return
    try:
        process = subprocess.run(
            ["getcap"] + paths,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            env=dict(os.environ, LC_ALL="C"),
            check=False,
        )
    except OSError as error:
        print("getcap failed: %s" % error, file=sys.stderr)
        failed = True
        return
    if process.returncode != 0:
        failed = True
        if process.stderr:
            sys.stderr.write(process.stderr)
    for line in process.stdout.splitlines():
        if " = " in line:
            path, capabilities = line.rsplit(" = ", 1)
        else:
            fields = line.rsplit(None, 1)
            if len(fields) != 2:
                continue
            path, capabilities = fields
        capabilities = capabilities.strip()
        if not capabilities or capabilities == "-":
            continue
        try:
            info = os.lstat(path)
        except OSError as error:
            print(str(error), file=sys.stderr)
            failed = True
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        print(
            "%s\t%s\t%s\t%04o\t%s"
            % (
                path,
                name_for_uid(info.st_uid),
                name_for_gid(info.st_gid),
                stat.S_IMODE(info.st_mode),
                capabilities,
            )
        )


batch = []
for root, dirs, files in os.walk("/", topdown=True, onerror=walk_errors):
    dirs[:] = [
        name
        for name in dirs
        if os.path.join(root, name) not in SKIP_PATHS
    ]
    for name in files:
        path = os.path.join(root, name)
        if "\t" in path or "\n" in path:
            continue
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        batch.append(path)
        if len(batch) >= BATCH_SIZE:
            emit_batch(batch)
            batch = []
emit_batch(batch)
sys.exit(1 if failed else 0)
"""


CRON_SCRIPT = r"""
import glob
import json
import os
import re
import shlex
import stat
import sys

MAX_CHAIN = 8
RUN_PARTS_DIRS = (
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
)
ENV_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
INCLUDE_RE = re.compile(r"^\s*(?:\.|source)\s+(\S+)")
WRAPPERS = {"nice", "ionice", "flock", "timeout", "chrt", "taskset", "env", "sudo", "runuser", "setpriv"}
SHELLS = {"bash", "dash", "ksh", "mksh", "sh", "zsh"}


def facts(path):
    chain = []
    current = path
    for _ in range(MAX_CHAIN):
        try:
            info = os.lstat(current)
        except OSError as exc:
            chain.append({"path": current, "type": "missing", "error": str(exc)})
            return chain
        if stat.S_ISLNK(info.st_mode):
            kind = "symlink"
        elif stat.S_ISDIR(info.st_mode):
            kind = "dir"
        elif stat.S_ISREG(info.st_mode):
            kind = "file"
        else:
            kind = "other"
        chain.append(
            {
                "path": current,
                "type": kind,
                "uid": info.st_uid,
                "gid": info.st_gid,
                "mode": stat.S_IMODE(info.st_mode),
            }
        )
        if kind != "symlink":
            return chain
        try:
            target = os.readlink(current)
        except OSError:
            return chain
        if not os.path.isabs(target):
            target = os.path.join(os.path.dirname(current), target)
        current = os.path.normpath(target)
    chain.append({"path": current, "type": "loop", "error": "symlink 层数超过上限"})
    return chain


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(262144)
    except OSError:
        return None


def split_tokens(text):
    try:
        return shlex.split(text, comments=False, posix=True)
    except ValueError:
        return text.split()


def shell_script(tokens, index):
    cursor = index + 1
    while cursor < len(tokens):
        token = tokens[cursor]
        if token == "--":
            cursor += 1
            break
        if token in {"-c", "--command", "-s"}:
            return ""
        if token in {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}:
            cursor += 2
            continue
        if token.startswith(("-", "+")):
            if token.startswith("-") and not token.startswith("--") and "c" in token[1:]:
                return ""
            cursor += 1
            continue
        break
    if cursor < len(tokens):
        return tokens[cursor]
    return ""


def command_target(command):
    tokens = split_tokens(command)
    for index, token in enumerate(tokens):
        if os.path.basename(token) == "run-parts":
            cursor = index + 1
            while cursor < len(tokens) and tokens[cursor].startswith("-"):
                cursor += 1
            if cursor < len(tokens):
                return tokens[cursor], True, ""
    index = 0
    while index < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[index]):
        index += 1
    while index < len(tokens) and os.path.basename(tokens[index]) in WRAPPERS:
        index += 1
        while index < len(tokens) and tokens[index].startswith("-"):
            if tokens[index] in {"-n", "-c", "-p", "-u", "-g"} and index + 1 < len(tokens):
                index += 1
            index += 1
    if index >= len(tokens):
        return "", False, ""
    token = tokens[index]
    if os.path.basename(token) in SHELLS:
        script = shell_script(tokens, index)
        if script:
            return script, False, token
        return token, False, token
    return token, False, ""


def make_job(source, line_no, user, command, kind):
    target, run_parts, interpreter = command_target(command)
    job = {
        "source": source,
        "line": line_no,
        "user": user or "",
        "command": command.strip(),
        "identifier": target or "",
        "run_parts": run_parts,
        "kind": kind,
    }
    if interpreter:
        job["interpreter"] = interpreter
    if target and os.path.isabs(target):
        job["chain"] = facts(target)
    if interpreter and interpreter != target and os.path.isabs(interpreter):
        job["interpreter_chain"] = facts(interpreter)
    return job


def parse_cron_line(text, has_user, default_user):
    stripped = text.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.startswith("@"):
        parts = stripped.split(None, 2)
        if has_user:
            if len(parts) < 3:
                return None
            return parts[1], parts[2]
        if len(parts) < 2:
            return None
        return default_user, parts[1]
    fields = 6 if has_user else 5
    parts = stripped.split(None, fields)
    if len(parts) < fields + 1:
        return None
    return (parts[5] if has_user else default_user), parts[fields]


def parse_anacron_line(text):
    stripped = text.strip()
    if not stripped or stripped.startswith("#"):
        return None
    parts = stripped.split(None, 3)
    if len(parts) < 4:
        return None
    return "root", parts[3]


def load_file(path, kind):
    chain = facts(path)
    entry = {
        "path": path,
        "kind": kind,
        "chain": chain,
        "env": {},
        "jobs": [],
        "shebang": None,
        "includes": [],
    }
    if not chain or chain[-1].get("type") != "file":
        return entry
    text = read_text(path)
    if text is None:
        entry["error"] = "读取失败或被拒绝"
        return entry
    lines = text.splitlines()
    if kind == "run_parts_script":
        if lines and lines[0].startswith("#!"):
            shebang = lines[0][2:].strip()
            entry["shebang"] = shebang
            interpreter = shebang.split()[0] if shebang else ""
            if interpreter.startswith("/"):
                entry["interpreter_chain"] = facts(interpreter)
        for line_no, line in enumerate(lines, 1):
            match = INCLUDE_RE.match(line)
            if match:
                target = match.group(1)
                include = {"line": line_no, "path": target}
                if os.path.isabs(target):
                    include["chain"] = facts(target)
                entry["includes"].append(include)
    has_user = kind in {"system_crontab", "cron_d"}
    default_user = "root" if kind == "user_crontab" else "root"
    for line_no, line in enumerate(lines, 1):
        if line.lstrip().startswith("#"):
            continue
        if kind in {"system_crontab", "cron_d", "user_crontab", "anacrontab"}:
            env = ENV_RE.match(line)
            if env:
                entry["env"][env.group(1)] = env.group(2).strip().strip('"').strip("'")
                continue
        if kind == "anacrontab":
            parsed = parse_anacron_line(line)
        elif kind in {"system_crontab", "cron_d", "user_crontab"}:
            parsed = parse_cron_line(line, has_user, default_user)
        else:
            parsed = None
        if parsed is None:
            continue
        user, command = parsed
        entry["jobs"].append(make_job(path, line_no, user, command, kind))
    return entry


def main():
    targets = [
        ("/etc/crontab", "system_crontab"),
        ("/etc/anacrontab", "anacrontab"),
    ]
    for pattern, kind in (
        ("/etc/cron.d/*", "cron_d"),
        ("/var/spool/cron/crontabs/*", "user_crontab"),
        ("/var/spool/cron/*", "user_crontab"),
    ):
        for path in sorted(glob.glob(pattern)):
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            targets.append((path, kind))
    for directory in RUN_PARTS_DIRS:
        for path in sorted(glob.glob(directory + "/*")):
            if os.path.isdir(path) and not os.path.islink(path):
                continue
            targets.append((path, "run_parts_script"))

    seen = set()
    files = []
    for path, kind in targets:
        key = (path, kind)
        if key in seen:
            continue
        seen.add(key)
        files.append(load_file(path, kind))

    path_dirs = {}
    for entry in files:
        value = entry.get("env", {}).get("PATH")
        if not value:
            continue
        for directory in value.split(":"):
            if directory in path_dirs or directory in {"", "."}:
                continue
            path_dirs[directory] = facts(directory)
    print(
        json.dumps(
            {
                "files": files,
                "path_dirs": [
                    {"path": path, "chain": chain} for path, chain in path_dirs.items()
                ],
                "errors": [],
            },
            ensure_ascii=False,
        )
    )


main()
"""

POLKIT_SCRIPT = r"""
import glob
import json
import os
import stat
import subprocess

MAX_CHAIN = 8
KEY_MAP = {
    "implicit any": "any",
    "implicit inactive": "inactive",
    "implicit active": "active",
}
RULE_GLOBS = (
    "/usr/share/polkit-1/rules.d/*.rules",
    "/etc/polkit-1/rules.d/*.rules",
)
PKLA_GLOBS = (
    "/etc/polkit-1/localauthority/**/*.pkla",
    "/var/lib/polkit-1/localauthority/**/*.pkla",
)


def facts(path):
    chain = []
    current = path
    for _ in range(MAX_CHAIN):
        try:
            info = os.lstat(current)
        except OSError as exc:
            chain.append({"path": current, "type": "missing", "error": str(exc)})
            return chain
        if stat.S_ISLNK(info.st_mode):
            kind = "symlink"
        elif stat.S_ISDIR(info.st_mode):
            kind = "dir"
        elif stat.S_ISREG(info.st_mode):
            kind = "file"
        else:
            kind = "other"
        chain.append(
            {
                "path": current,
                "type": kind,
                "uid": info.st_uid,
                "gid": info.st_gid,
                "mode": stat.S_IMODE(info.st_mode),
            }
        )
        if kind != "symlink":
            return chain
        try:
            target = os.readlink(current)
        except OSError:
            return chain
        if not os.path.isabs(target):
            target = os.path.join(os.path.dirname(current), target)
        current = os.path.normpath(target)
    chain.append({"path": current, "type": "loop", "error": "symlink 层数超过上限"})
    return chain


def read_text(path, limit=131072):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(limit)
    except OSError:
        return None


def parse_actions(text):
    actions = {}
    current = None
    for line in text.splitlines():
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            current = line.rstrip()[:-1].strip()
            actions.setdefault(current, {})
            continue
        if current is None or ":" not in line:
            continue
        key, value = line.split(":", 1)
        mapped = KEY_MAP.get(key.strip().lower())
        if mapped:
            actions[current][mapped] = value.strip()
    return {key: value for key, value in actions.items() if value}


def run_pkaction():
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    last_error = "未找到 pkaction"
    for command in (["pkaction", "--verbose"], ["/usr/bin/pkaction", "--verbose"]):
        try:
            process = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=90,
                env=env,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            last_error = str(exc)
            continue
        if process.returncode == 0 and process.stdout.strip():
            return parse_actions(process.stdout), None
        last_error = (process.stderr or "").strip() or "pkaction 退出码 %d" % process.returncode
    return {}, last_error


def inventory():
    actions, error = run_pkaction()
    rules = []
    errors = []
    if error:
        errors.append({"kind": "pkaction", "message": error})
    paths = []
    for pattern in RULE_GLOBS:
        paths.extend(sorted(glob.glob(pattern)))
    for pattern in PKLA_GLOBS:
        paths.extend(sorted(glob.glob(pattern, recursive=True)))
    seen = set()
    for path in paths:
        if path in seen:
            continue
        seen.add(path)
        entry = {
            "path": path,
            "kind": "pkla" if path.endswith(".pkla") else "rules",
            "chain": facts(path),
        }
        text = read_text(path)
        if text is None:
            entry["error"] = "读取失败或被拒绝"
        else:
            entry["readable"] = True
        rules.append(entry)
    print(json.dumps({"actions": actions, "rules": rules, "errors": errors}, ensure_ascii=False))


inventory()
"""
