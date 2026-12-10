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
    "/usr/local/sbin",
    "/usr/local/bin",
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
    # Only report a problem when the referenced file or one of its writable
    # ancestors gives a non-root user an actual replacement path.  Missing
    # files, unreadable files and dynamic names are configuration errors, not
    # evidence of a privilege boundary violation.
    prefix = (label or "程序") + "："
    if "$" in path or "`" in path:
        return
    real = os.path.realpath(path)
    try:
        info = os.stat(real)
    except OSError:
        return
    if not stat.S_ISREG(info.st_mode):
        problems.append(prefix + "不是普通文件：" + path)
        return
    if info.st_uid != 0:
        problems.append(prefix + "属主不是 root：" + real)
    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o022:
        problems.append(prefix + "可被组或其他用户写入：" + real)
    parent_paths = [path]
    if os.path.abspath(path) != os.path.abspath(real):
        parent_paths.append(real)
    for parent_path in parent_paths:
        parent = os.path.dirname(os.path.abspath(parent_path))
        while parent not in ("", "/"):
            try:
                parent_info = os.stat(parent)
            except OSError:
                break
            parent_mode = stat.S_IMODE(parent_info.st_mode)
            if parent_mode & 0o022 and not parent_mode & 0o1000:
                problems.append(prefix + "父目录可被非 root 用户写入：" + parent)
            parent = os.path.dirname(parent)
    if depth >= 2:
        return
    try:
        with open(real, "rb") as handle:
            head = handle.read(65536)
    except OSError:
        return
    text = head.decode("utf-8", errors="replace")
    lines = text.splitlines()
    first = lines[0] if lines else ""
    script = False
    if first.startswith("#!"):
        script = True
        try:
            parts = shlex.split(first[2:].strip())
        except ValueError:
            parts = []
        if parts:
            interpreter = parts[0]
            # env-relative interpreters are resolved from udev's fixed PATH,
            # not from a user-controlled login environment.
            if os.path.basename(interpreter) != "env" and interpreter.startswith("/"):
                add_file_issues(interpreter, problems, reviews, depth + 1, "解释器")
    if script or real.endswith(".sh"):
        for number, line in enumerate(lines, 1):
            stripped = strip_comment(line).strip()
            match = re.match(r"^(?:source|\.)\s+(.+)$", stripped)
            if not match:
                continue
            try:
                arguments = shlex.split(match.group(1))
            except ValueError:
                continue
            if not arguments:
                continue
            dependency = arguments[0]
            if dependency.startswith("/") and "$" not in dependency and "`" not in dependency:
                add_file_issues(dependency, problems, reviews, depth + 1, "source 依赖")


def shell_command_words(payload):
    # Return command-position words from a shell -c payload.  udev expansions
    # such as %k, %S%p and $env{DEVPATH} are normally supplied by the kernel
    # or udev itself, so only concrete command targets are checked.
    lexer = shlex.shlex(payload, posix=True, punctuation_chars="();<>|&")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError:
        return []
    commands = []
    expect_command = True
    skip_next = False
    keywords = {
        "if", "then", "else", "elif", "fi", "for", "while", "until", "do",
        "done", "case", "esac", "function", "select",
    }
    wrappers = {"exec", "command", "env", "nohup", "time", "sudo"}
    for token in tokens:
        if not token:
            continue
        if token in keywords:
            expect_command = True
            continue
        if token in wrappers:
            expect_command = True
            continue
        if all(char in "();|&" for char in token):
            expect_command = True
            skip_next = False
            continue
        if re.match(r"^[0-9]*[<>]+$", token):
            skip_next = True
            continue
        if skip_next:
            skip_next = False
            continue
        if expect_command:
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
                continue
            commands.append(token)
            expect_command = False
    return commands


def evaluate_command(command):
    problems = []
    reviews = []
    try:
        parts = shlex.split(command)
    except ValueError:
        return problems, reviews
    if not parts:
        return problems, reviews
    program = parts[0]
    if "$" in program or "`" in program:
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
            return problems, reviews

    add_file_issues(resolved, problems, reviews)
    if os.path.basename(resolved) in SHELLS and "-c" in parts:
        shell_index = parts.index("-c")
        payload = " ".join(parts[shell_index + 1 :])
        for word in shell_command_words(payload):
            if word.startswith("/") and "$" not in word and "`" not in word:
                add_file_issues(word, problems, reviews)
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
emitted = 0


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
    global failed, emitted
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
        emitted += 1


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
sys.exit(0 if emitted else (1 if failed else 0))
"""


CRON_SCRIPT = r"""
import glob
import grp
import json
import os
import pwd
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


DEFAULT_PATH = "/usr/bin:/bin"
SHELL_SEPARATORS = {";", ";;", "&", "&&", "|", "||", "(", ")", "{", "}"}
SHELL_RESERVED = {
    "!",
    "if",
    "then",
    "elif",
    "else",
    "fi",
    "for",
    "while",
    "until",
    "do",
    "done",
    "case",
    "esac",
    "select",
    "function",
}
SHELL_BUILTINS = {
    "[",
    "[[",
    ":",
    "alias",
    "bg",
    "break",
    "builtin",
    "cd",
    "continue",
    "declare",
    "echo",
    "eval",
    "exit",
    "export",
    "false",
    "fg",
    "getopts",
    "hash",
    "jobs",
    "let",
    "local",
    "printf",
    "read",
    "return",
    "set",
    "shift",
    "source",
    "test",
    "trap",
    "true",
    "type",
    "typeset",
    "ulimit",
    "umask",
    "unalias",
    "unset",
    "wait",
    ".",
}
REDIRECTIONS = {">", ">>", "<", "<<", "<>", ">|", "&>", ">&"}
WRAPPER_VALUE_OPTIONS = {
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "-P", "-u"},
    "flock": {"-w", "--timeout", "-E", "--conflict-exit-code"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "chrt": {"-p", "--pid"},
    "taskset": {"-c", "--cpu-list", "-p", "--pid"},
    "env": {"-u", "--unset", "-C", "--chdir"},
    "sudo": {
        "-u", "--user", "-g", "--group", "-C", "--close-from", "-p",
        "--prompt", "-r", "--role", "-t", "--type", "-U", "--other-user",
    },
    "runuser": {"-u", "--user", "-g", "--group", "-G", "--supp-group"},
    "setpriv": {
        "--reuid", "--regid", "--groups", "--inh-caps", "--ambient-caps",
        "--bounding-set", "--securebits",
    },
}
WRAPPER_POSITIONALS = {"flock": 1, "timeout": 1, "chrt": 1, "taskset": 1}


def shell_tokens(text):
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|(){}<>")
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        return text.split()


def split_tokens(text):
    return shell_tokens(text)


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


def simple_segments(tokens):
    segments = []
    current = []
    for token in tokens:
        if token in SHELL_SEPARATORS:
            if current:
                segments.append(current)
                current = []
            continue
        current.append(token)
    if current:
        segments.append(current)
    return segments


def strip_leading_shell_syntax(segment):
    cursor = 0
    while cursor < len(segment):
        token = segment[cursor]
        if token in SHELL_RESERVED or token in SHELL_SEPARATORS:
            cursor += 1
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", token):
            cursor += 1
            continue
        if (
            token.isdigit()
            and cursor + 1 < len(segment)
            and segment[cursor + 1] in REDIRECTIONS
        ):
            cursor += 2
            if cursor < len(segment):
                cursor += 1
            continue
        if token in REDIRECTIONS:
            cursor += 1
            if cursor < len(segment):
                cursor += 1
            continue
        break
    return segment[cursor:]


def skip_wrapper_args(wrapper, tokens):
    cursor = 0
    value_options = WRAPPER_VALUE_OPTIONS.get(wrapper, set())
    while cursor < len(tokens):
        token = tokens[cursor]
        if token == "--":
            cursor += 1
            break
        if not token.startswith("-") or token == "-":
            break
        if token in value_options:
            cursor += 2
        else:
            cursor += 1
    positional = WRAPPER_POSITIONALS.get(wrapper, 0)
    if positional and len(tokens) - cursor >= positional:
        cursor += positional
    return tokens[cursor:]


def resolve_command_path(name, search_path=None):
    if not name or name.startswith("/") or "/" in name:
        return name
    value = DEFAULT_PATH if search_path is None else str(search_path)
    for directory in value.split(":"):
        if not directory.startswith("/"):
            continue
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return name


def command_from_segment(segment):
    segment = strip_leading_shell_syntax(segment)
    while segment:
        token = segment[0]
        wrapper = os.path.basename(token)
        if wrapper == "command":
            rest = segment[1:]
            cursor = 0
            query = False
            while cursor < len(rest) and rest[cursor].startswith("-"):
                option = rest[cursor]
                if option == "--":
                    cursor += 1
                    break
                if option in {"-v", "-V"}:
                    query = True
                cursor += 1
            if query:
                return None, []
            segment = strip_leading_shell_syntax(rest[cursor:])
            continue
        if wrapper == "exec":
            rest = segment[1:]
            cursor = 0
            while cursor < len(rest) and rest[cursor].startswith("-"):
                option = rest[cursor]
                if option == "--":
                    cursor += 1
                    break
                cursor += 2 if option == "-a" and cursor + 1 < len(rest) else 1
            segment = strip_leading_shell_syntax(rest[cursor:])
            continue
        if wrapper == "time":
            rest = segment[1:]
            while rest and rest[0].startswith("-"):
                rest = rest[1:]
            segment = strip_leading_shell_syntax(rest)
            continue
        if wrapper in WRAPPERS:
            segment = strip_leading_shell_syntax(
                skip_wrapper_args(wrapper, segment[1:])
            )
            continue
        if token in SHELL_BUILTINS:
            return None, []
        return token, segment[1:]
    return None, []


def command_target(command, search_path=None):
    tokens = shell_tokens(command)
    for index, token in enumerate(tokens):
        if os.path.basename(token) == "run-parts":
            cursor = index + 1
            while cursor < len(tokens) and (
                tokens[cursor].startswith("-")
                or tokens[cursor] in SHELL_SEPARATORS
                or tokens[cursor] in SHELL_RESERVED
            ):
                cursor += 1
            if cursor < len(tokens):
                return tokens[cursor], True, ""
    for segment in simple_segments(tokens):
        token, arguments = command_from_segment(segment)
        if not token:
            continue
        token = resolve_command_path(token, search_path)
        if os.path.basename(token) in SHELLS:
            script = shell_script([token] + arguments, 0)
            if script:
                return script, False, token
            return token, False, token
        return token, False, ""
    return "", False, ""


def make_job(source, line_no, user, command, kind, search_path=DEFAULT_PATH):
    target, run_parts, interpreter = command_target(command, search_path)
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
        "owner": "",
        "group": "",
        "env": {},
        "jobs": [],
        "shebang": None,
        "includes": [],
    }
    final = chain[-1] if chain else {}
    if isinstance(final.get("uid"), int):
        try:
            entry["owner"] = pwd.getpwuid(final["uid"]).pw_name
        except KeyError:
            entry["owner"] = str(final["uid"])
    if isinstance(final.get("gid"), int):
        try:
            entry["group"] = grp.getgrgid(final["gid"]).gr_name
        except KeyError:
            entry["group"] = str(final["gid"])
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
    default_user = os.path.basename(path) if kind == "user_crontab" else "root"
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
        search_path = entry["env"].get("PATH", "") or DEFAULT_PATH
        entry["jobs"].append(make_job(path, line_no, user, command, kind, search_path))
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
import xml.etree.ElementTree as ET

MAX_CHAIN = 8
EXEC_PATH_KEY = "org.freedesktop.policykit.exec.path"
EXEC_ARGV_PREFIX = "org.freedesktop.policykit.exec.argv"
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
ACTION_GLOBS = (
    "/usr/share/polkit-1/actions/*.policy",
    "/usr/local/share/polkit-1/actions/*.policy",
    "/etc/polkit-1/actions/*.policy",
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


def tag_name(element):
    tag = element.tag
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def parse_policy_node(root):
    details = {}
    for action in root.iter():
        if tag_name(action) != "action":
            continue
        action_id = action.get("id")
        if not action_id:
            continue
        exec_path = None
        argv = {}
        for child in list(action):
            if tag_name(child) != "annotate":
                continue
            key = child.get("key") or ""
            value = (child.text or "").strip()
            if key == EXEC_PATH_KEY:
                exec_path = value
            elif key.startswith(EXEC_ARGV_PREFIX):
                suffix = key[len(EXEC_ARGV_PREFIX):]
                if suffix.isdigit():
                    argv[int(suffix)] = value
        if exec_path or argv:
            details[action_id] = {
                "exec_path": exec_path,
                "exec_argv": [argv[index] for index in sorted(argv)],
            }
    return details


def parse_policy_file(path):
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError, ValueError) as exc:
        return {}, str(exc)
    return parse_policy_node(root), None


def run_pkaction():
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    last_error = "未找到 pkaction"
    for command in (["pkaction", "--verbose"], ["/usr/bin/pkaction", "--verbose"]):
        try:
            process = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=90,
                env=env,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            last_error = str(exc)
            continue
        actions = parse_actions(process.stdout or "")
        if actions:
            return actions, None
        last_error = (process.stderr or "").strip() or "pkaction 退出码 %d" % process.returncode
    return {}, last_error


def inventory():
    actions, error = run_pkaction()
    rules = []
    errors = []
    if error:
        errors.append({"kind": "pkaction", "message": error})
    policy_details = {}
    for pattern in ACTION_GLOBS:
        for path in sorted(glob.glob(pattern)):
            parsed, policy_error = parse_policy_file(path)
            if policy_error:
                errors.append(
                    {
                        "kind": "policy_parse",
                        "path": path,
                        "message": "action policy 解析失败：%s" % policy_error,
                    }
                )
            for action_id, detail in parsed.items():
                detail = dict(detail)
                detail["policy_path"] = path
                existing = policy_details.get(action_id)
                if existing is None or (
                    not existing.get("exec_path") and detail.get("exec_path")
                ):
                    policy_details[action_id] = detail
    for action_id, detail in policy_details.items():
        if action_id in actions and isinstance(actions[action_id], dict):
            actions[action_id].update(detail)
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


ACCOUNT_SCRIPT = r"""
import json as _json
import pwd as _pwd
import grp as _grp

def _classify():
    data = {}
    errors = []
    users = {}
    try:
        pw_list = list(_pwd.getpwall())
    except Exception as _exc:
        errors.append("pwd.getpwall failed: " + str(_exc))
        pw_list = []
    for _pw in pw_list:
        try:
            _uid = int(_pw.pw_uid)
            _gid = int(_pw.pw_gid)
            _shell = str(_pw.pw_shell or "")
            _is_login = bool(_shell) and not (_shell.endswith("/nologin") or _shell.endswith("/false") or _shell in ("/sbin/nologin", "/usr/sbin/nologin"))
            _is_root = (_uid == 0)
            if _is_root:
                _klass = "root"
            elif _uid < 1000 or not _is_login:
                _klass = "service"
            else:
                _klass = "interactive_unprivileged"
            users[_pw.pw_name] = {"uid": _uid, "gid": _gid, "shell": _shell, "is_root": _is_root, "is_login": _is_login, "class": _klass, "groups": []}
        except Exception as _exc:
            errors.append("user " + str(getattr(_pw, "pw_name", "?")) + ": " + str(_exc))
    groups = {}
    try:
        gr_list = list(_grp.getgrall())
    except Exception as _exc:
        errors.append("grp.getgrall failed: " + str(_exc))
        gr_list = []
    for _gr in gr_list:
        try:
            _members = sorted(list(set(_gr.gr_mem or [])))
            groups[_gr.gr_name] = {"gid": int(_gr.gr_gid), "members": _members}
        except Exception as _exc:
            errors.append("group " + str(getattr(_gr, "gr_name", "?")) + ": " + str(_exc))
    for _name, _info in users.items():
        try:
            _primary = _grp.getgrgid(_info["gid"])
            if _primary and _primary.gr_name not in _info["groups"]:
                _info["groups"].append(_primary.gr_name)
        except Exception:
            pass
        for _gr_name, _gr_info in groups.items():
            if _name in _gr_info["members"] and _gr_name not in _info["groups"]:
                _info["groups"].append(_gr_name)
    _ADMIN_GROUPS = frozenset({"root", "sudo", "wheel", "admin"})
    for _name, _info in users.items():
        if _info["class"] in ("root", "service"):
            continue
        if _ADMIN_GROUPS.intersection(_info["groups"]):
            _info["class"] = "admin"
    data["users"] = users
    data["groups"] = groups
    data["errors"] = errors
    return data

_result = _classify()
print(_json.dumps(_result, ensure_ascii=False))
"""
