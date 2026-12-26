"""
Best-effort startup-script scraping: finds each target's real CLI flags
(argv), invoked commands, and simple filesystem setup commands
(mkdir/cp/ln -s/mount) by pattern-matching router init scripts
(`/etc/init.d/*`, `/etc/rcS`, etc.) as plain text.

This is deliberately NOT a shell interpreter. Dynamic lines (`$VAR`, backticks,
globs, control flow, non-`command` procd directives) are skipped rather than
guessed at.
"""
import os
import posixpath
import shlex

from . import safe_path

_SCRIPT_DIR_NAMES = {"init.d", "rc.d"}
_SCRIPT_FILE_NAMES = {"rcS", "rc.common", "rc.local"}

_SKIP_WHOLE_LINE_TOKENS = {
    "if", "then", "else", "elif", "fi", "for", "while", "do", "done",
    "case", "esac", "function", "return",
    "procd_open_instance", "procd_close_instance",
    "procd_add_reload_trigger", "config_load", "config_get", "config_foreach",
}

_SKIP_LINE_IF_CONTAINS = ("$", "`", "?", "(", ")", "[", "]")

_TRUNCATE_AT_TOKENS = {"&", "&&", "||", ";", "|"}

_NON_TARGET_COMMANDS = frozenset({
    "mkdir", "cp", "ln", "mount", "umount", "rm", "mv", "chmod", "chown",
    "echo", "cat", "printf", "sleep", "usleep", "kill", "killall", "export",
    "cd", "exit", "true", "false", "test", "insmod", "modprobe", "ifconfig",
    "route", "brctl", "iptables", "touch", "mknod", "grep", "sed", "awk",
    "ash", "sh", "sync", "ls", "hostname", "sysctl", "ip", "vconfig",
})

_MOUNT_VALUED_FLAGS = {"-t", "-o"}
_MOUNT_NOARG_FLAGS = {"-a", "-n", "-r", "-w", "-f", "-v", "-B", "-R", "-M"}


def _iter_script_lines(abs_path, max_bytes=200_000):
    """Yields (lineno, stripped_line) for a plausible init script."""
    try:
        if os.path.getsize(abs_path) > max_bytes:
            return
        with open(abs_path, "r", errors="ignore") as f:
            for lineno, raw in enumerate(f, start=1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                hash_idx = line.find(" #")
                if hash_idx != -1:
                    line = line[:hash_idx].rstrip()
                if line:
                    yield lineno, line
    except OSError:
        return


def find_candidate_scripts(rootfs_root, relative_paths):
    """Filters an already-walked list of rel paths down to candidate init scripts."""
    candidates = []
    for rel in relative_paths:
        base = os.path.basename(rel)
        parent = os.path.basename(os.path.dirname(rel))
        if base in _SCRIPT_FILE_NAMES or parent in _SCRIPT_DIR_NAMES:
            candidates.append(rel)
    return sorted(candidates)


def _tokenize(line):
    """Returns a safe argv-style token list for one line, or None on syntax errors."""
    try:
        tokens = shlex.split(line, comments=False, posix=True)
    except ValueError:
        return None

    truncated = []
    for tok in tokens:
        if tok in _TRUNCATE_AT_TOKENS or tok.startswith(">") or tok.startswith("<"):
            break
        truncated.append(tok)
    return truncated


def _is_flag(tok):
    return tok.startswith("-") and tok != "-"


def _iter_parsed_commands(rootfs_root, relative_paths):
    """Yield `(rel_script, kind, tokens)` across safe lines in candidate init scripts.

    `kind` is `"cmd"`, `"procd_set"`, or `"procd_append"`.
    """
    for rel in find_candidate_scripts(rootfs_root, relative_paths):
        abs_path = safe_path.resolve_uvf_path(rootfs_root, rel, must_exist=True)
        if not abs_path:
            continue
        for _lineno, line in _iter_script_lines(abs_path):
            if any(c in line for c in _SKIP_LINE_IF_CONTAINS):
                continue

            tokens = _tokenize(line)
            if not tokens:
                continue
            if any(tok in _SKIP_WHOLE_LINE_TOKENS for tok in tokens):
                continue

            if tokens[0] in ("procd_set_param", "procd_append_param"):
                if (
                    len(tokens) >= 3
                    and tokens[1] == "command"
                    and not any("*" in tok for tok in tokens[2:])
                ):
                    kind = "procd_set" if tokens[0] == "procd_set_param" else "procd_append"
                    yield rel, kind, tokens[2:]
                continue

            if tokens[0] == "exec" and len(tokens) > 1:
                tokens = tokens[1:]

            if any("*" in tok for tok in tokens):
                cmd_base = os.path.basename(tokens[0])
                if cmd_base != "cp":
                    continue
                if any("*" in tok for tok in tokens[1:] if _is_flag(tok)):
                    continue
                paths = [tok for tok in tokens[1:] if not _is_flag(tok)]
                if not (
                    len(paths) == 2
                    and paths[0].endswith("/*")
                    and len(paths[0]) > 2
                    and "*" not in paths[0][:-2]
                    and "*" not in paths[1]
                ):
                    continue

            yield rel, "cmd", tokens

def _parse_mount(tokens):
    """Parse a `mount` command into a `RootfsSetupOp` dict or None if ambiguous."""
    fstype = None
    options = None
    mount_all = False
    positional = []

    args = tokens[1:]
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "-a" or tok == "--all":
            mount_all = True
        elif tok in _MOUNT_VALUED_FLAGS:
            if i + 1 >= len(args):
                return None
            if tok == "-t":
                fstype = args[i + 1]
            else:
                options = args[i + 1]
            i += 1
        elif tok.startswith("-t") and len(tok) > 2:
            fstype = tok[2:]
        elif tok.startswith("-o") and len(tok) > 2:
            options = tok[2:]
        elif tok in _MOUNT_NOARG_FLAGS or tok.startswith("--"):
            pass
        elif _is_flag(tok):
            return None
        else:
            positional.append(tok)
        i += 1

    if mount_all:
        if positional:
            return None
        op = {"op": "mount", "all": True}
        if fstype:
            op["fstype"] = fstype
        if options:
            op["options"] = options
        return op

    if len(positional) == 2:
        source, mountpoint = positional
    elif len(positional) == 1:
        source, mountpoint = None, positional[0]
    else:
        return None

    op = {"op": "mount", "path": mountpoint, "dst": mountpoint}
    if fstype:
        op["fstype"] = fstype
    if source:
        op["source"] = source
    if options:
        op["options"] = options
    return op


def collect_invoked_commands(rootfs_root, relative_paths):
    """Return `(cmd_paths, cmd_basenames)` of candidate executables invoked in init scripts."""
    cmd_paths = set()
    cmd_basenames = set()
    for _rel, kind, tokens in _iter_parsed_commands(rootfs_root, relative_paths):
        if kind == "procd_append" or not tokens:
            continue
        cmd = tokens[0]
        cmd_base = os.path.basename(cmd)
        if not cmd_base or cmd_base in _NON_TARGET_COMMANDS:
            continue
        if cmd.startswith("/"):
            cmd_paths.add(posixpath.normpath(cmd))
        else:
            cmd_basenames.add(cmd_base)
    return cmd_paths, cmd_basenames


def parse_startup(rootfs_root, relative_paths, targets):
    """Scrapes init scripts for target argv and rootfs_setup_ops."""
    by_alias = {}
    for t in targets:
        for alias in t.get("argv0_aliases", []):
            by_alias.setdefault(alias, []).append(t)

    assigned = set()
    setup_ops = []
    last_procd_target_by_script = {}

    for rel, kind, tokens in _iter_parsed_commands(rootfs_root, relative_paths):
        if kind == "procd_append":
            target = last_procd_target_by_script.get(rel)
            if target is not None:
                target["argv"].extend(tokens)
            continue

        cmd = tokens[0]
        cmd_base = os.path.basename(cmd)

        if cmd_base == "mkdir":
            for tok in tokens[1:]:
                if not _is_flag(tok):
                    setup_ops.append({"op": "mkdir", "path": tok})

        elif cmd_base == "cp":
            paths = [tok for tok in tokens[1:] if not _is_flag(tok)]
            if len(paths) == 2:
                setup_ops.append({"op": "cp", "src": paths[0], "dst": paths[1]})

        elif cmd_base == "ln":
            flags = [tok for tok in tokens[1:] if _is_flag(tok)]
            paths = [tok for tok in tokens[1:] if not _is_flag(tok)]
            is_symlink = any("s" in f.lstrip("-") for f in flags)
            if is_symlink and len(paths) == 2:
                setup_ops.append({"op": "symlink", "target": paths[0], "link_path": paths[1]})

        elif cmd_base == "mount":
            mount_op = _parse_mount(tokens)
            if mount_op is not None:
                setup_ops.append(mount_op)

        else:
            candidates = by_alias.get(cmd_base, [])
            if len(candidates) != 1:
                continue
            target = candidates[0]
            tid = id(target)
            if kind == "procd_set":
                last_procd_target_by_script[rel] = target
            if tid in assigned:
                continue
            target["argv"] = tokens[1:]
            assigned.add(tid)

    return setup_ops
