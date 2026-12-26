"""
SafeUVF path confinement: resolves firmware-internal paths (including
firmware-absolute symlinks like `/sbin/httpd -> /bin/busybox`) strictly
within `uvf_root`, rejecting `..` escapes, external symlinks, and cycles.
"""
import os
import stat

DEFAULT_MAX_SYMLINK_HOPS = 40


def resolve_uvf_path(uvf_root, path, *, must_exist=False, max_hops=DEFAULT_MAX_SYMLINK_HOPS):
    """Resolve `path` strictly within `uvf_root`.

    - Firmware-absolute paths (e.g. `/etc/foo`) and absolute symlink targets
      are re-rooted at `uvf_root` instead of resolved against the host OS.
    - Returns `None` on `..` traversal past `uvf_root`, host-escape, symlink
      loops exceeding `max_hops`, or (when `must_exist=True`) missing targets.
    - Dangling symlinks whose resolved target stays inside `uvf_root` return the
      confined path when `must_exist=False`.
    """
    if not uvf_root or path is None:
        return None

    root = os.path.realpath(uvf_root)
    raw_abs = os.path.abspath(uvf_root)
    rel_input = str(path)
    for prefix in (root, raw_abs):
        if rel_input == prefix:
            rel_input = ""
            break
        if rel_input.startswith(prefix + os.sep):
            rel_input = rel_input[len(prefix) + len(os.sep):]
            break

    parts = [p for p in rel_input.lstrip("/").split("/") if p not in ("", ".")]
    cur = []
    hops = 0

    while parts:
        comp = parts.pop(0)
        if comp in ("", "."):
            continue
        if comp == "..":
            if not cur:
                return None
            cur.pop()
            continue

        cur.append(comp)
        candidate = os.path.join(root, *cur)
        try:
            if os.path.commonpath([os.path.abspath(candidate), root]) != root:
                return None
        except ValueError:
            return None

        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            if must_exist:
                return None
            while parts:
                rem = parts.pop(0)
                if rem in ("", "."):
                    continue
                if rem == "..":
                    if not cur:
                        return None
                    cur.pop()
                else:
                    cur.append(rem)
            resolved = os.path.abspath(os.path.join(root, *cur))
            return resolved if os.path.commonpath([resolved, root]) == root else None
        except OSError:
            return None

        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > max_hops:
                return None
            try:
                target = os.readlink(candidate)
            except OSError:
                return None
            target_parts = [p for p in target.split("/") if p not in ("", ".")]
            if target.startswith("/"):
                cur = []
            else:
                cur.pop()
            parts = target_parts + parts

    resolved = os.path.abspath(os.path.join(root, *cur)) if cur else root
    try:
        if os.path.commonpath([resolved, root]) != root:
            return None
    except ValueError:
        return None
    if must_exist and not os.path.lexists(resolved):
        return None
    return resolved


def is_uvf_symlink(uvf_root, rel_path):
    """Return True if `rel_path` itself (within `uvf_root`) is a symlink."""
    root = os.path.realpath(uvf_root)
    parts = [p for p in str(rel_path).lstrip("/").split("/") if p not in ("", ".")]
    if not parts:
        return False
    parent_rel = "/".join(parts[:-1])
    parent_resolved = resolve_uvf_path(root, parent_rel, must_exist=True) if parent_rel else root
    if not parent_resolved:
        return False
    candidate = os.path.join(parent_resolved, parts[-1])
    return os.path.islink(candidate)


def make_tree_readonly(root_dir):
    """Recursively strip write permissions under `root_dir` (skipping symlinks)."""
    if not os.path.exists(root_dir):
        return
    for dirpath, _dirnames, filenames in os.walk(root_dir, topdown=False, followlinks=False):
        for fname in filenames:
            full = os.path.join(dirpath, fname)
            if os.path.islink(full):
                continue
            try:
                mode = os.lstat(full).st_mode
                os.chmod(full, stat.S_IMODE(mode) & ~0o222)
            except OSError:
                pass
        if not os.path.islink(dirpath):
            try:
                mode = os.lstat(dirpath).st_mode
                os.chmod(dirpath, stat.S_IMODE(mode) & ~0o222)
            except OSError:
                pass


def make_tree_writable(root_dir):
    """Restore owner write/exec permissions under `root_dir` before cleanup."""
    if not os.path.exists(root_dir):
        return
    for dirpath, _dirnames, filenames in os.walk(root_dir, topdown=True, followlinks=False):
        if not os.path.islink(dirpath):
            try:
                mode = os.lstat(dirpath).st_mode
                os.chmod(dirpath, stat.S_IMODE(mode) | 0o700)
            except OSError:
                pass
        for fname in filenames:
            full = os.path.join(dirpath, fname)
            if os.path.islink(full):
                continue
            try:
                mode = os.lstat(full).st_mode
                os.chmod(full, stat.S_IMODE(mode) | 0o200)
            except OSError:
                pass


_CARVE_DIR_SUFFIXES = ("_extract", "_unsquashed", ".extracted")


def walk_safe(uvf_root):
    """Yield `(resolved_abs_path, path_relative_to_uvf_root)` for every regular
    file reachable from `uvf_root` without escaping it."""
    uvf_root = os.path.realpath(uvf_root)
    for dirpath, dirnames, filenames in os.walk(uvf_root, followlinks=False):
        dirnames[:] = [d for d in dirnames if not d.endswith(_CARVE_DIR_SUFFIXES)]
        for fname in filenames:
            if fname == "carved.elf":
                continue
            full = os.path.join(dirpath, fname)
            rel = "/" + os.path.relpath(full, uvf_root)
            resolved = resolve_uvf_path(uvf_root, rel, must_exist=True)
            if resolved is not None and os.path.isfile(resolved):
                yield resolved, rel
