"""
Firmware extraction. Per the plan, the primary tool is `unblob` (recursive,
handles uImage/LZMA/SquashFS/cpio nesting automatically). Whenever `sasquatch`
is unavailable on the host, `unblob` carves raw SquashFS chunks without
unpacking them, so we finish those immediately with `unsquashfs`. If `unblob`
is missing or still yields no usable rootfs, we fall back to `binwalk -e -M`
plus `unsquashfs` on leftovers, and finally to a direct validated SquashFS v4
superblock carve on the input image itself (handles repacked/stale-CRC
containers even when neither `unblob` nor `sasquatch` is present).
"""
import glob
import importlib.util
import os
import shutil
import struct
import subprocess
import sys

from . import safe_path


def extract_firmware(image_path, work_dir):
    """Returns the path to what looks like the extracted root filesystem.

    If image_path is already a directory, it's treated as a pre-extracted
    rootfs and returned as-is (lets you test against a directory without
    needing a real firmware image).
    """
    if os.path.isdir(image_path):
        return os.path.realpath(image_path)

    extract_dir = os.path.join(work_dir, "extracted")
    os.makedirs(extract_dir, exist_ok=True)

    used_unblob = _try_unblob(image_path, extract_dir) is not None
    rootfs = _find_rootfs_root(extract_dir)

    if rootfs is None:
        _try_unsquashfs_leftovers(extract_dir)
        rootfs = _find_rootfs_root(extract_dir)

    used_binwalk = False
    if rootfs is None:
        used_binwalk = _try_binwalk(image_path, extract_dir) is not None
        rootfs = _find_rootfs_root(extract_dir)

    if rootfs is None:
        _try_unsquashfs_leftovers(extract_dir)
        rootfs = _find_rootfs_root(extract_dir)

    used_carve = False
    if rootfs is None:
        used_carve = _try_carve_squashfs_from_image(image_path, extract_dir)
        rootfs = _find_rootfs_root(extract_dir)

    if rootfs is None and not (used_unblob or used_binwalk or used_carve):
        raise RuntimeError(
            "Neither unblob, binwalk, nor unsquashfs is available. Install one, "
            "or pass an already-extracted rootfs directory instead of an image."
        )

    safe_path.make_tree_readonly(work_dir)
    return rootfs or extract_dir


def _find_unblob_cmd():
    """Locate unblob across PATH, user-local bin dirs, or Python module entry."""
    found = shutil.which("unblob")
    if found:
        return [found]
    for cand in (
        os.path.join(os.path.dirname(sys.executable), "unblob"),
        os.path.expanduser("~/.local/bin/unblob"),
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return [cand]
    if importlib.util.find_spec("unblob.cli") is not None:
        return [
            sys.executable,
            "-c",
            "import sys; from unblob.cli import main; sys.exit(main())",
        ]
    return None


def _try_unblob(image_path, extract_dir):
    cmd = _find_unblob_cmd()
    if cmd is None:
        return None
    try:
        subprocess.run(
            [*cmd, "--depth", "20", "-e", extract_dir, os.path.abspath(image_path)],
            capture_output=True, text=True, timeout=900,
        )
        return "unblob"
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return "unblob"


def _try_binwalk(image_path, extract_dir):
    abs_extract_dir = os.path.abspath(extract_dir)
    try:
        subprocess.run(
            ["binwalk", "-e", "-M", "-C", abs_extract_dir, os.path.abspath(image_path)],
            capture_output=True, text=True, timeout=600, cwd=abs_extract_dir,
        )
        return "binwalk"
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return "binwalk"


_SQUASHFS_MAGICS = (b"hsqs", b"sqsh", b"shsq", b"qshs")
_SQFS_V4_SUPERBLOCK_SIZE = 96


def _valid_squashfs_v4_superblock(header, remaining_bytes):
    """Validate a 96-byte SquashFS v4 superblock and return its byte length, or None."""
    if len(header) < _SQFS_V4_SUPERBLOCK_SIZE:
        return None
    magic = header[:4]
    if magic == b"hsqs":
        endian = "<"
    elif magic == b"sqsh":
        endian = ">"
    else:
        return None
    inodes = struct.unpack_from(endian + "I", header, 4)[0]
    block_size = struct.unpack_from(endian + "I", header, 12)[0]
    s_major, s_minor = struct.unpack_from(endian + "HH", header, 28)
    bytes_used = struct.unpack_from(endian + "Q", header, 40)[0]
    if inodes == 0 or s_major != 4 or s_minor != 0:
        return None
    if block_size < 4096 or block_size > 1048576 or (block_size & (block_size - 1)) != 0:
        return None
    if bytes_used < _SQFS_V4_SUPERBLOCK_SIZE or bytes_used > remaining_bytes:
        return None
    padded = (bytes_used + 4095) & ~4095
    return min(remaining_bytes, padded)


def _try_carve_squashfs_from_image(image_path, extract_dir):
    """Scan `image_path` for validated SquashFS v4 superblocks and unpack with unsquashfs."""
    if shutil.which("unsquashfs") is None:
        return False
    try:
        with open(image_path, "rb") as f:
            data = f.read()
    except OSError:
        return False

    file_size = len(data)
    carved_any = False
    seen_offsets = set()
    for magic in (b"hsqs", b"sqsh"):
        pos = 0
        while True:
            idx = data.find(magic, pos)
            if idx == -1:
                break
            pos = idx + 4
            if idx in seen_offsets:
                continue
            length = _valid_squashfs_v4_superblock(
                data[idx : idx + _SQFS_V4_SUPERBLOCK_SIZE], file_size - idx
            )
            if length is None:
                continue
            seen_offsets.add(idx)
            carved_path = os.path.join(extract_dir, f"_carved_{idx:x}.squashfs")
            out_dir = carved_path + "_unsquashed"
            try:
                with open(carved_path, "wb") as out_f:
                    out_f.write(data[idx : idx + length])
                res = subprocess.run(
                    ["unsquashfs", "-d", out_dir, "-f", carved_path],
                    capture_output=True, text=True, timeout=300,
                )
                if res.returncode == 0 or os.path.isdir(out_dir):
                    carved_any = True
            except (OSError, subprocess.TimeoutExpired):
                continue
    return carved_any


def _try_unsquashfs_leftovers(extract_dir):
    """Finds raw/unrecognized chunks that look like SquashFS (magic 'hsqs'/'sqsh',
    plus their byte-swapped orderings 'shsq'/'qshs') and unpacks them directly --
    covers the sasquatch-dependency-missing case unblob reports rather than
    silently giving up."""
    for path in glob.glob(os.path.join(extract_dir, "**", "*"), recursive=True):
        if not os.path.isfile(path):
            continue
        if os.path.isdir(path + "_extract") or os.path.isdir(path + "_unsquashed"):
            continue
        try:
            with open(path, "rb") as f:
                magic = f.read(4)
        except OSError:
            continue
        if magic in _SQUASHFS_MAGICS:
            out_dir = path + "_unsquashed"
            try:
                subprocess.run(
                    ["unsquashfs", "-d", out_dir, "-f", path],
                    capture_output=True, text=True, timeout=300,
                )
            except FileNotFoundError:
                return


_ROOTFS_HINT_DIRS = {"bin", "sbin", "etc", "lib", "usr", "www", "etc_ro"}


_EXECUTABLE_HINT_DIRS = {"bin", "sbin"}


def _find_rootfs_root(extract_dir):
    """Heuristic per the plan: the shallowest directory under extract_dir
    that contains >=2 of {bin, sbin, etc, lib, usr, www, etc_ro} looks like
    a device rootfs (routers commonly lack a top-level /etc, since it's
    populated at boot, so we don't require etc specifically).

    Recursive extraction (e.g. unblob unpacking a kernel image that itself
    contains loadable-module directories) can produce multiple nested
    directories that each pass the raw ">=2 hints" test -- a kernel/modules
    partition with both "lib" and "etc"-like dirs is a plausible false
    match. Require at least one of {bin, sbin} specifically (the strongest
    "this is a userland rootfs" signal) as a tiebreak when more than one
    shallowest-depth candidate exists, falling back to the raw >=2 rule only
    if no candidate has bin/sbin."""
    candidates = []
    for dirpath, dirnames, _ in os.walk(extract_dir):
        hits = _ROOTFS_HINT_DIRS & set(dirnames)
        if len(hits) >= 2:
            candidates.append((dirpath.count(os.sep), dirpath, hits))

    if not candidates:
        return None

    min_depth = min(c[0] for c in candidates)
    shallowest = [c for c in candidates if c[0] == min_depth]

    with_bin_sbin = [c for c in shallowest if c[2] & _EXECUTABLE_HINT_DIRS]
    pool = with_bin_sbin or shallowest
    pool.sort(key=lambda c: -len(c[2]))
    return pool[0][1]
