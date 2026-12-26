"""Single-writer import into a fresh, private campaign directory."""
import hashlib
import json
import os
import stat

from .contract import dump, event

MAX_RECORD = 1 << 20
MAX_BLOB = 16 << 20
MAX_CAMPAIGN_RECORDS = 10000

_sha256 = hashlib.sha256
_detect_encoding = json.detect_encoding
_S_ISREG = stat.S_ISREG
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY
_DIR_NOFOLLOW_FLAGS = _DIR_FLAGS | os.O_NOFOLLOW
_FILE_NOFOLLOW_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_FCHMOD = getattr(os, "fchmod", None)

_EMPTY_DICT = {}
_BLOB_CACHE_MAX = 4096
_VERIFIED_BLOBS: dict[tuple[str, str, int], None] = {}


def sha(data: bytes) -> str:
    return _sha256(data).hexdigest()


def unique_keys(items, _dict=dict, _len=len):
    """Build a dict from JSON key/value pairs while rejecting duplicate keys."""
    try:
        item_count = _len(items)
    except TypeError:
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key {key}")
            result[key] = value
        return result
    result = _dict(items)
    if _len(result) != item_count:
        seen = set()
        for key, _ in items:
            if key in seen:
                raise ValueError(f"duplicate JSON key {key}")
            seen.add(key)
    return result


def _reject_constant(value):
    return int(value)


_JSON_DECODER = json.JSONDecoder(
    object_pairs_hook=unique_keys,
    parse_constant=_reject_constant,
)
_DECODE_JSON = _JSON_DECODER.decode


def parse(raw):
    if isinstance(raw, str):
        if raw.startswith("\ufeff"):
            raise json.JSONDecodeError("Unexpected UTF-8 BOM (decode using utf-8-sig)", raw, 0)
        return _DECODE_JSON(raw)
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError(
            f"the JSON object must be str, bytes or bytearray, not {raw.__class__.__name__}"
        )
    if len(raw) >= 4 and 0 < raw[0] < 0xEF and raw[1]:
        text = raw.decode("utf-8", "surrogatepass")
    else:
        text = raw.decode(_detect_encoding(raw), "surrogatepass")
    return _DECODE_JSON(text)


def _read_fd_limited(fd: int, limit: int) -> bytes:
    """Validate regular file mode on fd and read up to limit + 1 bytes."""
    st = os.fstat(fd)
    if not _S_ISREG(st.st_mode):
        raise ValueError("expected a regular artifact file")
    if limit < 0:
        return b""
    cap = limit + 1
    size = st.st_size
    if size >= cap:
        first_size = cap
    elif size > 0:
        first_size = size + 1
    else:
        first_size = min(cap, 8192)
    chunk = os.read(fd, first_size)
    if not chunk or len(chunk) >= cap or (0 < size < cap and len(chunk) == size):
        return chunk[:cap] if len(chunk) > cap else chunk
    chunks = [chunk]
    total = len(chunk)
    while total < cap:
        next_chunk = os.read(fd, cap - total)
        if not next_chunk:
            break
        chunks.append(next_chunk)
        total += len(next_chunk)
    if len(chunks) == 1:
        return chunk
    return b"".join(chunks)


def read_beneath(root, path, limit):
    if (
        (len(path) >= 2 and path[1] == ":" and path[0].isascii() and path[0].isalpha())
        or "://" in path
        or "\\" in path
    ):
        raise ValueError("unsafe artifact path")
    parts = path.split("/")
    for part in parts:
        if part == "" or part == "." or part == "..":
            raise ValueError("unsafe artifact path")
    directory = os.open(root, _DIR_FLAGS)
    try:
        for idx in range(len(parts) - 1):
            child = os.open(parts[idx], _DIR_NOFOLLOW_FLAGS, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], _FILE_NOFOLLOW_FLAGS, dir_fd=directory)
    finally:
        os.close(directory)
    try:
        return _read_fd_limited(fd, limit)
    finally:
        os.close(fd)


def artifact_bytes(root, ref):
    if ref["size"] > MAX_BLOB:
        raise ValueError("unsupported artifact or size")
    data = read_beneath(root, ref["path"], ref["size"])
    if len(data) != ref["size"] or sha(data) != ref["sha256"]:
        raise ValueError("artifact integrity mismatch")
    return data


def _write_all_fd(fd: int, data: bytes) -> None:
    """Write all bytes in data to fd, handling partial writes cleanly."""
    written = os.write(fd, data)
    total = len(data)
    if written < total:
        view = memoryview(data)[written:]
        while view:
            step = os.write(fd, view)
            view = view[step:]


def preserve(root, data, digest=None):
    """Store immutable 0o444 blob addressed by SHA-256 digest and verify on first sight."""
    if digest is None:
        digest = sha(data)
    root_str = os.fspath(root)
    cache_key = (root_str, digest, len(data))
    if cache_key in _VERIFIED_BLOBS:
        return digest
    path = os.path.join(root_str, digest)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    except FileExistsError:
        with open(path, "rb") as f:
            if f.read() != data:
                raise ValueError("corrupt evidence store")
    else:
        try:
            _write_all_fd(fd, data)
            if _FCHMOD is not None:
                _FCHMOD(fd, 0o444)
        finally:
            os.close(fd)
        if _FCHMOD is None:
            os.chmod(path, 0o444)
    if len(_VERIFIED_BLOBS) >= _BLOB_CACHE_MAX:
        _VERIFIED_BLOBS.pop(next(iter(_VERIFIED_BLOBS)))
    _VERIFIED_BLOBS[cache_key] = None
    return digest


def records(path):
    with path.open("rb") as stream:
        if path.suffix==".json":
            raw = stream.read(MAX_RECORD+1)
            if len(raw)>MAX_RECORD:
                raise ValueError("JSON object exceeds 1 MiB")
            yield raw
        else:
            while raw := stream.readline(MAX_RECORD+1):
                if len(raw)>MAX_RECORD:
                    raise ValueError("JSONL line exceeds 1 MiB")
                yield raw


def preserve_logs(row, artifacts, blobs):
    evidence = row.get("evidence", _EMPTY_DICT)
    for channel in ("stdout", "stderr"):
        item = evidence.get(channel)
        if item and item["value"] is not None:
            ref = item["value"]
            preserve(blobs, artifact_bytes(artifacts, ref), ref["sha256"])


def ingest(path, artifacts, output):
    blobs = output/"blobs"
    blobs.mkdir()
    events, identities, inputs, log = [], {}, set(), []
    campaign = None
    for line, raw in enumerate(records(path),1):
        if line>MAX_CAMPAIGN_RECORDS:
            raise ValueError("campaign exceeds record limit")
        digest = preserve(blobs,raw)
        receipt = {"file":path.name,"record":line,"raw_sha256":digest}
        try:
            row = event(parse(raw))
            if campaign is not None and campaign!=row["campaign"]:
                raise ValueError("mixed campaigns")
            identity = row["event_id"]
            canonical = sha(json.dumps(row,sort_keys=True).encode())
            if identity in identities and identities[identity]!=canonical:
                raise ValueError("event id collision")
            input_ref = row["input"]
            preserve(blobs, artifact_bytes(artifacts, input_ref), input_ref["sha256"])
            preserve_logs(row,artifacts,blobs)
            receipt.update(event_id=identity,duplicate_input=row["input"]["sha256"] in inputs,
                           status="duplicate" if identity in identities else "accepted")
            if identity not in identities:
                events.append(row)
                identities[identity] = canonical
            inputs.add(row["input"]["sha256"])
            campaign = row["campaign"]
        except (ValueError,OSError,RecursionError) as exc:
            receipt.update(status="rejected",error=str(exc))
        log.append(receipt)
    dump(output/"receipts.json",log)
    return events, log
