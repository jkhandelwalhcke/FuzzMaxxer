"""Wire contracts. The runtime implements only the JSON Schema keywords used here."""
import json
import math
import re
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
S = {"type": "string", "minLength": 1}
ID = {**S, "pattern": "^[A-Za-z0-9_.-]{1,100}$"}
HASH = {**S, "pattern": "^[0-9a-f]{64}$"}
N = {"type": "integer", "minimum": 0}
FLAG = {"type": "boolean"}


def obj(fields, required=()):
    return {"type": "object", "properties": fields, "required": list(required),
            "additionalProperties": False}


def array(schema):
    return {"type": "array", "items": schema}


def enum(*values):
    return {"type": "string", "enum": list(values)}


def nullable(schema):
    return {"anyOf": [schema, {"type": "null"}]}


def evidence(schema):
    envelope = obj({"value": nullable(schema), "source": S,
                    "quality": enum("observed", "inferred", "unavailable", "conflicting"), "note": S},
                   ("value", "source", "quality", "note"))
    return {**envelope, "if": {"properties": {"quality": {"const": "unavailable"}}},
            "then": {"properties": {"value": {"type": "null"}}}, "else": {"properties": {"value": schema}}}


artifact = obj({"path": {**S, "pattern": r"^(?!/)(?![A-Za-z]:)(?!.*://)(?!.*(?:^|/)\.\.?(?:/|$))(?!.*//)[^\\\x00-\x1f]+$"},
                "sha256": HASH, "size": N}, ("path", "sha256", "size"))
mapping = obj({"start": N, "end": N, "file_offset": N, "module_sha256": HASH},
              ("start", "end", "file_offset", "module_sha256"))
target = obj({"binary": nullable(HASH), "firmware": nullable(HASH), "component": S, "arch": S},
             ("binary", "firmware", "component", "arch"))
env = obj({"harness": S, "version": S, "emulator": S, "config": {"type": "object", "additionalProperties": S},
           "limits": {"type": "object", "additionalProperties": N}}, ("harness", "version", "emulator", "config", "limits"))
outcome = obj({"kind": enum("normal", "abnormal", "infra", "unknown"), "signal": nullable(S),
               "guest_exit": nullable({"type": "integer"}), "host_exit": nullable({"type": "integer"}),
               "timeout": nullable(FLAG), "duration_ms": nullable(N), "reason": S},
              ("kind", "reason"))
oracles = enum("assertion", "divide_by_zero", "arithmetic", "invalid_access", "use_after_free",
               "non_progress", "resource_limit", "timeout")
metric = obj({"value": S, "basis": S}, ("value", "basis"))
channels = {"pc": N, "fault_address": N, "mappings": array(mapping), "stack": array(N),
            "unwinding": enum("reliable", "partial", "heuristic"), "oracle": oracles,
            "access_type": enum("read", "write", "execute", "unknown"),
            "registers": {"type": "object", "additionalProperties": N}, "coverage": array(ID), "calls": array(S),
            "libraries": array(HASH), "site": S, "entry": S, "service": S, "static_edge": S, "runtime_edge": S,
            "input_influence": S, "authorized_path_validation": S, "authentication": S, "configuration": S,
            "progress": array(N), "guest_peak_bytes": N, "host_peak_bytes": N, "guest_memory_bytes": array(N),
            "host_memory_bytes": array(N), "host_cpu_ms": N, "guest_cpu_ms": N, "instructions": N,
            "vendor": S, "product": S, "version": S, "stdout": artifact, "stderr": artifact,
            "cvss_base": {"type": "object", "additionalProperties": metric}}
fields = {"schema_version": enum("1.0"), "event_id": ID, "execution_id": ID, "campaign": ID,
          "origin": enum("synthetic", "recorded"), "producer": S, "timestamp": {**S, "format": "date-time"},
          "target": target, "environment": env, "input": artifact, "input_provenance": S, "outcome": outcome,
          "evidence": obj({k: evidence(v) for k, v in channels.items()})}
EVENT = obj(fields, fields.keys() - {"evidence"})
EVENT["required"].sort()
TYPES = {"string": str, "integer": int, "object": dict, "array": list, "null": type(None), "boolean": bool, "number": (int, float)}

_DATETIME_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)")
_REGEX_CACHE: dict[str, re.Pattern[str]] = {}
_SCHEMA_CACHE: dict[int, tuple[dict, object]] = {}
_RAW_ERROR = object()


def _noop(_x):
    return None


def _compile_regex(pattern: str) -> re.Pattern[str]:
    compiled = _REGEX_CACHE.get(pattern)
    if compiled is None:
        compiled = re.compile(pattern)
        _REGEX_CACHE[pattern] = compiled
    return compiled


def _compile_schema(schema: dict):
    """Compile a static JSON Schema dict into a fast error-returning closure."""
    if not schema:
        return _noop
    sid = id(schema)
    cached = _SCHEMA_CACHE.get(sid)
    if cached is not None and cached[0] is schema:
        return cached[1]
    if len(_SCHEMA_CACHE) > 4096:
        _SCHEMA_CACHE.clear()

    fn = _build_validator(schema)
    _SCHEMA_CACHE[sid] = (schema, fn)
    return fn


def _make_dict_checker(schema: dict):
    req_tuple = tuple(sorted(set(schema.get("required", ()))))
    props = schema.get("properties")
    prop_fns = {k: _compile_schema(sub) for k, sub in props.items()} if props else {}
    addl_raw = schema.get("additionalProperties", {})
    addl_false = addl_raw is False
    addl_true = addl_raw is True
    addl_fn = _compile_schema(addl_raw) if isinstance(addl_raw, dict) and addl_raw else _noop
    if not (req_tuple or prop_fns or addl_false or (addl_fn is not _noop)):
        return _noop

    if len(prop_fns) == 1 and not req_tuple and not addl_false and addl_fn is _noop:
        only_k, only_fn = next(iter(prop_fns.items()))
        if only_fn is _noop:
            return _noop

        def _check_single_prop(x):
            if only_k in x:
                err = only_fn(x[only_k])
                if err is not None:
                    if err[0] is not _RAW_ERROR:
                        err[0].append(f".{only_k}")
                    return err
            return None

        return _check_single_prop

    def _check_dict(x):
        if req_tuple:
            for rk in req_tuple:
                if rk not in x:
                    missing = [k for k in req_tuple if k not in x]
                    return ([], f"missing {missing}")
        for k, v in x.items():
            sub_fn = prop_fns.get(k)
            if sub_fn is None:
                if addl_false:
                    return ([f".{k}"], "unknown field")
                if addl_true or addl_fn is _noop:
                    continue
                sub_fn = addl_fn
            if sub_fn is _noop:
                continue
            err = sub_fn(v)
            if err is not None:
                if err[0] is not _RAW_ERROR:
                    err[0].append(f".{k}")
                return err
        return None

    return _check_dict


def _build_validator(schema: dict):
    if "anyOf" in schema:
        options = schema["anyOf"]
        if len(options) == 2:
            a, b = options
            if b.get("type") == "null" and len(b) == 1:
                inner_fn = _compile_schema(a)

                def _check_nullable(x):
                    if x is None:
                        return None
                    return None if inner_fn(x) is None else ([], "no permitted variant")

                return _check_nullable
            if a.get("type") == "null" and len(a) == 1:
                inner_fn = _compile_schema(b)

                def _check_nullable_first(x):
                    if x is None:
                        return None
                    return None if inner_fn(x) is None else ([], "no permitted variant")

                return _check_nullable_first

        opt_fns = tuple(_compile_schema(opt) for opt in options)

        def _check_any_of(x):
            for opt_fn in opt_fns:
                if opt_fn(x) is None:
                    return None
            return ([], "no permitted variant")

        return _check_any_of

    has_const = "const" in schema
    const_val = schema.get("const")
    const_type = type(const_val)

    kind = schema.get("type")
    expected_type = TYPES[kind] if kind else None
    numeric_kind = kind in ("integer", "number")
    type_err = f"expected {kind}" if kind else ""

    has_enum = "enum" in schema
    if has_enum:
        raw_enum = schema["enum"]
        try:
            enum_choices = frozenset(raw_enum)
        except TypeError:
            enum_choices = tuple(raw_enum)
    else:
        enum_choices = ()

    min_len = schema.get("minLength", 0)
    pattern = schema.get("pattern")
    pattern_re = _compile_regex(pattern).fullmatch if pattern is not None else None
    is_datetime = schema.get("format") == "date-time"

    has_num_bounds = ("minimum" in schema) or ("maximum" in schema)
    min_num = schema.get("minimum", -math.inf)
    max_num = schema.get("maximum", math.inf)

    has_arr_bounds = ("minItems" in schema) or ("maxItems" in schema)
    min_items = schema.get("minItems", 0)
    max_items = schema.get("maxItems", math.inf)
    items_schema = schema.get("items")
    has_items = bool(items_schema)
    item_fn = _compile_schema(items_schema) if has_items else _noop

    has_if = "if" in schema
    if has_if:
        if_fn = _compile_schema(schema["if"])
        then_fn = _compile_schema(schema.get("then", {}))
        else_fn = _compile_schema(schema.get("else", {}))
    else:
        if_fn = then_fn = else_fn = _noop

    dict_fn = _make_dict_checker(schema)

    if kind == "string" and not has_if:
        def _check_str(x):
            if has_const and (x != const_val or type(x) is not const_type):
                return ([], "invalid constant")
            if type(x) is not str and not isinstance(x, str):
                return ([], "expected string")
            if has_enum and x not in enum_choices:
                return ([], "invalid choice")
            if len(x) < min_len or (pattern_re is not None and pattern_re(x) is None):
                return ([], "invalid string")
            if is_datetime:
                if _DATETIME_RE.fullmatch(x) is None:
                    return ([], "expected timestamp with offset")
                try:
                    datetime.fromisoformat(x)
                except ValueError as exc:
                    return (_RAW_ERROR, str(exc))
            return None

        return _check_str

    if kind == "integer" and not has_const and not has_enum and not has_if:
        def _check_int(x):
            if (type(x) is not int and not isinstance(x, int)) or isinstance(x, bool):
                return ([], "expected integer")
            if has_num_bounds and not (min_num <= x <= max_num):
                return ([], "invalid number")
            return None

        return _check_int

    if kind == "null" and not has_const and not has_enum and not has_if:
        def _check_null(x):
            return None if x is None else ([], "expected null")

        return _check_null

    if kind == "boolean" and not has_const and not has_enum and not has_if:
        def _check_bool(x):
            return None if (x is True or x is False or isinstance(x, bool)) else ([], "expected boolean")

        return _check_bool

    if kind == "number" and not has_const and not has_enum and not has_if:
        def _check_num(x):
            if isinstance(x, bool) or not isinstance(x, (int, float)):
                return ([], "expected number")
            if (has_num_bounds and not (min_num <= x <= max_num)) or (isinstance(x, float) and not math.isfinite(x)):
                return ([], "invalid number")
            return None

        return _check_num

    if kind == "array" and not has_const and not has_enum and not has_if:
        def _check_list(x):
            if type(x) is not list and not isinstance(x, list):
                return ([], "expected array")
            if has_arr_bounds and not (min_items <= len(x) <= max_items):
                return ([], "invalid array length")
            if has_items:
                for i, item in enumerate(x):
                    err = item_fn(item)
                    if err is not None:
                        if err[0] is not _RAW_ERROR:
                            err[0].append(f"[{i}]")
                        return err
            return None

        return _check_list

    if kind == "object" and not has_const and not has_enum:
        def _check_obj(x):
            if type(x) is not dict and not isinstance(x, dict):
                return ([], "expected object")
            if has_if:
                branch = then_fn if if_fn(x) is None else else_fn
                err = branch(x)
                if err is not None:
                    return err
            return dict_fn(x)

        return _check_obj

    def _check_generic(x):
        if has_const and (x != const_val or type(x) is not const_type):
            return ([], "invalid constant")
        if expected_type is not None and (not isinstance(x, expected_type) or (numeric_kind and isinstance(x, bool))):
            return ([], type_err)
        if has_enum and x not in enum_choices:
            return ([], "invalid choice")
        if isinstance(x, str):
            if len(x) < min_len or (pattern_re is not None and pattern_re(x) is None):
                return ([], "invalid string")
            if is_datetime:
                if _DATETIME_RE.fullmatch(x) is None:
                    return ([], "expected timestamp with offset")
                try:
                    datetime.fromisoformat(x)
                except ValueError as exc:
                    return (_RAW_ERROR, str(exc))
        elif isinstance(x, (int, float)):
            if (has_num_bounds and not (min_num <= x <= max_num)) or (isinstance(x, float) and not math.isfinite(x)):
                return ([], "invalid number")
        elif isinstance(x, list):
            if has_arr_bounds and not (min_items <= len(x) <= max_items):
                return ([], "invalid array length")
            if has_items:
                for i, item in enumerate(x):
                    err = item_fn(item)
                    if err is not None:
                        if err[0] is not _RAW_ERROR:
                            err[0].append(f"[{i}]")
                        return err
        if has_if:
            branch = then_fn if if_fn(x) is None else else_fn
            err = branch(x)
            if err is not None:
                return err
        if dict_fn is not _noop and isinstance(x, dict):
            return dict_fn(x)
        return None

    return _check_generic


def validate(x, schema, path="$"):
    err = _compile_schema(schema)(x)
    if err is not None:
        rev_segs, msg = err
        if rev_segs is _RAW_ERROR:
            raise ValueError(msg)
        full_path = path if not rev_segs else path + "".join(reversed(rev_segs))
        raise ValueError(f"{full_path}: {msg}")


def event(x):
    validate(x, EVENT)
    ev = x.get("evidence")
    if ev:
        for k, v in ev.items():
            if (v["quality"] == "unavailable") != (v["value"] is None):
                raise ValueError(f"{k}: unavailable requires null, all other states require a value")
        mappings_val = ev.get("mappings")
        if mappings_val:
            for item in mappings_val.get("value") or ():
                if item["end"] <= item["start"]:
                    raise ValueError("mapping end must follow start")
    return x


def observed(row, name):
    item = row.get("evidence", {}).get(name, {})
    return item.get("value") if item.get("quality") == "observed" else None


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")
