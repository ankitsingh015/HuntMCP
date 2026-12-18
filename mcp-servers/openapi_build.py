"""B4: our own small recorded-traffic -> OpenAPI 3.0 converter.

Input: the entries of a UI-walk replay store (browser-mcp ui_walk_replay.py --
already credential-free: Cookie/Authorization never stored, secret-named
fields replaced by "<hm-withheld>", SSO URLs dropped). Output: an OpenAPI spec
for ONE host that schemathesis-mcp can run (run_schema_test(spec_file=...)).

What goes in:  templated paths (ids -> {name}), query/path params with types
               inferred from the real values (+ one capped example), JSON/form
               request-body schemas, observed response status codes and the
               top-level JSON key NAMES of responses (never asserted required).
What never goes in: any header (so no Cookie/Authorization/CSRF/API key), any
               securityScheme, any withheld value, a `servers` block (the real
               target is supplied at run time and scope-checked there).

Stored at data/engagements/<slug>/api-spec/<walk-id>.openapi.json, 0600 --
the examples are the identity's own recorded values (same risk class as the
0600 replay store they come from). Stdlib only (no mitmproxy2swagger).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlsplit

import engagement_paths

WITHHELD = "<hm-withheld>"
MAX_DEPTH = 8
MAX_EXAMPLE_LEN = 200
MAX_OPERATIONS = 500
MAX_PROPERTIES = 200
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
READ_ONLY = ("GET", "HEAD")
SPEC_SUFFIX = ".openapi.json"

_WALK_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_OPID_RE = re.compile(r"^[A-Za-z0-9_]{1,200}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{12,}$")
_LONG_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,}$")
_INT_RE = re.compile(r"^-?(0|[1-9][0-9]{0,17})$")
_NUM_RE = re.compile(r"^-?(0|[1-9][0-9]*)\.[0-9]+$")
_NAME_RE = re.compile(r"[^A-Za-z0-9_]+")
_UNPARSED = object()


# ------------------------------------------------------------------ helpers

def api_spec_dir() -> str:
    """data/engagements/<slug>/api-spec (HUNTMCP_API_SPEC_DIR for tests). Shared
    with schemathesis-mcp, which only accepts spec files from this directory."""
    return engagement_paths.resolve_dir(
        "api-spec", override_env="HUNTMCP_API_SPEC_DIR",
        legacy_default=os.path.join(engagement_paths.ENGAGEMENTS_ROOT, "_no-active-engagement", "api-spec"))


def is_id_segment(seg: str) -> bool:
    if not seg:
        return False
    if seg.isdigit() or _UUID_RE.match(seg):
        return True
    has_digit = any(c.isdigit() for c in seg)
    if _HEX_RE.match(seg) and has_digit:
        return True
    return bool(_LONG_TOKEN_RE.match(seg) and has_digit and any(c.isalpha() for c in seg))


def _scalar_type(v: str) -> str:
    if v in ("true", "false"):
        return "boolean"
    if _INT_RE.match(v):
        return "integer"
    if _NUM_RE.match(v):
        return "number"
    return "string"


def _merge_types(types: set) -> str:
    types = set(types)
    if not types:
        return "string"
    if len(types) == 1:
        return next(iter(types))
    if types == {"integer", "number"}:
        return "number"
    return "string"


def _example(v: str, typ: str):
    if typ == "integer":
        return int(v)
    if typ == "number":
        return float(v)
    if typ == "boolean":
        return v == "true"
    return v[:MAX_EXAMPLE_LEN]


def _safe_name(s: str, fallback: str) -> str:
    n = _NAME_RE.sub("_", s).strip("_")[:40]
    return n or fallback


# ------------------------------------------------------------------ JSON schema inference

def _json_type(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    return "string"


class _Shape:
    """Accumulates every observed value at one JSON position."""

    def __init__(self):
        self.types: set = set()
        self.samples = 0
        self.props: dict[str, _Shape] = {}
        self.prop_count: Counter = Counter()
        self.objects = 0
        self.items: _Shape | None = None

    def add(self, v, depth: int = 0) -> None:
        self.samples += 1
        t = _json_type(v)
        self.types.add(t)
        if depth >= MAX_DEPTH:
            return
        if t == "object":
            self.objects += 1
            for k, sub in list(v.items())[:MAX_PROPERTIES]:
                k = str(k)
                if k not in self.props and len(self.props) >= MAX_PROPERTIES:
                    continue
                self.props.setdefault(k, _Shape()).add(sub, depth + 1)
                self.prop_count[k] += 1
        elif t == "array":
            for sub in v[:50]:
                if self.items is None:
                    self.items = _Shape()
                self.items.add(sub, depth + 1)

    def schema(self, depth: int = 0) -> dict:
        nullable = "null" in self.types
        types = self.types - {"null"}
        if depth >= MAX_DEPTH or not types:
            out: dict = {}
        elif "object" in types and len(types) == 1:
            out = {"type": "object"}
            if self.props:
                out["properties"] = {k: s.schema(depth + 1) for k, s in self.props.items()}
                req = sorted(k for k, n in self.prop_count.items()
                             if n == self.objects and "null" not in self.props[k].types)
                if req:
                    out["required"] = req
        elif "array" in types and len(types) == 1:
            out = {"type": "array", "items": self.items.schema(depth + 1) if self.items else {}}
        elif types <= {"integer", "number", "string", "boolean"}:
            out = {"type": _merge_types(types)}
        else:
            out = {}   # conflicting structural types: accept anything
        if nullable:
            out["nullable"] = True
        return out


# ------------------------------------------------------------------ per-operation accumulation

class _Param:
    def __init__(self):
        self.types: set = set()
        self.count = 0
        self.example = None


class _Op:
    def __init__(self):
        self.samples = 0
        self.path_params: dict[str, _Param] = {}
        self.query: dict[str, _Param] = {}
        self.bodies: dict[str, _Shape] = {}     # media type -> shape
        self.responses: dict[str, set] = {}     # status -> response key names (json only)
        self.response_json: set = set()

    def add_param(self, store: dict, name: str, value: str) -> None:
        p = store.setdefault(name, _Param())
        p.count += 1
        if value == WITHHELD:
            p.types.add("string")
            return
        t = _scalar_type(value)
        p.types.add(t)
        if p.example is None:
            p.example = (value, t)


def _template(path: str):
    """'/api/users/42' -> ('/api/users/{users_id}', [('users_id', '42')])."""
    segs = path.split("/")
    out, params, used = [], [], set()
    last_literal = ""
    for seg in segs:
        if is_id_segment(seg):
            base = _safe_name(last_literal, "") + "_id" if last_literal else "id"
            base = base.lstrip("_") or "id"
            name, n = base, 2
            while name in used:
                name, n = f"{base}{n}", n + 1
            used.add(name)
            params.append((name, seg))
            out.append("{" + name + "}")
        else:
            if seg:
                last_literal = unquote(seg)
            out.append(seg)
    return "/".join(out) or "/", params


def _body_media(headers: dict) -> str:
    ct = ""
    for k, v in (headers or {}).items():
        if str(k).lower() == "content-type":
            ct = str(v).lower()
            break
    if "json" in ct:
        return "application/json"
    if "x-www-form-urlencoded" in ct:
        return "application/x-www-form-urlencoded"
    return ""


def _host_of(url) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except (ValueError, TypeError, AttributeError):
        return ""


def _usable(e) -> bool:
    return (isinstance(e, dict) and isinstance(e.get("url"), str)
            and e["url"].startswith(("http://", "https://"))
            and str(e.get("method") or "GET").upper() in METHODS)


def pick_host(entries) -> str:
    hosts = Counter(_host_of(e["url"]) for e in entries if _usable(e))
    hosts.pop("", None)
    return hosts.most_common(1)[0][0] if hosts else ""


def build_spec(entries, host: str = "", title: str = "recorded traffic") -> dict:
    host = (host or pick_host(entries)).lower()
    ops: dict[tuple[str, str], _Op] = {}
    for e in entries or []:
        if not _usable(e) or _host_of(e["url"]) != host:
            continue
        method = str(e.get("method") or "GET").upper()
        parts = urlsplit(e["url"])
        raw_path = parts.path or "/"
        if any(c in unquote(raw_path) for c in "{}"):
            continue
        tpath, pparams = _template(raw_path)
        key = (method, tpath)
        if key not in ops:
            if len(ops) >= MAX_OPERATIONS:
                continue
            ops[key] = _Op()
        op = ops[key]
        op.samples += 1
        for name, val in pparams:
            op.add_param(op.path_params, name, unquote(val))
        seen = set()
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k in seen or not k:
                continue
            seen.add(k)
            op.add_param(op.query, k, v)
        body = e.get("body")
        media = _body_media(e.get("headers") or {})
        if isinstance(body, str) and body and media and not e.get("body_truncated"):
            if media == "application/json":
                try:
                    parsed = json.loads(body)
                except (ValueError, RecursionError):
                    parsed = _UNPARSED
                if parsed is not _UNPARSED:
                    op.bodies.setdefault(media, _Shape()).add(parsed)
            else:
                form: dict = {}
                for k, v in parse_qsl(body, keep_blank_values=True):
                    if k and k not in form:
                        form[k] = v
                if form:
                    sh = op.bodies.setdefault(media, _Shape())
                    sh.add({k: _form_value(v) for k, v in form.items()})
        meta = e.get("response_meta") or {}
        status = meta.get("status") if isinstance(meta, dict) else None
        if isinstance(status, int) and 100 <= status <= 599:
            keys = op.responses.setdefault(str(status), set())
            if "json" in str(meta.get("content_type") or ""):
                op.response_json.add(str(status))
                keys.update(str(k) for k in (e.get("response_keys") or [])[:MAX_PROPERTIES])

    paths: dict = {}
    used_ids: set = set()
    for (method, tpath), op in sorted(ops.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        paths.setdefault(tpath, {})[method.lower()] = _operation(method, tpath, op, used_ids)
    return {"openapi": "3.0.3",
            "info": {"title": f"HuntMCP {title}", "version": "1"},
            "paths": paths}


def _form_value(v: str):
    """Form values are strings on the wire; type them for inference only."""
    if v == WITHHELD:
        return "x"
    t = _scalar_type(v)
    return _example(v, t) if t != "string" else v


def _param_obj(name: str, where: str, p: _Param, required: bool) -> dict:
    typ = _merge_types(p.types)
    out = {"name": name, "in": where, "required": required, "schema": {"type": typ}}
    if p.example is not None:
        val, t = p.example
        if t == typ or typ == "number":
            out["example"] = _example(val, typ)
        else:
            out["example"] = val[:MAX_EXAMPLE_LEN]
    return out


def _operation(method: str, tpath: str, op: _Op, used_ids: set) -> dict:
    base = f"{method.lower()}_{_safe_name(tpath, 'root')}"[:190]
    opid, n = base, 2
    while opid in used_ids:
        opid, n = f"{base}_{n}", n + 1
    used_ids.add(opid)
    params = [_param_obj(k, "path", p, True) for k, p in op.path_params.items()]
    params += [_param_obj(k, "query", p, p.count == op.samples) for k, p in sorted(op.query.items())]
    out: dict = {"operationId": opid}
    if params:
        out["parameters"] = params
    if op.bodies:
        out["requestBody"] = {"content": {m: {"schema": s.schema()} for m, s in op.bodies.items()}}
    responses: dict = {}
    for status, keys in sorted(op.responses.items()):
        r: dict = {"description": "observed"}
        if status in op.response_json:
            sch: dict = {"type": "object"}
            if keys:
                sch["properties"] = {k: {} for k in sorted(keys)}
            r["content"] = {"application/json": {"schema": sch}}
        responses[status] = r
    out["responses"] = responses or {"default": {"description": "not observed"}}
    return out


# ------------------------------------------------------------------ store / summary

def spec_path(walk_id: str) -> str:
    if not _WALK_ID_RE.match(walk_id or ""):
        raise ValueError(f"invalid walk_id {walk_id!r}")
    return os.path.join(api_spec_dir(), walk_id + SPEC_SUFFIX)


def save_spec(walk_id: str, spec: dict) -> str:
    path = spec_path(walk_id)
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(spec, fh, indent=1)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return path


def summary(spec: dict) -> dict:
    listing = [[m.upper(), p] for p, item in (spec.get("paths") or {}).items() for m in item]
    return {"operations": len(listing),
            "read_only_operations": sum(1 for m, _ in listing if m in READ_ONLY),
            "listing": listing}
