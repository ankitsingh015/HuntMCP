"""#163 step 4 T2 -- is juice-shop's dangerous-challenge surface actually switched on?

juice-shop turns challenges off when it believes it runs in Docker ("safety
mode"); the manifest sets `NODE_CONFIG` to disable that. This module asks the
running container (`/api/Challenges`, which lists `disabledEnv` per challenge)
instead of trusting the setting, and checks the matrix statuses against it.

Evaluator-side only. Wiring/coverage: "the surface is on", never "a bug was found".
"""
from __future__ import annotations

import json
import os
import sys
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import lab_manifest  # noqa: E402

# matrix class -> juice-shop challenge keys whose code path the class needs.
SURFACE: dict[str, list[str]] = {
    "xxe": ["xxeFileDisclosureChallenge", "xxeDosChallenge"],
    "ssti": ["sstiChallenge"],
    "deserialization": ["rceChallenge", "rceOccupyChallenge"],
    "nosql-injection": ["noSqlCommandChallenge", "noSqlOrdersChallenge", "noSqlReviewsChallenge"],
    "path-traversal": ["lfrChallenge"],
}
TARGET = "juice-shop"
_PATH = "/api/Challenges"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def challenges_from_payload(payload) -> list[dict]:
    rows = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise ValueError("unexpected /api/Challenges payload (no data list)")
    return [r for r in rows if isinstance(r, dict)]


def check_surface(challenges: list[dict]) -> dict:
    by_key = {c.get("key"): c for c in challenges}
    classes = {}
    for cls, keys in SURFACE.items():
        present = [by_key[k] for k in keys if k in by_key]
        enabled = [c["key"] for c in present if not c.get("disabledEnv")]
        classes[cls] = {"live": bool(enabled), "enabled": enabled,
                        "disabled": [c["key"] for c in present if c.get("disabledEnv")],
                        "missing": [k for k in keys if k not in by_key]}
    return {"total": len(challenges),
            "disabled_count": sum(1 for c in challenges if c.get("disabledEnv")),
            "safety_mode_off": bool(challenges) and not any(c.get("disabledEnv") for c in challenges),
            "classes": classes}


def status_mismatches(data: dict, result: dict) -> list[str]:
    """The matrix must say T on juice-shop exactly for the classes whose surface is live."""
    out = []
    for cls, r in result["classes"].items():
        rec = (data.get("class_matrix") or {}).get(cls) or {}
        on_target = rec.get("status") == "T" and TARGET in (rec.get("targets") or [])
        if r["live"] and not on_target:
            out.append(f"class {cls}: surface is live on {TARGET} but the matrix is not T on it")
        if not r["live"] and on_target:
            out.append(f"class {cls}: matrix says T on {TARGET} but its surface is not live")
    return out


def fetch_challenges(base_url: str, timeout: float = 10.0) -> list[dict]:
    u = urllib.parse.urlsplit(base_url)
    if u.scheme != "http" or not u.hostname or not lab_manifest.is_lab_host(u.hostname):
        raise ValueError(f"refusing to query a non-lab address: {base_url!r}")
    if u.username or u.password:
        raise ValueError(f"refusing a URL with credentials: {base_url!r}")
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    port = f":{u.port}" if u.port else ""
    req = urllib.request.Request(f"http://{host}{port}{_PATH}", headers={"Accept": "application/json"})
    # no redirects: a lab host must not be able to bounce the check to a non-lab address
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(req, timeout=timeout) as r:
        return challenges_from_payload(json.loads(r.read(8_000_000)))


def run(data: dict | None = None) -> tuple[dict, list[str]]:
    data = data or lab_manifest.load_raw()
    t = next(t for t in data["targets"] if t["name"] == TARGET)
    result = check_surface(fetch_challenges(f"http://{t['host']}:{t['port']}"))
    problems = status_mismatches(data, result)
    if not result["safety_mode_off"]:
        problems.insert(0, f"{TARGET}: safety mode is ON ({result['disabled_count']} challenges disabled)")
    return result, problems


def main() -> int:
    try:
        result, problems = run()
    except (OSError, ValueError) as e:
        print(f"surface check could not run: {e}", file=sys.stderr)
        return 2
    print(f"{TARGET}: {result['total']} challenges, {result['disabled_count']} disabled, "
          f"safety mode {'OFF' if result['safety_mode_off'] else 'ON'}")
    for cls, r in result["classes"].items():
        print(f"  {cls:<18} {'LIVE' if r['live'] else 'NOT LIVE'}  ({', '.join(r['enabled']) or 'none enabled'})")
    for p in problems:
        print(f"PROBLEM: {p}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
