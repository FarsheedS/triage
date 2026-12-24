#!/usr/bin/env python3
"""
merge_secrets.py — STAGE 6b: merge and triage the JS secret-scan output.

    python3 -I merge_secrets.py <hunt_dir>

Merges the trufflehog (no-verification) pass and gitleaks output, keeps values
for manual review in a 0600 file, and classifies each hit so identifier-shaped
false positives (header names, CSS classes) cannot outrank real credential
patterns. Credentials are never sent to provider verification APIs.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C  # noqa: E402

# Pure hyphenated words with no digits/mixed case: an identifier or CSS class, not a token.
IDENTIFIER_RE = re.compile(r"^[A-Za-z]+(?:-[A-Za-z]+)+$")
HEADER_RE = re.compile(r"^(X-|X-Gitlab-|Content-|Access-Control-)", re.I)


def looks_like_identifier(value: str) -> bool:
    v = value.strip()
    if len(v) < 8:
        return True                      # too short to be a credential
    if HEADER_RE.match(v):
        return True
    if IDENTIFIER_RE.match(v):
        return True
    return False


# Detectors that fire on a product's own shipped frontend code. GitLab's bundles are full
# of `X-Gitlab-*`, `gl-*` and `gitlab::*` strings, and trufflehog's GitLab verifier returns
# Verified:true for them — 43 such hits in this target's JS alone. Never `critical`.
NOISY_JS_DETECTORS = {"Gitlab", "Box", "Circle", "URI", "UnifyID", "FastlyPersonalToken"}


def token_shaped(value: str) -> bool:
    """A credential almost always carries a digit or a separator, or is simply long.
    A 20-char alphabetic string with neither is a name, not a key."""
    v = value.strip()
    if len(v) >= 32:
        return True
    return bool(re.search(r"[0-9_]", v))


def classify(value: str, detector: str = "") -> str:
    """candidate | low-fp — pattern hits only (never verified live).

    Credentials are NOT sent to provider APIs for verification: using a leaked
    credential is prohibited by most programs. Every hit stays a manual-review lead.
    """
    if looks_like_identifier(value):
        return "low-fp"
    if detector in NOISY_JS_DETECTORS or not token_shaped(value):
        return "low-fp"
    return "candidate"


def load_trufflehog(path: Path):
    out = []
    if not path.is_file():
        return out
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        raw = rec.get("Raw") or rec.get("RawV2")
        if not raw:
            continue
        meta = (rec.get("SourceMetadata") or {}).get("Data") or {}
        f = (meta.get("Filesystem") or {}).get("file") or ""
        out.append({
            "detector": rec.get("DetectorName", "?"),
            "verified": False,
            "value": raw,
            "file": f,
        })
    return out


def load_gitleaks(path: Path):
    out = []
    if not path.is_file():
        return out
    try:
        data = json.loads(path.read_text(errors="replace") or "[]")
    except json.JSONDecodeError:
        return out
    for h in data if isinstance(data, list) else []:
        val = h.get("Secret") or h.get("Match") or ""
        if not val:
            continue
        out.append({"detector": h.get("RuleID", "?"), "verified": False,
                    "value": val, "file": h.get("File", "")})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("hunt_dir")
    args = ap.parse_args()

    hunt = Path(args.hunt_dir).resolve()
    sec = hunt / "secrets"
    if not sec.is_dir():
        sys.exit(f"no secrets/ under {hunt}")

    # source URL per downloaded file, so hits land on the host that served them
    src = {}
    # Keyed by file name: the scanners report absolute paths, which can differ from the
    # stage's own path only by a symlink (/tmp vs /private/tmp).
    for list_name in ("js_sources.tsv", "sourcemap_sources.tsv"):
        for line in C.read_lines(sec / list_name):
            parts = line.split("\t")
            if len(parts) >= 2:
                src[Path(parts[0]).name] = parts[1]

    def source_of(filepath: str) -> str:
        # The expanded source text of a map is named after it: <name>.src -> <name>.map
        name = Path(filepath).name
        if name.endswith(".src"):
            name = name[:-4] + ".map"
        return src.get(name, filepath)

    def host_for(filepath: str) -> str:
        url = source_of(filepath)
        if not url:
            return "js-bundle"
        m = re.match(r"https?://([^/]+)", url)
        return m.group(1) if m else "js-bundle"

    # Only the local no-verification pass is used. `--only-verified` used to run
    # here; it sends discovered credentials to third-party provider APIs, which
    # is using leaked credentials (prohibited by the target contract).
    hits = {}
    for h in load_trufflehog(sec / "trufflehog_js_all.jsonl"):
        hits[(h["detector"], h["value"])] = h
    for name in ("gitleaks_js.json", "gitleaks_sourcemaps.json", "gitleaks_sourcemaps_src.json"):
        for h in load_gitleaks(sec / name):
            key = (h["detector"], h["value"])
            if key not in hits:                  # trufflehog wins when both fire
                hits[key] = h

    rows = []
    for h in hits.values():
        h["host"] = host_for(h["file"])
        h["class"] = classify(h["value"], h["detector"])
        rows.append(h)

    rows.sort(key=lambda r: ({"candidate": 0, "low-fp": 1}[r["class"]],
                             r["host"], r["detector"]))

    out_path = sec / "js_values.tsv"
    with out_path.open("w", newline="") as f:
        w = csv.writer(f, delimiter="\t")
        w.writerow(["# WARNING: unverified credential-shaped values below — do not share or commit"])
        w.writerow(["host", "detector", "verified", "class", "value", "source_file"])
        for r in rows:
            w.writerow([r["host"], r["detector"], "no",
                        r["class"], r["value"].replace("\t", " ").replace("\n", " "),
                        source_of(r["file"])])
    try:
        os.chmod(out_path, 0o600)
        os.chmod(sec, 0o700)
    except OSError:
        pass

    # ── signals, per host ────────────────────────────────────────────────────
    sig = C.SignalWriter(hunt / "signals.secrets.tsv")
    by_host = defaultdict(list)
    for r in rows:
        by_host[r["host"]].append(r)
    for host, items in sorted(by_host.items()):
        cand = [i for i in items if i["class"] == "candidate"]
        fp = [i for i in items if i["class"] == "low-fp"]
        if cand:
            dets = ", ".join(sorted({f"{i['detector']}" for i in cand}))
            sig.add("medium", "secret-exposed", host,
                    f"{len(cand)} unverified credential-shaped hit(s) in crawled JS ({dets}) "
                    f"| values: secrets/js_values.tsv",
                    "lead only — inspect manually; do NOT use against accounts or verification APIs")
        if fp:
            sig.add("info", "secret-noise", host,
                    f"{len(fp)} JS hit(s) shaped like identifiers/header names — kept in secrets/js_values.tsv",
                    "known detector false-positive class; no action")
    sig.flush()

    n_cand = sum(1 for r in rows if r["class"] == "candidate")
    n_fp = sum(1 for r in rows if r["class"] == "low-fp")
    print(f"[secrets] {len(rows)} hit(s): {n_cand} candidate, {n_fp} identifier-shaped (false-positive class) -> {out_path}")


if __name__ == "__main__":
    main()