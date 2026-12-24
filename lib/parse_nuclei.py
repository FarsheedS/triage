#!/usr/bin/env python3
"""
parse_nuclei.py — STAGE 5: normalise nuclei output into the same shape as everything else.

    python3 parse_nuclei.py <hunt_dir>

Reads every <hunt>/nuclei/raw/*.jsonl, dedupes on `template-id|matched-at`, writes
<hunt>/nuclei/findings.tsv (full detail) and one row per finding to
<hunt>/signals.nuclei.tsv so REPORT.md sees scanners and data-mined leads in one funnel.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("hunt_dir")
    args = ap.parse_args()

    hunt = Path(args.hunt_dir).resolve()
    raw_dir = hunt / "nuclei" / "raw"
    findings_path = hunt / "nuclei" / "findings.tsv"
    findings_path.parent.mkdir(parents=True, exist_ok=True)

    seen, rows = set(), []
    for jf in sorted(raw_dir.glob("*.jsonl")) if raw_dir.is_dir() else []:
        for line in jf.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            tid = rec.get("template-id", "?")
            matched = rec.get("matched-at") or rec.get("host") or "?"
            key = f"{tid}|{matched}"
            if key in seen:
                continue
            seen.add(key)
            info = rec.get("info") or {}
            extracted = rec.get("extracted-results") or []
            rows.append({
                "severity": (info.get("severity") or "info").lower(),
                "template": tid,
                "name": info.get("name") or "",
                "host": rec.get("host") or "",
                "matched_at": matched,
                "matcher": rec.get("matcher-name") or "",
                "extracted": " | ".join(str(e) for e in extracted)[:400],
                "tags": ",".join(info.get("tags") or []),
                "source": jf.stem,
            })

    with findings_path.open("w", newline="") as f:
        w = csv.DictWriter(f, delimiter="\t", fieldnames=[
            "severity", "template", "name", "host", "matched_at", "matcher", "extracted", "tags", "source"])
        w.writeheader()
        for r in sorted(rows, key=lambda r: C.sev_rank(r["severity"])):
            w.writerow(r)

    sig = C.SignalWriter(hunt / "signals.nuclei.tsv")
    for r in rows:
        ev = f"{r['template']} — {r['name']}"
        if r["matcher"]:
            ev += f" [{r['matcher']}]"
        if r["extracted"]:
            ev += f" :: {r['extracted']}"
        sig.add(r["severity"], "nuclei", r["matched_at"], ev,
                "verify manually — scanner hit, not yet confirmed")
    sig.flush()

    by_sev = {}
    for r in rows:
        by_sev[r["severity"]] = by_sev.get(r["severity"], 0) + 1
    print(f"[parse] {len(rows)} unique finding(s) -> {findings_path}")
    if by_sev:
        print("[parse] " + ", ".join(f"{k}={v}" for k, v in
                                     sorted(by_sev.items(), key=lambda kv: C.sev_rank(kv[0]))))


if __name__ == "__main__":
    main()