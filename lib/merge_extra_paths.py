#!/usr/bin/env python3
"""merge_extra_paths.py — merge quick-check robots/sitemap URLs into path mining.

Reads <hunt>/checks/robots_paths.txt and <hunt>/checks/sitemap_urls.txt written
by quickchecks.sh, runs those URLs through skim.emit_path_signals (the same
PATH_PATTERNS used for crawled/historical URLs), appends the new rows to
paths.csv, and writes any resulting signals to signals.checks.paths.tsv.

Run before plan_targets.py so robots/sitemap-discovered endpoints (admin,
graphql, oauth, .env, ...) select path-specific nuclei templates as well as
feeding the ranking/report.

Usage:
    python3 -I merge_extra_paths.py <hunt_dir> [--recon <recon_results_dir>]
                                    [--scope-roots LIST]
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C  # noqa: E402
import skim as S  # noqa: E402


def _split_tsv(line: str):
    if "\t" not in line:
        return None, None
    host, rest = line.split("\t", 1)
    host = host.strip().lower()
    rest = rest.strip()
    if not host or not rest:
        return None, None
    return host, rest


def _read_urls(hunt: Path):
    urls: list[str] = []
    sources: dict[str, str] = {}
    hosts: set[str] = set()

    sm = hunt / "checks" / "sitemap_urls.txt"
    if sm.is_file():
        for line in sm.read_text(errors="replace").splitlines():
            host, url = _split_tsv(line)
            if not host or not url.startswith(("http://", "https://")):
                continue
            hosts.add(host)
            urls.append(url)
            sources.setdefault(url, "sitemap")

    rob = hunt / "checks" / "robots_paths.txt"
    if rob.is_file():
        for line in rob.read_text(errors="replace").splitlines():
            host, rest = _split_tsv(line)
            if not host or ":" not in rest:
                continue
            kind, value = rest.split(":", 1)
            kind = kind.strip().lower()
            value = value.strip()
            if not value:
                continue
            hosts.add(host)
            if kind == "sitemap":
                if value.startswith(("http://", "https://")):
                    urls.append(value)
                    sources.setdefault(value, "sitemap")
            elif kind in ("disallow", "allow"):
                if not value.startswith("/"):
                    continue
                # robots wildcards/end anchors aren't part of a real URL path.
                path = value.replace("*", "").replace("$", "")
                if path in ("", "/"):
                    continue
                if not path.startswith("/"):
                    path = "/" + path
                url = f"https://{host}{path}"
                urls.append(url)
                sources.setdefault(url, "robots")

    # Dedupe preserving order.
    seen: set[str] = set()
    uniq: list[str] = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return uniq, sources, hosts


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("hunt_dir")
    ap.add_argument("--recon", help="metho results/ directory (for authorized roots)")
    ap.add_argument("--scope-roots", default="", help="comma-separated authorized roots")
    args = ap.parse_args()

    hunt = Path(args.hunt_dir).resolve()
    urls, sources, check_hosts = _read_urls(hunt)
    if not urls:
        print("[paths] no robots/sitemap URLs to merge")
        return 0

    # Scope exactly like skim: --scope-roots / TRIAGE_SCOPE_ROOTS / recon roots;
    # when no roots are known, accept the hosts the quick checks actually saw.
    roots = tuple(r.strip().lower().lstrip("*.")
                  for r in args.scope_roots.split(",") if r.strip())
    if not roots:
        roots = tuple(C.env_scope_roots())
    if not roots and args.recon:
        try:
            roots = tuple(C.effective_roots(Path(args.recon).resolve()))
        except Exception:
            roots = ()
    scope_hosts = set(check_hosts)
    if args.recon:
        try:
            rec = Path(args.recon).resolve()
            scope_hosts.update(
                h.lower() for h in C.final_lines(
                    rec, C.final_dir(rec), "final_all_domains.txt",
                    ("phase1/*/all_subdomains_final.txt", "phase1/*/all_subdomains_round1.txt")))
        except Exception:
            pass

    paths_csv = hunt / "paths.csv"
    existing = []
    if paths_csv.is_file():
        with paths_csv.open(newline="") as f:
            existing = list(csv.DictReader(f))
    seen = {(r.get("host", "").lower(), r.get("url", ""), r.get("label", ""))
            for r in existing}

    sig = C.SignalWriter(hunt / "signals.checks.paths.tsv")
    rows = S.emit_path_signals(urls, sources, sig, scope_hosts, roots)
    new_rows = []
    for r in rows:
        key = (r["host"].lower(), r["url"], r["label"])
        if key in seen:
            continue
        seen.add(key)
        new_rows.append(r)

    if new_rows:
        S.write_paths_csv(paths_csv, existing + new_rows)
        try:
            paths_csv.chmod(0o600)
        except OSError:
            pass
    n_sig = sig.flush()
    print(f"[paths] merged {len(urls)} robots/sitemap URL(s): "
          f"{len(new_rows)} new path row(s), {n_sig} path signal(s) emitted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
