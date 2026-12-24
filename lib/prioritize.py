#!/usr/bin/env python3
"""
prioritize.py — STAGE 8: rank hosts for manual audit.

    python3 prioritize.py <hunt_dir> [--recon <results_dir>] [--top N]

Deterministic scoring over everything the earlier stages produced (signals.tsv —
which already includes STAGE 1's data-mined leads and STAGE 3's scanner findings).
Emits tiers rather than a 90-row wall:

    A  work these first
    B  worth a look once A is exhausted
    C  keep as context

Outputs RANKING.md and targets.csv.
"""
from __future__ import annotations

import argparse
import csv
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C  # noqa: E402

# category -> base points (multiplied by severity weight below)
CATEGORY_WEIGHTS = {
    "takeover": 50,
    "secret-exposed": 40,
    "open-port-risky": 35,
    "interesting-path": 25,
    "auth-flow": 22,           # article-1 thesis: auth flows are where the bugs are
    "redirect-param": 20,      # open redirect -> OAuth bypass
    "cors-misconfig": 30,      # often reportable on its own (severity-scaled)
    "robots-leak": 12,
    "sitemap-inventory": 6,
    "origin-direct": 6,       # context: nearly every live host is a direct origin
    "interesting-hostname": 55,  # admin plane / internal tool / remote access, by name alone
    "interesting-product": 65,  # what the host SERVES: MOVEit, Metabase, EBS, VPN, admin plane
    "live-host": 4,             # every live host appears in the ranking (no silent omissions)
    "framework-product": 6,     # Drupal / Laravel / ... — lead for version checks, common
    "waf-blocked-nonprod": 8,   # dev/stage/test name behind a CDN block
    "dns-timeout": 45,          # admin/tooling name whose DNS lookup timed out
    "saml-flow": 30,            # federated sign-in surface
    "ssrf-param": 30,           # server-side fetch parameter (SSRF lead)
    "nonprod-host": 8,
    "sensitive-path": 70,      # .env/.git/actuator served with a matching signature (verified)
    "cname-unresolved": 30,    # CNAME target with no address behind it (dangling record)
    "cname-third-party": 10,   # takeover-prone platform that still resolves
    "sourcemap-exposed": 12,
    "waf-blocked-interesting": 16,
    "versioned-tech": 15,
    "nuclei": 80,           # scanner finding: high-signal, must outrank generic hostnames
    "cloud-asset": 12,
    "error-page-exposed": 10,
    "backend-5xx": 2,
    "unidentified": 6,
    "open-port-note": 3,
    "data-gap": 0,
    "already-reported": 0,     # done — must not compete for attention again
    "third-party": -1000,      # out of scope
    "secret-noise": 0,
}
SEV_WEIGHT = {"critical": 1.6, "high": 1.3, "medium": 1.0, "low": 0.6, "info": 0.35}

# Hostname signals worth points on their own (mirrors the old script's intuition,
# minus the bug where only the first matching hint counted).
NAME_HINTS = [
    ("ide", "cloud-ide"), ("git", "vcs"), ("github", "vcs"), ("jenkins", "ci"), ("registry", "registry"),
    ("npm", "registry"), ("composer", "registry"), ("crates", "registry"), ("rust.", "registry"),
    ("docker", "registry"), ("mcp", "ai-tooling"), ("sentry", "error-tracking"),
    ("error-tracking", "error-tracking"), ("matomo", "analytics"), ("grafana", "observability"),
    ("kibana", "observability"), ("prometheus", "metrics"), ("jira", "issue-tracker"),
    ("confluence", "wiki"), ("ticketing", "issue-tracker"), ("cli-issues", "issue-tracker"),
    ("vpn", "remote-access"), ("admin", "admin"), ("panel", "control-panel"),
    ("internal", "internal"), ("staging", "non-prod"), ("preprod", "non-prod"),
    ("dev.", "non-prod"), ("test.", "non-prod"), ("backup", "backup"),
    ("mail.", "mail"), ("meeting", "video-conf"), ("meet.", "video-conf"),
    ("drive", "storage"), ("storage", "storage"),
]
CVE_PRONE_TECH = ("gitlab", "wordpress", "elementor", "learndash", "sentry", "matomo",
                  "bigbluebutton", "jenkins", "nexus", "jira", "confluence", "grafana",
                  "rails", "django", "mcp", "next.js", "fortinet", "fortigate", "metabase",
                  "magento", "progress", "microstrategy", "strapi", "drupal", "joomla",
                  "moveit", "citrix", "ivanti", "pulse", "coldfusion", "weblogic", "telerik")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("hunt_dir")
    ap.add_argument("--recon", help="metho results dir (for httpx fingerprints)")
    ap.add_argument("--top", type=int, default=0, help="limit rows (default: all)")
    args = ap.parse_args()

    hunt = Path(args.hunt_dir).resolve()
    signals = C.load_all_signals(hunt)
    if not signals:
        sys.exit(f"no signals under {hunt} — run skim.py first")

    score: dict[str, float] = defaultdict(float)
    why: dict[str, list[str]] = defaultdict(list)
    sev_seen: dict[str, str] = {}

    for s in signals:
        target = (s.get("target") or "").strip()
        cat = (s.get("category") or "").strip()
        if not target or target in ("-", "(rollup)", "TOTAL"):
            continue
        # Rollup rows such as "(robots.txt)" are summaries, not assets. They are emitted
        # per host now, but stay defensive: a bracketed pseudo-target must never be ranked.
        if target.startswith("(") and target.endswith(")"):
            continue
        # nuclei reports `matched-at` as a full URL; rank the host, not the endpoint
        if "://" in target:
            target = target.split("://", 1)[1].split("/")[0].split(":")[0]
        base = CATEGORY_WEIGHTS.get(cat, 5)
        if base == 0:
            continue
        sev = (s.get("severity") or "info").strip().lower()
        pts = base * SEV_WEIGHT.get(sev, 1.0)
        # data-gap targets may be IP lists or pseudo-hosts, not single hosts
        if cat == "data-gap":
            if not any(ch.isalpha() for ch in target) or " " in target:
                continue
        score[target] += pts
        if cat not in why[target]:
            why[target].append(cat)
        if C.sev_rank(sev) < C.sev_rank(sev_seen.get(target, "info")):
            sev_seen[target] = sev

    # hostname heuristics (independent of signals)
    for host in list(score):
        for sub, label in NAME_HINTS:
            if C.name_has(host, sub):
                score[host] += 4
                if label not in why[host]:
                    why[host].append(label)
                break

    # tech heuristics from httpx
    if args.recon:
        fdir = C.final_dir(Path(args.recon))
        for rec in C.load_httpx(fdir, Path(args.recon)):
            h = (rec.get("host") or rec.get("input") or "").lower()
            if h not in score:
                continue
            blob = " ".join([(rec.get("webserver") or ""), rec.get("title") or "",
                             " ".join(rec.get("tech") or [])]).lower()
            # CVE-prone technology earns points once per technology, not once per mention.
            for t in sorted({t for t in CVE_PRONE_TECH if t in blob}):
                score[h] += 8
                if f"tech:{t}" not in why[h]:
                    why[h].append(f"tech:{t}")
            status = rec.get("status_code")
            if status:
                why[h].insert(0, f"HTTP {status}" + (f" {rec['title'][:40]}" if rec.get("title") else ""))

    def tier(sc: float) -> str:
        return "A" if sc >= 60 else ("B" if sc >= 25 else "C")

    rows = []
    for host, sc in score.items():
        if sc < 0:
            continue
        rows.append({"host": host, "tier": tier(sc), "score": round(sc, 1),
                     "severity": sev_seen.get(host, ""), "why": "; ".join(why[host][:8])})
    rows.sort(key=lambda r: (-r["score"], r["host"]))
    if args.top:
        rows = rows[: args.top]

    tiers = defaultdict(list)
    for r in rows:
        tiers[r["tier"]].append(r)

    L = ["# Ranked targets for manual audit\n",
         f"{len(rows)} host(s) scored from the signals in `signals.tsv`.\n"]
    for t in ("A", "B", "C"):
        if not tiers[t]:
            continue
        L.append(f"## Tier {t} — {len(tiers[t])} host(s)\n")
        L.append("| # | Host | Score | Why |")
        L.append("|---|------|-------|-----|")
        for i, r in enumerate(tiers[t], 1):
            L.append(f"| {i} | `{r['host']}` | {r['score']} | {r['why']} |")
        L.append("")
    (hunt / "RANKING.md").write_text("\n".join(L))

    with (hunt / "targets.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["host", "tier", "score", "severity", "why"])
        w.writeheader()
        w.writerows(rows)

    print(f"[rank] {len(rows)} host(s) -> tierA={len(tiers['A'])} "
          f"tierB={len(tiers['B'])} tierC={len(tiers['C'])} -> {hunt/'RANKING.md'}")


if __name__ == "__main__":
    main()