#!/usr/bin/env python3
"""
plan_targets.py — STAGE 3: decide which of the ~14k indexed templates each host gets.

    python3 plan_targets.py <recon_dir> --db <index.db> --config <tech_map.yaml> --out <hunt_dir>

Deterministic, no LLM. Selection rules, in order:

  A. product/vendor match  — the template's `info.metadata.product`/`vendor` is one of the
                             host's real technology tokens. This is the precise signal.
  B. strong-tag match      — the template carries a tag that names a genuine product the
                             host runs (config `strong_tags`). This is what `nuclei -as`
                             does internally, reproduced from httpx's fingerprint instead
                             of nuclei's live Wappalyzer pass.
  C. hostname tags         — the hostname itself says what the box is (composer., matomo.,
                             mcp., git.) and httpx learned nothing behind the CDN.
  D. generic set           — exposure/misconfig/default-login/panel checks. A small CURATED
                             CORE (`generic_core` in the config: git/.env-style exposure, backups,
                             swagger, debug pages, admin panels) runs at every live host, including
                             CDN-fronted ones. The full generic set runs only at self-hosted
                             hosts. Within the generic set the core always ranks first, then
                             severity/CVSS, then path — so the per-host cap keeps the most useful
                             checks instead of an arbitrary slice.

  Core entries are resolved by template PATH, not through the tag join, so a curated check
  is selected even when it carries no generic tag. The generic pool is the same for every
  host, so it is built and ranked once per run instead of once per host.

Then: drop excluded protocols/tags (`exclude_protocols`, `exclude_tags`), drop
`deny_templates`, drop below `min_severity`, rank, and cap per host. Hosts sharing an identical template list are
grouped so nuclei runs once per group rather than once per template.

Outputs (under <hunt_dir>/nuclei/):
    target_plan.tsv            template -> hosts -> reason  (the audit trail)
    plan/summary.md            human-readable plan
    plan/<hash>.templates.txt  explicit -t list for one group (noisy-<hash> for noisy groups)
    plan/<hash>.targets.txt    the hosts in that group
"""
from __future__ import annotations

import argparse
import hashlib
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C  # noqa: E402

# Hostname substrings that mark a host as self-hosted tooling (worth the generic set
# and hostname-driven tags even when it's behind the CDN).
DEV_TOOL_HINTS = (
    "npm.", "composer.", "crates.", "rust.", "registry.", "docker.", "matomo.",
    "error-tracking.", "mcp.", "ticketing.", "cli-issues.", "cms.", "ide.", "tools.",
    "jobs.", "git.", "gitlab.", "panel.", "sentry.", "grafana.", "jenkins.", "jira.",
    "confluence.", "wiki.", "admin.", "console.", "phpmyadmin", "adminer",
    "argocd", "k8s", "kubernetes", "vpn", "sonar", "nexus", "harbor", "keycloak",
)


# Matcher strength decides the order templates run in. `detect` templates are pure
# fingerprint checks (httpx already did that) — never selected.
STRENGTH_RANK = {"strong": 0, "normal": 1, "detect": 2}


def _st(strength) -> int:
    return STRENGTH_RANK.get(strength or "normal", 1)

# "Is this a vulnerability check?" — as opposed to a check on the product itself (a
# panel, user enumeration, a misconfiguration). Plugin templates usually carry no CVE
# id in `info`, so the directory and the CVE tag are what count.
VULN_SQL = ("(t.cve != '' OR t.path LIKE '%/cves/%' OR t.path LIKE '%/vulnerabilities/%' OR EXISTS("
            "SELECT 1 FROM tags c WHERE c.path = t.path AND (c.tag = 'cve' OR c.tag GLOB 'cve2*')))")

def profile_tokens(rec: dict, ignore: set) -> set:
    """Everything httpx learned about a host, normalised the way nuclei's own
    automaticscan.go normalises Wappalyzer output (strip :version, lowercase, split)."""
    toks: set[str] = set()
    for t in (rec.get("tech") or []):
        toks.update(C.norm_tech(t))
    cpe_val = rec.get("cpe")
    if isinstance(cpe_val, str):
        cpe_val = [cpe_val]
    for cpe in (cpe_val or []):
        if isinstance(cpe, dict):
            for k in ("product", "vendor"):
                v = (cpe.get(k) or "").strip().lower()
                if v:
                    toks.add(v)
        elif isinstance(cpe, str):
            # httpx emits CPE strings: cpe:2.3:a:vendor:product:version:...
            parts = cpe.split(":")
            if len(parts) >= 5:
                for v in (parts[3], parts[4]):
                    v = v.strip().lower()
                    if v and v not in ("*", "-"):
                        toks.add(v)
    ws = (rec.get("webserver") or "").split("/")[0].strip().lower()
    if ws:
        toks.add(ws)
    return {t for t in toks if t and t not in ignore}


def hostname_tokens(host: str) -> set:
    """Labels of the hostname, so `npm.example.com` offers `npm` as a hint."""
    return {p for p in host.split(".") if p and p != "www"}


def is_self_hosted(host: str, is_cdn: bool) -> bool:
    return (not is_cdn) or any(C.name_has(host, h) for h in DEV_TOOL_HINTS)


def build_generic_pool(con, generic, allowed, generic_core) -> dict:
    """The generic set is identical for every host: build it once.

    Returns lists of (rank, path, severity, reason), each sorted by rank:
      core         the resolved `generic_core` entries (bucket 0) — always first
      takeover     the `rest` entries tagged `takeover`
      rest         every non-core generic template in rank order, non-CVE before CVE;
                   used as is for most hosts
      rest_wo_takeover   `rest` without the takeover entries: used after `takeover` for
                   hosts whose CNAME points at a takeover-prone platform
    plus `unresolved`: config entries that match no template in the index.

    Rank shape everywhere in the planner: (bucket, strength, tie, -cvss, severity, path).
    Core templates are bucket 0 BY CONFIG MEMBERSHIP (the resolved generic_core paths),
    never by a value that other templates can share. Among the rest, checks that apply
    to any host (misconfiguration, exposure, panels) come before CVE templates: a CVE
    for a niche product is only meaningful on a host that was fingerprinted as that
    product, which the product/tag match already handles."""
    core_paths: set[str] = set()
    pool: dict[str, tuple] = {}                # path -> (rank, sev, reason)
    generic = list(generic)
    if generic:
        qmarks = ",".join("?" * len(generic))
        for path, sev, proto, cvss, st, is_vuln in con.execute(
                f"SELECT t.path,t.severity,t.protocol,t.cvss,t.strength,{VULN_SQL} FROM templates t "
                f"JOIN tags g ON g.path=t.path WHERE g.tag IN ({qmarks})", tuple(generic)):
            if allowed(sev, proto, path):
                # class: checks valid on any host (exposures, misconfiguration) before
                # panels and before default logins for specific appliances.
                parts = path.split("/")
                cls = 2 if "default-logins" in parts else (
                    0 if "exposures" in parts or "misconfiguration" in parts else 1)
                pool[path] = ((1, 1 if is_vuln else 0, cls * 10 + _st(st), -(cvss or 0),
                               C.sev_rank(sev), path), sev, "generic")
    unresolved = []
    for entry in generic_core:
        rows = [r for r in con.execute(
            "SELECT path,severity,protocol,cvss,strength FROM templates WHERE path LIKE ?",
            (f"%{str(entry).strip().lstrip('/')}",)) if allowed(r[1], r[2], r[0])]
        if not rows:
            unresolved.append(entry)
        for path, sev, proto, cvss, st in rows:
            core_paths.add(path)
            pool[path] = ((0, _st(st), 0, -(cvss or 0), C.sev_rank(sev), path), sev, "generic-core")
    takeover_paths = {r[0] for r in con.execute("SELECT path FROM tags WHERE tag = 'takeover'")}
    ranked = sorted((v[0], path, v[1], v[2]) for path, v in pool.items())
    core = [r for r in ranked if r[0][0] == 0]
    rest = [r for r in ranked if r[0][0] != 0]
    takeover = [r for r in rest if r[1] in takeover_paths]
    rest_wo_takeover = [r for r in rest if r[1] not in takeover_paths]
    return {"core": core, "takeover": takeover, "rest": rest,
            "rest_wo_takeover": rest_wo_takeover, "unresolved": unresolved}


def query_templates(con, *, products, tags, hostname_tags,
                    min_sev, exclude_proto, deny, excluded_paths=frozenset(),
                    detect_paths=frozenset(), generic_pool=None, generic_core_only=False,
                    takeover_first=False, cap_generic=None):
    """Return ({path: (severity, reason, rank_key)}, number of generic templates).

    `takeover_first` offers the `takeover` templates right after the core: they are
    the one generic class that depends on something the host itself proves (its CNAME)."""
    chosen: dict[str, tuple] = {}
    exclude = [p for p in exclude_proto]

    def allowed(sev, proto, path):
        if C.sev_rank(sev) > C.sev_rank(min_sev):
            return False
        if proto in exclude:
            return False
        if path in excluded_paths:
            return False
        if path in detect_paths:
            return False
        return not any(d.lower() in path.lower() for d in deny)

    if products:
        products = list(products)
        qmarks = ",".join("?" * len(products))
        for path, sev, proto, cvss, prod, vend, is_vuln in con.execute(
                f"SELECT path,severity,protocol,cvss,product,vendor,{VULN_SQL} FROM templates t "
                f"WHERE (product IN ({qmarks}) OR vendor IN ({qmarks}))", (*tuple(products), *tuple(products))):
            if allowed(sev, proto, path):
                match = prod if prod in products else vend
                # All rank tuples share one shape (bucket, strength, tie, -cvss, severity, path)
                # so templates matched by different rules can always be compared. Checks that
                # apply to the product itself (panels, user enumeration, default logins) come
                # before its CVEs, which otherwise fill the budget with random plugin CVEs.
                chosen.setdefault(path, (sev, f"product:{match}",
                                         (0, 0, 1 if is_vuln else 0, -(cvss or 0), C.sev_rank(sev), path)))

    if tags:
        tags = list(tags)
        qmarks = ",".join("?" * len(tags))
        for path, sev, proto, cvss, is_vuln, st in con.execute(
                f"SELECT t.path, t.severity, t.protocol, t.cvss, {VULN_SQL}, t.strength FROM templates t "
                f"JOIN tags g ON g.path = t.path WHERE g.tag IN ({qmarks})", tuple(tags)):
            if allowed(sev, proto, path):
                rank = (0, _st(st), 1 if is_vuln else 0, -(cvss or 0), C.sev_rank(sev), path)
                if path not in chosen or rank < chosen[path][2]:
                    chosen[path] = (sev, "strong-tag", rank)

    for tag in sorted(hostname_tags):
        for path, sev, proto, cvss, is_vuln, st in con.execute(
                f"SELECT t.path,t.severity,t.protocol,t.cvss,{VULN_SQL},t.strength FROM templates t "
                "JOIN tags g ON g.path=t.path WHERE g.tag = ?", (tag,)):
            if allowed(sev, proto, path):
                rank = (0, _st(st), 1 if is_vuln else 0, -(cvss or 0), C.sev_rank(sev), path)
                if path not in chosen or rank < chosen[path][2]:
                    chosen[path] = (sev, f"hostname:{tag}", rank)

    n_generic = 0
    if generic_pool:
        # Every list is already in rank order, so stopping at the cap keeps exactly
        # what a sort-and-slice would have kept.
        if generic_core_only:
            order = generic_pool["core"]
        elif takeover_first:
            order = (generic_pool["core"] + generic_pool["takeover"]
                     + generic_pool["rest_wo_takeover"])
        else:
            order = generic_pool["core"] + generic_pool["rest"]
        # The cap can never cut into the core.
        if cap_generic is not None:
            cap_generic = max(cap_generic, len(generic_pool["core"]))
        for rank, path, sev, reason in order:
            if cap_generic is not None and n_generic >= cap_generic:
                break
            prev = chosen.get(path)
            # A product/tag match keeps the template unless it is core: core templates
            # always carry the generic-core label, because apply_budget guarantees them.
            if prev is not None and rank[0] != 0 and rank >= prev[2]:
                continue
            if prev is None:
                n_generic += 1
            chosen[path] = (sev, reason, rank)

    return chosen, n_generic


def apply_budget(chosen: dict, cap: int, cap_specific: int) -> list:
    """Cut one host's selection to the per-host budgets, keeping the ranked order.

    `chosen` maps template path -> (severity, reason, rank). Specific templates
    (product / tag / hostname matches) are capped at `cap_specific`; the curated core is
    never crowded out by `cap`: the specific budget yields to it, so a richly
    fingerprinted host still gets every core check."""
    def generic(kv):
        return kv[1][1].startswith("generic")

    gen = sorted((kv for kv in chosen.items() if generic(kv)), key=lambda kv: kv[1][2])
    n_core = sum(1 for kv in gen if kv[1][1] == "generic-core")
    specific = sorted((kv for kv in chosen.items() if not generic(kv)), key=lambda kv: kv[1][2])
    specific = specific[:max(0, min(cap_specific, cap - n_core))]
    return (specific + gen)[:max(cap, n_core)]


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("recon_dir")
    ap.add_argument("--db", required=True)
    ap.add_argument("--config", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--top-per-host", type=int, help="override max_templates_per_host")
    ap.add_argument("--paths", help="paths.csv from STAGE 1 (discovered-endpoint signals)")
    args = ap.parse_args()

    recon_dir = Path(args.recon_dir).resolve()
    fdir = C.final_dir(recon_dir)
    out = Path(args.out).resolve()
    nuc = out / "nuclei"
    plan_dir = nuc / "plan"
    plan_dir.mkdir(parents=True, exist_ok=True)
    # Groups are content-hashed, so a re-plan with different config leaves stale group
    # files behind — and those would be executed as if they were part of this plan.
    for stale in list(plan_dir.glob("*.txt")) + list(plan_dir.glob("summary.md")):
        stale.unlink()

    cfg = C.simple_yaml(Path(args.config))
    ignore = {t.lower() for t in cfg.get("ignore_profile_tokens", [])}
    strong = {t.lower() for t in cfg.get("strong_tags", [])}
    generic = [t.lower() for t in cfg.get("generic_tags", [])]
    deny = cfg.get("deny_templates", [])
    hostname_tags = {k.lower(): v for k, v in (cfg.get("hostname_tags") or {}).items()}
    deny_hosts = {h.lower() for h in cfg.get("deny_hosts", [])}
    min_sev = cfg.get("min_severity", "medium")
    exclude_proto = cfg.get("exclude_protocols", [])
    exclude_tags = [t.lower() for t in cfg.get("exclude_tags", [])]
    cap = args.top_per_host or int(cfg.get("max_templates_per_host", 350))
    cap_specific = int(cfg.get("max_specific_per_host", 150))
    cap_generic = int(cfg.get("max_generic_per_host", 40))
    generic_hints = tuple(h.lower() for h in cfg.get("generic_hostname_hints", []))
    overrides = {k.lower(): [t.lower() for t in v] for k, v in (cfg.get("overrides") or {}).items()}
    path_label_tags = {k: [t.lower() for t in v]
                       for k, v in (cfg.get("path_label_tags") or {}).items()}

    # Discovered endpoints: a host that exposes /graphql or /swagger deserves those
    # checks even when httpx fingerprinted nothing (common behind a CDN).
    discovered: dict[str, set] = defaultdict(set)
    endpoint_hosts: set = set()
    paths_csv = Path(args.paths) if args.paths else (out / "paths.csv")
    if paths_csv.is_file():
        import csv as _csv
        with paths_csv.open(newline="") as f:
            for row in _csv.DictReader(f):
                if row.get("confidence") in ("high", "medium"):
                    h = row["host"].lower()
                    endpoint_hosts.add(h)
                    discovered[h].update(path_label_tags.get(row["label"], []))

    httpx = C.load_httpx(fdir, recon_dir)
    if not httpx:
        sys.exit(f"no httpx records under {fdir}")

    # Scope is heads-up only: warn about hosts outside the authorized roots but
    # do NOT drop them — the operator decides whether to scan them.
    scope_roots = C.effective_roots(recon_dir, cfg)
    if scope_roots:
        outside = [r for r in httpx
                   if not C.in_scope(r.get("host") or r.get("input") or "", set(), scope_roots)]
        if outside:
            print(f"[plan] heads-up: {len(outside)} host(s) outside [{', '.join(scope_roots)}] "
                  f"still included — verify before scanning")

    con = sqlite3.connect(args.db)

    # Recon tool: no protocol or OOB exclusion — every template class is
    # selectable to maximize coverage. Config-driven exclude_tags still apply
    # if the operator chooses to set them.
    excluded_paths = set()
    if exclude_tags:
        qm = ",".join("?" * len(exclude_tags))
        excluded_paths = {r[0] for r in con.execute(
            f"SELECT DISTINCT path FROM tags WHERE tag IN ({qm})", tuple(exclude_tags))}
    detect_paths = {r[0] for r in con.execute(
        "SELECT path FROM templates WHERE strength = 'detect'")}

    def _allowed(sev, proto, path):
        return (C.sev_rank(sev) <= C.sev_rank(min_sev) and proto not in exclude_proto
                and path not in excluded_paths and path not in detect_paths
                and not any(d.lower() in path.lower() for d in deny))

    generic_core = [str(x) for x in cfg.get("generic_core", [])]
    pool = build_generic_pool(con, generic, _allowed, generic_core)
    if pool["unresolved"]:
        print(f"[plan] heads-up: {len(pool['unresolved'])} generic_core entr(y/ies) match no template "
              f"in the index (renamed or removed upstream): {', '.join(map(str, pool['unresolved']))}")
    if not pool["rest"] and not pool["takeover"]:
        print("[plan] heads-up: the generic set is empty — check generic_tags/exclude_* "
              "in the config against the nuclei template index")

    plan_rows = []                      # (template_path, hosts_csv, severity, strength, reason, noisy)
    by_host: dict[str, dict[str, tuple]] = {}
    n_specific = n_generic = 0
    down_hosts: list[str] = []
    host_url: dict[str, str] = {}
    for rec in httpx:
        host = rec.get("host") or rec.get("input") or ""
        if not host or host.lower() in deny_hosts:
            continue
        # A host whose backend is down (5xx) has nothing to scan — every template would
        # just burn a full timeout. It stays in the signals/ranking as a lead; it is only
        # excluded from *active scanning*. This is what made the scan take an hour.
        if (rec.get("status_code") or 0) >= 500:
            down_hosts.append(host)
            continue
        toks = profile_tokens(rec, ignore)
        # Only httpx's own `cdn` flag restricts the generic set: an edge such as Akamai
        # (often `cdn: false`) forwards requests to the origin, so the full generic set
        # still reaches the application there.
        is_cdn = bool(rec.get("cdn"))
        # ...but an edge that blocks the root page (401/403/429 from a CDN, Akamai
        # included) answers every extra generic probe the same way: that host gets the
        # core only. On a real estate this moved 43% of planned requests away from
        # blocked hosts.
        status = rec.get("status_code") or 0
        edge_blocked = status in (401, 403, 429) and C.is_cdn(rec)
        # A CNAME to a takeover-prone platform is the one generic class the host itself
        # calls for: offer those templates right after the core.
        takeover_first = any(C.cname_class(t) == "prone"
                             for t in (rec.get("cname") or rec.get("CNAME") or []))
        hn_tags = set()
        if is_self_hosted(host, is_cdn):
            for sub, tags in hostname_tags.items():
                if C.name_has(host, sub):
                    hn_tags.update(tags)
        # hostname tokens that are themselves strong tags, plus curated overrides,
        # plus tags implied by endpoints STAGE 1 actually found on this host
        disc = discovered.get(host.lower(), set())
        strong_hits = (((toks | hostname_tokens(host)) & strong)
                       | set(overrides.get(host.lower(), [])) | disc)
        # Generic checks want a real origin behind them — a CDN edge just answers
        # every probe with the same 403/404, which is noise, not a finding.
        generic_ok = ((not is_cdn and not edge_blocked)
                      or any(C.name_has(host, h) for h in generic_hints)
                      or host.lower() in endpoint_hosts)
        chosen, _ = query_templates(
            con, products=toks, tags=strong_hits,
            hostname_tags=hn_tags,
            min_sev=min_sev, exclude_proto=exclude_proto, deny=deny,
            excluded_paths=excluded_paths, detect_paths=detect_paths,
            generic_pool=pool, generic_core_only=not generic_ok,
            takeover_first=takeover_first, cap_generic=cap_generic)
        if not chosen:
            continue
        # Separate budgets so generic can't crowd out precision.
        # The curated core also runs at CDN-fronted hosts; the full generic sweep
        # only where a real origin answers (see generic_ok above).
        ranked = apply_budget(chosen, cap, cap_specific)
        by_host[host] = {p: v for p, v in ranked}
        # nuclei wants a URL, and httpx already knows the exact scheme/host that answered
        host_url[host] = rec.get("url") or f"https://{host}"
        n_spec = sum(1 for _, v in ranked if not v[1].startswith("generic"))
        n_specific += n_spec
        n_generic += len(ranked) - n_spec

    # template -> hosts, for the audit trail
    tpl_hosts: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for host, chosen in by_host.items():
        for path, (sev, reason, _) in chosen.items():
            tpl_hosts[path].append((host, reason))
    # Noisy templates (default-login / fuzz credential attempts; OAST/interactsh
    # callbacks) stay ON by default, but are split into their own noisy-* run groups
    # so run_nuclei.sh can throttle them with a lower rate-limit. Never dropped.
    noisy_paths = {r[0] for r in con.execute(
        "SELECT path FROM templates WHERE strength = 'oob'")}
    noisy_paths |= {r[0] for r in con.execute(
        "SELECT DISTINCT path FROM tags WHERE tag IN ('default-login','fuzz')")}
    for path, entries in sorted(tpl_hosts.items()):
        hosts = sorted({h for h, _ in entries})
        reasons = sorted({r for _, r in entries})
        # severity comes from the templates table (entries carry no severity)
        row = con.execute("SELECT severity, strength FROM templates WHERE path=?", (path,)).fetchone()
        plan_rows.append((path, ",".join(hosts), (row[0] if row else "info"),
                          (row[1] if row else ""), ";".join(reasons),
                          "yes" if path in noisy_paths else ""))

    with (nuc / "target_plan.tsv").open("w") as f:
        f.write("template\thosts\tseverity\tstrength\treason\tnoisy\n")
        for r in plan_rows:
            f.write("\t".join(r) + "\n")

    # group hosts by identical template list -> one nuclei process per group
    groups: dict[str, dict] = {}
    for host, chosen in by_host.items():
        noisy = {p: v for p, v in chosen.items() if p in noisy_paths}
        normal = {p: v for p, v in chosen.items() if p not in noisy_paths}
        for part, prefix in ((normal, ""), (noisy, "noisy-")):
            if not part:
                continue
            key = prefix + hashlib.sha1("\n".join(sorted(part)).encode()).hexdigest()[:12]
            g = groups.setdefault(key, {"hosts": [], "templates": sorted(part)})
            g["hosts"].append(host_url.get(host, f"https://{host}"))
    for key, g in groups.items():
        (plan_dir / f"{key}.templates.txt").write_text("\n".join(g["templates"]) + "\n")
        (plan_dir / f"{key}.targets.txt").write_text("\n".join(sorted(set(g["hosts"]))) + "\n")
        # human-facing map so a group is identifiable without hashing it yourself
        (plan_dir / f"{key}.hosts.txt").write_text("\n".join(sorted(g["hosts"])) + "\n")

    # summary
    L = ["# Targeted scan plan\n",
         f"{len(by_host)} host(s) matched, {len(plan_rows)} distinct template(s), "
         f"{len(groups)} run group(s).\n",
         f"Cap per host: {cap}. Min severity: {min_sev}. "
         f"Excluded protocols: {', '.join(exclude_proto) or 'none'}.\n",
         "\n| Host | Templates | Top reasons |", "|---|---|---|"]
    for host, chosen in sorted(by_host.items(), key=lambda kv: -len(kv[1]))[:40]:
        reasons = sorted({r.split(":")[0] for _, (_, r, _) in chosen.items()})
        L.append(f"| `{host}` | {len(chosen)} | {', '.join(reasons)} |")
    (plan_dir / "summary.md").write_text("\n".join(L) + "\n")

    print(f"[plan] {len(by_host)} host(s) targeted, {len(plan_rows)} template(s) "
          f"({n_specific} specific + {n_generic} generic), {len(groups)} group(s)")
    if down_hosts:
        print(f"[plan] skipped {len(down_hosts)} host(s) with a down backend (5xx) — "
              f"still ranked as leads: {', '.join(sorted(down_hosts)[:5])}"
              + (" …" if len(down_hosts) > 5 else ""))
    print(f"[plan] -> {plan_dir}")


if __name__ == "__main__":
    main()