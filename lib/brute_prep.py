#!/usr/bin/env python3
"""
brute_prep.py — STAGE 7: prepare the surgical active-check targets. Sends NO traffic.

    python3 brute_prep.py <recon_dir> --out <hunt_dir>

Produces, under <hunt>/brute/:
    inject_urls.txt        URLs that carry REAL application params (XSS/SQLi/SSRF/redirect
                           surface) — full query preserved so the fuzzers have something to
                           mutate. Input for nuclei -dast / dalfox / sqlmap.
    probe_unauth.txt       data/API endpoints (GitLab /-/ internals, *.json, /api/). The test
                           is a single UNAUTHENTICATED GET — a 200 with a body is an IDOR /
                           broken-authz lead, not an injection one.
    graphql_endpoints.txt  GraphQL endpoints — introspection is one POST.
    commands.sh            ready-to-run, rate-limited active checks for the three files above.

Deliberately NOT produced: blind directory brute-force and DNS-permutation spray. Against
WAF-fronted CDN hosts those are thousands of requests for the edge's generic response — block
risk with almost no signal — and they are recon, which this tool does not repeat. Every
request commands.sh makes targets a specific endpoint recon already found.

Nothing here is executed unless you pass --brute to run.sh.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C  # noqa: E402

# Query keys that are cache-busters / tracking, never an injection surface.
CACHE_BUSTERS = {"ver", "v", "version", "_", "cache", "t", "ts", "rand", "utm_source",
                 "utm_medium", "utm_campaign", "fbclid", "gclid"}
# Static assets whose query is a cache-buster even when the key isn't in the set above.
ASSET_RE = re.compile(
    r"\.(js|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|mp4|pdf)$", re.I)
# A path that serves structured data the same way regardless of auth is an IDOR / broken-authz
# question, not an injection one: the right test is one UNAUTHENTICATED GET, not fuzzing.
# GitLab's internal routes (/-/...), any *.json, and /api/ data routes qualify.
DATA_PATH_RE = re.compile(
    r"(/-/|/api/|\.json$|/autocomplete|/merge_requests/|/discussions|/diffs|/compare/)", re.I)

# The introspection body is a constant; kept here so commands.sh below is a plain (raw)
# string with no templating to get wrong.
GQL_INTROSPECTION = '{"query":"query{__schema{types{name}}}"}'


def normalise(u: str) -> str:
    """URLs mined from JSON/HTML carry \\u0026 / \\u003d / &amp; instead of & and =, which
    splits query params wrong and feeds the fuzzers a single mangled value. Fix the common
    escapes so param boundaries are real."""
    for a, b in (("\\\\u0026", "&"), ("\\u0026", "&"),
                 ("\\u003d", "="), ("\\u003D", "="), ("&amp;", "&")):
        u = u.replace(a, b)
    return u


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("recon_dir")
    ap.add_argument("--out", required=True)
    ap.add_argument("--rate-limit", type=int, default=5)
    args = ap.parse_args()
    if args.rate_limit < 1:
        sys.exit("--rate-limit must be a positive integer")
    rate = args.rate_limit
    rate_ms = max(1, 1000 // rate)

    recon = Path(args.recon_dir).resolve()
    fdir = C.final_dir(recon)
    out = Path(args.out).resolve()
    brute = out / "brute"
    brute.mkdir(parents=True, exist_ok=True)

    scope = {h.lower() for h in C.read_lines(fdir / "final_all_domains.txt")}
    roots = set(C.effective_roots(recon))

    url_inputs = []
    for fname in ("final_waymore_urls.txt", "final_discovered_urls.txt"):
        url_inputs.extend(C.read_lines(fdir / fname))
    # Fallback for metho results that predate final_discovered_urls.txt.
    if not (fdir / "final_discovered_urls.txt").is_file():
        for p in sorted(recon.glob("phase1/*/katana/discovered_urls.txt")):
            url_inputs.extend(C.read_lines(p))

    # ── classify every in-scope URL that carries a real parameter ────────────
    # Recon hands us thousands of URLs. Two subsets can actually prove a bug with a handful
    # of requests: ones with real app params (fuzz them) and data endpoints (probe them
    # unauthenticated). We keep one representative URL per (path, param-set) so near-identical
    # URLs don't multiply the request count.
    seen_keys: set = set()
    inject: list[str] = []   # real app params -> nuclei -dast / dalfox / sqlmap
    probe: list[str] = []    # data endpoints  -> single unauthenticated GET (IDOR / authz)
    # Scope is heads-up only: URLs outside the authorized roots (crawlers pick up YouTube,
    # Google Drive, vendor scripts) are kept, but in their own files. Sending injection
    # payloads at them is the operator's explicit decision, never the default run.
    inject_out: list[str] = []
    probe_out: list[str] = []
    for u in url_inputs:
        u = normalise(u)
        if "?" not in u or not u.startswith(("http://", "https://")):
            continue
        try:
            p = urlparse(u)
        except ValueError:
            continue
        in_roots = C.in_scope(C.host_of(u), scope, roots)
        q = parse_qs(p.query, keep_blank_values=True)
        q.pop("amp", None)  # leftover of an HTML &amp; entity in the source URL, never a real param
        if not q or ASSET_RE.search(p.path) or set(q) <= CACHE_BUSTERS:
            continue
        key = (p.scheme, p.netloc, p.path, tuple(sorted(q)))
        if key in seen_keys:
            continue
        seen_keys.add(key)
        # Rebuild the query from the surviving pairs (drops the amp artifact) while keeping
        # the original encoding of every real value intact.
        pairs = [kv for kv in p.query.split("&") if kv.split("=", 1)[0] != "amp"]
        full = f"{p.scheme}://{p.netloc}{p.path}?{'&'.join(pairs)}"
        # Every real-param URL is injection-tested; data/API endpoints are ALSO
        # probed unauthenticated for IDOR/broken-authz leads.
        (inject if in_roots else inject_out).append(full)
        if DATA_PATH_RE.search(p.path):
            (probe if in_roots else probe_out).append(full)
    inject.sort()
    probe.sort()
    inject_out.sort()
    probe_out.sort()

    # PURE URL lists — no comment headers. nuclei -l / dalfox file / sqlmap -m read every line
    # as a target and do NOT skip '#', so a header line would be fuzzed as a garbage URL. The
    # description of each file lives in README.txt below instead.
    (brute / "inject_urls.txt").write_text("".join(u + "\n" for u in inject))
    (brute / "probe_unauth.txt").write_text("".join(u + "\n" for u in probe))
    (brute / "inject_urls_out-of-scope.txt").write_text("".join(u + "\n" for u in inject_out))
    (brute / "probe_unauth_out-of-scope.txt").write_text("".join(u + "\n" for u in probe_out))
    # Query strings can carry keys and tokens: only the owner may read the lists.
    for name in ("inject_urls.txt", "probe_unauth.txt", "inject_urls_out-of-scope.txt",
                 "probe_unauth_out-of-scope.txt"):
        (brute / name).chmod(0o600)
    if inject_out or probe_out:
        print(f"[brute] heads-up: {len(inject_out)} injectable and {len(probe_out)} data URL(s) are on "
              f"hosts outside the authorized roots — kept in *_out-of-scope.txt, NOT in the lists "
              f"that commands.sh runs")

    # ── GraphQL endpoints: introspection is a one-liner and often forgotten ──
    gql: list[str] = []
    pcsv = out / "paths.csv"
    if pcsv.is_file():
        import csv as _csv
        with pcsv.open(newline="") as fh:
            for r in _csv.DictReader(fh):
                if r.get("label") == "graphql":
                    gql.append(r["url"].split("?")[0])
    # Scope-filter like the other lists: only URLs on authorized roots go in the file
    # that commands.sh runs; the rest are kept in the out-of-scope sibling.
    gql_in: list[str] = []
    gql_out: list[str] = []
    for u in sorted(set(gql)):
        h = (u.split("://", 1)[-1].split("/", 1)[0].split(":")[0]).lower()
        (gql_in if C.in_scope(h, scope, roots) else gql_out).append(u)
    (brute / "graphql_endpoints.txt").write_text("".join(u + "\n" for u in gql_in))
    (brute / "graphql_endpoints.txt").chmod(0o600)
    (brute / "graphql_endpoints_out-of-scope.txt").write_text("".join(u + "\n" for u in gql_out))
    (brute / "graphql_endpoints_out-of-scope.txt").chmod(0o600)
    if gql_in or gql_out:
        print(f"[brute] graphql: {len(gql_in)} in-scope, {len(gql_out)} out-of-scope endpoint(s)")

    # ── ready-to-run commands (raw template; only integer rate is substituted) ──
    cmd_text = COMMANDS.replace("__RATE__", str(rate)).replace("__RATE_MS__", str(rate_ms))
    (brute / "commands.sh").write_text(cmd_text)
    (brute / "commands.sh").chmod(0o755)

    # Descriptions live here, out of the tool-fed target files (which must stay pure URL lists).
    (brute / "README.txt").write_text(
        "brute/ — surgical active-check targets prepared by triage (no traffic sent at prep).\n"
        "Run with: cd <hunt_dir> && bash brute/commands.sh   (or: triage/run.sh <recon> --brute)\n\n"
        "inject_urls.txt        URLs that carry REAL application params (query preserved) —\n"
        "                       injection/abuse surface (XSS/SQLi/SSRF/open-redirect). Fed to\n"
        "                       nuclei -dast, dalfox and sqlmap. Pure URL list (tools read every line).\n"
        "probe_unauth.txt       Data/API endpoints (GitLab /-/ internals, *.json, /api/). Tested with\n"
        "                       one UNAUTHENTICATED GET each; a 200+body is an IDOR/authz lead ONLY if\n"
        "                       the resource is actually private (a public GitLab repo returns 200 too).\n"
        "graphql_endpoints.txt  GraphQL endpoints — introspection probe (is the schema public?).\n"
        "                       Only URLs on authorized roots are here; out-of-root URLs are in\n"
        "                       *_out-of-scope.txt (never read by commands.sh).\n"
        "commands.sh            the rate-limited, time-boxed checks for the three files above.\n"
        "out/                   results (recreated each run): unauth_probes.tsv, unauth_hits.txt,\n"
        "                       dast.jsonl, dalfox.json, sqlmap/.\n")

    print(f"[brute] prepared (no traffic): {len(inject)} injectable-param URL(s), "
          f"{len(probe)} unauth-probe endpoint(s), {len(gql)} graphql endpoint(s) -> {brute}")


# Raw string so bash's \t / \n / \ line-continuations pass through literally. The only
# dynamic value (the introspection body) is a constant, written inline below.
COMMANDS = r'''#!/usr/bin/env bash
# Generated by triage/brute_prep.py — NOT executed by the triage run (opt-in: run.sh --brute).
#
# Surgical, evidence-driven active checks ONLY. No blind directory brute force, no DNS
# permutation spray: every request below targets a specific endpoint recon already found.
# All tools are paced to RATE (<= 5 rps by default) and time-boxed (run_to).
# TLS verification is on unless TRIAGE_INSECURE=1 is set.
set -uo pipefail
# Self-locating: resolve to this script's own dir (brute/) so it works from ANY cwd — including
# `run.sh --brute`, which invokes it by absolute path without cd'ing here first.
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$DIR/out"; rm -rf "$OUT"; mkdir -p "$OUT"   # clean slate — never mix in a prior run's output
UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36"
RATE=__RATE__
DELAY_MS=__RATE_MS__
SLEEP=$(awk -v r="$RATE" 'BEGIN { printf "%.3f", 1 / r }')
CURL_TLS=()
[[ "${TRIAGE_INSECURE:-0}" == "1" ]] && CURL_TLS=(-k)

# Portable timeout: macOS ships neither GNU `timeout` nor always `gtimeout`. Run "$@", and if it
# is still alive after N seconds, TERM then KILL it. Keeps any tool from running away on a WAF.
run_to() { local t="$1"; shift; "$@" & local p=$!
  { sleep "$t"; kill -TERM "$p" 2>/dev/null; sleep 5; kill -KILL "$p" 2>/dev/null; } >/dev/null 2>&1 & local g=$!
  wait "$p" 2>/dev/null; local rc=$?
  kill "$g" 2>/dev/null; wait "$g" 2>/dev/null   # wait absorbs the watchdog's "Terminated" message
  return "$rc"; }

# 1. Unauthenticated access / IDOR probes.
#    One GET, NO credentials. A 200 with a body on a resource that should require auth is a
#    lead — but CONFIRM it is actually private first. On GitLab a 200 here is EXPECTED for a
#    public project; it is only a finding when the owning project/namespace is private.
: > "$OUT/unauth_probes.tsv"; printf 'status\tbytes\tctype\turl\n' >> "$OUT/unauth_probes.tsv"
if [[ -s "$DIR/probe_unauth.txt" ]]; then
  while IFS= read -r u; do
    [[ "$u" =~ ^#|^$ ]] && continue
    # Tab-delimited -w so a content-type with "; charset=..." never splits a field, and no
    # "|| echo" fallback to collide with it: on failure the fields are just empty -> defaulted.
    IFS=$'\t' read -r code size ctype < <(curl -s ${CURL_TLS[@]+"${CURL_TLS[@]}"} -o /dev/null \
        -w '%{http_code}\t%{size_download}\t%{content_type}' --max-time 15 -A "$UA" "$u" 2>/dev/null)
    printf '%s\t%s\t%s\t%s\n' "${code:-000}" "${size:-0}" "${ctype:--}" "$u" >> "$OUT/unauth_probes.tsv"
    sleep "$SLEEP"
  done < "$DIR/probe_unauth.txt"
  awk -F'\t' 'NR>1 && $1==200 && $2+0>2' "$OUT/unauth_probes.tsv" > "$OUT/unauth_hits.txt"
  echo "  unauth probes: $(( $(wc -l < "$OUT/unauth_probes.tsv") - 1 )) sent, $(wc -l < "$OUT/unauth_hits.txt" | tr -d ' ') returned 200+body -> out/unauth_hits.txt (confirm each resource is private before reporting)"
else
  echo "  (no unauth-probe endpoints)"
fi

# 2. Injection / abuse fuzzing — only on URLs that carry REAL application params.
if [[ -s "$DIR/inject_urls.txt" ]]; then
  # nuclei -dast is the generalist (xss/sqli/ssrf/open-redirect/lfi) and the primary check.
  # -no-httpx: the inputs are already full, live URLs; nuclei's built-in httpx pre-probe gets
  # WAF-fingerprinted and drops them all ("Found 0 URL from httpx" => it fuzzes nothing), so skip it.
  if command -v nuclei >/dev/null; then
    run_to 900 nuclei -l "$DIR/inject_urls.txt" -dast -no-httpx -fa low \
      -rate-limit "$RATE" -c 1 -bs 1 \
      -H "User-Agent: $UA" -silent -jsonl -o "$OUT/dast.jsonl"
    echo "  nuclei -dast: $(wc -l < "$OUT/dast.jsonl" 2>/dev/null | tr -d ' ') finding(s) -> out/dast.jsonl"
  else
    echo "  (nuclei not installed — install for DAST fuzzing)"
  fi
  # dalfox: XSS depth, one worker paced to the configured rate. NO --waf-evasion and
  # NO -F/follow-redirects (loops on redirect params). Mining off so it only tests
  # the params we gave it. Time-boxed as a backstop.
  command -v dalfox >/dev/null && \
    run_to 900 dalfox file "$DIR/inject_urls.txt" --worker 1 --delay "$DELAY_MS" \
      --skip-bav --skip-mining-all --skip-grepping --no-spinner --silence \
      --format json --output "$OUT/dalfox.json"
  # sqlmap: heaviest + lowest-yield on these params, and versions <1.11 crash on Python >=3.12
  # (removed ssl.PROTOCOL_TLSv1). One thread, 1s delay (conservative), time-boxed; if it
  # throws, skip cleanly so a broken sqlmap never pollutes the output.
  if command -v sqlmap >/dev/null; then
    run_to 1200 sqlmap -m "$DIR/inject_urls.txt" --batch --smart --random-agent \
      --level 1 --risk 1 --threads 1 --delay 1 --timeout 15 --retries 1 \
      --output-dir "$OUT/sqlmap" > "$OUT/sqlmap.log" 2>&1
    if grep -qiE 'unhandled exception|^Traceback|AttributeError' "$OUT/sqlmap.log"; then
      echo "  sqlmap: incompatible with this environment (details in out/sqlmap.log) — skipped; nuclei -dast covers SQLi"
    else
      echo "  sqlmap: done -> out/sqlmap/"
    fi
  fi
else
  echo "  (no real-parameter URLs — injection fuzzing skipped)"
fi

# 3. GraphQL introspection — one POST per endpoint; is the whole schema public?
if [[ -s "$DIR/graphql_endpoints.txt" ]]; then
  while read -r g; do
    [[ "$g" =~ ^#|^$ ]] && continue
    echo "--- $g"
    curl -s ${CURL_TLS[@]+"${CURL_TLS[@]}"} -X POST "$g" -H 'Content-Type: application/json' \
      -A "$UA" --data '{"query":"query{__schema{types{name}}}"}' -m 15 | head -c 400; echo
    sleep "$SLEEP"
  done < "$DIR/graphql_endpoints.txt"
fi

echo "done — results in $OUT"
'''


if __name__ == "__main__":
    main()
