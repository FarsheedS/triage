#!/usr/bin/env bash
# selftest.sh — QA harness for the triage automation. Checks INVARIANTS (not target-specific
# numbers), so it is valid on any recon dir and stays true as the data changes.
#
#   triage/selftest.sh <recon_results_dir>
#
# Verifies: everything compiles/parses, the fast path is deterministic and quick, bad input is
# rejected cleanly, re-runs don't duplicate, every flag routes, tools degrade gracefully when
# absent, and the generated active script is cwd-independent. Exits non-zero if any check fails.
set -uo pipefail

RECON="${1:?usage: selftest.sh <recon_results_dir>}"
RECON="$(cd "$RECON" && pwd)"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"; rm -rf "$HERE/lib/__pycache__"' EXIT
PASS=0 FAIL=0
ok()   { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
no()   { FAIL=$((FAIL+1)); printf '  \033[31m✗ FAIL\033[0m %s\n' "$*"; }
md5f() { if [ "$1" = "-" ]; then cat | md5 -q 2>/dev/null || md5sum | cut -d' ' -f1; else md5 -q "$1" 2>/dev/null || md5sum "$1" 2>/dev/null | cut -d' ' -f1; fi; }  # mac/linux

echo "── static: compile + parse ──"
if find "$HERE/lib" -name '*.py' -exec python3 -m py_compile {} + 2>/dev/null; then ok "all Python compiles"; else no "Python compile error"; fi
sherr=0; for f in "$HERE/run.sh" "$HERE"/lib/*.sh; do bash -n "$f" || sherr=1; done
[ "$sherr" = 0 ] && ok "all shell parses" || no "shell parse error"
rm -rf "$HERE/lib/__pycache__"

# A live scan keeps writing to the recon dir. The checks that need identical inputs
# (determinism, idempotent re-run, speed, stale-output cleanup) run on a frozen copy of
# just the files triage reads (about 30 MB here), not on the moving directory.
FROZEN="$TMP/frozen"; mkdir -p "$FROZEN"
( cd "$RECON" && find phase1 final -type f \( -name 'httpx_results_*.json' -o -name 'canonical_dns.tsv' -o -name 'live_subdomains_*.txt' -o \
    -name 'all_subdomains_*.txt' -o -name 'discovered_urls.txt' -o -name 'waymore_urls.txt' -o -name 'javascript_assets.txt' -o \
    -name 'stage_truncations.txt' -o -name 'root_domains.txt' \) -print 2>/dev/null ) | while IFS= read -r f; do
    [[ -f "$RECON/$f" ]] || continue
    mkdir -p "$FROZEN/$(dirname "$f")"; cp "$RECON/$f" "$FROZEN/$f"
done
n_frozen=$(find "$FROZEN" -type f | wc -l | tr -d ' ')
[[ "$n_frozen" -gt 0 ]] && ok "frozen copy of the recon inputs for the repeatable checks ($n_frozen file(s))" || no "frozen copy is empty"

echo "── determinism: two fast-path runs must be byte-identical ──"
A="$TMP/a"; B="$TMP/b"
"$HERE/run.sh" "$FROZEN" --no-scans --out "$A" >/dev/null 2>&1
"$HERE/run.sh" "$FROZEN" --no-scans --out "$B" >/dev/null 2>&1
det=1
norm_report() { sed -E 's/^_[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2} ·/_<timestamp> ·/' "$1" | md5f -; }
for rel in signals.tsv paths.csv RANKING.md REPORT.md gaps.md ASSETS.md \
           brute/inject_urls.txt brute/probe_unauth.txt brute/commands.sh; do
  [ -e "$A/$rel" ] || continue
  if [ "$rel" = "REPORT.md" ]; then
    [ "$(norm_report "$A/$rel")" = "$(norm_report "$B/$rel")" ] || { no "non-deterministic: $rel"; det=0; }
  else
    [ "$(md5f "$A/$rel")" = "$(md5f "$B/$rel")" ] || { no "non-deterministic: $rel"; det=0; }
  fi
done
[ "$det" = 1 ] && ok "all core outputs identical across runs"

echo "── speed: fast path should be quick (< 30s) ──"
t0=$(date +%s); "$HERE/run.sh" "$FROZEN" --no-scans --out "$TMP/s" >/dev/null 2>&1; t1=$(date +%s)
[ $((t1-t0)) -lt 30 ] && ok "fast path $((t1-t0))s" || no "fast path slow: $((t1-t0))s"

echo "── robustness ──"
"$HERE/run.sh" "$TMP" --no-scans >/dev/null 2>&1; [ $? -eq 1 ] && ok "invalid recon dir → exit 1" || no "invalid dir not rejected"
E="$TMP/empty"; mkdir -p "$E/final" "$E/results/x.ir"; : > "$E/final/final_all_domains.txt"; : > "$E/final/final_httpx_metadata.json"
"$HERE/run.sh" "$E" --no-scans --out "$TMP/eo" >/dev/null 2>&1 && ok "empty inputs → no crash" || no "crashed on empty inputs"
n1=$(wc -l < "$A/signals.tsv")
"$HERE/run.sh" "$FROZEN" --no-scans --out "$A" >/dev/null 2>&1; n2=$(wc -l < "$A/signals.tsv")
[ "$n1" = "$n2" ] && ok "idempotent re-run (signals stable: $n1)" || no "re-run duplicated signals: $n1 → $n2"
"$HERE/run.sh" "$RECON" --bogus-flag >/dev/null 2>&1; [ $? -eq 2 ] && ok "unknown flag → exit 2" || no "bad flag not rejected"
"$HERE/run.sh" "$RECON" --no-scans --rate-limit 0 --out "$TMP/badrate" >/dev/null 2>&1; [ $? -eq 2 ] && ok "rate-limit 0 → exit 2" || no "bad rate limit not rejected"
"$HERE/run.sh" "$RECON" --no-scans --config "$TMP/nope.yaml" --out "$TMP/badcfg" >/dev/null 2>&1; [ $? -eq 2 ] && ok "missing config → exit 2" || no "missing config not rejected"
"$HERE/run.sh" "$RECON" --probe-limit abc --out "$TMP/badlimit" >/dev/null 2>&1; [ $? -eq 2 ] && ok "bad --probe-limit → exit 2 (before any network stage)" || no "bad probe limit not rejected"
grep -q -- '--headless' "$HERE/run.sh" && grep -q -- '-headless' "$HERE/lib/run_nuclei.sh" && ok "--headless is routed to nuclei (opt-in)" || no "--headless not routed"
# scope-roots must restrict active-stage target planning/quick checks (here: ranking input list)
# A stage skipped in this run must not leave the previous run's findings behind.
printf 'stale\n' > "$A/signals.probe.tsv"; printf 'stale\n' > "$A/js_endpoints.tsv"; printf 'stale\n' > "$A/signals.nuclei.tsv"
mkdir -p "$A/secrets" "$A/sourcemaps" "$A/checks"
"$HERE/run.sh" "$FROZEN" --no-scans --out "$A" >/dev/null 2>&1
[[ ! -d "$A/checks" && ! -e "$A/signals.probe.tsv" && ! -e "$A/js_endpoints.tsv" && ! -e "$A/signals.nuclei.tsv" && ! -d "$A/secrets" && ! -d "$A/sourcemaps" ]] \
  && ok "a skipped stage removes its stale outputs on re-run" || no "stale stage outputs survive a re-run"
grep -q 'No scans were run' "$A/RUN-NOTES.txt" && grep -q 'Run notes' "$A/REPORT.md" \
  && ok "skipped/failed stages are disclosed in RUN-NOTES.txt and the report" || no "run notes missing"
grep -q 'TRIAGE_SCOPE_ROOTS' "$HERE/run.sh" && ok "scope-roots wired into stages" || no "scope-roots not wired"
# Recon tool is open: all template classes run (no http-only / no-OAST hard limit).
! grep -q -- '-pt http' "$HERE/lib/run_nuclei.sh" && ! grep -q -- ' -ni' "$HERE/lib/run_nuclei.sh" && ok "nuclei open (all protocols, OAST allowed)" || no "nuclei still hard-restricted"

echo "── planner: curated core is selected by config and never crowded out ──"
plan_out=$(python3 -I - "$HERE" "$TMP/planmain" <<'PY' 2>&1
import sqlite3, sys
from pathlib import Path
HERE = Path(sys.argv[1])
WORK = Path(sys.argv[2])
sys.path.insert(0, str(HERE / "lib"))
import common as C
import plan_targets as P

WORK.mkdir(parents=True, exist_ok=True)
DB = WORK / "index.db"
DB.unlink(missing_ok=True)
con = sqlite3.connect(DB)
con.execute("CREATE TABLE templates (id TEXT, path TEXT, severity TEXT, protocol TEXT, cvss REAL, product TEXT, vendor TEXT, strength TEXT, cve TEXT)")
con.execute("CREATE TABLE tags (tag TEXT, path TEXT)")
rows = [  # path, severity, protocol, cvss, strength, tags
    ("exposures/logs/git-exposure.yaml", "medium", "http", 5.3, "normal", ["exposure", "creds-stuffing-free"]),
    ("exposures/files/core-dump.yaml", "medium", "http", 5.3, "normal", []),
    ("exposures/files/z.yaml", "critical", "http", 10, "strong", ["exposure"]),
    ("exposures/files/a.yaml", "info", "http", 0, "normal", ["exposure"]),
    ("misconfig/panel.yaml", "low", "http", 3, "normal", ["panel", "takeover"]),
    ("cve/dos.yaml", "high", "http", 8, "normal", ["exposure", "dos"]),
    ("local/x.yaml", "high", "file", 9, "normal", ["exposure"]),
    ("local/c.yaml", "high", "code", 9, "normal", ["exposure"]),
    ("fuzz/dast/x.yaml", "high", "http", 9, "normal", ["exposure"]),
    ("detect/x.yaml", "info", "http", 0, "detect", ["exposure"]),
    ("osint/x.yaml", "info", "http", 0, "normal", ["exposure", "osint"]),
    ("stuff/x.yaml", "info", "http", 0, "normal", ["exposure", "creds-stuffing"]),
    ("k8s/dashboard.yaml", "medium", "http", 5, "normal", ["kubernetes"]),
    ("takeovers/x.yaml", "info", "http", 0, "normal", ["takeover", "panel"]),
    ("default-logins/vendor/x.yaml", "critical", "http", 9, "normal", ["default-login"]),
    ("technologies/wp-user-enum.yaml", "info", "http", 0, "strong", ["wordpress"]),
    ("cves/2021/CVE-9.yaml", "critical", "http", 10, "strong", ["exposure", "wordpress", "cve"]),
    ("fuzz/backup.yaml", "high", "http", 9, "normal", ["exposure", "fuzz"]),
    ("oob/x.yaml", "medium", "http", 5, "oob", ["exposure"]),
] + [(f"cves/2021/CVE-{i}.yaml", "high", "http", 9, "normal", ["wordpress", "cve"]) for i in range(10)]
for path, sev, proto, cvss, st, tags in rows:
    con.execute("INSERT INTO templates VALUES (?,?,?,?,?,?,?,?,?)", (path, path, sev, proto, cvss, "wordpress" if "wordpress" in tags else "", "", st, ""))
    for t in tags:
        con.execute("INSERT INTO tags VALUES (?,?)", (t, path))

cfg = C.simple_yaml(HERE / "config" / "tech_map.yaml")
excluded = {r[0] for r in con.execute(
    "SELECT DISTINCT path FROM tags WHERE tag IN (%s)" % ",".join("?" * len(cfg["exclude_tags"])),
    [t.lower() for t in cfg["exclude_tags"]])}
detect = {r[0] for r in con.execute("SELECT path FROM templates WHERE strength='detect'")}

def allowed(sev, proto, path):
    return (C.sev_rank(sev) <= C.sev_rank("info") and proto not in cfg["exclude_protocols"]
            and path not in excluded and path not in detect
            and not any(d.lower() in path.lower() for d in cfg["deny_templates"]))

pool = P.build_generic_pool(
    con, [t.lower() for t in cfg["generic_tags"]], allowed,
    ["/exposures/logs/git-exposure.yaml", "/exposures/files/core-dump.yaml", "/does/not/exist.yaml"])
core, takeover, rest = pool["core"], pool["takeover"], pool["rest"]
core_paths = {r[1] for r in core}
all_paths = core_paths | {r[1] for r in takeover} | {r[1] for r in rest}
# Core = exactly the config entries that resolve, one of which carries no generic tag.
assert core_paths == {"exposures/logs/git-exposure.yaml", "exposures/files/core-dump.yaml"}, core_paths
assert "exposures/files/z.yaml" in all_paths and "exposures/files/z.yaml" not in core_paths, \
    "a strong CVSS-10 template must not count as core"
assert {r[1] for r in takeover} == {"takeovers/x.yaml", "misconfig/panel.yaml"}, takeover
assert "misconfig/panel.yaml" in all_paths and "takeover" in [t.lower() for t in cfg["generic_tags"]]
for bad in ("cve/dos.yaml", "local/x.yaml", "local/c.yaml", "fuzz/dast/x.yaml", "detect/x.yaml",
            "osint/x.yaml", "stuff/x.yaml"):
    assert bad not in all_paths, f"excluded template selected: {bad}"
assert pool["unresolved"] == ["/does/not/exist.yaml"], pool["unresolved"]
# Among the extras, checks that fit any host come before CVE templates and before
# default logins for specific appliances.
n_fit = sum(1 for r in rest if "exposures/" in r[1] or "misconfiguration/" in r[1])
assert n_fit and not any("cves/" in r[1] or "default-logins/" in r[1] for r in rest[:n_fit]), rest
assert "cves/" in rest[-1][1], rest[-1]                     # CVE checks come last
dl = next(r for r in rest if "default-logins" in r[1])
first_cve = next(r for r in rest if "cves/" in r[1])
assert dl[0][1] == 0 and first_cve[0][1] == 1 and first_cve > dl, (dl, first_cve)

kw = dict(min_sev="info", exclude_proto=cfg["exclude_protocols"], deny=cfg["deny_templates"],
          excluded_paths=excluded, detect_paths=detect)
# A CDN-fronted WordPress host gets exactly the core for the generic part.
chosen, _ = P.query_templates(con, products={"wordpress"}, tags=set(), hostname_tags=set(),
                              generic_pool=pool, generic_core_only=True, cap_generic=75, **kw)
assert {v[1] for v in chosen.values() if v[1].startswith("generic")} == {"generic-core"}, chosen
assert "takeovers/x.yaml" not in chosen
# The cap can never cut into the core.
chosen, _ = P.query_templates(con, products=set(), tags=set(), hostname_tags=set(),
                              generic_pool=pool, generic_core_only=True, cap_generic=5, **kw)
assert {k for k, v in chosen.items() if v[1] == "generic-core"} == core_paths, chosen
# A self-hosted host gets the whole generic set, core ranked first.
chosen, _ = P.query_templates(con, products=set(), tags=set(), hostname_tags=set(),
                              generic_pool=pool, generic_core_only=False, cap_generic=500, **kw)
assert {k for k, v in chosen.items() if v[1].startswith("generic")} == all_paths
assert min(r[2][0] for r in chosen.values() if r[1] == "generic-core") == 0
# With a CNAME to a takeover-prone platform the takeover templates follow the core.
chosen, _ = P.query_templates(con, products=set(), tags=set(), hostname_tags=set(),
                              generic_pool=pool, generic_core_only=False, takeover_first=True,
                              cap_generic=len(core) + 2, **kw)
assert "takeovers/x.yaml" in chosen, "takeover templates must follow the core for CNAME-prone hosts"
# A known product gets its own checks (user enumeration, panels) before its CVEs.
spec = {p: ("x", "product:wordpress", (0, 0, 0 if "technologies/" in p else 1, -9, 1, p))
        for p in ["technologies/wp-user-enum.yaml"] + [f"cves/2021/CVE-{i}.yaml" for i in range(10)]}
kept = P.apply_budget(spec, cap=5, cap_specific=80)
chosen, _ = P.query_templates(con, products=set(), tags={"wordpress"}, hostname_tags=set(), **kw)
ranked_names = sorted(chosen, key=lambda k: chosen[k][2])
assert ranked_names[0] == "technologies/wp-user-enum.yaml", ranked_names[:3]
assert all("technologies/" in k or "cves/" in k for k in ranked_names[:2]), ranked_names[:4]
assert "technologies/wp-user-enum.yaml" in dict(kept) and len(kept) == 5, kept
# Hostname tags: whole labels only.
assert P.is_self_hosted("npm.mcdonalds.com", True) and P.is_self_hosted("k8s-a.mcdonalds.com", True)
assert not P.is_self_hosted("minions.mcdonalds.com", True) and not P.is_self_hosted("cdn.mcdonalds.com", True)
# The per-host cap never drops a core template; specific templates yield instead.
specific = {f"cve/c{i}.yaml": ("high", "product:wordpress", (0, 0, 0, -9, 1, f"cve/c{i}.yaml")) for i in range(10)}
core_sel = {r[1]: (r[2], r[3], r[0]) for r in core}
kept = P.apply_budget({**specific, **core_sel}, cap=5, cap_specific=80)
assert len(kept) == 5 and sum(1 for p, v in kept if v[1] == "generic-core") == len(core), kept
kept = P.apply_budget({**specific, **core_sel}, cap=500, cap_specific=4)
assert len(kept) == 4 + len(core), kept
# The same rule through the real entry point: a CDN-fronted host with no telling name
# gets exactly the core; a self-hosted host gets the full generic set.
import json, subprocess
WORK.mkdir(parents=True, exist_ok=True)
recon = WORK / "recon" / "phase1" / "app.example.com"
recon.mkdir(parents=True, exist_ok=True)
(recon / "httpx_results_round1.json").write_text("\n".join(json.dumps(r) for r in (
    {"url": "https://cdn.app.example.com", "host": "cdn.app.example.com", "status_code": 200, "cdn": True, "tech": []},
    # httpx often reports an Akamai edge as `cdn: false`; the server header says otherwise.
    {"url": "https://edge403.app.example.com", "host": "edge403.app.example.com", "status_code": 403,
     "cdn": False, "webserver": "AkamaiGHost", "tech": []},
    {"url": "https://self.app.example.com", "host": "self.app.example.com", "status_code": 200, "cdn": False, "tech": []},
)) + "\n")
(WORK / "final").mkdir(exist_ok=True)
(WORK / "final" / "final_httpx_metadata.json").write_text("")
con.commit()
res = subprocess.run([sys.executable, "-I", str(HERE / "lib" / "plan_targets.py"), str(WORK / "recon"),
                "--db", str(WORK / "index.db"), "--config", str(HERE / "config" / "tech_map.yaml"),
                "--out", str(WORK / "out")], capture_output=True, timeout=60)
assert res.returncode == 0, res.stderr.decode(errors="replace")
plan = {}
plan_noisy = {}
for line in (WORK / "out" / "nuclei" / "target_plan.tsv").read_text().splitlines()[1:]:
    tpl, hosts, sev, strength, reason, noisy = line.split("\t")
    for h in hosts.split(","):
        plan.setdefault(h, {})[tpl] = reason
        if noisy == "yes":
            plan_noisy[tpl] = True
cdn, selfh = plan["cdn.app.example.com"], plan["self.app.example.com"]
assert set(cdn) == core_paths and set(cdn.values()) == {"generic-core"}, cdn
assert set(core_paths) <= set(selfh) and len(selfh) > len(cdn), (len(selfh), len(cdn))
edge = plan["edge403.app.example.com"]
assert set(edge) == core_paths, ("CDN-fronted 403 host must get the core only", sorted(edge))
# Noisy templates stay in the plan, split into noisy-* groups; normal groups never carry them.
plan_dir = WORK / "out" / "nuclei" / "plan"
noisy_tpls = set()
for f in plan_dir.glob("noisy-*.templates.txt"):
    noisy_tpls |= set(f.read_text().split())
assert {"default-logins/vendor/x.yaml", "fuzz/backup.yaml", "oob/x.yaml"} <= noisy_tpls, noisy_tpls
for f in plan_dir.glob("*.templates.txt"):
    if not f.name.startswith("noisy-"):
        assert not (set(f.read_text().split()) & noisy_tpls), f"normal group carries noisy templates: {f}"
assert any(f.name.startswith("noisy-") and "self.app.example.com" in f.read_text()
           for f in plan_dir.glob("noisy-*.targets.txt")), "self-hosted host's noisy group missing"
assert {"default-logins/vendor/x.yaml", "fuzz/backup.yaml", "oob/x.yaml"} <= set(plan_noisy), sorted(plan_noisy)
assert not (set(plan_noisy) & core_paths), plan_noisy
tpl_rows = [l.split("\t") for l in (WORK / "out" / "nuclei" / "target_plan.tsv").read_text().splitlines()]
assert all(len(r) == 6 for r in tpl_rows), "target_plan.tsv must have 6 columns"
print("PLAN-OK")
PY
)
[[ "$plan_out" == *PLAN-OK* ]] && ok "core = config entries only; exclusions hold; cap never drops the core" || no "planner: $plan_out"

echo "── result correctness: local-only and DoS templates are never selected ──"
python3 -I -c '
import sys; sys.path.insert(0, sys.argv[1]); import common
c = common.simple_yaml(__import__("pathlib").Path(sys.argv[2]))
pr = set(c.get("exclude_protocols", [])); tg = set(c.get("exclude_tags", []))
print("CFG-OK" if ({"file", "code"} <= pr and "dos" in tg) else "CFG-BAD")' "$HERE/lib" "$HERE/config/tech_map.yaml" | grep -q CFG-OK \
  && ok "config excludes file/code protocols and dos tags" || no "config lets local/DoS templates through"
# One source of truth: run.sh hands the config's exclusions to the executor, and the
# executor's standalone defaults equal them.
cfg_ex=$(python3 -I -c '
import sys; sys.path.insert(0, sys.argv[1]); import common
c = common.simple_yaml(__import__("pathlib").Path(sys.argv[2]))
print(",".join(c["exclude_tags"]), ",".join(c["exclude_protocols"]))' "$HERE/lib" "$HERE/config/tech_map.yaml")
cfg_tags="${cfg_ex%% *}"; cfg_proto="${cfg_ex##* }"
grep -q -- '--exclude-tags "$EX_TAGS" --exclude-protocols "$EX_PROTO"' "$HERE/run.sh" \
  && ok "run.sh passes the config exclusions to the executor" || no "executor exclusions can drift from the config"
def_tags=$(sed -n 's/^EX_TAGS="\(.*\)" EX_PROTO=.*/\1/p' "$HERE/lib/run_nuclei.sh")
def_proto=$(sed -n 's/^EX_TAGS=".*" EX_PROTO="\(.*\)"$/\1/p' "$HERE/lib/run_nuclei.sh")
[[ "$def_tags" == "$cfg_tags" && "$def_proto" == "$cfg_proto" ]] \
  && ok "executor standalone defaults equal the config" || no "executor defaults ($def_tags / $def_proto) differ from config ($cfg_tags / $cfg_proto)"
grep -q -- '-ept "$EX_PROTO"' "$HERE/lib/run_nuclei.sh" && grep -q -- '-etags "$EX_TAGS"' "$HERE/lib/run_nuclei.sh" \
  && ok "nuclei executor applies the exclusions" || no "executor does not apply the exclusions"
! grep -vE '^[[:space:]]*#' "$HERE/lib/run_nuclei.sh" | grep -qE -- ' -(severity|pt|ni)( |$)' \
  && ok "nuclei executor adds no severity/protocol/network filter of its own" || no "executor restricts the plan"
# Noisy-rate-limit wiring: validated in run.sh, clamped in the executor, passed to nuclei.
"$HERE/run.sh" "$RECON" --no-scans --noisy-rate-limit 0 --out "$TMP/badnoisy" >/dev/null 2>&1; [ $? -eq 2 ] \
  && ok "--noisy-rate-limit 0 → exit 2" || no "bad noisy rate not rejected"
grep -q -- '--noisy-rate-limit "$NOISY_RATE"' "$HERE/run.sh" && grep -q -- '--noisy-rate-limit' "$HERE/lib/run_nuclei.sh" \
  && ok "run.sh routes --noisy-rate-limit to the executor" || no "--noisy-rate-limit not routed"
[[ "$(sed -n 's/^.*NOISY_RATE="${NOISY_RATE:-\([0-9]*\)}".*$/\1/p' "$HERE/lib/run_nuclei.sh")" == "5" ]] \
  && ok "executor noisy-rate default is 5" || no "executor noisy-rate default wrong"
grep -q 'COMMON_NOISY=.*-rate-limit "$NOISY_RATE"' "$HERE/lib/run_nuclei.sh" \
  && ok "noisy groups run at the noisy rate, not the global rate" || no "noisy groups not throttled"

echo "── sensitive-path probe: signature match only, soft-404 is not an exposure ──"
PT="$TMP/probe"; mkdir -p "$PT/bin" "$PT/recon/phase1/app.example.com" "$PT/hunt"
cat > "$PT/bin/curl" <<'FAKECURL'
#!/usr/bin/env bash
out=""; w=""; url=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -w) w="$2"; shift ;;
    -A|--max-time|--max-filesize|--proto) shift ;;
    *) url="$1" ;;
  esac; shift
done
case "$url" in
  */.git/HEAD) printf 'ref: refs/heads/main\n' > "$out"; printf '200\ttext/plain\t21' ;;
  */.env.local) printf 'APP_ENV=production\nDB_PASSWORD=hunter2\n' > "$out"; printf '200\ttext/plain\t40' ;;
  */.env.production) printf '<html><body>\n<h1>Config</h1>\nAPP_ENV=production\nDB_PASSWORD=hunter2\n</body></html>\n' > "$out"; printf '200\ttext/html\t80' ;;
  */.env|*/actuator/env) printf '<html>catch-all page</html>\n' > "$out"; printf '200\ttext/html\t26' ;;
  https://app.example.com/api-docs) printf '{\n  "openapi": "3.0.0",\n  "paths": {}\n}\n' > "$out"; printf '200\tapplication/json\t44' ;;
  */server-status) printf '' > "$out"; printf '000\t\t0000\t-\t0' ;;   # curl's failed -w output, printed twice
  *) : > "$out"; printf '404\ttext/html\t0' ;;
esac
FAKECURL
chmod +x "$PT/bin/curl"
printf 'https://app.example.com/\nhttps://app.example.com/app?x=1\nhttps://app.example.com:443/\n' > "$PT/recon/phase1/app.example.com/live_subdomains_final.txt"
# No signals.tsv here on purpose: a standalone probe must still select its hosts.
PATH="$PT/bin:$PATH" bash "$HERE/lib/sensitive_probe.sh" "$PT/recon" "$PT/hunt" --rate-limit 5000 >/dev/null 2>&1
P_TSV="$PT/hunt/checks/sensitive_paths.tsv"
n_exp=$(awk -F'\t' 'NR>1 && $6=="exposed"' "$P_TSV" | wc -l | tr -d ' ')
n_soft=$(awk -F'\t' 'NR>1 && $6=="200-no-signature"' "$P_TSV" | wc -l | tr -d ' ')
n_bad=$(awk -F'\t' 'NF!=6' "$P_TSV" | wc -l | tr -d ' ')
n_rows=$(awk 'NR>1' "$P_TSV" | wc -l | tr -d ' ')
n_hosts=$(cut -f1 "$P_TSV" | grep -v '^host$' | sort -u | wc -l | tr -d ' ')
[[ "$n_exp" == "3" && "$n_soft" == "3" ]] && ok "probe reports 3 real exposures (.git/HEAD, .env.local, pretty-printed api-docs), ignores 3 soft-404 pages" \
  || no "probe miscounted: exposed=$n_exp soft=$n_soft"
exp_labels=$(awk -F'\t' 'NR>1 && $6=="exposed" {print $2}' "$P_TSV" | sort | tr '\n' ' ')
[[ "$exp_labels" == "/.env.local /.git/HEAD /api-docs " ]]
[[ "$n_bad" == "0" ]] && ok "every probe row has 6 fields (failed curl output handled)" || no "$n_bad malformed probe row(s)"
grep -q '000' <(awk -F'\t' 'NR>1 && $2=="/server-status"' "$P_TSV") && ok "a failed request is recorded as no-response (000)" || no "failed curl request not recorded as 000"
[[ "$n_hosts" == "1" ]] && ok "one host probed once (path, query and default port stripped)" || no "host duplicated: $n_hosts"
cut -f3 "$PT/hunt/signals.probe.tsv" | grep -qx 'https://app.example.com' \
  && ok "probe exposure becomes a signal" || no "probe signal missing"
ls "$PT/hunt/checks"/.probe_* >/dev/null 2>&1 && no "probe left temp files behind" || ok "probe leaves no temp files"
PATH="$PT/bin:$PATH" bash "$HERE/lib/sensitive_probe.sh" "$PT/recon" "$PT/hunt" --limit 0 >/dev/null 2>&1
ls "$PT/hunt/checks"/.probe_* >/dev/null 2>&1 && no "--limit 0 left temp files behind" || ok "--limit 0 disables the probe cleanly"
# Host order uses the root status httpx already saw: a 403 host goes after a 200 one
# even when its name would otherwise sort first.
PS="$TMP/probeorder"; mkdir -p "$PS/recon/phase1/app.example.com" "$PS/hunt" "$PS/checks"
printf 'https://www.app.example.com/\nhttps://aaa.app.example.com/\n' > "$PS/recon/phase1/app.example.com/live_subdomains_final.txt"
printf 'severity\tcategory\ttarget\tevidence\taction\nlow\torigin-direct\taaa.app.example.com\tHTTP 403, not behind CDN (server: x)\t-\nlow\torigin-direct\twww.app.example.com\tHTTP 200, not behind CDN (server: x)\t-\n' > "$PS/hunt/signals.tsv"
PATH="$PT/bin:$PATH" bash "$HERE/lib/sensitive_probe.sh" "$PS/recon" "$PS/hunt" --rate-limit 5000 --limit 1 >/dev/null 2>&1
probed=$(cut -f1 "$PS/hunt/checks/sensitive_paths.tsv" | grep -v '^host$' | sort -u)
[[ "$probed" == "https://www.app.example.com" ]] && ok "probe spends --limit on the host whose root answers 200, not the 403 one" \
  || no "probe host order ignores the root status: probed $probed"

echo "── skim: path and takeover signals without false positives ──"
skim_out=$(python3 -I - "$HERE/lib" "$TMP" <<'PY' 2>&1
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import common as C, skim as S

class Sig(list):
    path = Path(sys.argv[2]) / "cname_records_test.tsv"
    def add(self, sev, cat, target, evidence, action=""):
        self.append((sev, cat, target, evidence))
def paths(urls, host="a.example.com"):
    sig = Sig()
    rows = S.emit_path_signals(urls, {u: "t" for u in urls}, sig, {host}, ("example.com",))
    return sig, rows

H = "https://a.example.com"
_, rows = paths([H + "/settings.environment"])
assert rows == [], "settings.environment must not match .env"
_, rows = paths([H + "/config/.env?x=1"])
assert [r["label"] for r in rows] == ["dotenv"], rows
_, rows = paths([H + "/api/v1/users.js"])
assert rows == [], "static assets carry no interesting path"
sig, _ = paths([H + "/login?next=https://evil.example"])
kinds = [s[1] for s in sig]
assert kinds.count("redirect-param") == 1 and "interesting-path" not in kinds, kinds
assert [(s[0], s[1]) for s in sig if s[1] == "auth-flow"] == [("medium", "auth-flow")], "a lone login page is medium"
sig, _ = paths([H + "/oauth/authorize?client_id=1"])
assert [(s[0], s[1]) for s in sig if s[1] == "auth-flow"] == [("high", "auth-flow")]
assert not [s for s in sig if s[1] == "interesting-path"], "auth endpoints are reported once, by auth-flow"
# Hostname hints match whole labels.
for host, frag, want in (("dev2.app.example.com", "dev", True), ("wp-admin.example.com", "wp-", True),
                         ("digital.example.com", "git", False), ("contest.example.com", "test", False),
                         ("device.example.com", "dev", False), ("x.example.com", ".", False), ("x.example.com", "", False)):
    assert C.name_has(host, frag) is want, (host, frag)
sig = Sig()
S.emit_asset_signals([
    {"host": "orphan.example.com", "status_code": 404, "title": "Heroku | No such app", "tech": []},
    {"host": "orphan503.example.com", "status_code": 503, "title": "web host not found", "tech": []},
    {"host": "home.example.com", "status_code": 200, "title": "Heroku app site", "tech": []},
    {"host": "minions.example.com", "status_code": 200, "title": "x", "tech": []},
    {"host": "phpmyadmin.example.com", "status_code": 200, "title": "x", "tech": []},
], sig)
tk = [s for s in sig if s[1] == "takeover"]
assert sorted((t[0], t[2]) for t in tk) == [("critical", "orphan.example.com"), ("critical", "orphan503.example.com")], tk
names = [s[2] for s in sig if s[1] == "interesting-hostname"]
assert [(s[0], s[2]) for s in sig if s[1] == "interesting-hostname"] == [("high", "phpmyadmin.example.com")], names
# A resolving CNAME to a takeover-prone platform is a medium lead; a load balancer is not a candidate.
assert S.cname_class("app.example.com.herokudns.com") == "prone"
assert S.cname_class("x.us-east-1.elb.amazonaws.com") == "infra" and S.cname_class("a.b.github.io") == "prone"
sig, gaps = Sig(), []
S.emit_takeover(Path("/nonexistent"), Path("/nonexistent"), sig, gaps, ("example.com",), [
    {"host": "app.example.com", "cname": ["app.example.com.herokudns.com"]},
    {"host": "lb.example.com", "cname": ["x.us-east-1.elb.amazonaws.com"]},
])
got = sorted((s[0], s[1], s[2]) for s in sig if s[1] == "cname-third-party")
assert got == [("medium", "cname-third-party", "app.example.com")], got
sig = Sig()
S.emit_asset_signals([
    {"host": "files.app.example.com", "status_code": 200, "title": "McDonald's Corporation", "tech": ["Progress MOVEit"], "cdn": False},
    {"host": "ispms.app.example.com", "status_code": 200, "title": "E-Business Suite Home Page Redirect", "tech": [], "cdn": False},
    {"host": "fw.app.example.com", "status_code": 302, "title": "", "tech": ["Fortinet", "FortiGate"], "cdn": False},
    {"host": "plain.app.example.com", "status_code": 200, "title": "Welcome", "tech": [], "cdn": True},
    {"host": "stage.app.example.com", "status_code": 403, "title": "Access Denied", "tech": [], "cdn": True},
    {"host": "grafana.app.example.com", "status_code": 403, "title": "Access Denied", "tech": [], "cdn": True},
], sig)
prods = sorted(s[2] for s in sig if s[1] == "interesting-product")
assert prods == ["files.app.example.com", "fw.app.example.com", "ispms.app.example.com"] and all(
    s[0] == "high" for s in sig if s[1] == "interesting-product"), prods
assert [(s[0], s[2]) for s in sig if s[1] == "live-host"] == [("low", "plain.app.example.com")], sig
waf = sorted((s[1], s[0], s[2]) for s in sig if s[1].startswith("waf-blocked"))
assert waf == [("waf-blocked-interesting", "high", "grafana.app.example.com"),
                ("waf-blocked-nonprod", "medium", "stage.app.example.com")], waf
# Claimable services inside a platform the infrastructure rule also names are still prone.
assert S.cname_class("d-x.execute-api.eu-central-1.amazonaws.com") == "prone"
assert S.cname_class("s3-website-eu-west-1.amazonaws.com") == "prone" and S.cname_class("x.azureedge.net") == "prone"
assert S.cname_class("lb.us-east-1.elb.amazonaws.com") == "infra"
print("SKIM-OK")
PY
)
[[ "$skim_out" == *SKIM-OK* ]] && ok "path signals exact; redirect counted once; orphan title, hostnames and CNAMEs classified" || no "skim: $skim_out"

echo "── quick checks: interesting names are probed first, whole labels only ──"
QO="$TMP/qorder"; mkdir -p "$QO"; TAB=$'\t'
printf '%s\n' https://www.example.com/ https://admin.example.com/ https://device.example.com/ \
  https://qa2.example.com/ https://phpmyadmin.example.com/ > "$QO/hosts.txt"
# Run the script's own ordering block (between its two markers) on the fixture.
awk '/^QC_ORDERED=/{f=1;next} /^HOSTS_FILE="\$QC_ORDERED"/{f=0} f' "$HERE/lib/quickchecks.sh" > "$QO/block.sh"
( cd "$QO" && OUT="$QO" QC_ORDERED="$QO/.qc_ordered.txt" HOSTS_FILE="$QO/hosts.txt" TAB="$TAB" \
    bash "$QO/block.sh" ) >/dev/null 2>&1
order=$(cut -d/ -f3 "$QO/.qc_ordered.txt" | tr '\n' ' ')
[[ "$order" == "admin.example.com phpmyadmin.example.com qa2.example.com device.example.com www.example.com " ]] \
  && ok "ordering: tooling names, then non-prod, then the rest; device is not dev" || no "quick-check ordering wrong: $order"
# An off-host sitemap advertised in robots.txt is skipped with a heads-up (never fetched).
QS="$TMP/qscope"; mkdir -p "$QS/bin" "$QS/recon/final" "$QS/hunt"
printf 'https://app.example.com/\n' > "$QS/recon/final/final_live_web_servers.txt"
cat > "$QS/bin/curl" <<'FAKEQS'
#!/usr/bin/env bash
url="${@: -1}"
case "$url" in
  *robots.txt) printf 'User-agent: *\nDisallow: /admin\nSitemap: https://other.example.org/sitemap.xml\n' ;;
  *other.example.org*) printf '<urlset><url><loc>https://other.example.org/leak</loc></url></urlset>\n' ;;
  *sitemap.xml) printf '<urlset><url><loc>https://app.example.com/home</loc></url></urlset>\n' ;;
  *) printf '' ;;
esac
FAKEQS
chmod +x "$QS/bin/curl"
qs_out=$(TRIAGE_SCOPE_ROOTS=app.example.com PATH="$QS/bin:$PATH" bash "$HERE/lib/quickchecks.sh" "$QS/recon" "$QS/hunt" --limit 1 --rate-limit 5000 2>&1)
[[ "$qs_out" == *"sitemap points to a different host: https://other.example.org/sitemap.xml — skipped"* ]] \
  && ! grep -q 'other.example.org/leak' "$QS/hunt/checks/sitemap_urls.txt" \
  && grep -q 'app.example.com/home' "$QS/hunt/checks/sitemap_urls.txt" \
  && ok "quick checks skip an off-host robots sitemap with a heads-up and still read the own sitemap" \
  || no "off-host sitemap handling wrong: $qs_out"

echo "── PR template cache: fresh cache reused, old expires, failed fetch keeps old cache ──"
source "$HERE/lib/pr_cache.sh"
PC="$TMP/prcache"; mkdir -p "$PC/templates"; printf 'id: x\n' > "$PC/templates/old.yaml"
pr_cache_is_fresh "$PC/templates" 24 && no "cache without stamp reported fresh" || ok "cache without stamp is stale"
pr_cache_mark "$PC/templates"
pr_cache_is_fresh "$PC/templates" 24 && ok "fresh cache is reused" || no "fresh stamp not honored"
touch -t 202001010000 "$PC/templates/.fetched_at" 2>/dev/null || true
pr_cache_is_fresh "$PC/templates" 24 && no "old cache still reported fresh" || ok "cache older than TTL expires"
pr_fail_rc=0
PATH="/nonexistent" /bin/bash "$HERE/lib/fetch_pr_templates.sh" "$PC/templates" 90 >/dev/null 2>&1 || pr_fail_rc=$?
[[ "$pr_fail_rc" -ne 0 && -f "$PC/templates/old.yaml" ]] \
  && ok "failed PR fetch keeps the previous cache directory" || no "failed PR fetch destroyed old cache (rc=$pr_fail_rc)"
mkdir -p "$PC/empty"; pr_cache_mark "$PC/empty"
pr_cache_is_fresh "$PC/empty" 24 && no "stamped dir with no templates reported fresh" || ok "cache with no templates is not fresh"
pr_unsafe_rc=0
/bin/bash "$HERE/lib/fetch_pr_templates.sh" "$HOME/" 90 >/dev/null 2>&1 || pr_unsafe_rc=$?
[[ "$pr_unsafe_rc" == 2 ]] && ok "unsafe output dir ($HOME/) is rejected" || no "unsafe dir guard bypassed (rc=$pr_unsafe_rc)"
pr_root_rc=0
/bin/bash "$HERE/lib/fetch_pr_templates.sh" "//" 90 >/dev/null 2>&1 || pr_root_rc=$?
[[ "$pr_root_rc" == 2 ]] && ok "unsafe output dir (//) is rejected" || no "root dir guard bypassed (rc=$pr_root_rc)"
# Fake gh/curl/nuclei: all downloaded templates fail validation -> exit 1 and keep old cache.
PC2="$TMP/prfetch"; mkdir -p "$PC2/bin" "$PC2/templates"; printf 'id: old\n' > "$PC2/templates/old.yaml"
cat > "$PC2/bin/gh" <<'FGH'
#!/usr/bin/env bash
printf '%s\n' '[{"number":1,"createdAt":"2026-12-21T00:00:00Z","title":"t","headRefOid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","headRepositoryOwner":{"login":"x"},"headRepository":{"name":"y"},"files":[{"path":"http/foo.yaml","changeType":"ADDED"}]}]'
FGH
cat > "$PC2/bin/curl" <<'FCU'
#!/usr/bin/env bash
out=""; prev=""
for a in "$@"; do [[ "$prev" == "-o" ]] && out="$a"; prev="$a"; done
[[ -n "$out" ]] && printf 'id: broken\n' > "$out"
exit 0
FCU
cat > "$PC2/bin/nuclei" <<'FNU'
#!/usr/bin/env bash
if [[ "${1:-}" == "-version" ]]; then echo "Nuclei Engine Version: v3.11.1"; exit 0; fi
if [[ "${FAKE_NUCLEI_MODE:-invalid}" == "error" ]]; then echo "validator crashed" >&2; exit 2; fi
dir=""; prev=""; found=0
for a in "$@"; do [[ "$prev" == "-t" ]] && dir="$a"; prev="$a"; done
if [[ -n "$dir" && -d "$dir" ]]; then
  while IFS= read -r f; do
    [[ -z "$f" ]] && continue
    echo "Error occurred parsing template $f: bad" >&2
    found=1
  done < <(find "$dir" -name '*.yaml' 2>/dev/null)
fi
[[ "$found" == 1 ]] && exit 1 || exit 0
FNU
chmod +x "$PC2/bin/gh" "$PC2/bin/curl" "$PC2/bin/nuclei"
pr_inv_rc=0
PATH="$PC2/bin:$PATH" FAKE_NUCLEI_MODE=invalid /bin/bash "$HERE/lib/fetch_pr_templates.sh" "$PC2/templates" 90 >/dev/null 2>&1 || pr_inv_rc=$?
[[ "$pr_inv_rc" -ne 0 && -f "$PC2/templates/old.yaml" && ! -e "$PC2/templates/.fetched_at" ]] \
  && ok "all-invalid PR refresh fails and keeps the previous cache" || no "all-invalid refresh replaced cache (rc=$pr_inv_rc)"
pr_err_rc=0
PATH="$PC2/bin:$PATH" FAKE_NUCLEI_MODE=error /bin/bash "$HERE/lib/fetch_pr_templates.sh" "$PC2/templates" 90 >/dev/null 2>&1 || pr_err_rc=$?
[[ "$pr_err_rc" -ne 0 && -f "$PC2/templates/old.yaml" ]] \
  && ok "validator failure keeps the previous cache" || no "validator failure replaced cache (rc=$pr_err_rc)"
grep -q 'pr_cache_is_fresh' "$HERE/run.sh" && ok "run.sh reuses a fresh PR cache" || no "PR cache not wired into run.sh"

echo "── path mining: robots/sitemap URLs merge into paths.csv before planning ──"
MP="$TMP/mergepaths"; mkdir -p "$MP/checks"
printf 'confidence,host,label,url,source\nhigh,app.example.com,graphql,https://app.example.com/graphql,katana\n' > "$MP/paths.csv"
printf 'app.example.com\tDisallow: /admin*\napp.example.com\tDisallow: /graphql\n' > "$MP/checks/robots_paths.txt"
printf 'app.example.com\thttps://app.example.com/.git/config\napp.example.com\thttps://app.example.com/oauth/authorize\n' > "$MP/checks/sitemap_urls.txt"
TRIAGE_SCOPE_ROOTS=app.example.com python3 -I "$HERE/lib/merge_extra_paths.py" "$MP" >/dev/null 2>&1
mp_rc=$?
[[ "$mp_rc" == 0 ]] && ok "merge_extra_paths runs" || no "merge_extra_paths failed rc=$mp_rc"
grep -q ',admin,' "$MP/paths.csv" && ok "robots Disallow path is mined (wildcard stripped)" || no "robots admin path missing"
[[ "$(grep -c ',graphql,https://app.example.com/graphql,' "$MP/paths.csv")" == 1 ]] \
  && ok "existing path row is deduped" || no "graphql row duplicated or missing"
grep -q ',git-dir,' "$MP/paths.csv" && ok "sitemap URL is mined into paths.csv" || no "sitemap .git path missing"
grep -q 'auth-flow' "$MP/signals.checks.paths.tsv" && ok "mined path emits its signal (auth-flow)" || no "no path signal emitted"
mp_md5=$(md5f "$MP/paths.csv")
TRIAGE_SCOPE_ROOTS=app.example.com python3 -I "$HERE/lib/merge_extra_paths.py" "$MP" >/dev/null 2>&1
[[ "$(md5f "$MP/paths.csv")" == "$mp_md5" ]] && ok "merge is idempotent (no duplicate rows)" || no "re-merge changed paths.csv"
grep -q 'merge_extra_paths.py' "$HERE/run.sh" && ok "run.sh merges quick-check paths before plan_targets" || no "path merge not wired into run.sh"

echo "── index: an open-PR template that duplicates an official ID is skipped ──"
IX="$TMP/idx"; mkdir -p "$IX/off/http/a" "$IX/pr"
tpl='id: %s
info:
  name: T
  author: x
  severity: info
  tags: exposure
'
printf "$tpl" dup1 > "$IX/off/http/a/dup1.yaml"; printf "$tpl" only > "$IX/pr/only.yaml"
printf "$tpl" dup1 > "$IX/pr/dup1-copy.yaml"
python3 -I "$HERE/lib/nuclei_index.py" --templates "$IX/off" --pr-dir "$IX/pr" --db "$IX/db.sqlite" >/dev/null 2>&1
n_idx=$(sqlite3 "$IX/db.sqlite" 'select count(*) from templates;' 2>/dev/null)
[[ "$n_idx" == "2" ]] && ok "PR duplicate of an official template is not indexed twice" || no "index has $n_idx template(s), expected 2"
echo "── JS stage: declared source maps, protected files, no leftovers (fake network) ──"
JT="$TMP/js"; rm -rf "$JT"; mkdir -p "$JT/bin" "$JT/recon/final" "$JT/hunt" "$JT/bin/body"
cat > "$JT/bin/curl" <<'FAKEJS'
#!/usr/bin/env bash
# fake curl: answers from $FAKE_BODY by URL basename and honours the real -w format
out=""; fmt=""; url=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift ;;
    -w) fmt="$2"; shift ;;
    --proto|--proto-redir|--max-redirs|--max-filesize|--max-time|--compressed|-A|-sS|-L|-s) [[ "$1" == -A ]] && shift ;;
    *) url="$1" ;;
  esac; shift
done
body="$FAKE_BODY/$(basename "$url")"
if [[ -f "$body" ]]; then
  cat "$body" > "$out"; code=200; ctype=application/javascript; size=$(wc -c < "$out" | tr -d ' ')
else
  : > "$out"; code=404; ctype=text/html; size=0
fi
printf '%b' "$fmt" | sed -e "s|%{http_code}|$code|" -e "s|%{content_type}|$ctype|" \
    -e "s|%{size_download}|$size|" -e "s|%{url_effective}|$url|"
FAKEJS
chmod +x "$JT/bin/curl"
printf 'const u="/api/v1/orders";const c="/api/v2/"+id;\n//# sourceMappingURL=../maps/app.map\n' > "$JT/bin/body/app.abc.js"
printf 'var x=1;\n' > "$JT/bin/body/lib.js"
python3 -I - "$JT/bin/body/app.map" <<'MAPJSON'
import json, sys
json.dump({"version": 3, "sources": ["webpack:///src/admin/users.js", "webpack:///src/v2/export.ts"],
           "sourcesContent": ['fetch("/api/admin/users")', 'get("/v2/export?all=1")',
                            'DB_PASSWORD="hunter2hunter2hunter2"',
                            'stripe_key = "sk_live_abcdefghijklmnopqrstuvwx"'],
           "mappings": "AAAA"},
          open(sys.argv[1], "w"))
MAPJSON
printf '%s\n' https://app.example.com/static/js/app.abc.js https://app.example.com/static/js/lib.js > "$JT/recon/final/final_javascript_assets.txt"
: > "$JT/recon/final/final_httpx_metadata.json"
TRIAGE_SCOPE_ROOTS=app.example.com FAKE_BODY="$JT/bin/body" PATH="$JT/bin:$PATH" \
  bash "$HERE/lib/js_secrets.sh" "$JT/recon" "$JT/hunt" --rate-limit 5000 >/dev/null 2>&1
je_rc=$?
n_js=$(wc -l < "$JT/hunt/secrets/js_sources.tsv" | tr -d ' ')
[[ "$je_rc" == 0 && "$n_js" == 2 ]] && ok "JS stage downloads the 2 bundles" || no "JS stage: rc=$je_rc bundles=$n_js"
# The map comes from the bundle's own sourceMappingURL comment (resolved relative to it).
grep -q 'https://app.example.com/static/maps/app.map' "$JT/hunt/secrets/sourcemap_sources.tsv" \
  && ok "declared source map (sourceMappingURL) is fetched" || no "declared source map not fetched"
perm=$(stat -f '%Lp %N' "$JT/hunt/secrets/sourcemaps" "$JT/hunt/secrets/sourcemaps/"*.map 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ')
[[ "$perm" == "600 700 " ]] && ok "source maps live under secrets/ (dir 700, files 600)" || no "source map permissions: $perm"
kind_src=$(awk -F'\t' 'NR>1 {print $3 "|" $4}' "$JT/hunt/js_endpoints.tsv" | sort | tr '\n' ' ')
[[ "$kind_src" == *"sourcemap|https://app.example.com/static/maps/app.map"* && "$kind_src" == *"js|https://app.example.com/static/js/app.abc.js"* ]] \
  && ok "js_endpoints.tsv records kind and source (bundle + source map routes)" || no "endpoint kinds/sources wrong: $kind_src"
grep -q '/v2/export?all=1' "$JT/hunt/js_endpoints.tsv" && grep -q '/api/admin/users' "$JT/hunt/js_endpoints.tsv" \
  && ok "routes from original source text are extracted" || no "source-map routes missing"
left=$(ls -A "$JT/hunt/secrets" | grep -c '^\.' )
[[ "$left" == 0 ]] && ok "JS stage leaves no temp dotfiles" || no "JS stage left $left dotfile(s): $(ls -A "$JT/hunt/secrets" | grep '^\.' | tr '\n' ' ')"
[[ ! -d "$JT/hunt/sourcemaps" ]] && ok "no source maps outside the protected secrets/ directory" || no "sourcemaps/ exists outside secrets/"
map_hits=$(awk -F'\t' 'NR>2 && $6 ~ /\.map/' "$JT/hunt/secrets/js_values.tsv" | wc -l | tr -d ' ')
[[ "$map_hits" -ge 1 ]] && grep -q 'gitleaks_sourcemaps.json' "$HERE/lib/merge_secrets.py" \
  && ok "a secret placed in a source map reaches the secret list (maps are scanned and merged)" \
  || no "source maps are not secret-scanned: $map_hits hit(s) from maps"
grep -q 'SCAN_DIRS+=("$MAPDIR" "$SRC_FLAT")' "$HERE/lib/js_secrets.sh" && grep -q -- '--source "$SRC_FLAT"' "$HERE/lib/js_secrets.sh" && grep -q 'gitleaks detect --source "$MAPDIR"' "$HERE/lib/js_secrets.sh" \
  && ok "both scanners are pointed at the source maps and their expanded source text" || no "a scanner does not cover source maps"
bperm=$(stat -f '%Lp' "$JT/hunt/secrets/js/1.js")
[[ "$bperm" == "600" ]] && ok "downloaded bundles are readable by the owner only (0600)" || no "bundle permissions: $bperm"

echo "── scan mode end to end with fake tools: failures are visible, scope is a heads-up ──"
E2="$TMP/e2"; rm -rf "$E2"; mkdir -p "$E2/bin" "$E2/recon/phase1/app.example.com" "$E2/recon/phase1/other.example.com"
printf 'https://app.example.com/\nhttps://app.example.com/login\n' > "$E2/recon/phase1/app.example.com/live_subdomains_final.txt"
printf '{"url":"https://app.example.com","host":"app.example.com","status_code":200,"tech":[],"cdn":true,"cname":["app.example.com.github.io"]}\n{"url":"https://vpn.app.example.com","host":"vpn.app.example.com","status_code":403,"cdn":false,"tech":[]}\n' > "$E2/recon/phase1/app.example.com/httpx_results_round1.json"
printf 'https://x.other.example.com/\n' > "$E2/recon/phase1/other.example.com/live_subdomains_final.txt"
printf '{"url":"https://x.other.example.com","host":"x.other.example.com","status_code":200,"tech":[]}\n' > "$E2/recon/phase1/other.example.com/httpx_results_round1.json"
printf 'hostname\troot_domain\tdiscovery_sources\tA\tAAAA\tCNAME\tresolution_status\n' > "$E2/recon/phase1/app.example.com/canonical_dns.tsv"
printf 'jenkins.app.example.com\tapp.example.com\tpassive\t\t\t\ttimeout\n' >> "$E2/recon/phase1/app.example.com/canonical_dns.tsv"
printf 'old.app.example.com\tapp.example.com\tpassive\t\t\told.app.example.com.herokudns.com\tcname_only\n' >> "$E2/recon/phase1/app.example.com/canonical_dns.tsv"
mkdir -p "$E2/recon/phase1/app.example.com/katana"
printf 'https://app.example.com/login?next=https://x.example\nhttps://forum.vendor-example.com/viewtopic.php?t=123&sid=abc\n' > "$E2/recon/phase1/app.example.com/katana/discovered_urls.txt"
cat > "$E2/bin/nuclei" <<'FAKENUC'
#!/usr/bin/env bash
# fake nuclei: records its arguments, never touches the network; fails when asked to
printf '%s\n' "$@" >> "${FAKE_NUCLEI_LOG:-/tmp}/.nuclei-args.txt"
[[ "${FAKE_NUCLEI_FAIL:-0}" == 1 ]] && exit 1
exit 0
FAKENUC
chmod +x "$E2/bin/nuclei"
mkdir -p "$E2/log1" "$E2/log2"; : > "$E2/log1/.nuclei-args.txt"; : > "$E2/log2/.nuclei-args.txt"
PATH="$E2/bin:$PT/bin:$PATH" FAKE_NUCLEI_LOG="$E2/log1" FAKE_NUCLEI_FAIL=1 \
  bash "$HERE/run.sh" "$E2/recon" --no-pr-templates --out "$E2/out" >"$E2/run1.txt" 2>&1; e2_rc=$?
grep -q 'targeted nuclei' "$E2/out/RUN-NOTES.txt" && [[ "$e2_rc" -eq 0 ]] \
  && ok "a nuclei run where every group fails is recorded as a failed stage (later stages still run)" \
  || no "failed nuclei run is invisible: rc=$e2_rc notes=$(cat "$E2/out/RUN-NOTES.txt" 2>/dev/null | tr '\n' '|')"
grep -q 'Run notes' "$E2/out/REPORT.md" && ok "the report shows the failed stage" || no "report hides the failed stage"
grep -qx -- '-ept' "$E2/log1/.nuclei-args.txt" \
  && grep -qx -- 'file,code' "$E2/log1/.nuclei-args.txt" && grep -qx -- 'dos,creds-stuffing,token-spray,osint' "$E2/log1/.nuclei-args.txt" \
  && ok "executor sends the config's protocol and tag exclusions to nuclei" || no "exclusions did not reach nuclei"
grep -q 'headless' "$E2/log1/.nuclei-args.txt" && no "headless templates ran without --headless" || ok "headless is off by default"
[[ -s "$E2/out/nuclei/template_index.db" ]] && ok "the template index is built once and kept" || no "template index missing"
# Second run: the tool works, so nothing is reported as failed.
PATH="$E2/bin:$PT/bin:$PATH" FAKE_NUCLEI_LOG="$E2/log2" FAKE_NUCLEI_FAIL=0 \
  bash "$HERE/run.sh" "$E2/recon" --no-pr-templates --out "$E2/out" >"$E2/run2.txt" 2>&1
! grep -q 'WARNING' "$E2/out/RUN-NOTES.txt" && ok "a clean scan run leaves no warning in the run notes" \
  || no "clean run reports: $(tr '\n' '|' < "$E2/out/RUN-NOTES.txt")"
grep -q 'x.other.example.com' "$E2/out/signals.tsv" && ok "scope is a heads-up only: a host outside the roots is still mined" || no "hosts outside the roots were dropped"
grep -q $'medium\tdns-timeout\tjenkins.app.example.com' "$E2/out/signals.tsv" && ok "a DNS-timeout hostname with an admin name is a lead" || no "DNS-timeout lead missing"
scope_out=$(TRIAGE_SCOPE_ROOTS=app.example.com python3 -I "$HERE/lib/skim.py" "$E2/recon" --out "$E2/out-scope" 2>&1)
[[ "$scope_out" == *"heads-up: 1 live host(s) outside [app.example.com]"* ]] \
  && grep -q 'x.other.example.com' "$E2/out-scope/signals.tsv" \
  && ok "the number of live hosts outside the roots is reported as a heads-up (none removed)" || no "scope heads-up count missing: $scope_out"
# Active checks: URLs outside the roots are never in the lists that commands.sh runs.
grep -qv 'vendor-example' "$E2/out/brute/inject_urls.txt" && grep -q 'vendor-example' "$E2/out/brute/inject_urls_out-of-scope.txt" \
  && ok "out-of-root URLs are kept apart from the lists commands.sh runs" || no "out-of-root URLs would receive payloads"
! grep -q 'out-of-scope' "$E2/out/brute/commands.sh" && ok "commands.sh does not read the out-of-root lists" || no "commands.sh uses out-of-root URLs"
pm=$(stat -f '%Lp' "$E2/out/paths.csv" "$E2/out/brute/inject_urls.txt" | sort -u | tr '\n' ' ')
[[ "$pm" == "600 " ]] && ok "URL lists with query values are readable by the owner only (0600)" || no "URL list permissions: $pm"
# GraphQL endpoints are scope-filtered too; both files are always written (0600).
GQ="$TMP/gql"; rm -rf "$GQ"; mkdir -p "$GQ/recon/final" "$GQ/out"
: > "$GQ/recon/final/final_all_domains.txt"; : > "$GQ/recon/final/final_httpx_metadata.json"
printf 'confidence,host,label,url,source\nhigh,app.example.com,graphql,https://app.example.com/graphql,katana\nhigh,other.example.org,graphql,https://other.example.org/api/graphql,katana\n' > "$GQ/out/paths.csv"
TRIAGE_SCOPE_ROOTS=app.example.com python3 -I "$HERE/lib/brute_prep.py" "$GQ/recon" --out "$GQ/out" >/dev/null 2>&1
gq_in=$(cat "$GQ/out/brute/graphql_endpoints.txt" 2>/dev/null)
gq_out=$(cat "$GQ/out/brute/graphql_endpoints_out-of-scope.txt" 2>/dev/null)
[[ "$gq_in" == "https://app.example.com/graphql" && "$gq_out" == "https://other.example.org/api/graphql" ]] \
  && ok "graphql endpoints are scope-filtered into separate in/out-of-scope files" \
  || no "graphql scope filter wrong: in=[$gq_in] out=[$gq_out]"
gq_pm=$(stat -f '%Lp' "$GQ/out/brute/graphql_endpoints.txt" "$GQ/out/brute/graphql_endpoints_out-of-scope.txt" 2>/dev/null | sort -u | tr '\n' ' ')
[[ "$gq_pm" == "600 " ]] && ok "graphql endpoint files are owner-only (0600) and always written" || no "graphql file permissions: $gq_pm"
# A dry run must not touch the previous scan's output.
printf '{"keep":1}\n' > "$E2/out/nuclei/raw/keep.jsonl"
bash "$HERE/lib/run_nuclei.sh" "$E2/out" --dry-run >/dev/null 2>&1
[[ -s "$E2/out/nuclei/raw/keep.jsonl" ]] && ok "--dry-run keeps the previous scan output" || no "--dry-run deleted previous findings"
# Noisy groups reach nuclei at --noisy-rate-limit with -c 1 / -bulk-size 1; normal groups
# keep --rate-limit; -itags fuzz is added unless fuzz is actually excluded; --deep uses the
# noisy throttle for default-login and the `panel` tag for the generic sweep.
NQ="$TMP/nucargs"; rm -rf "$NQ"; mkdir -p "$NQ/bin" "$NQ/h/nuclei/plan" "$NQ/recon/final"
cat > "$NQ/bin/nuclei" <<'FAKENQ'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_NUCLEI_LOG"
exit 0
FAKENQ
chmod +x "$NQ/bin/nuclei"
printf '/x/a.yaml\n' > "$NQ/h/nuclei/plan/aaa.templates.txt"; printf 'https://a.example.com\n' > "$NQ/h/nuclei/plan/aaa.targets.txt"; printf 'https://a.example.com\n' > "$NQ/h/nuclei/plan/aaa.hosts.txt"
printf '/x/b.yaml\n' > "$NQ/h/nuclei/plan/noisy-bbb.templates.txt"; printf 'https://a.example.com\n' > "$NQ/h/nuclei/plan/noisy-bbb.targets.txt"; printf 'https://a.example.com\n' > "$NQ/h/nuclei/plan/noisy-bbb.hosts.txt"
printf 'https://a.example.com\n' > "$NQ/recon/final/final_live_web_servers.txt"
: > "$NQ/log1"
PATH="$NQ/bin:$PATH" FAKE_NUCLEI_LOG="$NQ/log1" bash "$HERE/lib/run_nuclei.sh" "$NQ/h" --rate-limit 60 --noisy-rate-limit 3 >/dev/null 2>&1
nq_norm=$(grep 'aaa.templates.txt' "$NQ/log1"); nq_noisy=$(grep 'noisy-bbb.templates.txt' "$NQ/log1")
[[ "$nq_norm" == *"-rate-limit 60"* && "$nq_noisy" == *"-rate-limit 3 -bulk-size 1 -c 1"* ]] \
  && ok "executor: noisy group runs at --noisy-rate-limit (c 1, bulk 1), normal at --rate-limit" \
  || no "noisy rate not applied: norm=[$nq_norm] noisy=[$nq_noisy]"
[[ "$nq_norm" == *"-itags fuzz"* ]] && ok "executor includes fuzz-tag templates (nuclei default ignore overridden)" || no "-itags fuzz missing from nuclei args"
: > "$NQ/log2"
PATH="$NQ/bin:$PATH" FAKE_NUCLEI_LOG="$NQ/log2" bash "$HERE/lib/run_nuclei.sh" "$NQ/h" --rate-limit 60 --exclude-tags dos,fuzz >/dev/null 2>&1
! grep -q -- '-itags fuzz' "$NQ/log2" && ok "fuzz excluded via --exclude-tags is not re-included by -itags" || no "-itags fuzz overrode an explicit fuzz exclusion"
: > "$NQ/log2b"
PATH="$NQ/bin:$PATH" FAKE_NUCLEI_LOG="$NQ/log2b" bash "$HERE/lib/run_nuclei.sh" "$NQ/h" --rate-limit 60 --exclude-tags " dos , Fuzz " >/dev/null 2>&1
! grep -q -- '-itags fuzz' "$NQ/log2b" && ok "tag exclusion check is case/whitespace-insensitive" || no "uppercase/padded fuzz exclusion not honored"
: > "$NQ/log2c"
PATH="$NQ/bin:$PATH" FAKE_NUCLEI_LOG="$NQ/log2c" bash "$HERE/lib/run_nuclei.sh" "$NQ/h" --rate-limit 60 --headless >/dev/null 2>&1
grep 'noisy-bbb.templates.txt' "$NQ/log2c" | grep -q -- '-headless' && grep 'aaa.templates.txt' "$NQ/log2c" | grep -q -- '-headless' \
  && ok "--headless is inherited by noisy groups" || no "--headless not passed to noisy groups"
: > "$NQ/log3"; nq_out=$(PATH="$NQ/bin:$PATH" FAKE_NUCLEI_LOG="$NQ/log3" bash "$HERE/lib/run_nuclei.sh" "$NQ/h" --rate-limit 5 --noisy-rate-limit 50 2>&1)
grep -q 'clamping to 5' <<< "$nq_out" && grep 'noisy-bbb.templates.txt' "$NQ/log3" | grep -q -- '-rate-limit 5 ' \
  && ok "noisy rate above --rate-limit is clamped to --rate-limit" || no "noisy rate not clamped: $nq_out"
: > "$NQ/log4"
nq_deep_out=$(PATH="$NQ/bin:$PATH" FAKE_NUCLEI_LOG="$NQ/log4" bash "$HERE/lib/run_nuclei.sh" "$NQ/h" --deep --recon "$NQ/recon" --rate-limit 60 --noisy-rate-limit 3 2>&1)
grep -q -- '-tags default-login' "$NQ/log4" && grep -- '-tags default-login' "$NQ/log4" | grep -q -- '-rate-limit 3 -bulk-size 1 -c 1' \
  && grep -q -- '-tags exposure,misconfig,panel,takeover' "$NQ/log4" \
  && ok "--deep: default-login uses the noisy throttle and the generic sweep uses the panel tag" \
  || no "--deep sweep misconfigured: $(tr '\n' '|' < "$NQ/log4")"
# Broad deep sweeps must not run default-login/fuzz templates at the global rate.
nq_dgen=$(grep -- '-tags exposure,misconfig,panel,takeover' "$NQ/log4"); nq_dcve=$(grep -- '-tags cve' "$NQ/log4")
[[ "$nq_dgen" == *"-etags default-login"* && "$nq_dgen" == *"-etags fuzz"* && "$nq_dgen" != *"-itags fuzz"* ]] \
  && [[ "$nq_dcve" == *"-etags default-login"* && "$nq_dcve" == *"-etags fuzz"* && "$nq_dcve" != *"-itags fuzz"* ]] \
  && ok "--deep broad sweeps exclude default-login/fuzz (no -itags fuzz re-include)" \
  || no "deep broad sweeps still include noisy tags: gen=[$nq_dgen] cve=[$nq_dcve]"
[[ "$nq_deep_out" == *"OOB/interactsh CVE templates included at the global rate"* ]] \
  && ok "--deep discloses that OOB templates run at the global rate" || no "deep OOB heads-up missing: $nq_deep_out"
# Stale outputs of every kind are removed on a zero-network re-run; the index stays.
md5_before=$(md5f "$E2/out/nuclei/template_index.db")
mkdir -p "$E2/out/pr-templates" "$E2/out/brute/out" "$E2/out/checks"; printf 'x\n' > "$E2/out/nuclei/findings.tsv"
printf 'x\n' > "$E2/out/signals.checks.tsv"
bash "$HERE/run.sh" "$E2/recon" --no-scans --out "$E2/out" >/dev/null 2>&1
[[ ! -e "$E2/out/nuclei/findings.tsv" && ! -e "$E2/out/signals.checks.tsv" && ! -d "$E2/out/pr-templates" && ! -d "$E2/out/brute/out" && ! -d "$E2/out/nuclei/raw" ]] \
  && ok "findings, raw output, PR templates and brute results do not survive a zero-network run" || no "stale scan outputs survive"
[[ -f "$E2/out/nuclei/template_index.db" && "$(md5f "$E2/out/nuclei/template_index.db")" == "$md5_before" ]] \
  && ok "the template index survives a zero-network re-run (cached)" || no "template index was deleted or rebuilt"
# Headless count: the index stores absolute template paths.
HL_TPL=$(grep -rlE '^ *headless:' "$HOME/nuclei-templates" --include='*.yaml' 2>/dev/null | head -1)
if [[ -z "$HL_TPL" ]]; then
  no "no headless template in ~/nuclei-templates: the headless count cannot be tested"
else
  mkdir -p "$E2/hl/nuclei/plan"; printf '%s\n' "$HL_TPL" > "$E2/hl/nuclei/plan/aaa.templates.txt"
  hl_out=$(bash "$HERE/lib/run_nuclei.sh" "$E2/hl" --dry-run 2>&1)
  [[ "$hl_out" == *"1 selected headless template(s) were skipped"* ]] && ok "skipped headless templates are counted for real (absolute) paths" || no "headless count wrong: $hl_out"
fi
# Empty exclusion lists in the config reach nuclei as "nothing excluded", never as a default.
cp "$HERE/config/tech_map.yaml" "$E2/open.yaml"
python3 -I - "$E2/open.yaml" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1]); s = p.read_text()
i = s.index("exclude_tags:"); j = s.index("\n\n", i)
p.write_text(s[:i] + "exclude_tags: []" + s[j:])
PY
grep -q '^exclude_tags: \[\]' "$E2/open.yaml" && ok "fixture: config with empty exclusion list" || no "fixture not built"
mkdir -p "$E2/log3"; : > "$E2/log3/.nuclei-args.txt"
PATH="$E2/bin:$PATH" FAKE_NUCLEI_LOG="$E2/log3" bash "$HERE/run.sh" "$E2/recon" --config "$E2/open.yaml" --no-pr-templates --out "$E2/out-open" >/dev/null 2>&1
# The executor must have actually run nuclei (args recorded) with no -etags flag —
# an executor that aborts on the empty list would also leave the args file empty.
[[ -s "$E2/log3/.nuclei-args.txt" ]] && ! grep -qx -- '-etags' "$E2/log3/.nuclei-args.txt" \
  && ok "an empty exclusion list in the config reaches the executor as empty" \
  || no "executor aborted or applied its own default on an empty exclusion list"
# A missing tool is a failed stage, not a clean skip.
mkdir -p "$E2/pr/checks" "$E2/pr/recon/final"
# A PATH with the shell tools the probe needs but no curl.
NOCURL="$E2/nocurl"; mkdir -p "$NOCURL"
for t in awk sed grep sort cut head wc tr mktemp basename sleep cat printf uname date; do
    [[ -x "/usr/bin/$t" ]] && ln -sf "/usr/bin/$t" "$NOCURL/$t"
done
pr_out=$(PATH="$NOCURL" /bin/bash "$HERE/lib/sensitive_probe.sh" "$E2/pr/recon" "$E2/pr" 2>&1); pr_rc=$?
[[ "$pr_rc" -eq 3 ]] && ok "probe: curl absent → exit 3 (recorded as a failed stage)" || no "probe with no curl: rc=$pr_rc"

echo "── probe host order: a CDN-fronted 403 host goes after one that answers 200 ──"
PO="$TMP/probeorder2"; mkdir -p "$PO/recon/phase1/app.example.com" "$PO/hunt" "$PO/checks"
printf 'https://aaa.app.example.com/\nhttps://www.app.example.com/\n' > "$PO/recon/phase1/app.example.com/live_subdomains_final.txt"
printf 'severity\tcategory\ttarget\tevidence\taction\nlow\tlive-host\taaa.app.example.com\tHTTP 403 — Access Denied\t-\nlow\tlive-host\twww.app.example.com\tHTTP 200 — Home\t-\n' > "$PO/hunt/signals.tsv"
PATH="$PT/bin:$PATH" bash "$HERE/lib/sensitive_probe.sh" "$PO/recon" "$PO/hunt" --rate-limit 5000 --limit 1 >/dev/null 2>&1
probed2=$(cut -f1 "$PO/hunt/checks/sensitive_paths.tsv" | grep -v '^host$' | sort -u)
[[ "$probed2" == "https://www.app.example.com" ]] && ok "probe uses the root status of CDN-fronted hosts too (live-host rows)" \
  || no "CDN-fronted 403 host probed first: $probed2"
# Scope heads-up: hosts outside --scope-roots are counted and reported, never dropped.
PSO="$TMP/probescope"; mkdir -p "$PSO/recon/phase1/app.example.com" "$PSO/hunt"
printf 'https://app.example.com/\nhttps://other.example.org/\n' > "$PSO/recon/phase1/app.example.com/live_subdomains_final.txt"
po_out=$(PATH="$PT/bin:$PATH" bash "$HERE/lib/sensitive_probe.sh" "$PSO/recon" "$PSO/hunt" --rate-limit 5000 --limit 2 --scope-roots app.example.com 2>&1)
[[ "$po_out" == *"heads-up: 1 of 2 host(s) to probe are outside [app.example.com]"* ]] \
  && grep -q 'other.example.org' "$PSO/hunt/checks/sensitive_paths.tsv" \
  && ok "probe reports out-of-root hosts as a heads-up and still probes them" \
  || no "probe scope heads-up missing or hosts dropped: $po_out"

echo "── fallback: unfinished run (no final/) is still triaged ──"
UR="$TMP/unfinished"; rm -rf "$UR"; mkdir -p "$UR/final" "$UR/phase1/app.example.com"
: > "$UR/final/final_httpx_metadata.json"
printf 'hostname\troot_domain\tdiscovery_sources\tA\tAAAA\tCNAME\tresolution_status\n' > "$UR/phase1/app.example.com/canonical_dns.tsv"
printf 'old.app.example.com\tapp.example.com\tpassive\t\t\told.app.example.com.herokudns.com\tcname_only\n' >> "$UR/phase1/app.example.com/canonical_dns.tsv"
printf 'https://phpmyadmin.app.example.com/\n' > "$UR/phase1/app.example.com/live_subdomains_final.txt"
printf '{"url":"https://phpmyadmin.app.example.com/","host":"phpmyadmin.app.example.com","status_code":200,"tech":["PHP"]}\n' > "$UR/phase1/app.example.com/httpx_results_round1.json"
"$HERE/run.sh" "$UR" --no-scans --scope-roots app.example.com --out "$TMP/uout" >/dev/null 2>&1
grep -q $'high\tcname-unresolved\told.app.example.com' "$TMP/uout/signals.tsv" && ok "takeover-prone CNAME surfaced from per-root data (high: no address behind it)" || no "fallback missed the takeover-prone CNAME"
grep -q 'interesting-hostname	phpmyadmin.app.example.com' "$TMP/uout/signals.tsv" && ok "interesting hostname surfaced from per-root data" || no "fallback missed the interesting hostname"
grep -q 'per-root phase1 data' "$TMP/uout/gaps.md" && ok "fallback use is recorded as a caveat" || no "fallback not disclosed"
! grep -qE '^high	origin-direct' "$TMP/uout/signals.tsv" && ok "direct origin is not a high signal" || no "direct origin still ranked high"

echo "── resilience: tools degrade gracefully when absent ──"
mkdir -p "$TMP/n/nuclei/plan"
nuc_out=$(PATH=/usr/bin:/bin bash "$HERE/lib/run_nuclei.sh" "$TMP/n" 2>&1); nuc_rc=$?
[[ "$nuc_rc" -eq 3 && "$nuc_out" == *"not on PATH"* ]] \
  && ok "nuclei absent → exit 3 (a failed stage, recorded in the run notes)" || no "nuclei absence: rc=$nuc_rc"

echo "── active script is cwd-independent (the --brute path) ──"
( cd / && bash -n "$A/brute/commands.sh" ) && grep -q 'BASH_SOURCE' "$A/brute/commands.sh" \
  && ok "commands.sh self-locates (BASH_SOURCE)" || no "commands.sh is cwd-dependent"

echo
echo "── $PASS passed, $FAIL failed ──"
[ "$FAIL" = 0 ]
