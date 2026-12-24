#!/usr/bin/env bash
# run.sh — single entrypoint for post-recon triage on a metho scan.
#
#   triage/run.sh <recon_results_dir> [options]
#
# Options:
#   --out DIR            output directory (default: <project_root>/hunt/<YYYY-MM-DD>)
#   --config FILE        tech_map config (default: config/tech_map.yaml)
#   --scope-roots LIST   comma-separated authorized root domains (overrides config
#                        scope_roots; e.g. "mcdonalds.com,mcd.com")
#   --no-scans           data mining only — zero network. Produces the brief + ranking.
#   --no-secrets         skip the JS download + secret scan (the other network step)
#   --pr-templates       enable fetching open-PR nuclei templates (ON by default:
#                        valid open-PR templates are indexed alongside official ones)
#   --no-pr-templates    disable fetching/indexing open-PR templates
#   --deep               add the broad nuclei sweep across all live hosts
#   --headless           let nuclei run headless (browser) templates — it downloads a
#                        browser on first use; without it those templates are skipped
#   --brute              execute the prepared active-check commands (default: prepare only)
#   --checks             run the quick CORS / robots.txt / sitemap.xml checks (opt-in)
#   --probe-limit N      sensitive-path probe: max live hosts to check (default 400)
#   --no-probe           skip the sensitive-path probe (.env, .git, swagger, actuator...)
#   --top N              ranked rows to show in REPORT.md (default 10)
#   --rate-limit N       target request rate for ALL network stages (default 60)
#   --noisy-rate-limit N rate for noisy nuclei groups only — default-login / fuzz /
#                        OAST templates (default 5; never above --rate-limit)
#
# Pipeline (pure scripts, no LLM):
#   1 skim.py          mine the recon data on disk                 (always, no network)
#   2 fetch_pr_templates.sh + nuclei_index.py   index ALL templates (official + valid open-PR;
#                      the PR fetch is cached in <out>/pr-templates for
#                      PR_TEMPLATES_CACHE_HOURS, default 24)
#   2b quickchecks.sh  CORS / robots.txt / sitemap.xml (--checks)  (network)
#   2c merge_extra_paths.py  mine robots/sitemap URLs into paths.csv + signals (no network)
#   3 plan_targets.py  per-host template selection                 (no network; sees the merged paths)
#   4 run_nuclei.sh    execute the plan, per group                 (network)
#   5 parse_nuclei.py  normalise findings                          (no network)
#   5c sensitive_probe.sh  one GET per well-known sensitive path per live host (network)
#   6 js_secrets.sh    download + pattern-scan crawled JS bundles  (network)
#   7 brute_prep.py    prepare active check targets + commands     (no network)
#   8 prioritize.py    tiered ranking                              (no network)
#   9 report.py        assemble REPORT.md                          (no network)
#
# It never re-runs recon: no port scanning, no DNS resolution, no subdomain enumeration.
set -uo pipefail

RECON="${1:?usage: run.sh <recon_results_dir> [options]}"
shift || true

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB="$HERE/lib"
CONFIG="$HERE/config/tech_map.yaml"
CONFIG_EXPLICIT=0
# shellcheck source=lib/pr_cache.sh
source "$LIB/pr_cache.sh"
PR_TEMPLATES_CACHE_HOURS="${PR_TEMPLATES_CACHE_HOURS:-24}"

OUT="" NO_SCANS=0 NO_SECRETS=0 PR_TEMPLATES=1 DEEP=0 HEADLESS=0 BRUTE=0 CHECKS=0 NO_PROBE=0 PROBE_LIMIT=400 TOP=10 RATE=60 SCOPE_ROOTS_ARG="" NOISY_RATE=5
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) OUT="${2:?}"; shift ;;
        --config) CONFIG="${2:?}"; CONFIG_EXPLICIT=1; shift ;;
        --scope-roots) SCOPE_ROOTS_ARG="${2:?}"; shift ;;
        --no-scans) NO_SCANS=1 ;;
        --no-secrets) NO_SECRETS=1 ;;
        --pr-templates) PR_TEMPLATES=1 ;;
        --no-pr-templates) PR_TEMPLATES=0 ;;
        --deep) DEEP=1 ;;
        --headless) HEADLESS=1 ;;
        --brute) BRUTE=1 ;;
        --checks) CHECKS=1 ;;
        --no-probe) NO_PROBE=1 ;;
        --probe-limit) PROBE_LIMIT="${2:?}"; shift ;;
        --top) TOP="${2:?}"; shift ;;
        --rate-limit) RATE="${2:?}"; shift ;;
        --noisy-rate-limit) NOISY_RATE="${2:?}"; shift ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

if ! [[ "$RATE" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: --rate-limit must be a positive integer, got: $RATE" >&2; exit 2
fi
if ! [[ "$NOISY_RATE" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: --noisy-rate-limit must be a positive integer, got: $NOISY_RATE" >&2; exit 2
fi
if [[ "$NO_SCANS" == 0 && "$NO_PROBE" == 0 ]]; then
    if ! [[ "$PROBE_LIMIT" =~ ^[0-9]+$ ]]; then
        echo "error: --probe-limit must be a non-negative integer, got: $PROBE_LIMIT" >&2; exit 2
    fi
    [[ "$PROBE_LIMIT" -eq 0 ]] && echo "[run] heads-up: --probe-limit 0 disables the sensitive-path probe (same as --no-probe)" >&2
fi
if ! [[ "$TOP" =~ ^[0-9]+$ ]]; then
    echo "error: --top must be a non-negative integer, got: $TOP" >&2; exit 2
fi
if [[ "$NO_SCANS" == 1 && "$BRUTE" == 1 ]]; then
    echo "[run] heads-up: --brute sends network traffic while --no-scans was set — still running brute stage" >&2
fi
if [[ "$RATE" -gt 5 ]]; then
    echo "[run] WARNING: --rate-limit ${RATE} is above 5 rps — verify the target program permits it" >&2
fi
if [[ ! -f "$CONFIG" ]]; then
    echo "error: config not found: $CONFIG" >&2; exit 2
fi

RECON="$(cd "$RECON" && pwd)"
# A finished run has final/; an in-progress or crashed one still has phase1/<root>/ and
# is triaged from the per-root data (stages read a note saying so).
[[ -d "$RECON/final" || -f "$RECON/final_httpx_metadata.json" || -d "$RECON/phase1" ]] \
    || { echo "error: $RECON does not look like a metho results dir (no final/ or phase1/)" >&2; exit 1; }
if [[ ! -s "$RECON/final/final_httpx_metadata.json" ]]; then
    echo "[run] heads-up: no final/ deliverables yet — mining per-root phase1 data (run in progress or ended before consolidation)"
fi

PROJECT_ROOT="$(cd "$RECON/.." && pwd)"
[[ -n "$OUT" ]] || OUT="$PROJECT_ROOT/hunt/$(date +%F)"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
CONFIG="$(cd "$(dirname "$CONFIG")" && pwd)/$(basename "$CONFIG")"

# Config values are read once, here: authorized roots and the template exclusions.
CFG_VALUE() { python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import common; print(",".join(common.simple_yaml(__import__("pathlib").Path(sys.argv[2])).get(sys.argv[3], []) or []))' "$LIB" "$CONFIG" "$1" 2>/dev/null; }
# Template exclusions have one source of truth (the config) for planner AND executor;
# a missing value falls back to the executor's own defaults.
EX_TAGS="$(CFG_VALUE exclude_tags)"
EX_PROTO="$(CFG_VALUE exclude_protocols)"

# Authorized root domains: explicit --scope-roots > config scope_roots > results/ dirs.
SCOPE_ROOTS="$SCOPE_ROOTS_ARG"
if [[ -z "$SCOPE_ROOTS" ]]; then
    SCOPE_ROOTS="$(CFG_VALUE scope_roots)"
fi
export TRIAGE_SCOPE_ROOTS="$SCOPE_ROOTS"
[[ -n "$SCOPE_ROOTS" ]] && echo "[run] scope roots: ${SCOPE_ROOTS}"

step() { printf '\n═══ %s ═══\n' "$*"; }

step "0/9 doctor"
DOC_ARGS=()
[[ "$NO_SCANS" == 0 ]] && DOC_ARGS+=(--need-templates)
[[ "$PR_TEMPLATES" == 1 && "$NO_SCANS" == 0 ]] && DOC_ARGS+=(--need-gh)
    [[ "$HEADLESS" == 1 && "$NO_SCANS" == 0 ]] && echo "[run] heads-up: --headless runs browser-driven templates; nuclei downloads a headless browser on first use" >&2
if ! "$LIB/doctor.sh" ${DOC_ARGS[@]+"${DOC_ARGS[@]}"}; then
    echo "[run] doctor reported a fatal problem; aborting (fix it or run --no-scans)" >&2
    exit 1
fi

# Every network stage writes its own signals file. A stage skipped in THIS run must not
# leave the previous run's findings behind, or the report would show results of a scan
# that never ran. Only stage outputs are removed; the brief and ranking are rebuilt.
rm -f "$OUT/RUN-NOTES.txt"
NOTE="$OUT/RUN-NOTES.txt"
note() { printf -- '- %s\n' "$*" | tee -a "$NOTE" >&2; }
clean_stage() { rm -rf "$OUT/$1"; }
# The template index (nuclei/template_index.db and its cache) is not a stage output:
# it is kept so the next scan run does not re-parse 14k templates. Everything else
# under nuclei/ (plan, raw output, findings) is rebuilt by a scan run.
if [[ -d "$OUT/nuclei" ]]; then
    find "$OUT/nuclei" -mindepth 1 -maxdepth 1 ! -name 'template_index.db' ! -name 'index.db' \
        -exec rm -rf {} +
fi
rm -f "$OUT/signals.nuclei.tsv"
rm -rf "$OUT/brute/out"
# PR templates are cached for PR_TEMPLATES_CACHE_HOURS: a scan run keeps a fresh
# cache (even with --no-pr-templates, which only skips indexing it); --no-scans
# still removes any stale PR dir, as the zero-network path never uses it.
if [[ "$NO_SCANS" == 1 ]]; then
    rm -rf "$OUT/pr-templates"
fi
clean_stage checks; rm -f "$OUT/signals.probe.tsv" "$OUT/signals.checks.tsv" "$OUT/signals.checks.paths.tsv"
clean_stage secrets; clean_stage sourcemaps
rm -f "$OUT/signals.secrets.tsv" "$OUT/signals.jsendpoints.tsv" "$OUT/js_endpoints.tsv"
# A failed optional stage is visible in the terminal and in the report; it does not
# abort the stages after it, which do not depend on it.
run_stage() {  # $1=label  $2=command  rest=args
    local label="$1"; shift
    "$@"
    local rc=$?
    [[ "$rc" -eq 0 ]] && return 0
    note "WARNING: stage failed (exit $rc): $label — its results are missing or partial for this run"
    return 0
}

step "1/9 mine the recon data (no network)"
python3 -I "$LIB/skim.py" "$RECON" --out "$OUT" --project-root "$PROJECT_ROOT" || exit 1

PR_DIR="$OUT/pr-templates"
if [[ "$NO_SCANS" == 1 ]]; then
    echo "[run] --no-scans: skipping template index, scans and secret scan"
    note "No scans were run (--no-scans): no nuclei, no sensitive-path probe, no JS download. Findings come from recon data only."
    [[ "$CHECKS" == 1 ]] && echo "[run] --no-scans: --checks is skipped (requires network)"
else
    PR_STATE="off"; [[ "$PR_TEMPLATES" == 1 ]] && PR_STATE="on"
    step "2/9 index nuclei templates (official corpus; open-PR templates: ${PR_STATE})"
    if [[ "$PR_TEMPLATES" != 1 ]]; then
        : # --no-pr-templates only skips indexing; a cached PR dir is left intact
    elif pr_cache_is_fresh "$PR_DIR" "$PR_TEMPLATES_CACHE_HOURS"; then
        echo "[run] PR templates cache is fresh (< ${PR_TEMPLATES_CACHE_HOURS}h) — reusing $PR_DIR" >&2
    else
        "$LIB/fetch_pr_templates.sh" "$PR_DIR" 90 >&2 || echo "[run] PR templates unavailable, continuing with official corpus (or previous cache if present)" >&2
    fi
    if [[ "$PR_TEMPLATES" == 1 && -d "$PR_DIR" ]]; then
        python3 -I "$LIB/nuclei_index.py" --templates "${HOME}/nuclei-templates" --pr-dir "$PR_DIR" \
            --db "$OUT/nuclei/template_index.db" || exit 1
    else
        python3 -I "$LIB/nuclei_index.py" --templates "${HOME}/nuclei-templates" \
            --db "$OUT/nuclei/template_index.db" || exit 1
    fi

    if [[ "$CHECKS" == 1 ]]; then
        step "2b/9 quick single-request checks (CORS / robots.txt / sitemap.xml)"
        run_stage "quick checks (quickchecks.sh)" "$LIB/quickchecks.sh" "$RECON" "$OUT" \
            --rate-limit "$RATE" --scope-roots "$SCOPE_ROOTS"
        step "2c/9 merge robots/sitemap URLs into path mining"
        run_stage "merge quick-check paths (merge_extra_paths.py)" python3 -I "$LIB/merge_extra_paths.py" \
            "$OUT" --recon "$RECON" --scope-roots "$SCOPE_ROOTS"
    else
        note "Quick CORS/robots/sitemap checks were not run (opt-in with --checks)."
    fi

    step "3/9 plan targeted scans (no network)"
    python3 -I "$LIB/plan_targets.py" "$RECON" --db "$OUT/nuclei/template_index.db" \
        --config "$CONFIG" --out "$OUT" --paths "$OUT/paths.csv" || exit 1

    step "4/9 run targeted nuclei"
    DEEP_ARG=(); [[ "$DEEP" == 1 ]] && DEEP_ARG=(--deep)
    HEADLESS_ARG=(); [[ "$HEADLESS" == 1 ]] && HEADLESS_ARG=(--headless)
    # The exclusion flags are always passed, even when the config leaves them empty, so
    # the executor never falls back to a default the planner does not apply.
    run_stage "targeted nuclei (run_nuclei.sh)" "$LIB/run_nuclei.sh" "$OUT" \
        ${DEEP_ARG[@]+"${DEEP_ARG[@]}"} ${HEADLESS_ARG[@]+"${HEADLESS_ARG[@]}"} --recon "$RECON" \
        --rate-limit "$RATE" --scope-roots "$SCOPE_ROOTS" \
        --noisy-rate-limit "$NOISY_RATE" \
        --exclude-tags "$EX_TAGS" --exclude-protocols "$EX_PROTO"

    step "5/9 normalise findings"
    python3 -I "$LIB/parse_nuclei.py" "$OUT" || exit 1

    if [[ "$NO_PROBE" == 0 ]]; then
        step "5c/9 sensitive-path probe (one GET per well-known path per live host)"
        run_stage "sensitive-path probe (sensitive_probe.sh)" "$LIB/sensitive_probe.sh" \
            "$RECON" "$OUT" --rate-limit "$RATE" --limit "$PROBE_LIMIT" --scope-roots "$SCOPE_ROOTS"
    else
        note "Sensitive-path probe was not run (--no-probe)."
    fi

    if [[ "$NO_SECRETS" == 0 ]]; then
        step "6/9 secret-scan crawled JS"
        run_stage "JS secret scan (js_secrets.sh)" "$LIB/js_secrets.sh" "$RECON" "$OUT" --rate-limit "$RATE"
    else
        note "JS download + secret scan was not run (--no-secrets)."
    fi
fi

step "7/9 prepare brute-force targets (no traffic)"
python3 -I "$LIB/brute_prep.py" "$RECON" --out "$OUT" --rate-limit "$RATE" || exit 1

if [[ "$BRUTE" == 1 ]]; then
    echo "[run] --brute: executing $OUT/brute/commands.sh"
    bash "$OUT/brute/commands.sh" || true
fi

step "8/9 rank targets"
python3 -I "$LIB/prioritize.py" "$OUT" --recon "$RECON" || exit 1

step "9/9 build the report"
python3 -I "$LIB/report.py" "$OUT" --recon "$RECON" --top "$TOP" || exit 1

echo
echo "═══ done ═══"
echo "Read this:  $OUT/REPORT.md"
echo "Everything: $OUT/"
