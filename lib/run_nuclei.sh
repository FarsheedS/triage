#!/usr/bin/env bash
# run_nuclei.sh — STAGE 4: execute the prepared plan.
#
#   ./run_nuclei.sh <hunt_dir> [--deep] [--dry-run] [--rate-limit N] [--headless]
#                     [--exclude-tags a,b] [--exclude-protocols a,b] [--noisy-rate-limit N]
#
# Fast path: one nuclei process per run *group* from STAGE 3, each with an explicit
# `-t <template-list>` — so a host only ever sees templates its own fingerprint
# justifies. This is the opposite of `nuclei -tags cve` (which loads ~4000 templates)
# and of `-as` (which re-runs Wappalyzer we already ran).
#
# --deep adds the old broad sweep across every live host. It is the 60-70 minute step;
# it is never part of a default run.
#
# The planner decides what runs: code/file templates (they run on the analyst's machine,
# not the target) and `dos` are excluded here and in the config, everything else is selectable.
set -uo pipefail

HUNT="${1:?usage: run_nuclei.sh <hunt_dir> [--deep] [--dry-run] [--rate-limit N] [--recon DIR] [--scope-roots LIST]}"
shift || true
# Standalone defaults are the values of config/tech_map.yaml; run.sh passes the config's
# exclude_tags / exclude_protocols explicitly, so planner and executor cannot drift apart.
DEEP=0 DRY_RUN=0 HEADLESS=0 RATE=60 RECON="" SCOPE_ROOTS="" NOISY_RATE="${NOISY_RATE:-5}"
EX_TAGS="dos,creds-stuffing,token-spray,osint" EX_PROTO="file,code"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --deep) DEEP=1 ;;
        --headless) HEADLESS=1 ;;
        --exclude-tags) EX_TAGS="${2:-}"; shift ;;
        --exclude-protocols) EX_PROTO="${2:-}"; shift ;;
        --dry-run) DRY_RUN=1 ;;
        --rate-limit) RATE="${2:?}"; shift ;;
        --noisy-rate-limit) NOISY_RATE="${2:?}"; shift ;;
        --recon) RECON="${2:?}"; shift ;;
        --scope-roots) SCOPE_ROOTS="${2:-}"; shift ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
    shift
done
if ! [[ "$RATE" =~ ^[1-9][0-9]*$ ]]; then
    echo "[nuclei] invalid --rate-limit: $RATE" >&2; exit 2
fi
if [[ "$RATE" -gt 5 ]]; then
    echo "[nuclei] WARNING: rate ${RATE}/s is above 5 rps — verify the program permits it" >&2
fi
if ! [[ "$NOISY_RATE" =~ ^[1-9][0-9]*$ ]]; then
    echo "[nuclei] invalid --noisy-rate-limit: $NOISY_RATE" >&2; exit 2
fi
if [[ "$NOISY_RATE" -gt "$RATE" ]]; then
    echo "[nuclei] heads-up: noisy rate ${NOISY_RATE}/s is above the global rate ${RATE}/s — clamping to ${RATE}" >&2
    NOISY_RATE="$RATE"
fi

NUC="$HUNT/nuclei"
PLAN="$NUC/plan"
RAW="$NUC/raw"
mkdir -p "$RAW"
# Clear previous output: a group that disappears between runs would otherwise leave its
# old .jsonl behind, and parse_nuclei would report findings from a scan that no longer ran.

log() { echo "[nuclei] $*" >&2; }

if ! command -v nuclei >/dev/null; then
    log "nuclei not on PATH — the targeted scan cannot run (install it, then re-run)"
    exit 3                      # a missing tool is a failed stage, not a clean skip
fi

# A missing or empty template corpus is the single failure that silently
# produces zero findings.
if [[ ! -d "${HOME}/nuclei-templates" ]] || [[ -z "$(find "${HOME}/nuclei-templates" -maxdepth 3 -name '*.yaml' -print -quit 2>/dev/null)" ]]; then
    log "ERROR: ~/nuclei-templates is missing or empty — nuclei would silently find nothing."
    log "       run:  nuclei -update-templates"
    exit 1
fi

# Full-coverage scan over the target: every network protocol, OAST and intrusive
# template class is allowed. Only what cannot hit the target (file/code) and `dos` are excluded. This is a recon tool — maximize coverage and accuracy.
# -c / -bulk-size are kept small when the rate is low to avoid bursts.
# A realistic UA cuts WAF false-403s. Scope / rate limits are heads-up only.
NUC_CONC=25
(( RATE < 25 )) && NUC_CONC=5
(( RATE < 10 )) && NUC_CONC=1
# -ept/-etags are config/tech_map.yaml's exclude_protocols / exclude_tags (passed by
# run.sh), so the --deep sweep and the planner apply the same rules: file/code templates
# run on the analyst's machine, not the target; dos templates send load.
# Severity is decided by the planner (min_severity); a -severity filter here
# silently dropped the info/low templates the planner had selected.
# An empty list (passed by run.sh when the config leaves it empty) excludes nothing.
EX_PROTO_ARGS=(); [[ -n "$EX_PROTO" ]] && EX_PROTO_ARGS=(-ept "$EX_PROTO")
EX_TAGS_ARGS=(); [[ -n "$EX_TAGS" ]] && EX_TAGS_ARGS=(-etags "$EX_TAGS")
# Lowercase, trimmed tag list used for the membership checks below (case/space safe).
EX_TAGS_LC="$(printf '%s' "$EX_TAGS" | tr 'A-Z' 'a-z' | tr -d ' ' )"
# Shared flags for every group; the rate/concurrency pair is added per group so the
# noisy groups can use a lower rate without duplicating the whole array.
BASE_CORE=(
        ${EX_PROTO_ARGS[@]+"${EX_PROTO_ARGS[@]}"} ${EX_TAGS_ARGS[@]+"${EX_TAGS_ARGS[@]}"}
        -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36"
        -timeout 5 -retries 1 -mhe 30 -duc -silent -jsonl -omit-raw
        -no-color)
# nuclei's built-in ignore list drops the `fuzz` tag by default; the planner
# deliberately selects fuzz templates (wordpress/backup/config), so include it —
# unless the operator explicitly excluded `fuzz` in the config/--exclude-tags.
FUZZ_ITAG=()
case ",${EX_TAGS_LC}," in
    *,fuzz,*) : ;;
    *) FUZZ_ITAG=(-itags fuzz) ;;
esac
COMMON_BASE=("${BASE_CORE[@]}" ${FUZZ_ITAG[@]+"${FUZZ_ITAG[@]}"})
COMMON=("${COMMON_BASE[@]}" -rate-limit "$RATE" -bulk-size "$NUC_CONC" -c "$NUC_CONC")
# Noisy groups (default-login / fuzz / OAST-interactsh templates) are planned by
# plan_targets.py with a "noisy-" key prefix. They stay ON by default, but run at a
# lower rate/concurrency so credential attempts and callbacks are less likely to get
# the source IP blocked. Override with --noisy-rate-limit / NOISY_RATE.
# (COMMON_NOISY is assembled after the --headless handling below so it inherits -headless.)


# headless templates (DOM XSS and friends) need a browser: nuclei skips them silently
# unless -headless is passed, and downloads a headless Chrome the first time it is used.
# They are therefore opt-in (--headless); without it the number skipped is logged.

if [[ "$HEADLESS" == 1 ]]; then
    COMMON+=(-headless)
else
    n_headless=0
    [[ -d "$PLAN" ]] && n_headless=$(cat "$PLAN"/*.templates.txt 2>/dev/null | sort -u \
        | while IFS= read -r t; do
            # the index stores absolute template paths; relative ones are repo-relative
            tf="$t"; [[ "$tf" != /* ]] && tf="$HOME/nuclei-templates/${tf#/}"
            grep -qE '^ *headless:' "$tf" 2>/dev/null && echo x
        done | wc -l | tr -d ' ')
    [[ "$n_headless" -gt 0 ]] && log "NOTE: $n_headless selected headless template(s) were skipped — pass --headless to run them (nuclei downloads a browser once)"
fi
COMMON_NOISY=("${COMMON_BASE[@]}" -rate-limit "$NOISY_RATE" -bulk-size 1 -c 1)
[[ "$HEADLESS" == 1 ]] && COMMON_NOISY+=(-headless)
# Deep broad sweeps run at --rate-limit. default-login has its own noisy-throttled pass
# and fuzz templates are noisy, so both are excluded from the generic/CVE sweeps (and
# -itags fuzz is NOT added there, since it would re-include fuzz despite -etags).
# OOB/interactsh templates carry no common tag to exclude them; they still run at
# --rate-limit in the deep CVE sweep (documented: --noisy-rate-limit covers noisy-*
# groups and the deep default-login pass only).
DEEP_EX_ARGS=()
case ",${EX_TAGS_LC}," in *,default-login,*) : ;; *) DEEP_EX_ARGS+=(-etags default-login) ;; esac
case ",${EX_TAGS_LC}," in *,fuzz,*) : ;; *) DEEP_EX_ARGS+=(-etags fuzz) ;; esac
COMMON_DEEP=("${BASE_CORE[@]}" ${DEEP_EX_ARGS[@]+"${DEEP_EX_ARGS[@]}"}
             -rate-limit "$RATE" -bulk-size "$NUC_CONC" -c "$NUC_CONC")
[[ "$HEADLESS" == 1 ]] && COMMON_DEEP+=(-headless)

run_group() {  # $1=templates.txt $2=targets.txt $3=out.jsonl
    local tpl="$1" tgt="$2" out="$3"
    if [[ "$DRY_RUN" == 1 ]]; then
        log "dry-run: $(wc -l < "$tpl" | tr -d ' ') template(s) x $(wc -l < "$tgt" | tr -d ' ') target(s) -> $out"
        return 0
    fi
    # Noisy groups (noisy- prefix) run with the lower noisy rate/concurrency.
    local _common=("${COMMON[@]}")
    case "$(basename "$tpl")" in
        noisy-*) _common=("${COMMON_NOISY[@]}") ;;
    esac
    # A failed group must be visible: with `|| true` a bad template list or a nuclei
    # crash looked exactly like "no findings".
    if nuclei -l "$tgt" -t "$tpl" "${_common[@]}" -o "$out" 2>>"$NUC/nuclei.log"; then
        [[ -f "$out" ]] || printf '' > "$out"
    else
        printf '' > "$out"
        log "WARNING: group $(basename "$tpl" .templates.txt) exited non-zero — see $NUC/nuclei.log"
        n_failed=$((n_failed+1))
    fi
}

# ── Fast path: run the prepared groups ───────────────────────────────────────
# A dry run only prints what would run: it must not touch the previous scan's output.
[[ "$DRY_RUN" == 1 ]] || rm -f "$RAW"/*.jsonl
n_failed=0
if [[ -d "$PLAN" ]]; then
    shopt -s nullglob
    groups=("$PLAN"/*.templates.txt)
    log "${#groups[@]} run group(s) from the plan"
    for tpl in ${groups[@]+"${groups[@]}"}; do
        key="$(basename "$tpl" .templates.txt)"
        tgt="$PLAN/$key.targets.txt"
        [[ -f "$tgt" ]] || continue
        case "$key" in noisy-*) _rl="$NOISY_RATE" ;; *) _rl="$RATE" ;; esac
        log "group $key: $(wc -l < "$tpl" | tr -d ' ') template(s) -> $(wc -l < "$tgt" | tr -d ' ') target(s) @ ${_rl}/s [$(head -1 "$PLAN/$key.hosts.txt" 2>/dev/null || echo ?) ...]"
        run_group "$tpl" "$tgt" "$RAW/$key.jsonl"
    done
    shopt -u nullglob
else
    log "no plan/ under $NUC — run plan_targets.py first"
fi

# ── Deep path: the broad sweep (opt-in) ──────────────────────────────────────
if [[ "$DEEP" == 1 ]]; then
    LIVE=""
    if [[ -n "$RECON" ]]; then
        LIVE="$RECON/final/final_live_web_servers.txt"
        [[ -f "$LIVE" ]] || LIVE="$RECON/final_live_web_servers.txt"
    fi
    [[ -f "$LIVE" ]] || LIVE="$(dirname "$HUNT")/../results/final/final_live_web_servers.txt"
    [[ -f "$LIVE" ]] || LIVE="$HUNT/../results/final/final_live_web_servers.txt"
    if [[ -s "$LIVE" ]]; then
        # Scope is heads-up only: warn about hosts outside --scope-roots but scan
        # every live host (the operator decides whether to go further).
        if [[ -n "$SCOPE_ROOTS" ]]; then
            n_out=$(awk -v roots="$SCOPE_ROOTS" '
                BEGIN { n=split(roots, r, ","); for (i=1;i<=n;i++){gsub(/^[ \t]+|[ \t]+$/, "", r[i]); r[i]=tolower(r[i])} }
                /^https?:\/\// {
                    h=$0; sub(/^[a-zA-Z]+:\/\//,"",h); sub(/[\/?#].*/,"",h); sub(/:[0-9]+$/,"",h); h=tolower(h)
                    for (i=1;i<=n;i++) if (r[i] != "" && (h==r[i] || (length(h)>length(r[i])+1 && substr(h,length(h)-length(r[i]))=="." r[i]))) {next}
                    print
                }' "$LIVE" | wc -l | tr -d ' ')
            [[ "$n_out" -gt 0 ]] && log "heads-up: ${n_out} live host(s) outside [${SCOPE_ROOTS}] — still included in deep sweep"
        fi
        log "DEEP: generic sweep over $(wc -l < "$LIVE" | tr -d ' ') live host(s) — this is the slow one"
        log "NOTE: deep broad sweeps run at ${RATE}/s (OOB/interactsh CVE templates included at the global rate; default-login runs at ${NOISY_RATE}/s; fuzz excluded from the broad sweeps)"
        if [[ "$DRY_RUN" == 1 ]]; then
            log "dry-run: deep sweep skipped"
        else
            nuclei -l "$LIVE" -tags exposure,misconfig,panel,takeover \
                "${COMMON_DEEP[@]}" -o "$RAW/deep_generic.jsonl" 2>>"$NUC/nuclei.log" \
                || { n_failed=$((n_failed+1)); log "WARNING: deep generic sweep exited non-zero"; }
            # default-login templates are noisy: deep sweep keeps them on the noisy
            # rate/concurrency instead of the global rate (same throttle as the fast path).
            nuclei -l "$LIVE" -tags default-login \
                "${COMMON_NOISY[@]}" -o "$RAW/deep_default_login.jsonl" 2>>"$NUC/nuclei.log" \
                || { n_failed=$((n_failed+1)); log "WARNING: deep default-login sweep exited non-zero"; }
            nuclei -l "$LIVE" -tags cve "${COMMON_DEEP[@]}" \
                -o "$RAW/deep_cve.jsonl" 2>>"$NUC/nuclei.log" \
                || { n_failed=$((n_failed+1)); log "WARNING: deep CVE sweep exited non-zero"; }
        fi
    else
        log "DEEP: no live-host list found, skipping"
    fi
fi

n=$(cat "$RAW"/*.jsonl 2>/dev/null | wc -l | tr -d ' ')
if [[ "$n_failed" -gt 0 ]]; then
    # A failed run must not look like a clean one: run_stage records a non-zero exit.
    log "done with FAILURES — $n_failed scan command(s) exited non-zero, $n raw result line(s) in $RAW"
    exit 4
fi
log "done — $n raw result line(s) in $RAW"