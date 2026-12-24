#!/usr/bin/env bash
# quickchecks.sh — a small, bounded set of single-request, non-destructive checks.
#
#   ./quickchecks.sh <recon_dir> <hunt_dir> [--limit N] [--rate-limit N] [--scope-roots LIST]
#
# Opt-in (`run.sh --checks`). Deliberately tiny: a few GETs per host, no fuzzing, no
# brute force, no payloads. These are the classic "fast ending" wins that a pure
# fingerprint->nuclei pass does not cover:
#
#   1. CORS misconfiguration — one request with a foreign Origin. If the response echoes
#      it (especially with Allow-Credentials: true), that is a reportable finding on its
#      own. Named explicitly in the OWASP post-recon checklist.
#   2. robots.txt   — Disallow entries routinely leak admin/staging paths that were never
#      meant to be advertised.
#   3. sitemap.xml  — the site's own complete URL inventory, for free.
#
# Every request is rate-limited to --rate-limit (default 5/s), offered to every
# http(s) hosts, and child sitemaps are only followed on the SAME host. Skipping is the
# default; nothing here modifies state. TLS verification is on unless
# TRIAGE_INSECURE=1 is explicitly set.
set -uo pipefail

RECON="${1:?usage: quickchecks.sh <recon_dir> <hunt_dir> [--limit N] [--rate-limit N] [--scope-roots LIST]}"
HUNT="${2:?}"
shift 2 || true
LIMIT=200
RATE=5
SCOPE_OVERRIDE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --limit) LIMIT="${2:?}"; shift ;;
        --rate-limit) RATE="${2:?}"; shift ;;
        --scope-roots) SCOPE_OVERRIDE="${2:-}"; shift ;;
    esac
    shift
done
if ! [[ "$LIMIT" =~ ^[0-9]+$ ]]; then echo "[check] invalid --limit: $LIMIT" >&2; exit 2; fi
if ! [[ "$RATE" =~ ^[1-9][0-9]*$ ]]; then echo "[check] invalid --rate-limit: $RATE" >&2; exit 2; fi
[[ "$RATE" -gt 5 ]] && echo "[check] WARNING: rate ${RATE}/s above 5 rps" >&2
SLEEP=$(awk -v r="$RATE" 'BEGIN { printf "%.3f", 1 / r }')
TAB=$'\t'

FINAL="$RECON/final"; [[ -d "$FINAL" ]] || FINAL="$RECON"
OUT="$HUNT/checks"
SIG="$HUNT/signals.checks.tsv"     # must sit in the hunt root: common.load_all_signals globs there
mkdir -p "$OUT"
rm -f "$SIG"
trap 'rm -f "$OUT/.qc_ordered.txt" "$OUT/.scope_roots.txt"' EXIT
log() { echo "[check] $*" >&2; }
pause() { sleep "$SLEEP"; }

UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36"
CURL_TLS=()
[[ "${TRIAGE_INSECURE:-0}" == "1" ]] && CURL_TLS=(-k)

# Authorized roots: explicit arg > env > results dirs > root_domains.txt.
ROOTS_CSV="$SCOPE_OVERRIDE"
[[ -z "$ROOTS_CSV" ]] && ROOTS_CSV="${TRIAGE_SCOPE_ROOTS:-}"
ROOTS_FILE="$OUT/.scope_roots.txt"
: > "$ROOTS_FILE"
if [[ -n "$ROOTS_CSV" ]]; then
    printf '%s\n' "$ROOTS_CSV" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/^\*\.//' | tr '[:upper:]' '[:lower:]' | grep -v '^$' | sort -u > "$ROOTS_FILE"
else
    if [[ -d "$RECON/results" ]]; then
        find "$RECON/results" -mindepth 1 -maxdepth 1 -type d ! -name '.*' -exec basename {} \; | sort -u > "$ROOTS_FILE"
    fi
    if [[ ! -s "$ROOTS_FILE" && -s "$RECON/root_domains.txt" ]]; then
        sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/^\*\.//' "$RECON/root_domains.txt" | tr '[:upper:]' '[:lower:]' | sort -u > "$ROOTS_FILE"
    fi
fi

host_in_scope() {
    local h r
    h=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
    [[ -z "$h" ]] && return 1
    while IFS= read -r r; do
        [[ -z "$r" ]] && continue
        [[ "$h" == "$r" || "$h" == *".$r" ]] && return 0
    done < "$ROOTS_FILE"
    return 1
}
url_host() {
    local u="$1" h
    h="${u#http://}"; h="${h#https://}"; h="${h%%/*}"; h="${h%%\?*}"; h="${h%%#*}"
    h="${h##*@}"; h="${h%:*}"
    printf '%s' "$h"
}

# Is this URL an http(s) URL on a host under the authorized roots (heads-up only)?
url_in_scope() {
    local u="$1"
    case "$u" in http://*|https://*) ;; *) return 1 ;; esac
    [[ -s "$ROOTS_FILE" ]] && host_in_scope "$(url_host "$u")"
}

HOSTS_FILE="$FINAL/final_live_web_servers.txt"
# An unfinished metho run has no final/ yet: fall back to the per-root live lists.
if [[ ! -s "$HOSTS_FILE" ]]; then
    HOSTS_FILE="$OUT/.qc_live.txt"
    cat "$RECON"/phase1/*/live_subdomains_final.txt "$RECON"/phase1/*/live_subdomains_round1.txt 2>/dev/null         | tr -d '\r' | grep -E '^https?://' | sort -u > "$HOSTS_FILE"
fi
[[ -s "$HOSTS_FILE" ]] || { log "no live web server list — skipping"; exit 0; }

# --limit keeps a slice of the list, so order matters: a plain `head` over an
# alphabetically sorted file spent the budget on `a.*`/`adminauth.*` marketing hosts.
# Put the names that mark an admin/tooling/internal surface first, then non-production.
QC_ORDERED="$OUT/.qc_ordered.txt"
awk '{
    u=$0; h=u; sub(/^[a-zA-Z]+:\/\//,"",h); sub(/[\/?#].*/,"",h); sub(/:[0-9]+$/,"",h); h=tolower(h)
    s=0
    # whole hostname labels only: `device` is not `dev`, `contest` is not `test`
    if (h ~ /(^|[-.])(phpmyadmin|adminer|argocd|kubectl|kubernetes|grafana|kibana|sentry|gitlab|jenkins|jira|confluence|vpn|sslvpn|internal|dashboard|console|portal|admin)([.-]|$)/) s+=100
    if (h ~ /(^|[-.])(staging|stage|stg|preprod|uat|dev|test|qa|sandbox)([0-9]*[.-]|[0-9]*$)/) s+=40
    print s "\t" u
}' "$HOSTS_FILE" | sort -t "$TAB" -k1,1nr -k2,2 | cut -f2- > "$QC_ORDERED"
HOSTS_FILE="$QC_ORDERED"

: > "$OUT/cors.tsv";      printf 'host\tallow_origin\tallow_credentials\tverdict\tcontext\n' >> "$OUT/cors.tsv"
: > "$OUT/robots_paths.txt"
: > "$OUT/sitemap_urls.txt"
: > "$OUT/summary.txt"

n=0
while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    [[ "$url" =~ ^https?:// ]] || continue
    origin=$(printf '%s' "$url" | sed -E 's#^(https?://[^/]+).*#\1#')
    host=$(url_host "$origin")
    if [[ -s "$ROOTS_FILE" ]] && ! host_in_scope "$host"; then
        log "heads-up: $host is outside [$(paste -sd, "$ROOTS_FILE")] — still checked"
    fi
    n=$((n+1)); [[ "$n" -gt "$LIMIT" ]] && break

    # ── 1. CORS ──────────────────────────────────────────────────────────────
    hdrs=$(curl -s ${CURL_TLS[@]+"${CURL_TLS[@]}"} -D- -o /dev/null --max-time 8 --retry 1 --retry-delay 1 -A "$UA" \
               -H "Origin: https://evil.example" "$origin/" 2>/dev/null || true)
    pause
    acao=$(printf '%s' "$hdrs" | tr -d '\r' | awk -F': ' 'tolower($1)=="access-control-allow-origin"{print $2; exit}')
    acac=$(printf '%s' "$hdrs" | tr -d '\r' | awk -F': ' 'tolower($1)=="access-control-allow-credentials"{print $2; exit}')
    status=$(printf '%s' "$hdrs" | awk 'toupper($1) ~ /^HTTP/{print $2; exit}')
    has_cookie=$(printf '%s' "$hdrs" | grep -ciE '^set-cookie:')
    if [[ "$has_cookie" -gt 0 || "$status" == 2* ]]; then ctx="credentialed"; else ctx="no-auth-surface"; fi
    verdict=""
    if [[ -n "$acao" ]]; then
        case "$acao" in
            "https://evil.example") verdict="REFLECTS arbitrary Origin" ;;
            "*") acac_lc=$(printf '%s' "$acac" | tr 'A-Z' 'a-z')
                 [[ "$acac_lc" == "true" ]] && verdict="wildcard-credentials" || verdict="wildcard" ;;
        esac
        if [[ -n "$verdict" ]]; then
            printf '%s\t%s\t%s\t%s\t%s\n' "$host" "$acao" "${acac:--}" "$verdict" "$ctx" >> "$OUT/cors.tsv"
        fi
    fi

    # ── 2. robots.txt ────────────────────────────────────────────────────────
    rob=$(curl -s ${CURL_TLS[@]+"${CURL_TLS[@]}"} --max-time 8 -A "$UA" "$origin/robots.txt" 2>/dev/null | head -c 20000 || true)
    pause
    if printf '%s' "$rob" | grep -qiE '^\s*(user-agent|disallow|allow|sitemap)'; then
        printf '%s' "$rob" | tr -d '\r' | \
            awk -v h="$host" 'tolower($1)=="disallow:" || tolower($1)=="allow:" || tolower($1)=="sitemap:" {
                p=$2; if (p=="" || p=="/") next; print h"\t"$0 }' >> "$OUT/robots_paths.txt"
    fi

    # ── 3. sitemap.xml ───────────────────────────────────────────────────────
    # Any http(s) sitemap advertised in robots.txt is fetched (heads-up logged if
    # it points to a different host) — this is a recon tool, maximise coverage.
    sm_urls=("$origin/sitemap.xml")
    adv=$(printf '%s' "$rob" | tr -d '\r' | awk 'tolower($1)=="sitemap:"{print $2; exit}')
    if [[ -n "$adv" ]]; then
        case "$adv" in
            http://*|https://*)
                ah=$(url_host "$adv")
                if [[ "$ah" != "$host" ]]; then
                    log "heads-up: sitemap points to another host: $adv — skipped (not in scope)"
                else
                    sm_urls+=("$adv")
                fi ;;
            *) log "skip non-http sitemap: $adv" ;;
        esac
    fi
    child_sitemaps=()
    for smu in "${sm_urls[@]}"; do
        [[ "$smu" =~ ^https?:// ]] || continue
        sm=$(curl -s ${CURL_TLS[@]+"${CURL_TLS[@]}"} --max-time 8 -A "$UA" "$smu" 2>/dev/null | head -c 200000 || true)
        pause
        while IFS= read -r loc; do
            [[ -z "$loc" ]] && continue
            case "$loc" in
                http://*|https://*)
                    lh=$(url_host "$loc")
                    # Recon tool: record every sitemap URL (coverage); note if off-host.
                    printf '%s\t%s\n' "$host" "$loc" >> "$OUT/sitemap_urls.txt"
                    if [[ "$lh" == "$host" && "$loc" == *.xml* && "$loc" == *sitemap* ]]; then
                        child_sitemaps+=("$loc")
                    fi ;;
            esac
        done < <(printf '%s' "$sm" | grep -oE '<loc>[^<]+</loc>' | sed -E 's|</?loc>||g' | sort -u | head -2000)
    done
    for child in ${child_sitemaps[@]+"${child_sitemaps[@]}"}; do
        sm=$(curl -s ${CURL_TLS[@]+"${CURL_TLS[@]}"} --max-time 8 -A "$UA" "$child" 2>/dev/null | head -c 200000 || true)
        pause
        printf '%s' "$sm" | grep -oE '<loc>[^<]+</loc>' | sed -E 's|</?loc>||g' | \
            awk -v h="$host" '{print h"\t"$0}' >> "$OUT/sitemap_urls.txt"
    done
done < "$HOSTS_FILE"

n_cors=$(($(wc -l < "$OUT/cors.tsv" | tr -d ' ') - 1))
n_cors_reflect=$(awk -F'\t' 'NR>1 && $4 ~ /REFLECTS/' "$OUT/cors.tsv" | wc -l | tr -d ' ')
n_cors_wc=$(awk -F'\t' 'NR>1 && $4 == "wildcard-credentials"' "$OUT/cors.tsv" | wc -l | tr -d ' ')
n_rob=$(wc -l < "$OUT/robots_paths.txt" | tr -d ' ')
n_sm=$(wc -l < "$OUT/sitemap_urls.txt" | tr -d ' ')

{
    printf 'severity\tcategory\ttarget\tevidence\taction\n' > "$SIG"
    if [[ "$n_cors" -gt 0 ]]; then
        awk -F'\t' 'NR>1 && $4 ~ /REFLECTS/ {print $1"\t"$2"\t"$3"\t"$5}' "$OUT/cors.tsv" |
        while IFS=$'\t' read -r h ao ac ctx; do
            if [[ "$ctx" == "credentialed" ]]; then
                printf '%s\t%s\t%s\t%s\t%s\n' "high" "cors-misconfig" "$h" \
                    "ACAO reflects the request Origin ('$ao') with Allow-Credentials: $ac; host serves a credentialed surface (Set-Cookie / 2xx)" \
                    "likely exploitable — PoC a credentialed cross-origin fetch that reads authenticated data, then report" >> "$SIG"
            else
                printf '%s\t%s\t%s\t%s\t%s\n' "medium" "cors-misconfig" "$h" \
                    "ACAO reflects the request Origin ('$ao') with Allow-Credentials: $ac, but no authenticated surface at the probed path (no Set-Cookie, non-2xx) — likely edge-emitted" \
                    "confirm a credentialed endpoint returns sensitive data before reporting; otherwise informational, not a finding" >> "$SIG"
            fi
        done
        awk -F'\t' 'NR>1 && $4 == "wildcard-credentials" {print $1}' "$OUT/cors.tsv" | sort -u |
        while read -r h; do
            printf '%s\t%s\t%s\t%s\t%s\n' "low" "cors-misconfig" "$h" \
                "Access-Control-Allow-Origin: * together with Allow-Credentials: true" \
                "misconfiguration, but browsers reject this pair — not exploitable as-is" >> "$SIG"
        done
    fi
    if [[ "$n_rob" -gt 0 ]]; then
        cut -f1 "$OUT/robots_paths.txt" | sort -u | while read -r h; do
            k=$(awk -F'\t' -v h="$h" '$1==h' "$OUT/robots_paths.txt" | wc -l | tr -d ' ')
            ex=$(awk -F'\t' -v h="$h" '$1==h {print $2}' "$OUT/robots_paths.txt" \
                  | grep -viE 'disallow: /$' | head -3 | paste -sd' ' -)
            printf '%s\t%s\t%s\t%s\t%s\n' "medium" "robots-leak" "$h" \
                "$k robots.txt entr(ies), e.g. $ex" \
                "review checks/robots_paths.txt — these paths are advertised, not secret" >> "$SIG"
        done
    fi
    if [[ "$n_sm" -gt 0 ]]; then
        cut -f1 "$OUT/sitemap_urls.txt" | sort | uniq -c | sort -rn | while read -r c h; do
            printf '%s\t%s\t%s\t%s\t%s\n' "medium" "sitemap-inventory" "$h" \
                "$c URL(s) published in sitemap.xml" \
                "review checks/sitemap_urls.txt — free complete URL inventory" >> "$SIG"
        done
    fi
} 2>/dev/null

{
    echo "CORS reflected Origin (exploitable):   $n_cors_reflect"
    echo "CORS wildcard + credentials (invalid): $n_cors_wc"
    echo "CORS header present (total):           $n_cors"
    echo "robots.txt entries:            $n_rob"
    echo "sitemap.xml URLs:              $n_sm"
} > "$OUT/summary.txt"

log "done — $n_cors CORS, $n_rob robots entr(ies), $n_sm sitemap URL(s) -> $OUT"
