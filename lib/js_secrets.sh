#!/usr/bin/env bash
# js_secrets.sh — STAGE 6: secret-scan the JS assets the recon crawl already found.
#
#   ./js_secrets.sh <recon_dir> <hunt_dir> [--rate-limit N]
#
# MAP_LIMIT (environment, default 300) caps how many source maps are fetched.
#
# Besides nuclei and the sensitive-path probe this is the only step that touches the
# network, and it only fetches files metho already recorded URLs for — no discovery, no
# crawling. Fetches are sequential, spaced to --rate-limit (default 5/s) and capped in
# size; redirects stay http(s). Scope is heads-up only: assets outside the authorized
# roots are reported and still fetched (the operator decides).
#
# Values are kept for manual review, but the output directory is 0700 and files 0600
# (downloaded bundles and source maps alike).
# Credentials are NEVER sent to third-party verifiers (no `trufflehog --only-verified`):
# using leaked credentials is prohibited by most programs and violates their rules.
set -uo pipefail

RECON="${1:?usage: js_secrets.sh <recon_dir> <hunt_dir> [--rate-limit N]}"
HUNT="${2:?}"
shift 2 || true
RATE=5
while [[ $# -gt 0 ]]; do
    case "$1" in
        --rate-limit) RATE="${2:?}"; shift ;;
        *) echo "[js] unknown arg: $1" >&2; exit 2 ;;
    esac
    shift
done
if ! [[ "$RATE" =~ ^[1-9][0-9]*$ ]]; then echo "[js] invalid --rate-limit: $RATE" >&2; exit 2; fi
[[ "$RATE" -gt 5 ]] && echo "[js] WARNING: rate ${RATE}/s above 5 rps" >&2
SLEEP=$(awk -v r="$RATE" 'BEGIN { printf "%.3f", 1 / r }')

FINAL="$RECON/final"; [[ -d "$FINAL" ]] || FINAL="$RECON"
OUT="$HUNT/secrets"
JSDIR="$OUT/js"
rm -f "$HUNT/signals.secrets.tsv"
rm -rf "$OUT"
# Everything here is third-party application code and whatever secrets it holds.
umask 077
mkdir -p "$JSDIR"
chmod 700 "$OUT" "$JSDIR" 2>/dev/null || true

log() { echo "[js] $*" >&2; }
# Temp files are removed on every exit path, including a signal during the download.
trap 'rm -f "$OUT/.js_input.txt" "$OUT/.js_scoped.txt" "$OUT/.scope_roots.txt" "$OUT/.map_candidates.txt" "$OUT/.map_candidates.txt.new" "$OUT/.map_declared.txt"' EXIT
log() { echo "[js] $*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }

# Prefer metho's final deliverable; fall back to per-root crawler files for old results.
if [[ -s "$FINAL/final_javascript_assets.txt" ]]; then
    JS_LIST="$FINAL/final_javascript_assets.txt"
else
    JS_LIST="$OUT/.js_input.txt"
    {
        for f in "$RECON"/phase1/*/katana/javascript_assets.txt \
                 "$RECON"/phase1/*/subdomainizer/javascript_assets.txt; do
            [[ -s "$f" ]] && cat "$f"
        done
    } | sort -u > "$JS_LIST"
fi

if [[ ! -s "$JS_LIST" ]]; then
    log "no JS asset list at $JS_LIST — skipping"
    exit 0
fi

# ── Scope heads-up ────────────────────────────────────────────────────────────
# Warn about JS assets outside the authorized roots; they are still downloaded.
n_all=$(wc -l < "$JS_LIST" | tr -d ' ')
ROOTS_FILE="$OUT/.scope_roots.txt"
: > "$ROOTS_FILE"
SCOPE_CSV="${TRIAGE_SCOPE_ROOTS:-}"
if [[ -n "$SCOPE_CSV" ]]; then
    printf '%s\n' "$SCOPE_CSV" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/^\*\.//' | tr '[:upper:]' '[:lower:]' | grep -v '^$' | sort -u > "$ROOTS_FILE"
fi
HOSTS_FILE="$FINAL/final_all_domains.txt"
if [[ -n "$SCOPE_CSV" ]]; then
    n_in=$(awk -v hostsf="$HOSTS_FILE" -v rootsf="$ROOTS_FILE" '
        BEGIN {
            while ((getline h < hostsf) > 0) { h = tolower(h); gsub(/^[ \t]+|[ \t]+$/, "", h); if (h != "") hosts[h] = 1 }
            close(hostsf)
            while ((getline r < rootsf) > 0) { r = tolower(r); gsub(/^[ \t]+|[ \t]+$/, "", r); sub(/^\*\./, "", r); if (r != "") roots[++n] = r }
            close(rootsf)
        }
        /^https?:\/\// {
            u = $0; h = u; sub(/^[a-zA-Z]+:\/\//, "", h); sub(/[\/?#].*/, "", h); sub(/:[0-9]+$/, "", h); h = tolower(h)
            if (h in hosts) { print u; next }
            for (i = 1; i <= n; i++) { r = roots[i]; if (h == r || (length(h) > length(r) + 1 && substr(h, length(h) - length(r)) == "." r)) { print u; next } }
        }' "$JS_LIST" | wc -l | tr -d ' ')
    n_out=$((n_all - n_in))
    [[ "$n_out" -gt 0 ]] && log "heads-up: ${n_out} JS asset(s) outside [${SCOPE_CSV}] — still downloaded"
fi
SCOPED="$OUT/.js_scoped.txt"
sort -u "$JS_LIST" > "$SCOPED"
n=$(wc -l < "$SCOPED" | tr -d ' ')
log "downloading $n of $n_all JS asset(s) (sequential, rate ${RATE}/s, size cap 10MB)"

if [[ "$n" -eq 0 ]]; then
    log "no JS assets — skipping"
    exit 0
fi

# ── Download ──────────────────────────────────────────────────────────────────
UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36"

SRC_TSV="$OUT/js_sources.tsv"
: > "$SRC_TSV"
i=0; ok=0
while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    i=$((i+1))
    dest="$JSDIR/$i.js"
    eff=$(curl --proto '=https,http' --proto-redir '=https,http' --max-redirs 3 \
        --max-filesize 10485760 --max-time 15 --compressed -sS -L \
        -A "$UA" -w '%{http_code}\t%{url_effective}' -o "$dest" "$url" 2>/dev/null || printf '000\t%s' "$url")
    code="${eff%%$'\t'*}"
    if [[ "$code" =~ ^2[0-9][0-9]$ && -s "$dest" ]]; then
        printf '%s\t%s\n' "$dest" "$url" >> "$SRC_TSV"
        ok=$((ok+1))
    else
        rm -f "$dest"
    fi
    sleep "$SLEEP"
done < "$SCOPED"
rm -f "$SCOPED"
log "downloaded $ok non-empty in-scope bundle(s)"

# ── Source maps ───────────────────────────────────────────────────────────────
# Candidate 1: the map each downloaded script declares in its own `sourceMappingURL=`
# comment. Candidate 2 (scripts that declare none): "<script>.map" next to application
# scripts (not vendor libraries). A real
# map ships original source and the full route list; everything else is a 404 or a
# catch-all page and is discarded.
# Maps carry original source, so they live under the protected secrets/ directory
# (0700, files 0600) and are secret-scanned like the bundles.
MAPDIR="$OUT/sourcemaps"
rm -rf "$MAPDIR"; mkdir -p "$MAPDIR"; chmod 700 "$MAPDIR" 2>/dev/null || true
rm -f "$OUT/sourcemap_sources.tsv"
MAP_LIST="$OUT/.map_candidates.txt"
cut -f2 "$SRC_TSV" | grep -viE '(jquery|bootstrap|analytics|gtag|googletagmanager|polyfill|lodash|moment|react|angular|vue\.|vendor|/libs?/|/cdn/|node_modules|runtime|manifest|\.min\|hotjar|facebook|twitter|player|swf|socialshare|sharethis|recaptcha|captcha)' \
    | head -n "${MAP_LIMIT:-300}" > "$MAP_LIST" || true
# Declared maps come first. Output: <map URL><TAB><original script URL>.
python3 -I - "$SRC_TSV" "$MAP_LIST" > "$OUT/.map_declared.txt" <<'PY'
import re, sys
from urllib.parse import urljoin, urldefrag
rx = re.compile(rb"sourceMappingURL=([^\s*'\"\\]+)")
declared = set()
with open(sys.argv[1], errors="replace") as fh:
    for line in fh:
        src, _, script = line.rstrip("\n").partition("\t")
        if not script:
            continue
        try:
            with open(src, "rb") as f:
                body = f.read()
        except OSError:
            continue
        m = rx.search(body[-4096:]) or rx.search(body)
        if not m:
            continue
        ref = m.group(1).decode("utf-8", "replace")
        if ref.startswith("data:"):
            continue
        url = urldefrag(urljoin(script, ref))[0]
        if url.startswith(("http://", "https://")) and url not in declared:
            declared.add(url)
            print(url, script, sep="\t")
PY
awk -F'\t' '{ print $1 "\t" $2 }' "$OUT/.map_declared.txt" > "$MAP_LIST.new"
# Undeclared candidates: guess "<script>.map" (without the query string).
awk -F'\t' 'NR==FNR { seen[$1] = 1; next } { g = $1; sub(/\?.*/, "", g); if (!seen[g ".map"]) print g ".map" "\t" $1 }' \
    "$OUT/.map_declared.txt" "$MAP_LIST" >> "$MAP_LIST.new"
mv "$MAP_LIST.new" "$MAP_LIST"
rm -f "$OUT/.map_declared.txt"
m=0; mok=0
while IFS=$'\t' read -r mapurl url; do
    [[ -z "$mapurl" ]] && continue
    m=$((m+1)); body="$MAPDIR/$m.map"
    code=$(curl -s --max-time 12 --max-filesize 20971520 --proto '=https,http' -A "$UA" \
           -o "$body" -w '%{http_code}' "$mapurl" 2>/dev/null || printf '000')
    if [[ "$code" =~ ^2[0-9][0-9]$ && -s "$body" ]] && head -c 400 "$body" | grep -q '{' \
            && grep -qE '"sources"|"sourcesContent"|"mappings"' "$body"; then
        chmod 600 "$body" 2>/dev/null || true
        printf '%s\t%s\n' "$body" "$mapurl" >> "$OUT/sourcemap_sources.tsv"
        mok=$((mok+1))
    else
        rm -f "$body"
    fi
    sleep "$SLEEP"
done < "$MAP_LIST"
rm -f "$MAP_LIST"
log "source maps: $mok real map(s) of $m candidate(s)"

# A real source map is one long line, and the scanners miss secrets in it there. Write the
# original source text (sourcesContent, one entry per line) to a companion directory and
# scan that as well. Output files are named after the map they came from.
SRC_FLAT="$OUT/sourcemaps_src"
rm -rf "$SRC_FLAT"; mkdir -p "$SRC_FLAT"; chmod 700 "$SRC_FLAT" 2>/dev/null || true
python3 -I - "$OUT/sourcemap_sources.tsv" "$SRC_FLAT" <<'PY'
import json, sys
from pathlib import Path
flat = Path(sys.argv[2])
for line in open(sys.argv[1], errors="replace"):
    path, _, url = line.rstrip("\n").partition("\t")
    try:
        data = json.loads(Path(path).read_text(errors="replace"))
    except (OSError, ValueError, AttributeError):
        continue
    content = [c for c in (data.get("sourcesContent") or []) if isinstance(c, str)]
    if not content:
        continue
    name = flat / (Path(path).stem + ".src")
    name.write_text("\n".join(content) + "\n")
PY

# Endpoints and routes referenced inside the bundles and maps (no network).
python3 -I "$(dirname "$0")/js_extract.py" "$HUNT" || log "js endpoint extraction failed (non-fatal)"

if have trufflehog; then
    log "trufflehog: local pattern scan only (no verification; credentials are never sent to third parties)"
    SCAN_DIRS=("$JSDIR")
    [[ -n "$(ls -A "$MAPDIR" 2>/dev/null)" ]] && SCAN_DIRS+=("$MAPDIR" "$SRC_FLAT")
    trufflehog filesystem "${SCAN_DIRS[@]}" --no-verification --no-update --json \
        > "$OUT/trufflehog_js_all.jsonl" 2>>"$OUT/trufflehog.log" || true
    chmod 600 "$OUT/trufflehog_js_all.jsonl" "$OUT/trufflehog.log" 2>/dev/null || true
fi

if have gitleaks; then
    log "gitleaks: pattern pass over downloaded bundles"
    GL_CONFIG="$(dirname "$0")/gitleaks-js.toml"
    GL_ARGS=()
    [[ -f "$GL_CONFIG" ]] && GL_ARGS=(--config "$GL_CONFIG")
    rm -f "$OUT/gitleaks_sourcemaps.json"
    gitleaks detect --source "$JSDIR" "${GL_ARGS[@]+"${GL_ARGS[@]}"}" --no-git -f json \
        -r "$OUT/gitleaks_js.json" >>"$OUT/gitleaks.log" 2>&1 || true
    if [[ -n "$(ls -A "$MAPDIR" 2>/dev/null)" ]]; then
        gitleaks detect --source "$MAPDIR" "${GL_ARGS[@]+"${GL_ARGS[@]}"}" --no-git -f json \
            -r "$OUT/gitleaks_sourcemaps.json" >>"$OUT/gitleaks.log" 2>&1 || true
        gitleaks detect --source "$SRC_FLAT" "${GL_ARGS[@]+"${GL_ARGS[@]}"}" --no-git -f json \
            -r "$OUT/gitleaks_sourcemaps_src.json" >>"$OUT/gitleaks.log" 2>&1 || true
    fi
    chmod 600 "$OUT"/gitleaks_*.json "$OUT/gitleaks.log" 2>/dev/null || true

fi

have jq || { log "jq missing — raw output kept, nothing summarised"; exit 0; }

python3 -I "$(dirname "$0")/merge_secrets.py" "$HUNT"
