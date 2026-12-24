#!/usr/bin/env bash
# fetch_pr_templates.sh — pull nuclei templates from OPEN, not-yet-merged PRs
# against projectdiscovery/nuclei-templates.
#
# Why: a fresh CVE template often sits as an open PR for days-to-weeks before
# it lands in `main` and gets pulled by every scanner running the stock
# template set. Running it straight from the PR closes that gap.
#
# Pure script, no LLM: list open PRs via `gh`, pull each added/modified
# *.yaml template file from the PR's head commit, keep only real templates
# (skip docs/helpers), validate every one with `nuclei -validate`, and drop
# anything that fails validation (half-finished/broken PRs are common).
#
# Requires: gh (authenticated), nuclei, jq, curl.
#
# Usage:
#   ./fetch_pr_templates.sh [output_dir] [max_age_days]
set -uo pipefail

REPO="projectdiscovery/nuclei-templates"
OUT_DIR="${1:-$(pwd)/triage/pr-templates}"
MAX_AGE_DAYS="${2:-90}"

# Never rm -rf a dangerous path from a caller-supplied argument. Canonicalize
# first so `$HOME/`, `//`, `/tmp/..` etc. cannot slip past an exact compare.
OUT_CANON=""
_out_parent="$(dirname -- "$OUT_DIR" 2>/dev/null || true)"
_out_base="$(basename -- "$OUT_DIR" 2>/dev/null || true)"
if [[ -n "$_out_parent" && -d "$_out_parent" && -n "$_out_base" \
      && "$_out_base" != "." && "$_out_base" != ".." && "$_out_base" != "/" ]]; then
    _out_parent="$(cd -P -- "$_out_parent" 2>/dev/null && pwd || true)"
    if [[ -n "$_out_parent" ]]; then
        OUT_CANON="${_out_parent%/}/$_out_base"
        while [[ "$OUT_CANON" == //* ]]; do OUT_CANON="${OUT_CANON#/}"; done
    fi
fi
case "$OUT_CANON" in
    ""|"/"|"$HOME"|"${HOME%/}"|"."|"/."|"/.."|"..")
        echo "refusing unsafe output directory: '$OUT_DIR'" >&2
        exit 2 ;;
esac
OUT_DIR="$OUT_CANON"
case "$MAX_AGE_DAYS" in ''|*[!0-9]*) echo "invalid max_age_days: $MAX_AGE_DAYS" >&2; exit 2 ;; esac

command -v gh >/dev/null || { echo "gh CLI required" >&2; exit 1; }
command -v nuclei >/dev/null || { echo "nuclei required" >&2; exit 1; }
command -v jq >/dev/null || { echo "jq required" >&2; exit 1; }

# Work in a sibling temp dir and install it only after validation: a failed,
# interrupted or empty refresh must never destroy a previously cached OUT_DIR
# (run.sh reuses it for up to PR_TEMPLATES_CACHE_HOURS before calling again).
WORK_DIR="${OUT_DIR}.work.$$"
OLD_DIR=""
DUPE_PATTERNS="${WORK_DIR}.dupe-patterns"
_cleanup_pr_fetch() {
    # Crash/signal rollback: restore the old cache if the install was
    # interrupted before the new dir was stamped, or if OUT_DIR is absent.
    if [[ -n "${OLD_DIR:-}" && -d "$OLD_DIR" ]]; then
        if [[ -e "$OUT_DIR" && ! -s "${OUT_DIR}/.fetched_at" ]]; then
            rm -rf -- "$OUT_DIR"
        fi
        if [[ ! -e "$OUT_DIR" ]]; then
            mv -- "$OLD_DIR" "$OUT_DIR" 2>/dev/null || true
        elif [[ -s "${OUT_DIR}/.fetched_at" ]]; then
            rm -rf -- "$OLD_DIR"
        fi
    fi
    rm -rf -- "$WORK_DIR" "${WORK_DIR}.prs.json" "${WORK_DIR}.manifest.tsv" \
        "${WORK_DIR}.titles.tsv" "${WORK_DIR}.validate.log" \
        "${WORK_DIR}.revalidate.log" "$DUPE_PATTERNS"
}
trap '_cleanup_pr_fetch' EXIT
rm -rf -- "$WORK_DIR"
mkdir -p "$WORK_DIR"
PRS_JSON="${WORK_DIR}.prs.json"

cutoff_epoch=$(( $(date +%s) - MAX_AGE_DAYS*86400 ))
epoch_of() { date -j -f "%Y-%m-%dT%H:%M:%SZ" "$1" +%s 2>/dev/null || date -d "$1" +%s 2>/dev/null; }

echo "[*] listing open PRs on $REPO (last ${MAX_AGE_DAYS}d)..." >&2
gh pr list --repo "$REPO" --state open --limit 500 \
    --json number,createdAt,title,headRefOid,headRepositoryOwner,headRepository,files \
    > "$PRS_JSON"

# Open-PR templates: accept every template directory the repo uses (all
# protocols) — recon tool, maximise coverage.
is_template_path() {
    case "$1" in
        http/*|dns/*|ssl/*|network/*|file/*|headless/*|javascript/*|code/*|cloud/*|workflows/*|tcp/*|whois/*|websocket/*) ;;
        *) return 1 ;;
    esac
    case "$1" in
        *.yaml) ;;
        *) return 1 ;;
    esac
    case "$1" in
        *..*|*'//'*|*[[:space:]]*|/*) return 1 ;;
    esac
    return 0
}

# Build a flat manifest (one row per candidate file) first, download in
# parallel after: a sequential curl-per-file loop over ~90 files at up to
# 10s each could take minutes for no reason — these are independent GETs.
MANIFEST="${WORK_DIR}.manifest.tsv"
: > "$MANIFEST"
TITLES="${WORK_DIR}.titles.tsv"
: > "$TITLES"

pr_count=$(jq 'length' "$PRS_JSON")
for ((i=0; i<pr_count; i++)); do
    pr=$(jq -c ".[$i]" "$PRS_JSON")
    created_at=$(jq -r '.createdAt' <<<"$pr")
    created_epoch=$(epoch_of "$created_at")
    [[ -z "$created_epoch" ]] && continue
    (( created_epoch < cutoff_epoch )) && continue

    num=$(jq -r '.number' <<<"$pr")
    sha=$(jq -r '.headRefOid' <<<"$pr")
    owner=$(jq -r '.headRepositoryOwner.login // empty' <<<"$pr")
    repo=$(jq -r '.headRepository.name // empty' <<<"$pr")
    [[ -z "$owner" || -z "$repo" || -z "$sha" || "$sha" == "null" ]] && continue
    # Validate all values that become part of a path or URL.
    [[ "$num" =~ ^[0-9]+$ ]] || continue
    [[ "$owner" =~ ^[A-Za-z0-9_.-]+$ && "$repo" =~ ^[A-Za-z0-9_.-]+$ ]] || continue
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || continue
    title=$(jq -r '.title' <<<"$pr")
    printf '%s\t%s\n' "$num" "$title" >> "$TITLES"

    while IFS=$'\t' read -r path change; do
        [[ -z "$path" ]] && continue
        is_template_path "$path" || continue
        [[ "$change" != "ADDED" && "$change" != "MODIFIED" ]] && continue
        dest="$WORK_DIR/pr${num}/$path"
        url="https://raw.githubusercontent.com/${owner}/${repo}/${sha}/${path}"
        printf '%s\t%s\t%s\n' "$num" "$url" "$dest" >> "$MANIFEST"
    done < <(jq -r '.files[] | [.path, .changeType] | @tsv' <<<"$pr")
done

total_files=$(wc -l < "$MANIFEST" | tr -d ' ')
echo "[*] downloading $total_files candidate template(s) (parallel, 5 at a time — gentle on a small local network)..." >&2
< "$MANIFEST" xargs -P 5 -L 1 bash -c '
    dest="$3"; mkdir -p "$(dirname "$dest")"
    curl -sf --proto "=https" --proto-redir "=https" --max-filesize 1048576 --max-time 10 "$2" -o "$dest" || rm -f "$dest"
' _

total_prs=$(find "$WORK_DIR" -mindepth 1 -maxdepth 1 -type d -name 'pr*' | wc -l | tr -d ' ')
while IFS=$'\t' read -r num title; do
    [[ -d "$WORK_DIR/pr${num}" ]] && echo "  PR #$num: $title" >&2
done < "$TITLES"
echo "[*] downloaded candidates from $total_prs recent open PR(s), $total_files file(s) matched" >&2
rm -f "$MANIFEST" "$TITLES"

if [[ -z "$(find "$WORK_DIR" -name '*.yaml' -print -quit 2>/dev/null)" ]]; then
    echo "[!] nothing downloaded — check gh auth / rate limits / max_age_days (previous cache, if any, kept)" >&2
    exit 1
fi

echo "[*] validating templates against installed nuclei $(nuclei -version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)..." >&2
VALIDATE_LOG="${WORK_DIR}.validate.log"
# IMPORTANT: do NOT pass -silent here. -silent suppresses the per-template
# error lines this step parses to find and remove broken templates — only the
# final FTL summary survives -silent, which (in an earlier version of this
# script) let every broken template through silently. Newer nuclei reports
# both "Error occurred parsing template" and "Error occurred loading template".
_val_rc=0
nuclei -validate -t "$WORK_DIR" >/dev/null 2>"$VALIDATE_LOG" || _val_rc=$?
_val_err_re='Error occurred (parsing|loading) template [^:]+[.]yaml'
_val_errs=$(grep -oE "$_val_err_re" "$VALIDATE_LOG" 2>/dev/null | head -1 || true)
if [[ "$_val_rc" -ne 0 && -z "$_val_errs" ]]; then
    echo "[!] nuclei -validate failed (rc=${_val_rc}) without recoverable template errors — keeping previous PR cache (see $VALIDATE_LOG)" >&2
    tail -5 "$VALIDATE_LOG" >&2 2>/dev/null || true
    exit 1
fi

dropped=0
if [[ -s "$VALIDATE_LOG" ]]; then
    # Hard parse/load errors: template won't compile on this nuclei binary.
    while IFS= read -r bad; do
        [[ -f "$bad" ]] || continue
        rm -f "$bad"
        dropped=$((dropped+1))
        echo "[-] dropped (fails to compile): $(basename "$bad")" >&2
    done < <(grep -oE "$_val_err_re" "$VALIDATE_LOG" \
        | sed -E 's/^Error occurred (parsing|loading) template //' | sort -u)

    # Keep valid templates of every protocol class (recon tool — no protocol filter).

    # Duplicate template IDs across two different open PRs fixing the same
    # CVE: not a compile error, but running both wastes requests and double-
    # reports the same finding. Resolve each duplicate ID to its files and keep
    # the first path, dropping the others. Match the id line literally (fixed
    # strings) so regex metacharacters in an ID cannot match unrelated files.
    while IFS= read -r dupe_id; do
        [[ -z "$dupe_id" ]] && continue
        {
            printf 'id: %s\n' "$dupe_id"
            printf 'id: "%s"\n' "$dupe_id"
            printf "id: '%s'\n" "$dupe_id"
        } > "$DUPE_PATTERNS"
        first=1
        while IFS= read -r bad; do
            [[ -z "$bad" ]] && continue
            if (( first )); then first=0; continue; fi
            rm -f "$bad"
            dropped=$((dropped+1))
            echo "[-] dropped (duplicate template ID ${dupe_id}): $(basename "$bad")" >&2
        done < <(grep -rlxF -f "$DUPE_PATTERNS" "$WORK_DIR" --include='*.yaml' 2>/dev/null | sort)
    done < <(grep -oE "duplicate template ID during validation '[^']+'" "$VALIDATE_LOG" \
        | sed -E "s/.*'([^']+)'/\1/" | sort -u)
    rm -f "$DUPE_PATTERNS"
fi

# prune now-empty subdirectories left behind by dropped files (never WORK_DIR itself)
find "$WORK_DIR" -mindepth 1 -type d -empty -delete 2>/dev/null || true

kept=$(find "$WORK_DIR" -name '*.yaml' 2>/dev/null | wc -l | tr -d ' ')
if [[ "$kept" -le 0 ]]; then
    echo "[!] no templates survived validation — keeping previous PR cache (if any)" >&2
    exit 1
fi

# Re-validate after cleanup: this is the actual guarantee, not the arithmetic.
# If anything still fails to compile, fail loudly instead of claiming clean.
REVALIDATE_LOG="${WORK_DIR}.revalidate.log"
_rval_rc=0
nuclei -validate -t "$WORK_DIR" >/dev/null 2>"$REVALIDATE_LOG" || _rval_rc=$?
# `grep -c | wc -l` not `grep -c ... || echo 0`: grep -c exits 1 on a zero
# count while still printing "0", so the `||` fallback doubled the output.
remaining_errors=$(grep -oE 'Error occurred (parsing|loading) template' "$REVALIDATE_LOG" 2>/dev/null | wc -l | tr -d ' ')
kept=$(find "$WORK_DIR" -name '*.yaml' 2>/dev/null | wc -l | tr -d ' ')
if [[ "$remaining_errors" -gt 0 ]]; then
    echo "[!] $remaining_errors template(s) STILL fail to compile after cleanup — see $REVALIDATE_LOG" >&2
    grep -E 'Error occurred (parsing|loading) template' "$REVALIDATE_LOG" >&2
    exit 1
fi
if [[ "$_rval_rc" -ne 0 ]]; then
    echo "[!] nuclei -validate failed during revalidation (rc=${_rval_rc}) without template-error lines — keeping previous PR cache (see $REVALIDATE_LOG)" >&2
    tail -5 "$REVALIDATE_LOG" >&2 2>/dev/null || true
    exit 1
fi
if [[ ! -d "$WORK_DIR" || "$kept" -le 0 ]]; then
    echo "[!] no templates survived validation — keeping previous PR cache (if any)" >&2
    exit 1
fi

# Install the validated dir only now. The previous cache stays at OLD_DIR
# until the new one is in place and stamped; on any failure (including the
# EXIT trap's signal/crash rollback) it is restored.
OLD_DIR="${OUT_DIR}.old.$$"
rm -rf -- "$OLD_DIR"
if [[ -e "$OUT_DIR" || -L "$OUT_DIR" ]]; then
    if ! mv -- "$OUT_DIR" "$OLD_DIR"; then
        echo "[!] could not move previous PR cache aside — keeping it" >&2
        exit 1
    fi
fi
if ! mv -- "$WORK_DIR" "$OUT_DIR"; then
    echo "[!] could not install new PR cache — restoring previous" >&2
    if [[ -e "$OLD_DIR" || -L "$OLD_DIR" ]]; then mv -- "$OLD_DIR" "$OUT_DIR" 2>/dev/null || true; fi
    exit 1
fi
if ! date +%s > "${OUT_DIR}/.fetched_at"; then
    echo "[!] could not stamp new PR cache — restoring previous" >&2
    rm -rf -- "$OUT_DIR"
    if [[ -e "$OLD_DIR" || -L "$OLD_DIR" ]]; then mv -- "$OLD_DIR" "$OUT_DIR" 2>/dev/null || true; fi
    exit 1
fi
rm -rf -- "$OLD_DIR"
OLD_DIR=""
rm -f "${WORK_DIR}.prs.json" "${WORK_DIR}.validate.log" "${WORK_DIR}.revalidate.log" "${WORK_DIR}.manifest.tsv" "${WORK_DIR}.titles.tsv"
trap - EXIT
echo "[*] verified: $kept template(s) in $OUT_DIR all compile cleanly on installed nuclei ($dropped dropped: broken/duplicate)" >&2
