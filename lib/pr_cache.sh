#!/usr/bin/env bash
# pr_cache.sh — freshness helpers for the open-PR nuclei template cache.
#
# run.sh reuses <out>/pr-templates when it was successfully fetched within
# PR_TEMPLATES_CACHE_HOURS (default 24). fetch_pr_templates.sh writes the
# .fetched_at stamp only after a fully validated template dir replaces the
# previous one (with rollback on failure), so a failed refresh never destroys
# the previous cache.

# pr_cache_is_fresh <pr_dir> [ttl_hours]
pr_cache_is_fresh() {
    local dir="${1:-}" hours="${2:-24}"
    [[ -n "$dir" && -d "$dir" && -f "$dir/.fetched_at" && -s "$dir/.fetched_at" ]] || return 1
    [[ "$hours" =~ ^[0-9]+$ ]] || hours=24
    (( hours > 0 )) || return 1
    find "$dir" -maxdepth 6 -name '*.yaml' -print -quit 2>/dev/null | grep -q . || return 1
    find "$dir/.fetched_at" -mmin "-$(( hours * 60 ))" -print -quit 2>/dev/null | grep -q .
}

# pr_cache_mark <pr_dir>
pr_cache_mark() {
    local dir="${1:-}"
    [[ -n "$dir" && -d "$dir" ]] || return 1
    date +%s > "$dir/.fetched_at"
}
