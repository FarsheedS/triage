#!/usr/bin/env bash
# doctor.sh — preflight. Cheap checks that stop a run from silently producing nothing.
#
#   ./doctor.sh [--need-templates] [--need-gh]
#
# Returns non-zero only for problems that would make the run meaningless (as opposed
# to merely less capable). Missing optional tools are reported, not fatal.
set -uo pipefail

NEED_TEMPLATES=0 NEED_GH=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --need-templates) NEED_TEMPLATES=1 ;;
        --need-gh) NEED_GH=1 ;;
    esac
    shift
done

fail=0
have() { command -v "$1" >/dev/null 2>&1; }

say()  { printf '  %-10s %s\n' "$1" "$2"; }
ok()   { say "ok" "$1"; }
warn() { say "warn" "$1"; }
bad()  { say "FAIL" "$1"; fail=1; }

echo "[doctor] preflight"

# Required for the data-mining half (STAGE 1) — the part that always runs.
if have python3; then ok "python3 $(python3 -V 2>&1 | awk '{print $2}')"; else bad "python3 missing — nothing can run"; fi
if have curl; then ok "curl"; else warn "curl missing — JS secret scan and quick checks will skip"; fi
if have jq; then ok "jq"; else warn "jq missing — nuclei/secret output will not be summarised"; fi

# Required for the active half (STAGE 3/4).
if have nuclei; then
    ok "nuclei $(nuclei -version 2>&1 | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
else
    warn "nuclei missing — targeted scans will be skipped (data mining still works)"
fi

# The single failure that silently produces zero findings.
if [[ -d "${HOME}/nuclei-templates" ]] && [[ -n "$(find "${HOME}/nuclei-templates" -maxdepth 2 -name '*.yaml' -print -quit 2>/dev/null)" ]]; then
    n=$(find "${HOME}/nuclei-templates" -name '*.yaml' | wc -l | tr -d ' ')
    ok "nuclei-templates: $n template(s)"
elif [[ "$NEED_TEMPLATES" == 1 ]]; then
    bad "~/nuclei-templates missing or empty — npm/registry-style scans would find NOTHING. Run: nuclei -update-templates"
else
    warn "~/nuclei-templates missing — nuclei scans would silently find nothing"
fi

have trufflehog && ok "trufflehog" || warn "trufflehog missing — no secret scanning of downloaded JS"
have gitleaks   && ok "gitleaks"   || warn "gitleaks missing — no pattern-based secret detection"

# Opt-in active-check tools (brute/commands.sh). Missing = that step is skipped.
for t in dalfox sqlmap; do
    have "$t" && ok "$t" || warn "$t missing — brute/commands.sh will skip its step"
done

if [[ "$NEED_GH" == 1 ]]; then
    if have gh && gh auth status >/dev/null 2>&1; then ok "gh authenticated"
    else warn "gh not authenticated — pre-merge PR templates will be skipped"; fi
fi

exit "$fail"