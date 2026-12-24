#!/usr/bin/env bash
# sensitive_probe.sh — STAGE 5c: deterministic sensitive-path probe.
#
#   ./sensitive_probe.sh <recon_dir> <hunt_dir> [--rate-limit N] [--limit N] [--scope-roots LIST]
#
# One plain GET per (host, path) for a short list of well-known sensitive paths
# (.env, .git/HEAD, backups, swagger, actuator, phpinfo, ...). No payloads, no
# fuzzing, no auth: this is the classic "is it simply there?" check.
#
# It complements nuclei's generic exposures in two ways:
#   * it runs at EVERY live host, including CDN-fronted ones (the planner only gives
#     the curated core to those), and
#   * a hit requires a content signature, so a CDN/WAF "200 OK" catch-all page is not
#     reported as an exposure (the usual soft-404 false positive).
#
# Redirects are NOT followed: a 302 to a login/SSO page is not an exposure, and
# following it could leave the host. Rate-limited to --rate-limit (default 60/s).
# Hosts are probed interesting-name-first and capped by --limit (default 400; 0 disables).
set -uo pipefail

RECON="${1:?usage: sensitive_probe.sh <recon_dir> <hunt_dir> [--rate-limit N] [--limit N] [--scope-roots LIST]}"
HUNT="${2:?}"
shift 2 || true
RATE=60 LIMIT=400 SCOPE_ROOTS=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --rate-limit) RATE="${2:?}"; shift ;;
        --limit) LIMIT="${2:?}"; shift ;;
        --scope-roots) SCOPE_ROOTS="${2:-}"; shift ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
    shift
done
if ! [[ "$RATE" =~ ^[1-9][0-9]*$ ]]; then echo "[probe] invalid --rate-limit: $RATE" >&2; exit 2; fi
if ! [[ "$LIMIT" =~ ^[0-9]+$ ]]; then echo "[probe] invalid --limit: $LIMIT" >&2; exit 2; fi

command -v curl >/dev/null || { echo "[probe] curl not found — the sensitive-path probe cannot run" >&2; exit 3; }

FINAL="$RECON/final"; [[ -d "$FINAL" ]] || FINAL="$RECON"
OUT="$HUNT/checks"
SIG="$HUNT/signals.probe.tsv"
mkdir -p "$OUT"
rm -f "$SIG"
log() { echo "[probe] $*" >&2; }
SLEEP=$(awk -v r="$RATE" 'BEGIN { printf "%.3f", 1 / r }')
TAB=$'\t'
UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36"

# ── Paths and signatures ──────────────────────────────────────────────────────
# label | path | severity | extended regex the body must match
PROBE_PATHS="$OUT/.probe_paths.txt"
cat > "$PROBE_PATHS" <<'EOF'
git-head	/.git/HEAD	high	^ref: refs/
git-config	/.git/config	high	^\[core\]
dotenv	/.env	high	^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=
actuator-env	/actuator/env	high	"propertySources"
actuator	/actuator	medium	"_links"
swagger	/swagger.json	medium	"(swagger|openapi)"[[:space:]]*:
swagger	/openapi.json	medium	"(swagger|openapi)"[[:space:]]*:
swagger	/v1/swagger.json	medium	"(swagger|openapi)"[[:space:]]*:
phpinfo	/phpinfo.php	medium	PHP Version
phpinfo	/info.php	medium	PHP Version
server-status	/server-status	medium	Apache Server Status
server-info	/server-info	medium	Apache Server Information
pprof	/debug/pprof/	medium	Types of profiles
elmah	/elmah.axd	medium	ELMAH
ds-store	/.DS_Store	low	Bud1
web-config	/web.config	low	<configuration
crossdomain	/crossdomain.xml	low	<cross-domain-policy
clientaccess	/clientaccesspolicy.xml	low	<access-policy
trace	/trace.axd	medium	Application Trace|Trace Information|System\.Web\.
laravel-log	/storage/logs/laravel.log	medium	local\.(ERROR|INFO|DEBUG):|production\.(ERROR|INFO):|\.DEBUG:
telescope	/telescope	medium	Laravel Telescope
drupal-changelog	/core/CHANGELOG.txt	medium	^Drupal [0-9]+\.[0-9]+
wp-debug-log	/wp-content/debug.log	medium	PHP (message|Fatal|Warning|Notice)|on line [0-9]+
swagger	/swagger/v1/swagger.json	medium	"(swagger|openapi)"[[:space:]]*:
swagger	/swagger/index.html	medium	swagger-ui|SwaggerUIBundle|swagger\.io
api-docs	/v2/api-docs	medium	"swaggerVersion"|"swagger"[[:space:]]*:
api-docs	/v3/api-docs	medium	"openapi"[[:space:]]*:
api-docs	/api-docs/swagger.json	medium	"(swagger|openapi)"[[:space:]]*:
api-docs	/api/swagger.json	medium	"(swagger|openapi)"[[:space:]]*:
api-docs	/api-docs	medium	"openapi"[[:space:]]*:|"swaggerVersion"
openid-config	/.well-known/openid-configuration	medium	"issuer"[[:space:]]*:.*"jwks_uri"
jwks	/.well-known/jwks.json	low	"keys"[[:space:]]*:[[:space:]]*\[
jwks	/jwks.json	low	"keys"[[:space:]]*:[[:space:]]*\[
logs	/logs/	medium	Index of .*logs|\.log[[:space:]]*$|\.log<
git-head	/git/HEAD	high	^ref: refs/
git-head	/.git/refs/heads/master	high	^[0-9a-f]{40}
dotenv	/.env.local	high	^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=
dotenv	/.env.production	high	^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=
dotenv	/.env.backup	high	^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=
wp-users	/wp-json/wp/v2/users	medium	"link"[[:space:]]*:[[:space:]]*"[^"]*/wp-json/wp/v2/users/
wp-config-bak	/wp-config.php.bak	high	define\( *['"]DB_
xmlrpc	/xmlrpc.php	medium	XML-RPC WordPress API|<methodName>wp\.
drupal-jsonapi	/jsonapi	medium	"jsonapi"[[:space:]]*:[[:space:]]*\{[[:space:]]*"version"
jenkins-manage	/manage	medium	Jenkins
jenkins-signup	/signup!	medium	Create account|Sign up
jenkins-whoami	/whoAmI	medium	<id>[^<]+</id>|Authenticated
jolokia	/jolokia/list	medium	"value"[[:space:]]*:[[:space:]]*\{[[:space:]]*"java\.type"|MBean|jmx
appsettings	/appsettings.json	medium	<connectionStrings|"ConnectionStrings"
web-xml	/WEB-INF/web.xml	medium	<web-app
aem-crx	/crx/de/index.jsp	medium	CRXDE|Quickstart|com\.day\.crx
aem-console	/system/console	medium	Apache Felix Web Console|Welcome to the Apache Felix|felix
aem-login	/libs/granite/core/content/login.html	medium	GRANITE|granite|Login
EOF

# ── Hosts: live web servers, interesting names first ─────────────────────────
HOSTS="$OUT/.probe_hosts.txt"
BODY="$(mktemp)"
trap 'rm -f "$BODY" "$HOSTS" "$PROBE_PATHS" "$OUT/.probe_hits.txt" "$OUT/.probe_flat"' EXIT
if [[ "$LIMIT" -eq 0 ]]; then log "--limit 0: sensitive-path probe disabled"; exit 0; fi
{
    [[ -s "$FINAL/final_live_web_servers.txt" ]] && cat "$FINAL/final_live_web_servers.txt"
    cat "$RECON"/phase1/*/live_subdomains_final.txt "$RECON"/phase1/*/live_subdomains_round1.txt 2>/dev/null
} | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -E '^https?://' \
  | sed -E 's#^(https?://[^/?#]+).*#\1#; s#^https://(.+):443$#https://\1#; s#^http://(.+):80$#http://\1#' \
  | sort -u > "$OUT/.probe_all.txt"
n_total=$(wc -l < "$OUT/.probe_all.txt" | tr -d '[:space:]')

# Score by hostname: admin/tooling/internal names first, then non-production, then the rest.
# A host whose root answers 403/5xx (from httpx, via skim's signals) goes last: the
# edge/WAF answers every path the same way there, so they are the least likely to yield.
# Name tests match whole hostname labels, so `device` is not `dev` and `contest` is not `test`.
STATUS_FILE="$HUNT/signals.tsv"; [[ -s "$STATUS_FILE" ]] || STATUS_FILE=/dev/null
awk -F'\t' 'FILENAME == ARGV[1] {
    if ($2 == "live-host" || $2 == "interesting-hostname" || $2 == "waf-blocked-interesting" || $2 == "backend-5xx" || $2 == "origin-direct") {
        st = $4; if (match(st, /HTTP [0-9]+/)) { st = substr(st, RSTART+5, 3); if (!(tolower($3) in code) || st == 200) code[tolower($3)] = st }
    }
    next
}
{
    u=$0; h=u; sub(/^[a-zA-Z]+:\/\//,"",h); sub(/[\/?#].*/,"",h); sub(/:[0-9]+$/,"",h); h=tolower(h)
    s=0
    st = code[h]
    if (st != "" && st !~ /^(200|30[0-9])$/) s -= (st ~ /^(403|401|429)$/) ? 60 : 30
    if (h ~ /(^|[-.])(phpmyadmin|adminer|argocd|argo|kubectl|kubernetes|k8s|grafana|kibana|prometheus|sentry|gitlab|gitea|jenkins|jira|confluence|sonar|nexus|artifactory|harbor|vpn|sslvpn|internal|dashboard|console|portal|admin)([.-]|$)/) s+=100
    if (h ~ /(^|[-.])(staging|stage|stg|preprod|uat|dev|test|qa|sandbox)([0-9]*[.-]|[0-9]*$)/) s+=40
    print s "\t" u
}' "$STATUS_FILE" "$OUT/.probe_all.txt" | sort -t "$TAB" -k1,1nr -k2,2 | cut -f2- | head -n "$LIMIT" > "$HOSTS"
rm -f "$OUT/.probe_all.txt"
n_hosts=$(wc -l < "$HOSTS" | tr -d '[:space:]')
if [[ "$n_hosts" -eq 0 ]]; then log "no live web servers to probe — skipping"; exit 0; fi
# Scope is heads-up only (matches the rest of triage): report how many of the hosts
# to be probed are outside the authorized roots, but do not drop them.
if [[ -n "$SCOPE_ROOTS" ]]; then
    n_out=$(awk -v roots="$SCOPE_ROOTS" '
        BEGIN { n=split(roots, r, ","); for (i=1;i<=n;i++){gsub(/^[ \t]+|[ \t]+$/, "", r[i]); r[i]=tolower(r[i])} }
        {
            h=$0; sub(/^[a-zA-Z]+:\/\//,"",h); sub(/[\/?#].*/,"",h); sub(/:[0-9]+$/,"",h); h=tolower(h)
            for (i=1;i<=n;i++) if (r[i] != "" && (h==r[i] || (length(h)>length(r[i])+1 && substr(h,length(h)-length(r[i]))=="." r[i]))) {next}
            print
        }' "$HOSTS" | wc -l | tr -d ' ')
    [[ "$n_out" -gt 0 ]] && log "heads-up: ${n_out} of ${n_hosts} host(s) to probe are outside [${SCOPE_ROOTS}] — still probing (scope is heads-up only)"
fi
log "probing $n_hosts live host(s) (interesting names first, limit $LIMIT) — $(wc -l < "$PROBE_PATHS" 2>/dev/null || echo '?') path(s) each, rate ${RATE}/s"


TSV="$OUT/sensitive_paths.tsv"
printf 'host\tpath\tstatus\tcontent_type\tbytes\tverdict\n' > "$TSV"
: > "$OUT/.probe_hits.txt"
FLAT="$OUT/.probe_flat"; : > "$FLAT"
n_req=0 n_hits=0
while IFS= read -r base; do
    [[ -z "$base" ]] && continue
    n_dead=0
    while IFS=$'\t' read -r label path sev regex; do
        [[ -z "$label" ]] && continue
        url="${base%/}${path}"
        meta=$(curl -s --max-time 12 --max-filesize 2000000 --proto '=https,http' -A "$UA" \
               -o "$BODY" -w '%{http_code}\t%{content_type}\t%{size_download}' "$url" 2>/dev/null)
        n_req=$((n_req+1))
        # curl prints its -w line even when it fails. Keep the line only when it has the
        # expected shape (status, content type, bytes, nothing more); anything else —
        # empty output, a cut-off write, a status printed twice — is "no response".
        IFS=$'\t' read -r status ctype bytes extra <<< "$meta"
        if ! [[ "$status" =~ ^[0-9]{3}$ && "$bytes" =~ ^[0-9]+$ && -z "${extra:-}" ]]; then
            status=000 ctype=- bytes=0
        fi
        verdict="-"
        if [[ "$status" == "200" && -s "$BODY" ]]; then
            # A signature match on a real body is an exposure; a 200 with an HTML page is
            # a soft-404 / catch-all and is recorded but not reported. Signatures without
            # line anchors may span lines (pretty-printed JSON), so they are also tried
            # against the body with its line breaks folded into spaces.
            matched=0
            LC_ALL=C grep -aqE "$regex" "$BODY" && matched=1
            if [[ "$matched" == 0 && "$regex" != *'^'* && "$regex" != *'$'* ]]; then
                tr '\n\r' '  ' < "$BODY" > "$FLAT" && LC_ALL=C grep -aqE "$regex" "$FLAT" && matched=1
            fi
            if [[ "$matched" == 1 ]] && ! { [[ "$label" == dotenv* ]] && LC_ALL=C grep -aqi '<html' "$BODY"; }; then
                verdict="exposed"
                n_hits=$((n_hits+1))
                printf '%s\t%s\t%s\n' "$base" "$label" "$sev" >> "$OUT/.probe_hits.txt"
            else
                verdict="200-no-signature"
            fi
        elif [[ "$status" =~ ^(301|302|303|307|308)$ ]]; then
            verdict="redirect"
        elif [[ "$status" =~ ^(401|403|429)$ ]]; then
            verdict="blocked"
        elif [[ "$status" == "000" ]]; then
            verdict="no-response"
        elif [[ "$status" == "404" ]]; then
            verdict="not-found"
        fi
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$base" "$path" "$status" "$ctype" "$bytes" "$verdict" >> "$TSV"
        # A host that stops answering (connection refused, timeout) will not answer for the
        # remaining paths either: stop after three consecutive failures instead of paying a
        # full timeout for each. One failure alone may just be one slow endpoint.
        if [[ "$status" == "000" ]]; then
            n_dead=$((n_dead+1))
            [[ "$n_dead" -ge 3 ]] && break
        else
            n_dead=0
        fi
        sleep "$SLEEP"
    done < "$PROBE_PATHS"
done < "$HOSTS"
rm -f "$BODY"

# ── Signals ───────────────────────────────────────────────────────────────────
{
    printf 'severity\tcategory\ttarget\tevidence\taction\n' > "$SIG"
    if [[ -s "$OUT/.probe_hits.txt" ]]; then
        cut -f1 "$OUT/.probe_hits.txt" | sort -u | while IFS= read -r b; do
            sev=$(awk -F'\t' -v b="$b" '$1==b {print $3; exit}' "$OUT/.probe_hits.txt")
            hits=$(awk -F'\t' -v b="$b" '$1==b {print $2}' "$OUT/.probe_hits.txt" | sort -u | paste -sd', ' -)
            printf '%s\t%s\t%s\t%s\t%s\n' "$sev" "sensitive-path" "$b" \
                "sensitive path(s) served with a matching signature: $hits" \
                "open and confirm the content is real (not a placeholder); then capture evidence" >> "$SIG"
        done
    fi
} 2>/dev/null

{
    echo "Hosts probed: $n_hosts of ${n_total:-?} live (limit $LIMIT)"
    echo "Requests: $n_req"
    echo "Exposures (signature match): $n_hits"
} > "$OUT/sensitive_summary.txt"
log "done — $n_req request(s) over $n_hosts host(s), $n_hits exposure(s) -> $TSV"
exit 0
