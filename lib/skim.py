#!/usr/bin/env python3
"""
skim.py — STAGE 1: mine the recon data already on disk. Zero network.

This is the goldmine pass. It reads only what metho wrote and turns it into
signals a human can act on: things already discovered, things needing immediate
attention, and the gaps that mean "absence of a finding is not absence of a bug".

    python3 skim.py <recon_dir> --out <hunt_dir>

Writes, under <hunt_dir>:
    signals.tsv      severity | category | target | evidence | action
    ASSETS.md        the asset inventory, grouped
    paths.csv        every high-signal path found in crawled/historical URLs
    gaps.md          data gaps and caveats
    secrets/values.tsv   leaked values, UNREDACTED (kept for re-validation)

Deliberately does NOT: port scan, resolve DNS, enumerate subdomains, or probe anything.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C  # noqa: E402

# ── Reference tables ──────────────────────────────────────────────────────────
# Non-web ports that are a finding in themselves: databases, remote admin,
# unauthenticated management planes.
RISKY_PORTS = {
    3306: "mysql", 5432: "postgres", 6379: "redis", 27017: "mongodb",
    9200: "elasticsearch", 5984: "couchdb", 11211: "memcached", 1433: "mssql",
    1521: "oracle", 3389: "rdp", 5900: "vnc", 23: "telnet",
    2375: "docker-api-unencrypted", 2376: "docker-api-tls", 9000: "admin-panel",
    9090: "admin-panel", 8080: "alt-http", 10000: "webmin", 5601: "kibana",
}
# Ports worth stating but not alarming on their own.
NOTABLE_PORTS = {
    22: "ssh", 21: "ftp", 25: "smtp", 53: "dns", 179: "bgp", 110: "pop3",
    143: "imap", 389: "ldap", 465: "smtps", 587: "submission", 636: "ldaps",
    993: "imaps", 995: "pop3s", 2049: "nfs", 5060: "sip",
}

# Hostname substrings that mark a host as an internal/dev/admin/tooling surface
# rather than a public marketing page. Ordered strongest-first.
NAME_HINTS = [
    ("ide", "cloud IDE"), ("git", "VCS host"), ("github", "VCS host"),
    ("jenkins", "CI/CD"),
    ("registry", "package/container registry"), ("npm", "package registry"),
    ("composer", "package registry"), ("crates", "package registry"),
    ("rust.", "package registry"), ("docker", "container registry"),
    ("mcp", "AI/MCP tooling"), ("sentry", "error tracking"),
    ("error-tracking", "error tracking"), ("matomo", "self-hosted analytics"),
    ("grafana", "observability"), ("kibana", "observability"), ("prometheus", "metrics"),
    ("jira", "issue tracker"), ("confluence", "wiki"), ("wiki", "wiki"),
    ("ticketing", "issue tracker"), ("cli-issues", "issue tracker"),
    ("vpn", "remote access"), ("admin", "admin panel"), ("panel", "admin panel"),
    ("internal", "explicitly internal"), ("staging", "non-prod"), ("stage.", "non-prod"),
    ("preprod", "non-prod"), ("uat.", "non-prod"), ("dev.", "non-prod"),
    ("test.", "non-prod"), ("backup", "backup system"), ("mail.", "mail service"),
    ("webmail", "mail service"), ("meeting", "video conferencing"),
    ("meet.", "video conferencing"), ("status.", "status page (check ownership)"),
    ("drive", "file storage"), ("storage", "file storage"), ("player", "media"),
]

# Hostname substrings that mark a LIVE host as a high-value audit target regardless of
# what httpx fingerprinted. These are the names where a weak default, an exposed admin
# plane or a forgotten tool is most likely — worth more than any generic page.
STRONG_HINTS = [
    ("phpmyadmin", "phpMyAdmin"), ("adminer", "Adminer"), ("argocd", "Argo CD"),
    ("argo.", "Argo"), ("kubectl", "Kubernetes"), ("kubernetes", "Kubernetes"),
    ("k8s", "Kubernetes"), ("grafana", "Grafana"), ("kibana", "Kibana"),
    ("prometheus", "Prometheus"), ("sentry", "Sentry"), ("gitlab", "GitLab"),
    ("gitea", "Gitea"), ("jenkins", "Jenkins"), ("jira", "Jira"),
    ("confluence", "Confluence"), ("sonar", "SonarQube"), ("nexus", "Nexus"),
    ("artifactory", "Artifactory"), ("harbor", "Harbor"), ("splunk", "Splunk"),
    ("tableau", "Tableau"), ("vpn", "remote-access VPN"), ("sslvpn", "remote-access VPN"),
    ("phpinfo", "phpinfo"), ("internal", "explicitly internal"),
    ("mcp", "MCP gateway"), ("awx", "AWX"),
    ("admin", "admin panel"), ("sso", "single sign-on"), ("auth", "authentication"),
    ("login", "login"), ("webmail", "webmail"), ("backend", "backend"), ("oracle", "Oracle"),
    ("moveit", "MOVEit"), ("metabase", "Metabase"), ("magento", "Magento"), ("ebs", "Oracle EBS"),
    ("oam", "Oracle Access Manager"), ("oim", "Oracle Identity Manager"), ("webgate", "Oracle WebGate"),
    ("dashboard", "dashboard"), ("console", "console"), ("portal", "portal"),
    ("wordpress", "WordPress"), ("wp-", "WordPress"), ("matomo", "Matomo"),
    ("tomcat", "Tomcat"), ("jboss", "JBoss"), ("druid", "Druid console"),
    ("solr", "Solr"), ("keycloak", "Keycloak"), ("rancher", "Rancher"),
    ("airflow", "Airflow"), ("jupyter", "Jupyter"), ("minio", "MinIO"),
    ("n8n", "n8n"), ("apikey", "API key endpoint"), ("credential", "credential endpoint"),
]
# Non-production names: interesting because they are weaker, but numerous — a medium
# lead, not a high one.
NONPROD_HINTS = [
    ("staging", "non-prod"), ("stage.", "non-prod"), ("stg.", "non-prod"),
    ("preprod", "non-prod"), ("uat", "non-prod"), ("dev", "non-prod"),
    ("test", "non-prod"), ("qa", "non-prod"), ("sandbox", "non-prod"),
    ("demo", "non-prod"), ("legacy", "legacy"), ("old", "legacy"),
]

# Takeover vocabulary lives in common (the planner classifies CNAMEs too).
cname_class = C.cname_class

# Page titles of an unclaimed service. A live host serving one of these is a dangling
# custom domain: the CNAME still resolves, but nobody owns the service behind it.
ORPHAN_TITLE = re.compile(
    r"there isn'?t a (github pages|gitbook|website at this address|app here)|"
    r"no such (app|bucket|site|account)|repository not found|project not found|"
    r"^heroku\.com \| 404|vercel \| 404|netlify \| (page )?not found|"
    r"the specified bucket does not exist|bucket doesn'?t exist|"
    r"this shop is currently unavailable|fastly error: unknown domain|"
    r"404\. this page could not be found|subdomain not found|domain not configured|"
    r"web host not found|site not found|domain is not configured|"
    r"unrecognized domain|domain is no longer (valid|supported)|"
    r"please sign in \| surveymonkey|framer\.com \| 404|story\.url not found", re.I)


# Open-redirect / OAuth-flow parameters. Article-1's "1-char open redirect" OAuth bypass
# starts with exactly this: a redirect target that is attacker-controllable.
REDIRECT_PARAM = re.compile(
    r"[?&](redirect_uri|redirect_url|redirect|return_to|returnto|returnurl|return_url|"
    r"next|continue|url|dest|destination|target|goto)=([^&#]*)", re.IGNORECASE)

# High-signal URL path patterns. (label, regex, confidence)
# Confidence gates whether a hit becomes a signal or merely lands in paths.csv.
PATH_PATTERNS = [
    ("graphql",       r"/graphql(/?$|[/?])|/api/graphql", "high"),
    ("swagger",       r"swagger|openapi|api-docs|/v[23]/api-docs", "high"),
    ("dotenv",        r"(^|/)\.env(\.|$|/)", "high"),
    ("git-dir",       r"\.git(/|$)", "high"),
    ("actuator",      r"/actuator(/|$)", "high"),
    ("server-status", r"/server-status(/|$)", "high"),
    ("phpinfo",       r"phpinfo", "high"),
    ("metrics",       r"/metrics(\.php|/|$|\?)", "high"),
    ("debug",         r"/(debug|_debug|debug\.php)(/|\.|$|\?)", "high"),
    ("console",       r"/(console|jmx-console|web-console)(/|\.|$|\?)", "high"),
    ("wp-admin",      r"/wp-admin(/|$)|/wp-login\.php|/xmlrpc\.php|/wp-json", "medium"),
    ("backup-file",   r"\.(bak|old|orig|save|swp|sql|zip|tar|tgz|gz|rar|7z)($|\?)", "medium"),
    ("admin",         r"/(admin|adminer|administrator|manage)(/|\.php|$|\?)", "medium"),
    # Auth flows: the highest-yield manual surface (OAuth bypass, reset poisoning,
    # session issues, OTP brute). Flagged, never auto-exploited.
    ("auth-reset",    r"/(forgot|reset)[-_]?password|/password[-_]?(reset|recover|forgot)|/(account|user)/recover", "high"),
    ("oauth",         r"/(oauth|authorize|authorization|openid|sso)(/|\.|=|$|\?)", "high"),
    ("auth-login",    r"/(login|signin|sign-in|log-in|user/login|auth/login)(/|\.|$|\?)", "medium"),
    ("auth-register", r"/(register|signup|sign-up|create-account|registration)(/|\.|$|\?)", "medium"),
    ("auth-verify",   r"/(verify|verification|confirm|activate|otp|2fa)(/|\.|$|\?)", "medium"),
    # `upload` only on an endpoint-like path, not on static files stored under /public/upload/
    ("upload",        r"/(upload|fileupload|import)(\?|\.php|$)", "medium"),
    # Federated sign-in: SAML / ADFS endpoints are a manual-test surface of their own.
    ("saml",          r"/(saml2?|adfs|wsfed|sts)(/|\.|$|\?)", "high"),
    # A server-side fetcher taking a URL parameter is an SSRF lead, not an open redirect.
    ("ssrf-param",    r"/_next/image\?|/[a-z_]*(proxy|image|img|fetch|download)[a-z_/]*\?[^#]*[?&](url|src|u|image|img|target|file|path)=", "medium"),
    ("api",           r"/api(/|$|\?)", "low"),
    ("well-known",    r"/\.well-known/", "low"),
    ("jwt",           r"/(jwt|token|oauth|auth)(/|\.|$|\?)", "low"),
]
HIGH_SIGNAL_LABELS = {lbl for lbl, _, conf in PATH_PATTERNS if conf == "high"}
# Auth-flow endpoints get their own signal with a manual-test checklist attached.
AUTH_LABELS = {"auth-reset", "oauth", "auth-login", "auth-register", "auth-verify", "upload"}
# Leads that are not discoveries of a sensitive file: reported with their own category.
OWN_LABELS = AUTH_LABELS | {"saml", "ssrf-param"}
REDIRECT_LABELS = {"redirect-param"}
AUTH_CHECKLIST = {
    "auth-reset": "password-reset poisoning (Host header injection), token expiry, token leak via Referer to third-party",
    "oauth": "OAuth redirect_uri bypass / token theft / account-linking flaws",
    "auth-login": "session expiry + validation, OAuth login path, auth bypass",
    "auth-register": "file-type bypass, SVG/XMLi upload, verification bypass (scope permitting)",
    "auth-verify": "OTP/verification-code brute force — ONLY if the program explicitly allows it",
    "upload": "unrestricted file upload / type bypass (SVG->XSS/XMLi, RCE)",
}
MEDIUM_SIGNAL_LABELS = {lbl for lbl, _, conf in PATH_PATTERNS if conf == "medium"}
# Auth/upload endpoints get their own signal (with a test checklist); they must not be
# counted a second time by interesting-path.
PATH_SIGNAL_LABELS = (HIGH_SIGNAL_LABELS | MEDIUM_SIGNAL_LABELS) - AUTH_LABELS
# Static assets never carry an interesting path: skip them before the path regexes.
ASSET_EXT = (".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
             ".webp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".webm")

WAF_STATUS = {403, 406, 429}
ERROR_STATUS = {500, 502, 503, 504}
# A bare 5xx status is not a finding: 502/503/504 are gateway/upstream errors (the service is
# down, not leaking). A genuine *exposed* error page is a 500 whose body is a verbatim framework
# stack trace — recognisable by its title. This pattern is what separates a real leak from infra
# noise, so we don't flag 17 "service is down" rows as medium findings.
FRAMEWORK_ERR = re.compile(
    r"(exception|traceback|stack ?trace|at line \d|syntax error|whoops|action controller|"
    r"django|symfony|werkzeug|laravel|rails|undefined (method|index|variable|property)|"
    r"fatal error|call to a member|nullreferenceexception|server error in '/')", re.I)


def path_of(url: str) -> str:
    try:
        return urlparse(url).path or "/"
    except ValueError:
        return url


# ── Loaders ───────────────────────────────────────────────────────────────────
def discovered_urls(recon_dir: Path, fdir: Path) -> tuple[list[str], bool]:
    """In-scope crawled URLs. Prefer metho's final/ deliverable; fall back to the
    per-root Katana files so older metho results still work. Returns (urls, used_fallback)."""
    return (C.final_lines(recon_dir, fdir, "final_discovered_urls.txt",
                        ("phase1/*/katana/discovered_urls.txt",)),
            C.using_fallback(recon_dir, fdir, "final_discovered_urls.txt"))


def javascript_assets(recon_dir: Path, fdir: Path) -> tuple[list[str], bool]:
    """In-scope JS asset URLs. Prefer final/, fall back to per-root crawler files."""
    lines = sorted(set(C.final_lines(recon_dir, fdir, "final_javascript_assets.txt",
                                     ("phase1/*/katana/javascript_assets.txt",
                                      "phase1/*/subdomainizer/javascript_assets.txt"))))
    return lines, C.using_fallback(recon_dir, fdir, "final_javascript_assets.txt")


# ── Signal builders ───────────────────────────────────────────────────────────
# Software whose presence on a host is itself a lead: a known-exploited product, an
# admin plane, or an enterprise suite with a history of pre-auth bugs. Matched against
# httpx's technology fingerprint AND the page title, so a product httpx did not
# fingerprint but whose login page names it is still found.
PRODUCT_HINTS = [
    (r"moveit", "Progress MOVEit"), (r"metabase", "Metabase"),
    (r"magento|adobe commerce", "Magento / Adobe Commerce"), (r"microstrategy", "MicroStrategy"),
    (r"fortigate|fortios|fortinet", "FortiGate"), (r"strapi", "Strapi"),
    (r"adobe experience manager|\baem\b", "Adobe Experience Manager"),
    (r"e-business suite|oracle ebs|ebusiness suite", "Oracle E-Business Suite"),
    (r"access manager|\boam\b|oracle identity|\boim\b|webgate|oracle access", "Oracle access/identity"),
    (r"jenkins", "Jenkins"), (r"gitlab", "GitLab"), (r"grafana", "Grafana"),
    (r"kibana|elasticsearch", "Kibana / Elasticsearch"), (r"phpmyadmin|php my admin", "phpMyAdmin"),
    (r"adminer", "Adminer"), (r"argo ?cd", "Argo CD"), (r"confluence", "Confluence"),
    (r"\bjira\b|atlassian jira", "Jira"), (r"splunk", "Splunk"), (r"sonarqube", "SonarQube"),
    (r"\bnexus\b", "Nexus Repository"), (r"artifactory", "Artifactory"),
    (r"keycloak", "Keycloak"), (r"airflow", "Airflow"), (r"jupyter", "Jupyter"),
    (r"zabbix", "Zabbix"), (r"nagios", "Nagios"), (r"puppet|foreman", "Puppet / Foreman"),
    (r"cpanel|plesk|directadmin|webmin", "Hosting control panel"),
    (r"weblogic", "Oracle WebLogic"), (r"websphere", "WebSphere"), (r"jboss|wildfly", "JBoss / WildFly"),
    (r"coldfusion", "ColdFusion"), (r"sitecore", "Sitecore"), (r"umbraco", "Umbraco"),
    (r"moodle", "Moodle"), (r"big-ip|bigip|f5", "F5 BIG-IP"),
    (r"pulse ?secure|connect secure|ivanti", "Ivanti / Pulse Secure"), (r"global ?protect|netscreen", "Juniper VPN"),
    (r"citrix|netscaler", "Citrix / NetScaler"), (r"remote desktop|rd ?web|\brds\b", "Remote desktop gateway"),
    (r"exchange server|microsoft exchange|outlook web|\bowa\b", "Exchange / OWA"),
    (r"sharepoint", "SharePoint"), (r"teamcity|bamboo|azure devops", "CI/CD server"),
    (r"vaultwarden|bitwarden", "Bitwarden / Vaultwarden"), (r"hashicorp vault|\bvault\b", "Vault"),
    (r"rabbitmq|activemq|kafka", "Message broker console"), (r"minio", "MinIO"),
    (r"kong|apigee|ws02|wso2", "API management"), (r"openshift|kubernetes|k8s", "Kubernetes / OpenShift"),
    (r"terraform|atlantis|spinnaker|tekton", "Infrastructure tooling"),
    (r"service ?now", "ServiceNow"), (r"workday", "Workday"),
    (r"reportportal|testlink", "Test management"), (r"ldap|openldap|phpldapadmin", "LDAP admin"),
    (r"selenium|browser ?stack|lambdatest", "Test automation"),
]
PRODUCT_RX = [(re.compile(rx, re.I), lbl) for rx, lbl in PRODUCT_HINTS]
# Common application frameworks: a lead for version and debug checks, but half the web
# runs on them, so they rank below a distinctive product.
FRAMEWORK_RX = [(re.compile(rx, re.I), lbl) for rx, lbl in
                ((r"\bdrupal\b", "Drupal"), (r"laravel", "Laravel"), (r"\bsymfony\b", "Symfony"),
                 (r"django", "Django"), (r"\bruby on rails\b", "Ruby on Rails"), (r"\basp\.net\b", "ASP.NET"),
                 (r"spring boot|springboot", "Spring Boot"), (r"next\.?js|nuxt|angular|react", "SPA framework"))]
# Statuses that say "nothing is served here": a telling name on a dead host is a weak lead.
DEAD_STATUS = {404, 410}


def emit_asset_signals(httpx_rows, sig):
    for r in httpx_rows:
        host = r.get("host") or r.get("input") or ""
        if not host:
            continue
        status = r.get("status_code") or 0
        is_cdn = C.is_cdn(r)
        title = (r.get("title") or "").strip()
        dead = status in DEAD_STATUS or status >= 500
        flagged = False

        if not is_cdn:
            # Context, not urgency: nearly every live host is a direct origin, so this
            # must not be a "high" signal or it drowns the real leads.
            sig.add("low", "origin-direct", host,
                    f"HTTP {status}, not behind CDN (server: {r.get('webserver') or '?'})",
                    "real origin — test directly, WAF bypasses don't apply")

        # WHAT the host serves outranks what it is called.
        blob = f"{title} {' '.join(r.get('tech') or [])} {r.get('webserver') or ''}"
        products = [lbl for rx, lbl in PRODUCT_RX if rx.search(blob)]
        if products:
            flagged = True
            sig.add("high", "interesting-product", host,
                    f"HTTP {status}; serves {'/'.join(list(dict.fromkeys(products))[:3])}"
                    + (f" (title: {title[:60]})" if title else ""),
                    "known-exploited product or admin plane — check versions and pre-auth bugs first")
        elif status and status < 400:
            frameworks = [lbl for rx, lbl in FRAMEWORK_RX if rx.search(blob)]
            if frameworks:
                flagged = True
                sig.add("low", "framework-product", host,
                        f"HTTP {status}; built on {'/'.join(dict.fromkeys(frameworks))}",
                        "check the framework version and debug endpoints; low priority by itself")

        # A live host whose NAME marks it as an admin plane, internal tool or remote
        # access is one of the highest-value leads recon produces — unless nothing is
        # served there (404/410/5xx), which makes it a medium lead.
        strong = [lbl for sub, lbl in STRONG_HINTS if C.name_has(host, sub)]
        nonprod = [] if strong else [lbl for sub, lbl in NONPROD_HINTS if C.name_has(host, sub)]
        if strong:
            flagged = True
            sig.add("medium" if dead else "high", "interesting-hostname", host,
                    f"HTTP {status}; hostname suggests {'/'.join(strong[:3])}",
                    "audit this host first — exposed admin/tooling surfaces carry weak defaults")
        elif nonprod:
            flagged = True
            sig.add("medium", "nonprod-host", host,
                    f"HTTP {status}; hostname suggests {nonprod[0]}",
                    "non-production hosts are weaker: debug output, default creds, stale data")

        # A block from the edge is not a vulnerability. A TOOL name behind it is still
        # worth a high lead; a dev/stage/test name alone (96 of 119 on a real estate)
        # is a medium lead, not "immediate attention".
        if is_cdn and status in WAF_STATUS:
            if strong:
                flagged = True
                sig.add("high", "waf-blocked-interesting", host,
                        f"HTTP {status} from CDN edge; name suggests {'/'.join(strong[:3])}",
                        "review passively; do not test out-of-scope origin IPs/hosts")
            elif nonprod:
                flagged = True
                sig.add("medium", "waf-blocked-nonprod", host,
                        f"HTTP {status} from CDN edge; non-production name",
                        "lower value unless a bypass is found")

        if status in ERROR_STATUS:
            if status == 500 and FRAMEWORK_ERR.search(title):
                # A verbatim framework error page — a real (if low-value) leak worth capturing.
                sig.add("medium", "error-page-exposed", host,
                        f"HTTP 500 with a framework error page (title: {title[:80]})",
                        "capture the page — a verbatim stack trace leaks paths, versions and queries")
            else:
                # Gateway/upstream 5xx: the service is down, not a finding. Context only.
                sig.add("info", "backend-5xx", host,
                        f"HTTP {status}" + (f" — {title[:60]}" if title else ""),
                        "service returning 5xx; only a finding if the body is a verbatim framework error")

        # The provider's own "nothing is hosted here" page is takeover evidence at any
        # status: some providers answer 503 or 404 for an unclaimed name.
        if status and len(title) <= 60 and ORPHAN_TITLE.search(title):
            sig.add("critical", "takeover", host,
                    f"HTTP {status} with an unclaimed-service page (title: {title[:80]})",
                    "report proof only — do NOT register/claim the target service")
            flagged = True

        tech = r.get("tech") or []
        versioned = [t for t in tech if C.version_of(t) and not t.lower().startswith("bootstrap:0")]
        if versioned:
            sig.add("medium", "versioned-tech", host,
                    f"fingerprinted versions: {', '.join(versioned[:6])}",
                    "CVE-check these exact versions")

        # Every live host must appear in the ranking (780 of 1,903 did not): a host with
        # nothing else to say still gets one row so the hunter can see and dismiss it.
        if status and not flagged:
            sig.add("low", "live-host", host,
                    f"HTTP {status}" + (f" — {title[:60]}" if title else "")
                    + (f"; {', '.join(tech[:4])}" if tech else "; no tech fingerprint"),
                    "no distinguishing signal yet — review manually")


def emit_port_signals(fdir, sig, roots=()):
    pairs = C.read_lines(fdir / "final_ip_port_pairs.txt")
    host_by_ip = C.hostnames_by_ip(fdir)
    seen = Counter()
    n_ip_out = [0]                    # IP:port pairs with no hostname under the roots
    for pair in pairs:
        if ":" not in pair:
            continue
        ip, _, port = pair.rpartition(":")
        if not port.isdigit():
            continue
        if roots and not host_by_ip.get(ip):
            # Scope is heads-up only: an IP with no hostname under the authorized roots
            # is still reported, and counted so the hunter knows.
            n_ip_out[0] += 1
        port = int(port)
        attached = ", ".join(host_by_ip.get(ip, [])[:3]) or "no hostname in recon"
        if port in RISKY_PORTS:
            sig.add("high", "open-port-risky", f"{ip}:{port}",
                    f"{RISKY_PORTS[port]} exposed ({attached})",
                    "verify exposure manually — metho's naabu found this")
        elif port in NOTABLE_PORTS:
            seen[NOTABLE_PORTS[port]] += 1
            sig.add("info", "open-port-note", f"{ip}:{port}",
                    f"{NOTABLE_PORTS[port]} open ({attached})", "")


    if n_ip_out[0]:
        print(f"[skim] heads-up: {n_ip_out[0]} open IP:port pair(s) belong to IPs with no hostname "
              f"under the authorized roots — still reported (the operator decides)")
    return n_ip_out[0]


def emit_path_signals(urls, sources, sig, scope_hosts, roots):
    """Mine crawled + historical URLs for high-signal paths. Returns rows for paths.csv."""
    rows = []
    per_host_signal = defaultdict(set)
    redirect_seen: dict = {}
    n_out = [0]                      # URLs on hosts outside the authorized roots
    for url in urls:
        host = C.host_of(url)
        # Scope is heads-up only: enumerated hosts are mined even when they sit outside
        # the authorized roots; unrelated third-party hosts (github.com, schema.org)
        # that crawlers pick up are not.
        if not C.in_scope(host, scope_hosts, ()):
            continue
        if roots and not C.in_scope(host, set(), roots):
            n_out[0] += 1
        path = path_of(url)
        low = path.lower()
        if low.endswith(ASSET_EXT):
            continue
        # A redirect target parameter is a lead in its own right (open redirect ->
        # OAuth token theft / account linking bypass).
        rm = REDIRECT_PARAM.search(url)
        if rm:
            per_host_signal.setdefault(host, set()).add("redirect-param")
            # One example per host is enough to act on; a marketing site can carry
            # hundreds of tracking redirects and they would bury the rest of the file.
            key = (host, "redirect-param")
            if redirect_seen.get(key, 0) < 3:
                redirect_seen[key] = redirect_seen.get(key, 0) + 1
                rows.append({"host": host, "url": url, "label": "redirect-param",
                             "confidence": "high", "source": sources.get(url, "unknown")})
        # skip obvious asset/content noise before regexing
        for label, rx, conf in PATH_PATTERNS:
            if re.search(rx, low, re.IGNORECASE):
                rows.append({"host": host, "url": url, "label": label,
                             "confidence": conf, "source": sources.get(url, "unknown")})
                if conf in ("high", "medium"):
                    per_host_signal[host].add(label)
                break
    if n_out[0]:
        print(f"[skim] heads-up: {n_out[0]} crawled/historical URL(s) are on hosts outside the "
              f"authorized roots — still mined (the operator decides)")
    for host, labels in sorted(per_host_signal.items()):
        if "saml" in labels:
            sig.add("high", "saml-flow", host,
                    "SAML / ADFS sign-in endpoint(s) discovered",
                    "manual audit: SAML response forgery, XML signature wrapping, "
                    "assertion replay, ADFS misconfiguration")
        if "ssrf-param" in labels:
            sig.add("medium", "ssrf-param", host,
                    "URLs with a server-side fetch parameter (e.g. _next/image?url=)",
                    "test for SSRF against internal addresses with your own account")
        redirect = sorted(labels & REDIRECT_LABELS)
        if redirect:
            sig.add("high", "redirect-param", host,
                    "URLs carry a redirect target parameter (redirect_uri/next/url/...)",
                    "test for open redirect -> OAuth redirect_uri bypass / token theft")
        auth = sorted(labels & AUTH_LABELS)
        if auth:
            checks = "; ".join(AUTH_CHECKLIST.get(a, a) for a in auth)
            # A lone login page is a lead for manual testing, not a discovery: medium.
            only_login = not (set(auth) - {"auth-login"})
            sig.add("medium" if only_login else "high", "auth-flow", host,
                    f"auth/upload endpoints discovered ({', '.join(auth)})",
                    f"manual audit: {checks}")
        strong = sorted(labels & HIGH_SIGNAL_LABELS & PATH_SIGNAL_LABELS - OWN_LABELS)
        medium = sorted(labels & MEDIUM_SIGNAL_LABELS & PATH_SIGNAL_LABELS - OWN_LABELS)
        if strong:
            sig.add("high", "interesting-path", host,
                    f"crawled/historical URLs expose: {', '.join(strong)}",
                    "open these directly — they were already discovered")
        if medium:
            sig.add("medium", "interesting-path", host,
                    f"crawled/historical URLs expose: {', '.join(medium)}",
                    "open these directly — they were already discovered")
    return rows


def emit_dns_timeouts(recon_dir, sig, gaps):
    """Hostnames whose DNS lookup timed out (neither resolved nor proven dead). A telling
    name among them (jenkins., vpn., grafana.) is a lead; the rest are a data gap."""
    timeouts = []
    for tsv in sorted(Path(recon_dir).glob("phase1/*/canonical_dns.tsv")):
        for r in C.read_tsv(tsv):
            if r.get("resolution_status") == "timeout":
                timeouts.append(r.get("hostname", ""))
    timeouts = sorted(set(h for h in timeouts if h))
    if not timeouts:
        return
    named = [h for h in timeouts
             if any(C.name_has(h, sub) for sub, _ in STRONG_HINTS)]
    for host in named:
        sig.add("medium", "dns-timeout", host,
                "DNS lookup timed out; hostname suggests an admin/tooling surface",
                "re-resolve from another network/resolver; it may only answer internally")
    gaps.append(f"**{len(timeouts)} hostname(s) timed out in DNS** (not resolved, not proven dead) — "
                f"{len(named)} of them carry an admin/tooling name"
                + (f": {', '.join(named[:10])}" if named else ""))
    sig.add("info", "data-gap", "dns-timeouts",
            f"{len(timeouts)} hostname(s) timed out in DNS, {len(named)} with an admin/tooling name",
            "unknown, not clean — re-resolve before trusting absence")


def cname_rows(recon_dir: Path, fdir: Path, httpx_rows=()):
    """(hostname, cname_target, verdict) for every host with a CNAME.

    Prefers metho's takeover-check deliverable (CNAME-only hosts, verified verdicts).
    Falls back to the per-root canonical DNS data (CNAME-only, verdict unknown) and to
    httpx's CNAME records (these RESOLVE, so they are verdict 'alive')."""
    path = fdir / "final_takeover_candidates.txt"
    out = []
    verified = bool(path.is_file() and path.stat().st_size > 0)
    if verified:
        for r in C.read_tsv(path):
            targets = [t.strip() for t in (r.get("cname_target") or "").split(";") if t.strip()]
            for t in targets:
                out.append((r.get("hostname", "?"), t, (r.get("verdict") or "").lower()))
    else:
        for tsv in sorted(Path(recon_dir).glob("phase1/*/canonical_dns.tsv")):
            for r in C.read_tsv(tsv):
                if r.get("resolution_status") != "cname_only":
                    continue
                for t in (r.get("CNAME") or "").split(";"):
                    if t.strip():
                        out.append((r.get("hostname", "?"), t.strip(), ""))
    # Resolved CNAMEs: httpx records them for live hosts. The same takeover-prone
    # platforms appear here, and only a live page can show the "no such app" orphan.
    seen = {(h, t) for h, t, _ in out}
    for rec in httpx_rows:
        host = rec.get("host") or rec.get("input") or "?"
        cnames = rec.get("cname") or rec.get("CNAME") or []
        if isinstance(cnames, str):
            cnames = [cnames]
        for t in cnames:
            t = (t or "").strip().lower().rstrip(".")
            if t and (host, t) not in seen:
                seen.add((host, t))
                out.append((host, t, "alive"))
    return out, verified


def emit_takeover(recon_dir, fdir, sig, gaps, roots=(), httpx_rows=()):
    rows, verified = cname_rows(recon_dir, fdir, httpx_rows)
    if not rows and not (fdir / "final_takeover_candidates.txt").exists() \
            and not list(Path(recon_dir).glob("phase1/*/canonical_dns.tsv")):
        gaps.append("takeover data missing — no final_takeover_candidates.txt and no canonical DNS data")
        return
    if not verified:
        gaps.append("**takeover check not available** — NXDOMAIN verdicts unknown; CNAME-only "
                    "hosts were read from the per-root canonical DNS data (run unfinished?)")
    n_dangling = 0
    n_dangling_prone = 0
    n_cname_only = sum(1 for _, _, v in rows if v == "")
    prone = defaultdict(list)
    other = defaultdict(list)
    unresolved = []
    for host, target, verdict in rows:
        tl = target.lower().rstrip(".")
        own = any(host == r or tl == r or tl.endswith("." + r) for r in roots)
        cls = "infra" if own else cname_class(target)
        if verdict == "dangling":
            # The target answers NXDOMAIN: the service behind the record is gone. Whether
            # that is a takeover depends on the platform: only a takeover-prone service can
            # be claimed by someone else; an expired record to own infrastructure or to a
            # platform nobody can re-register is a dangling record, not a takeover proof.
            n_dangling += 1
            if cls == "prone":
                n_dangling_prone += 1
                sig.add("critical", "takeover", host,
                        f"CNAME -> {target} (dangling on a takeover-prone platform)",
                        "verify claimability, report proof only — do NOT register/claim the target service")
            elif cls == "third-party":
                sig.add("high", "takeover", host,
                        f"CNAME -> {target} (dangling; check whether the provider lets someone else claim the name)",
                        "report proof only — do NOT register/claim the target service")
            else:
                sig.add("medium", "cname-unresolved", host,
                        f"CNAME -> {target} (dangling: the target no longer resolves; not claimable by itself)",
                        "marks a decommissioned service; confirm the platform before reporting")
        elif verdict in ("unresolved", ""):
            # Verdict unknown (metho's takeover check has not run): a CNAME-only record
            # has no address behind it, which is what a dangling record looks like.
            unresolved.append((host, target, cls))
        elif cls == "prone":
            prone[host].append(target)
        elif cls == "third-party":
            other[host].append(target)
    # The full list is the hunter's working document for this check.
    with (sig.path.parent / "cname_records.tsv").open("w") as f:
        f.write("host\tcname_target\tclass\tverdict\n")
        for host, target, verdict in sorted(set(rows)):
            cls = cname_class(target)
            f.write(f"{host}\t{target}\t{cls}\t{verdict or 'cname-only (unverified)'}\n")
    for host, target, cls in unresolved[:600]:
        if cls == "prone":
            sig.add("high", "cname-unresolved", host,
                    f"CNAME -> {target} — takeover-prone platform, no address behind it",
                    "re-resolve; an unclaimed service here is a takeover candidate")
        elif cls == "infra":
            sig.add("medium", "cname-unresolved", host,
                    f"CNAME -> {target} — the target no longer resolves (dangling internal record)",
                    "not claimable itself; it marks a decommissioned service worth a look")
        else:
            sig.add("medium", "cname-unresolved", host,
                    f"CNAME -> {target} — third-party target with no address behind it",
                    "re-resolve the CNAME target; an unclaimed service is a takeover candidate")
    for host, targets in sorted(prone.items()):
        # Resolving on a takeover-prone platform is a lead, not evidence: most of these
        # are live, claimed services. The unclaimed ones show the provider's orphan page,
        # which is reported separately (critical, via the page title).
        sig.add("medium", "cname-third-party", host,
                f"CNAME -> {', '.join(sorted(set(targets))[:2])} (takeover-prone platform, resolving)",
                "open the host: an unclaimed service shows the provider's orphan page")
    for host, targets in sorted(other.items()):
        sig.add("low", "cname-third-party", host,
                f"CNAME -> {', '.join(sorted(set(targets))[:2])} (third-party service)",
                "confirm the provider is intended and in scope")
    if not rows:
        sig.add("info", "takeover", "-", "0 CNAME records in recon data", "")
    else:
        sig.add("info", "takeover", "-",
                f"{len(rows)} host CNAME record(s): {n_dangling} dangling ({n_dangling_prone} on takeover-prone platforms), "
                f"{len(unresolved)} with no address behind them ({n_cname_only} CNAME-only, "
                f"verdict unverified), {sum(len(v) for v in prone.values())} resolving on takeover-prone platforms, "
                f"{sum(len(v) for v in other.values())} on other third-party services — full list: cname_records.tsv",
                "dangling = report-ready proof; unverified = re-resolve by hand")

def emit_cloud(fdir, sig, gaps):
    assets = C.read_lines(fdir / "final_cloud_assets.txt")
    real = [a for a in assets if not any(x in a for x in
            ("fonts.googleapis.com", "pkg.go.dev", "sum.golang.org", "storage.googleapis.com"))]
    for a in real:
        sig.add("medium", "cloud-asset", a,
                "cloud asset named in recon — ownership/ACL not verified here",
                "report passively; do not test third-party cloud provider assets unless in scope")


def emit_gaps(recon_dir, fdir, gaps, sig):
    """Data gaps: absence of a finding here is NOT absence of a bug."""
    trunc = recon_dir / "stage_truncations.txt"
    for line in C.read_lines(trunc):
        parts = line.split("\t")
        gaps.append(f"**truncated stage** `{parts[1] if len(parts) > 1 else '?'}`: "
                    f"{parts[-1]}")
        sig.add("info", "data-gap", parts[1] if len(parts) > 1 else "?",
                f"stage did not finish: {parts[-1]}", "affected hosts were never scanned")

    # IPs metho found OPEN PORTS on but never ran nmap -sV against. Candidate
    # IPs with no open ports were legitimately skipped by naabu (nothing to
    # version-detect), so only report candidates that have at least one port.
    open_port_ips = {p.rpartition(":")[0] for p in C.read_lines(fdir / "final_ip_port_pairs.txt") if ":" in p}
    candidates = set(C.read_lines(fdir / "final_nmap_candidates.txt")) & open_port_ips
    scanned = set(re.findall(r"Host:\s+(\d+\.\d+\.\d+\.\d+)",
                             (recon_dir / "phase3" / "port_scan_results.txt").read_text(errors="replace")
                             if (recon_dir / "phase3" / "port_scan_results.txt").is_file() else ""))
    missing = sorted(candidates - scanned)
    if missing:
        gaps.append(f"**nmap -sV never ran** on {len(missing)} candidate IP(s) with open ports: "
                    f"{', '.join(missing)} — service banners unknown for these")
        sig.add("info", "data-gap", ", ".join(missing),
                f"{len(missing)} IP(s) have open ports but no service scan",
                "service versions unknown — do not assume they are benign")

    # Cloud enum outcome.
    ce = recon_dir / "phase2" / "cloud_enum_results.json"
    if ce.is_file():
        open_buckets, protected = 0, 0
        for line in ce.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if (rec.get("access") or "").lower() == "protected":
                protected += 1
            else:
                open_buckets += 1
        if open_buckets > 0:
            gaps.append(f"cloud_enum: **{open_buckets} bucket(s) not marked protected** out of "
                        f"{protected + open_buckets} tested — verify ownership/scope before touching")
            sig.add("high", "cloud-asset", "cloud_enum",
                    f"{open_buckets} bucket name(s) returned a non-protected verdict",
                    "verify manually and report passively; do not test third-party providers")
        else:
            gaps.append(f"cloud_enum: {protected} bucket(s) tested, all protected — no open "
                        f"storage from the wordlist")

    # Required deliverables absent (crawler skipped, cloud skipped, older metho). The
    # URL/JS files are read from the per-root phase1 data when final/ is not written yet,
    # so their absence is only a gap when that data is empty too.
    FB_OK = set()
    if C.final_lines(recon_dir, fdir, "final_discovered_urls.txt", ("phase1/*/katana/discovered_urls.txt",)):
        FB_OK.add("final_discovered_urls.txt")
    if javascript_assets(recon_dir, fdir)[0]:
        FB_OK.add("final_javascript_assets.txt")
    for name, desc, sev in (
        ("final_discovered_urls.txt", "crawled URLs missing — Katana stage skipped/disabled or old metho output", "info"),
        ("final_javascript_assets.txt", "JS asset list missing — JS secret scan will skip/fallback", "info"),
        ("final_waymore_urls.txt", "Waymore historical URLs missing — historical URL mining may be empty", "info"),
        ("final_cloud_assets.txt", "cloud assets file missing — cloud phase skipped", "info"),
    ):
        if C.using_fallback(recon_dir, fdir, name) and name not in FB_OK:
            gaps.append(f"**{name} missing** — {desc}")
            sig.add(sev, "data-gap", name, desc, "treat absence of findings from this source as unknown")

    # Templates present?
    tmpl = Path.home() / "nuclei-templates"
    if not (tmpl / ".templates-config.json").exists() and not any(tmpl.glob("http/*/*.yaml")):
        gaps.append("**nuclei-templates not installed** — every nuclei scan would silently "
                    "no-op; run `nuclei -update-templates` or `triage/run.sh --deep` after fetching")
        sig.add("high", "data-gap", "nuclei-templates",
                "template corpus missing — nuclei produces zero findings",
                "fetch templates before trusting any scan result")


# ── Output writers ────────────────────────────────────────────────────────────
def write_assets_md(path: Path, ctx: dict):
    L = []
    A = L.append
    A("# Asset inventory\n")
    A("Mined from `results/` — nothing here was re-scanned.\n")
    A("## Counts\n")
    A("| Metric | Value |")
    A("|---|---|")
    for k, v in ctx["counts"].items():
        A(f"| {k} | {v} |")
    A("")
    A("## Live hosts by root\n")
    for root, hosts in sorted(ctx["hosts_by_root"].items()):
        A(f"<details><summary>{root} — {len(hosts)} host(s)</summary>\n")
        for h in hosts:
            A(f"- `{h}`")
        A("\n</details>\n")
    A("## IPs by classification\n")
    by_cls = defaultdict(list)
    for ip, info in ctx["ip_class"].items():
        by_cls[info["classification"] or "unknown"].append(ip)
    for cls in sorted(by_cls):
        A(f"**{cls}** ({len(by_cls[cls])}): {', '.join(sorted(by_cls[cls]))}\n")
    A("## Open ports (from metho's scan only)\n")
    A("| IP | Ports |")
    A("|---|---|")
    byip = defaultdict(list)
    for pair in ctx["port_pairs"]:
        ip, _, port = pair.rpartition(":")
        byip[ip].append(port)
    for ip in sorted(byip):
        A(f"| `{ip}` | {', '.join(sorted(set(byip[ip]), key=int))} |")
    A("")
    path.write_text("\n".join(L))


def write_gaps_md(path: Path, gaps: list[str], notes: list[str]):
    L = ["# Data gaps & caveats\n",
         "Absence of a finding is not absence of a bug. These are the places the recon",
         "data is known to be incomplete or unproven.\n"]
    # One line per distinct gap (a stage truncated per root repeats the same text 27 times).
    counts = Counter(gaps)
    for g in dict.fromkeys(gaps):
        L.append(f"- {g}" + (f" (×{counts[g]})" if counts[g] > 1 else ""))
    if notes:
        L.append("\n## Notes\n")
        for n in notes:
            L.append(f"- {n}")
    path.write_text("\n".join(L) + "\n")


def write_paths_csv(path: Path, rows: list[dict]):
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["confidence", "host", "label", "url", "source"])
        w.writeheader()
        for r in sorted(rows, key=lambda r: (C.sev_rank(
                {"high": "high", "medium": "medium", "low": "low"}[r["confidence"]]), r["host"])):
            w.writerow({"confidence": r["confidence"], "host": r["host"],
                        "label": r["label"], "url": r["url"], "source": r["source"]})


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("recon_dir", help="metho results/ directory")
    ap.add_argument("--out", required=True, help="hunt output directory for this run")
    ap.add_argument("--project-root", help="project root (default: parent of recon_dir)")
    args = ap.parse_args()

    recon_dir = Path(args.recon_dir).resolve()
    fdir = C.final_dir(recon_dir)
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    project_root = Path(args.project_root).resolve() if args.project_root else recon_dir.parent

    httpx_rows = C.load_httpx(fdir, recon_dir)
    ip_class = C.load_ip_classification(fdir)
    gaps: list[str] = []
    notes: list[str] = []

    # Authorized roots: --scope-roots/config > metho results/ dirs. Scope is heads-up
    # only: every live host is mined and reported, and the count outside the roots is
    # printed so the hunter decides what to test.
    scope_roots = C.effective_roots(recon_dir)
    if scope_roots:
        outside = sum(1 for r in httpx_rows
                      if not C.in_scope((r.get("host") or r.get("input") or "").lower(), set(), scope_roots))
        if outside:
            print(f"[skim] heads-up: {outside} live host(s) outside [{', '.join(scope_roots)}] "
                  f"— still mined (the operator decides)")
            notes.append(f"{outside} live host(s) sit outside the authorized roots "
                         f"({', '.join(scope_roots)}); they are listed with a heads-up, not removed.")

    scope_hosts = {h.lower() for h in C.final_lines(recon_dir, fdir, "final_all_domains.txt",
                                                    ("phase1/*/all_subdomains_final.txt",
                                                     "phase1/*/all_subdomains_round1.txt"))}
    # metho's own root list (root_domains.txt / phase1/<root>/); deriving roots by
    # stripping one label gives wrong roots for nested names. Used to tell the estate's
    # own infrastructure from third-party services.
    roots = tuple(scope_roots) or tuple(C.roots_from_results(recon_dir))

    sig = C.SignalWriter(out / "signals.tsv")

    emit_asset_signals(httpx_rows, sig)
    emit_port_signals(fdir, sig, tuple(scope_roots))
    emit_dns_timeouts(recon_dir, sig, gaps)

    # URL mining: crawled + historical, tagged with which file it came from.
    # Scope comes from the authorized roots (--scope-roots/config) when provided,
    # else from what metho enumerated under results/.
    sources = {}
    urls = []
    crawled, crawled_fb = discovered_urls(recon_dir, fdir)
    waymore = C.final_lines(recon_dir, fdir, "final_waymore_urls.txt",
                            ("phase1/*/waymore_urls.txt",))
    for u in crawled:
        if u.startswith(("http://", "https://")):
            sources.setdefault(u, "katana" if crawled_fb else "discovered")
            urls.append(u)
    for u in waymore:
        if u.startswith(("http://", "https://")):
            sources.setdefault(u, "waymore")
            urls.append(u)
    js_assets, js_fb = javascript_assets(recon_dir, fdir)
    path_rows = emit_path_signals(urls, sources, sig, scope_hosts, roots)

    emit_takeover(recon_dir, fdir, sig, gaps, roots, httpx_rows)
    emit_cloud(fdir, sig, gaps)
    emit_gaps(recon_dir, fdir, gaps, sig)

    # Existing findings — so the brief never implies we're starting from zero.
    findex = project_root / "findings" / "INDEX.md"
    if findex.is_file():
        for line in findex.read_text(errors="replace").splitlines():
            if line.startswith("| F-"):
                cells = [c.strip().replace("`", "") for c in line.strip("|").split("|")]
                if len(cells) >= 3:
                    sig.add("critical", "already-reported", cells[2],
                            f"{cells[0]}: {cells[1]} [{cells[4] if len(cells) > 4 else '?'}]",
                            "already found — see findings/ (do not duplicate)")

    n = sig.flush()

    # Inventory context
    hosts_by_root = defaultdict(list)
    for r in httpx_rows:
        h = r.get("host", "")
        root = next((rt for rt in roots if h == rt or h.endswith("." + rt)), "other")
        hosts_by_root[root].append(h)
    unknown = "unknown (final/ not written yet)"
    unfinished = C.using_fallback(recon_dir, fdir, "final_httpx_metadata.json")
    counts = {
        "subdomains discovered": len(scope_hosts),
        "live web servers": len(httpx_rows),
        # These three come only from final/: while a run is unfinished they are unknown,
        # not zero.
        "IPs": unknown if unfinished else len(C.read_lines(fdir / "final_ip_addresses.txt")),
        "IP:port pairs (metho's scan)":
            unknown if unfinished else len(C.read_lines(fdir / "final_ip_port_pairs.txt")),
        "crawled URLs": len(crawled),
        "historical URLs (waymore)": len(waymore),
        "JS assets": len(js_assets),
        "cloud assets": unknown if unfinished else len(C.read_lines(fdir / "final_cloud_assets.txt")),
        "high-signal URL paths": len(path_rows),
    }
    notes.append("Automation cannot prove business-logic bugs: IDOR/BOLA, OAuth redirect "
                 "bypass, OTP and upload flaws are surfaced as leads (auth-flow, redirect-param, "
                 "js-endpoints) and must be tested by hand with your own accounts.")
    if C.using_fallback(recon_dir, fdir, "final_httpx_metadata.json"):
        notes.append("final/ is absent or empty: triage read the per-root phase1 data "
                     "instead (run in progress or ended before consolidation). Port, cloud "
                     "and takeover verdicts are unavailable until metho finishes.")
    notes.append("Secret scan hits are unverified pattern matches kept for manual review; "
                 "credentials are never sent to third-party verifiers. A hit is a lead, not a finding.")
    if crawled_fb and crawled:
        notes.append("Crawled URLs came from per-root `phase1/*/katana/` files (metho result "
                     "predates `final/final_discovered_urls.txt`).")
    if js_fb and js_assets:
        notes.append("JS asset list came from per-root crawler files (metho result predates "
                     "`final/final_javascript_assets.txt`).")

    write_assets_md(out / "ASSETS.md", {
        "counts": counts, "hosts_by_root": hosts_by_root,
        "ip_class": ip_class, "port_pairs": C.read_lines(fdir / "final_ip_port_pairs.txt"),
    })
    write_paths_csv(out / "paths.csv", path_rows)
    # Query strings can carry keys and tokens: only the owner may read the list.
    (out / "paths.csv").chmod(0o600)
    write_gaps_md(out / "gaps.md", gaps, notes)

    print(f"[skim] {n} signal(s) -> {out/'signals.tsv'}")
    print(f"[skim] {len(path_rows)} high-signal path(s) -> {out/'paths.csv'}")
    print(f"[skim] gaps -> {out/'gaps.md'}")


if __name__ == "__main__":
    main()