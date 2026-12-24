#!/usr/bin/env python3
"""
js_extract.py — extract API endpoints from the JS bundles triage downloaded, and
record which hosts ship source maps. Zero network: it only reads what js_secrets.sh
saved under <hunt_dir>/secrets/js/, <hunt_dir>/secrets/sourcemaps/ and their source lists.

    python3 js_extract.py <hunt_dir>

Writes:
    js_endpoints.tsv          host | endpoint | kind | source
                              kind: js (string literal in a bundle), concat (a path prefix
                              that is concatenated at runtime), abs-url (absolute API URL),
                              sourcemap (route found in original source)
    signals.jsendpoints.tsv    info/medium leads per host

Why: the bundles are the application's own map of its API. A route that exists only
inside a JS bundle (admin, export, internal, legacy /v1) is exactly what a crawler
never links and a wordlist never guesses.
"""
from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C  # noqa: E402

# Path prefixes that mean "this is an application route", not a static asset.
ROUTE_PREFIX = r"""(?:api|apis|v[0-9]+|rest|graphql|oauth\d?|auth|login|logout|register|
                    signup|account|user|users|admin|internal|upload|exports?|downloads?|
                    invoice|payments?|pay|billing|orders?|cart|checkout|coupons?|
                    loyalty|rewards?|profile|token|session|search|config|health|status|
                    bff|_next/data|sitemap|store|stores|restaurant|restaurants|location|locations|
                    gift|gifts|voucher|vouchers|menu|promo|promotions|campaign|
                    basket|me)"""
# A quoted string that starts with a route prefix. The closing quote is the opening one,
# so a `'` inside a template literal does not end the match. The prefix must be a whole
# path segment (`/config` yes, `/configuration` and `/healthcheck` no).
ENDPOINT = re.compile(
    r"""(?P<q>["'`])(?P<ep>/""" + ROUTE_PREFIX + r"""(?=[/\\?])[A-Za-z0-9_\-./{}$:]*(?:\?[^"'`\s<>]*)?)(?P=q)""",
    re.I | re.X)
# A path prefix that code appends to at runtime: "/api/v1/" + id
CONCAT = re.compile(r"""["'`](?P<ep>/""" + ROUTE_PREFIX + r"""(?:/[A-Za-z0-9_\-{}.]*?)*/)["'`]\s*\+""",
                    re.I | re.X)
# An absolute API URL, on the bundle's own host or on a separate API host.
ABS_URL = re.compile(
    r"""https?://[A-Za-z0-9.\-]+(?::\d+)?(?P<ep>/(?:api|apis|v[0-9]+|rest|graphql|bff|oauth\d?|
          _next/data)(?:/[A-Za-z0-9_\-.{}$]*)+)""", re.I | re.X)
# AEM / Sling endpoints and other CMS-internal JSON endpoints.
CMS_ENDPOINT = re.compile(r"""(?P<ep>/[A-Za-z0-9_\-./]*(?:\.model\.json|\.infinity\.json|
                /_jcr_content(?:/[A-Za-z0-9_\-.]+)*\.json)|/mnt/overlay/[A-Za-z0-9_\-./]+|
                /bin/[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_\-{}.]+)*)""", re.X)
STATIC_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|css|js|mjs|map|woff2?|ttf|eot|mp[34]|webm|"
                        r"pdf|txt|xml)(\?|$)", re.I)
# Noise that is not this application's API. Real API routes are never skipped for it.
SKIP_TOKENS = re.compile(r"(/cdn-cgi/|/ruxitbeacon|googleapis|schema\.org|w3\.org|"
                         r"/(api|v[0-9]+)/schema\b|/api-docs/?$)", re.I)


def host_of(url: str) -> str:
    return C.host_of(url)


def load_sources(path: Path):
    rows = []
    if not path.is_file():
        return rows
    for line in path.read_text(errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            rows.append((parts[0], parts[1]))
    return rows


def _ok(ep: str) -> bool:
    return not (STATIC_EXT.search(ep) or len(ep) > 200 or "//" in ep or " " in ep
                or SKIP_TOKENS.search(ep))


def extract_endpoints(text: str, host: str) -> dict[str, str]:
    """{endpoint: kind} for every application route referenced in `text`."""
    out: dict[str, str] = {}
    for rx, kind in ((ENDPOINT, "js"), (CONCAT, "concat"), (ABS_URL, "abs-url"), (CMS_ENDPOINT, "js")):
        for m in rx.finditer(text):
            ep = m.group(0) if rx is ABS_URL else m.group("ep")
            if _ok(ep) and ep not in out:
                out[ep] = kind
    return out


def main():
    hunt = Path(sys.argv[1]).resolve()
    srcs = load_sources(hunt / "secrets" / "js_sources.tsv")
    maps = load_sources(hunt / "secrets" / "sourcemap_sources.tsv")
    # (host, endpoint) -> [kind, source URL]
    found: dict[tuple, list] = {}
    scanned = 0
    for path, url in srcs:
        try:
            text = Path(path).read_text(errors="replace")
        except OSError:
            continue
        scanned += 1
        host = host_of(url)
        for ep, kind in extract_endpoints(text, host).items():
            found.setdefault((host, ep), [kind, url])

    sig = C.SignalWriter(hunt / "signals.jsendpoints.tsv")
    map_hosts: dict[str, list] = defaultdict(list)
    for path, url in maps:
        try:
            data = json.loads(Path(path).read_text(errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        host = host_of(url)
        sources = data.get("sources") or []
        has_src = bool(data.get("sourcesContent"))
        map_hosts[host].append((url, len(sources), has_src))
        # `sources` lists the original files; routes appear in their paths too.
        for ep, kind in extract_endpoints("\n".join(map(str, sources)), host).items():
            found.setdefault((host, ep), ["sourcemap", url])
        if has_src:
            blob = "\n".join(s for s in data["sourcesContent"] if isinstance(s, str))
            for ep, kind in extract_endpoints(blob, host).items():
                found.setdefault((host, ep), ["sourcemap", url])

    endpoints: dict[str, set] = defaultdict(dict)
    for host, ep in found:
        endpoints[host][ep] = found[(host, ep)]
    rows = []
    for host in sorted(endpoints):
        eps = sorted(endpoints[host])
        for ep in eps:
            rows.append((host, ep, *endpoints[host][ep]))
        sig.add("info", "js-endpoints", host,
                f"{len(eps)} API route(s) referenced in crawled JS; e.g. {', '.join(eps[:5])}",
                "review js_endpoints.tsv for unlinked/admin/legacy routes; probe with care")
    for host, items in sorted(map_hosts.items()):
        with_src = sum(1 for _, _, h in items if h)
        sig.add("medium", "sourcemap-exposed", host,
                f"{len(items)} source map(s) served ({with_src} with original source text)",
                "source maps expose application source; read for hidden routes, keys and logic")
    n = sig.flush()
    out = hunt / "js_endpoints.tsv"
    with out.open("w") as f:
        f.write("host\tendpoint\tkind\tsource\n")
        for host, ep, k, src in rows:
            f.write(f"{host}\t{ep}\t{k}\t{src}\n")
    print(f"[js-extract] {scanned} bundle(s), {len(maps)} source map(s) -> "
          f"{len(rows)} endpoint(s) across {len(endpoints)} host(s), {n} signal(s)")


if __name__ == "__main__":
    main()
