#!/usr/bin/env python3
"""
common.py — shared helpers for the triage stages.

Every stage consumes metho's output only (see triage/README.md: "mine, don't re-recon").
These helpers are the single definition of what those files look like, so the parsers
stay in one place instead of drifting between stages.
"""
from __future__ import annotations

import csv
import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse

# ── Severity ──────────────────────────────────────────────────────────────────
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def sev_rank(sev: str) -> int:
    return SEVERITY_ORDER.get((sev or "info").strip().lower(), 9)


# ── Locating metho's output ───────────────────────────────────────────────────
def final_dir(recon_dir: Path) -> Path:
    """metho writes results/final/ — accept either results/ or results/final/."""
    recon_dir = Path(recon_dir)
    f = recon_dir / "final"
    return f if f.is_dir() else recon_dir


def read_lines(path: Path) -> list[str]:
    """Stripped, non-empty lines. Missing file -> [] (metho output is not uniform)."""
    p = Path(path)
    if not p.is_file():
        return []
    out = []
    with p.open("r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(line)
    return out


def read_tsv(path: Path) -> list[dict]:
    """DictReader over a TSV. Missing file -> []."""
    p = Path(path)
    if not p.is_file():
        return []
    with p.open("r", errors="replace", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def _httpx_jsonl(path: Path) -> list[dict]:
    rows = []
    if not path.is_file():
        return rows
    with path.open("r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            rec = _norm_httpx(rec)
            if rec is not None:
                rows.append(rec)
    return rows


def _norm_httpx(rec) -> dict | None:
    """One well-shaped record or None. httpx output is trusted in shape, not in types:
    a truncated or odd line (a bare `null`, a list, a string status) must not crash a
    stage, so fields are coerced here, once, for every consumer."""
    if not isinstance(rec, dict):
        return None

    def text(key):
        v = rec.get(key)
        if v is None or isinstance(v, (dict, list)):
            rec[key] = ""
        else:
            rec[key] = str(v)

    def items(key):
        v = rec.get(key)
        if isinstance(v, str):
            v = [v] if v.strip() else []
        v = v if isinstance(v, (list, tuple)) else []
        rec[key] = [str(x).strip() for x in v if isinstance(x, (str, int, float)) and str(x).strip()]

    for key in ("host", "input", "url", "title", "webserver", "server"):
        text(key)
    for key in ("tech", "cname", "CNAME"):
        items(key)
    st = rec.get("status_code")
    try:
        rec["status_code"] = int(st) if st is not None and not isinstance(st, bool) else 0
    except (TypeError, ValueError):
        rec["status_code"] = 0
    rec["cdn"] = bool(rec.get("cdn"))
    return rec


def httpx_key(rec: dict) -> str:
    """Identity of an httpx record for de-duplication: scheme://host[:port], with a
    default port and a trailing slash removed, so `https://h/` and `https://h` are one."""
    raw = (rec.get("url") or rec.get("input") or rec.get("host") or "").strip().lower()
    if not raw:
        return ""
    if "://" not in raw:
        return raw
    scheme, rest = raw.split("://", 1)
    rest = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    rest = rest.rsplit("@", 1)[-1]
    if (scheme == "https" and rest.endswith(":443")) or (scheme == "http" and rest.endswith(":80")):
        rest = rest.rsplit(":", 1)[0]
    return f"{scheme}://{rest}"


def load_httpx(fdir: Path, recon_dir: Path | None = None) -> list[dict]:
    """final_httpx_metadata.json is JSON Lines, one object per record.

    Falls back to the per-root files phase1/*/httpx_results_*.json when final/ is
    absent or empty (unfinished or crashed run). Later probe rounds override
    earlier ones for the same host."""
    rows = _httpx_jsonl(fdir / "final_httpx_metadata.json")
    if rows or recon_dir is None:
        return rows
    files = sorted(Path(recon_dir).glob("phase1/*/httpx_results_*.json"),
                   key=lambda q: q.stat().st_mtime if q.exists() else 0)
    by_key: dict[str, dict] = {}
    for q in files:
        for rec in _httpx_jsonl(q):
            key = httpx_key(rec)
            if not key:
                continue
            by_key[key] = rec
    return list(by_key.values())


def load_ip_classification(fdir: Path) -> dict:
    """IP -> {classification, asn, org, hostnames[], roots[]}

    Header: IP  classification  associated_hostnames  root_domains  ASN  ASN_org
    Multi-value fields are semicolon-joined.
    """
    out = {}
    for row in read_tsv(fdir / "final_ip_classification.tsv"):
        ip = (row.get("IP") or "").strip()
        if not ip:
            continue
        out[ip] = {
            "classification": (row.get("classification") or "").strip(),
            "asn": (row.get("ASN") or "").strip(),
            "org": (row.get("ASN_org") or "").strip(),
            "hostnames": [h.strip() for h in (row.get("associated_hostnames") or "").split(";") if h.strip()],
            "roots": [r.strip() for r in (row.get("root_domains") or "").split(";") if r.strip()],
        }
    return out


# httpx's `cdn` flag is derived from a fixed fingerprint list and misses major edges
# (Akamai hosts routinely come back `cdn: false` with server "AkamaiGHost"). Treat a host as
# CDN-fronted when the flag is set OR its CNAME / server / tech names a known edge network.
CDN_HINTS = ("akamai", "akamaighost", "edgekey", "akadns", "cloudfront", "fastly", "cloudflare",
             "incapsula", "imperva", "azureedge", "llnw", "llnst", "myshopify", "shopify")


def is_cdn(rec: dict) -> bool:
    if rec.get("cdn"):
        return True
    parts = [rec.get("webserver") or "", rec.get("server") or ""]
    for key in ("cname", "CNAME", "tech", "CDNName", "cdn_name"):
        v = rec.get(key)
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, (list, tuple)):
            parts.extend(str(x) for x in v)
    low = " ".join(parts).lower()
    return any(h in low for h in CDN_HINTS)


def hostnames_by_ip(fdir: Path) -> dict:
    """IP -> [host, ...] from final_domain_ip_map.txt (space-delimited)."""
    out: dict[str, list[str]] = {}
    p = fdir / "final_domain_ip_map.txt"
    if not p.is_file():
        return out
    with p.open("r", errors="replace") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 2:
                out.setdefault(parts[1], []).append(parts[0])
    return out


# ── Tech normalisation (must match nuclei's automaticscan.go) ──────────────────
# httpx and `nuclei -as` both use wappalyzergo, so the same normalisation reproduces
# nuclei's own tag derivation without running its live fingerprinting.
def norm_tech(token: str) -> list[str]:
    """'Elementor:4.2.3' -> ['elementor']; 'Ruby on Rails' -> ['ruby','rails','ruby on rails']."""
    if not token:
        return []
    t = token.strip().lower()
    t = t.split(":", 1)[0].strip()          # drop the :version suffix
    if not t:
        return []
    out = [t]
    if " " in t:
        out.append(t.replace(" ", "-"))      # nuclei tag style for multiword products
        out.extend(t.split())                # plus the individual words
    if "." in t:
        out.append(t.replace(".", ""))       # 'next.js' -> 'nextjs' (tag/DB spelling)
    return [x for x in out if x]


def version_of(token: str) -> str:
    return token.split(":", 1)[1].strip() if ":" in token else ""


# ── Hosts / scope (single definition, shared by every stage) ──────────────────
def host_of(url: str) -> str:
    """Bare hostname from a URL: strips scheme, userinfo and :port, lowercased."""
    try:
        return urlparse(url).netloc.split("@")[-1].split(":")[0].lower()
    except ValueError:
        return ""


def roots_from_results(recon_dir: Path) -> list[str]:
    """Root domains metho enumerated. Current metho writes one directory per root
    under phase1/ (older versions under results/<root>/); root_domains.txt is the
    authoritative list when present."""
    rd = Path(recon_dir)
    roots: set[str] = set()
    rf = rd / "root_domains.txt"
    if rf.is_file():
        roots.update(read_lines(rf))
    for sub in ("results", "phase1"):
        rr = rd / sub
        if rr.is_dir():
            roots.update(p.name for p in rr.glob("*")
                         if p.is_dir() and not p.name.startswith("."))
    return sorted(r.strip().lower() for r in roots if r.strip())


def final_lines(recon_dir: Path, fdir: Path, name: str, fallback_globs=()) -> list[str]:
    """Lines of a final/ deliverable. When final/ is absent or empty (run still in
    progress, or it ended before consolidation) fall back to the per-root files
    metho already wrote, so triage can still mine an unfinished run."""
    p = fdir / name
    if p.is_file() and p.stat().st_size > 0:
        return read_lines(p)
    out: list[str] = []
    seen: set[str] = set()
    for pattern in fallback_globs:
        for q in sorted(Path(recon_dir).glob(pattern)):
            for line in read_lines(q):
                if line and line not in seen:
                    seen.add(line)
                    out.append(line)
    return out


# Third-party services whose CNAME targets are classic subdomain-takeover ground: a
# hostname pointing here is a takeover candidate when the service behind it was
# deleted or never claimed — even if the target still resolves.
TAKEOVER_PRONE = (
    "herokudns.com", "herokuapp.com", "azurewebsites.net", "elasticbeanstalk.com",
    "s3-website", "github.io", "bitbucket.io", "pages.dev", "workers.dev",
    "netlify.app", "vercel.app", "surge.sh", "firebaseapp.com", "firebaseio.com",
    ".web.app", "azureedge.net", "blob.core.windows.net", "myshopify.com",
    "vercel-dns.com", "azurestaticapps.net", "githubusercontent.com",
    "shopifypreview.com", "wordpress.com", "wpengine.com", "pantheonsite.io",
    "gitbook.io", "readthedocs.io", "myjetbrains.com", "youtrack", "atlassian.net",
    "zendesk.com", "freshdesk.com", "statuspage.io", "helpscout.net",
    "typeform.com", "surveymonkey.com", "paperform.co", "tilda.cc", "webflow.io",
    "cargocollective.com", "unbouncepages.com", "launchrock.com", "smugmug.com",
    "zenfolio.com", "kickpage.com", "aftership.com",
    "execute-api.",  # API Gateway custom domain: claimable when the mapping is gone
)
# Targets that belong to the target's own infrastructure or to a shared CDN / mail /
# load-balancer platform nobody else can claim. These are context, not candidates.
NOT_TAKEOVER = (
    "elb.amazonaws.com", "edgekey.net", "akamai", "akadns.net", "cloudfront.net",
    "awsdns-", "digitalecp", "footprint.net", "llnw.net", "sparkpostmail.com",
    "online.lync.com", "outlook.com", "oracle.com", "anypointdns.net",
    "amazonaws.com", "awsglobalaccelerator.com", "trafficmanager.net", "privatelink",
    # Azure classic cloud services: live, claimed deployments in practice
    "cloudapp.net", "cloudapp.azure.com",
    "azureedge.net", "msecnd.net", "cloudflare.net", "edgekey.net",
)


# Claimable services that sit inside a platform NOT_TAKEOVER also names.
PRONE_OVERRIDES = ("execute-api.", "s3-website", "azureedge.net")


def cname_class(target: str) -> str:
    """'infra' for the target's own / non-claimable targets, 'prone' for classic
    takeover services, 'third-party' for anything else outside the estate."""
    t = (target or "").lower().strip().rstrip(".")
    if not t:
        return "infra"
    # Checked first: `amazonaws.com` and `azureedge.net` below would otherwise shadow
    # these claimable services inside those platforms (14 real CNAMEs to execute-api).
    if any(k in t for k in PRONE_OVERRIDES):
        return "prone"
    if any(k in t for k in NOT_TAKEOVER):
        return "infra"
    if any(k in t for k in TAKEOVER_PRONE):
        return "prone"
    return "third-party"


def name_has(host: str, frag: str) -> bool:
    """True when `frag` names a whole hostname label (or hyphen-separated part of one).

    Substring matching here produced real false positives (`git` in `digital`, `test` in
    `contest`). A trailing run of digits is ignored, so `dev2`/`test1` still match."""
    frag = frag.strip("-.")
    if not frag:
        return False
    digits = "" if frag[-1].isdigit() else r"\d*"
    return re.search(r"(^|[-.])" + re.escape(frag) + digits + r"([-.]|$)", host.lower()) is not None


def using_fallback(recon_dir: Path, fdir: Path, name: str) -> bool:
    p = fdir / name
    return not (p.is_file() and p.stat().st_size > 0)


def env_scope_roots() -> list[str]:
    """Authorized scope roots from TRIAGE_SCOPE_ROOTS (comma-separated), set by run.sh."""
    raw = os.environ.get("TRIAGE_SCOPE_ROOTS", "")
    return [r.strip().lower().lstrip("*.") for r in raw.split(",") if r.strip()]


def effective_roots(recon_dir: Path, config: dict | None = None) -> list[str]:
    """Authorized root list for scope filtering.

    Priority: TRIAGE_SCOPE_ROOTS / --scope-roots (explicit contract scope) >
    config `scope_roots` > the roots metho actually enumerated under results/.
    """
    env = env_scope_roots()
    if env:
        return sorted(set(env))
    cfg_roots = []
    if config:
        cfg_roots = [str(r).strip().lower().lstrip("*.") for r in (config.get("scope_roots") or []) if str(r).strip()]
    if cfg_roots:
        return sorted(set(cfg_roots))
    return roots_from_results(recon_dir)


def in_scope(host: str, scope_hosts, roots) -> bool:
    """Katana/waymore crawl the whole web, so third-party hosts (github.com, schema.org)
    show up constantly. When authorized roots are known they are authoritative: the
    host must be a root or a subdomain of one. Only when no roots are known do we
    fall back to the enumerated host set."""
    if not host:
        return False
    if roots:
        return any(host == r or host.endswith("." + r) for r in roots)
    return host in scope_hosts


# ── Signals: the single funnel every stage appends to ─────────────────────────
SIGNAL_HEADER = ["severity", "category", "target", "evidence", "action"]


class SignalWriter:
    """Writes signals.tsv. `\r`/`\n`/tabs inside fields are flattened so the TSV stays
    parseable — secret values and banner text routinely contain them."""

    def __init__(self, path: Path, append: bool = False):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not append or not self.path.exists():
            self.path.write_text("\t".join(SIGNAL_HEADER) + "\n")
        self._rows: list[list[str]] = []

    @staticmethod
    def _clean(v) -> str:
        return str(v if v is not None else "").replace("\t", " ").replace("\r", " ").replace("\n", " ").strip()

    def add(self, severity: str, category: str, target: str, evidence: str, action: str = ""):
        self._rows.append([
            self._clean(severity).lower(), self._clean(category), self._clean(target),
            self._clean(evidence), self._clean(action),
        ])

    def flush(self):
        with self.path.open("a") as f:
            for r in self._rows:
                f.write("\t".join(r) + "\n")
        n = len(self._rows)
        self._rows = []
        return n


def load_signals(path: Path) -> list[dict]:
    return read_tsv(path)


def load_all_signals(hunt_dir: Path) -> list[dict]:
    """Every stage writes its OWN signals file (signals.tsv from skim, signals.<stage>.tsv
    from the ones that need network). Re-running a single stage then cannot duplicate or
    leave stale rows behind — a defect the shell version had, because every stage appended
    to the same file."""
    hunt_dir = Path(hunt_dir)
    rows: list[dict] = []
    for f in sorted(hunt_dir.glob("signals*.tsv")):
        rows.extend(read_tsv(f))
    return rows


# ── Minimal YAML reader ───────────────────────────────────────────────────────
# config/tech_map.yaml uses only two shapes: `key:` + `- item` lists, and
# `key:` + `"name": [a, b]` maps. PyYAML is not a dependency of this tool (it must
# run on a bare recon box), so we parse exactly those two shapes and nothing else.
def _strip_comment(line: str) -> str:
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and i and line[i - 1].isspace():
            break
        out.append(ch)
    return "".join(out)


def _yaml_scalar(v: str):
    v = v.strip().strip('"').strip("'")
    try:
        return int(v)
    except ValueError:
        return v


def _yaml_list(v: str) -> list:
    v = v.strip()
    if v.startswith("[") and v.endswith("]"):
        return [_yaml_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    return [_yaml_scalar(v)] if v else []


def simple_yaml(path: Path) -> dict:
    result: dict = {}
    key, kind = None, None
    if not Path(path).is_file():
        return result
    for raw in Path(path).read_text(errors="replace").splitlines():
        line = _strip_comment(raw).rstrip()
        if not line.strip():
            continue
        if line[0] not in " \t":
            s = line.strip()
            if s.endswith(":"):
                key, kind = _yaml_scalar(s[:-1]), None
                result[key] = []
            elif ":" in s:
                k, v = s.split(":", 1)
                v = v.strip()
                result[_yaml_scalar(k)] = _yaml_list(v) if v.startswith("[") and v.endswith("]") else _yaml_scalar(v)
                key = None
            continue
        if key is None:
            continue
        s = line.strip()
        if s.startswith("- "):
            if kind is None:
                kind = "list"
            if kind == "list":
                result[key].append(_yaml_scalar(s[2:]))
        elif ":" in s:
            if kind is None:
                kind, result[key] = "map", {}
            if kind == "map":
                k, v = s.split(":", 1)
                result[key][_yaml_scalar(k)] = _yaml_list(v)
    return result