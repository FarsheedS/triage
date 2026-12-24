#!/usr/bin/env python3
"""
nuclei_index.py — STAGE 2: index the WHOLE nuclei template corpus, so per-host
selection can be exact instead of a broad `-tags` spray.

    python3 nuclei_index.py --templates ~/nuclei-templates [--pr-dir DIR] --db <path>

Indexes every *.yaml from the official corpus *and* the validated open-PR templates
(fetch_pr_templates.sh output) into SQLite, keyed by (path, mtime, size) so a re-run
only re-parses what changed. Parsing the `info:` block with a line scan rather than a
full YAML load keeps 14k templates fast.

Note: templates have **no `tech:` field**. The fields that actually matter for
matching are `info.tags`, `info.metadata.product`, `info.metadata.vendor`,
`info.classification.cve-id` and `info.severity`.
"""
from __future__ import annotations

import argparse
import re
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY, mtime REAL, size INTEGER
);
CREATE TABLE IF NOT EXISTS templates (
    id TEXT, path TEXT PRIMARY KEY, name TEXT, severity TEXT, protocol TEXT,
    product TEXT, vendor TEXT, cve TEXT, cvss REAL, epss REAL, source TEXT,
    strength TEXT
);
CREATE TABLE IF NOT EXISTS tags (template_id TEXT, path TEXT, tag TEXT);
CREATE INDEX IF NOT EXISTS idx_tags_tag ON tags(tag);
CREATE INDEX IF NOT EXISTS idx_tags_path ON tags(path);
CREATE INDEX IF NOT EXISTS idx_tpl_product ON templates(product);
CREATE INDEX IF NOT EXISTS idx_tpl_vendor ON templates(vendor);
"""

# Protocol comes from the template's top-level directory in the corpus.
PROTOCOLS = {"http", "dns", "ssl", "network", "file", "javascript", "headless",
             "workflows", "code", "websocket", "whois", "tcp"}

RE_NAME = re.compile(r"^\s+name:\s*(.+?)\s*$", re.M)
RE_SEV = re.compile(r"^\s+severity:\s*(\w+)", re.M)
RE_TAGS = re.compile(r"^\s+tags:\s*(.+?)\s*$", re.M)
RE_ID = re.compile(r"^id:\s*(.+?)\s*$", re.M)
RE_PRODUCT = re.compile(r"^\s+product:\s*(.+?)\s*$", re.M)
RE_VENDOR = re.compile(r"^\s+vendor:\s*(.+?)\s*$", re.M)
RE_CVE = re.compile(r"^\s+cve-id:\s*(.+?)\s*$", re.M)
RE_CVSS = re.compile(r"^\s+cvss-score:\s*(.+?)\s*$", re.M)
RE_EPSS = re.compile(r"^\s+epss-score:\s*(.+?)\s*$", re.M)
RE_MATCH_COND = re.compile(r"^\s+matchers-condition:\s*(\w+)", re.M)
# Random-token proof of exploitation and OOB callbacks are far stronger evidence than a
# static string match; version-only/detect templates are the opposite.
RE_RAND_PROOF = re.compile(r"\{\{\s*(rand_base|randstr|rand_text)", re.I)
RE_OOB = re.compile(r"\{\{\s*interactsh", re.I)
# Open/coverage-first: no protocol blocklist — all template classes are indexed.
RE_FORBIDDEN_PROTOCOL = re.compile(r"(?!x)x")  # matches nothing


def strength_of(text: str, block: str, tags: list) -> str:
    """How much a positive match actually means. Used to rank template selection and to
    annotate findings — the review guide names version-only regex and generic-word
    matchers as the classic false-positive sources."""
    if RE_OOB.search(text):
        return "oob"             # interactsh/OAST: never run (third-party callback + -ni)
    if RE_RAND_PROOF.search(text):
        return "strong"          # random-token proof
    cond = RE_MATCH_COND.search(text)
    if cond and cond.group(1).lower() == "and":
        return "strong"          # every condition must hold
    if any(t in ("detect", "tech", "fingerprint") for t in tags):
        return "detect"          # fingerprint template, not a vulnerability check
    if any(t.startswith("cve") for t in tags):
        return "normal"
    return "normal"


def info_block(text: str) -> str:
    """The `info:` block runs from `info:` to the next unindented top-level key.

    Only this block is scanned — the matchers/requests below it are irrelevant here and
    full YAML parsing of 14k files would dominate the runtime.
    """
    lines = text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if line.startswith("info:"):
            start = i + 1
            break
    if start is None:
        return ""
    out = []
    for line in lines[start:]:
        if line and not line[0].isspace():
            break
        out.append(line)
    return "\n".join(out)


def scalar(v: str) -> str:
    v = v.strip().strip('"').strip("'")
    v = v.split("#", 1)[0].strip() if " #" in v else v
    # YAML lists: [a, b] or a, b
    v = v.strip("[]")
    return v.split(",")[0].strip().strip('"').strip("'")


def protocol_of(rel: str) -> str:
    # PR templates live under pr<N>/http/...; strip that prefix before reading
    # the protocol directory, otherwise every PR template is indexed as "other"
    # and the planner's protocol exclusions never match it.
    rel = re.sub(r"^pr\d+/", "", rel)
    head = rel.split("/", 1)[0]
    return head if head in PROTOCOLS else "other"


def parse_template(path: Path, rel: str, source: str) -> dict | None:
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None
    block = info_block(text)
    if not block:
        return None
    tags_raw = RE_TAGS.search(block)
    tags = []
    if tags_raw:
        tags = [t.strip().lower() for t in tags_raw.group(1).strip().strip("[]").split(",") if t.strip()]
    cve = RE_CVE.search(block)
    cvss = RE_CVSS.search(block)
    epss = RE_EPSS.search(block)

    def num(m):
        try:
            return float(scalar(m.group(1))) if m else None
        except (ValueError, AttributeError):
            return None

    tid = RE_ID.search(text)
    proto = protocol_of(rel)
    if RE_FORBIDDEN_PROTOCOL.search(text):
        proto = "disallowed"
    return {
        "id": scalar(tid.group(1)) if tid else path.stem,
        "path": str(path),
        "name": scalar(RE_NAME.search(block).group(1)) if RE_NAME.search(block) else path.stem,
        "severity": (scalar(RE_SEV.search(block).group(1)).lower() if RE_SEV.search(block) else "info"),
        "protocol": proto,
        "product": scalar(RE_PRODUCT.search(block).group(1)).lower() if RE_PRODUCT.search(block) else "",
        "vendor": scalar(RE_VENDOR.search(block).group(1)).lower() if RE_VENDOR.search(block) else "",
        "cve": scalar(cve.group(1)).upper() if cve else "",
        "cvss": num(cvss), "epss": num(epss),
        "tags": tags, "source": source,
        "strength": strength_of(text, block, tags),
    }


def collect(templates_dir: Path, source: str):
    if not templates_dir.is_dir():
        return
    for p in templates_dir.rglob("*.yaml"):
        rel = str(p.relative_to(templates_dir))
        if rel.startswith("."):
            continue
        yield p, rel, source


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--templates", required=True, help="official nuclei-templates dir")
    ap.add_argument("--pr-dir", help="validated PR-template dir (fetch_pr_templates.sh)")
    ap.add_argument("--db", required=True, help="SQLite path")
    ap.add_argument("--rebuild", action="store_true", help="ignore the mtime cache")
    args = ap.parse_args()

    db = Path(args.db)
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    con.executescript(SCHEMA)
    cols = {r[1] for r in con.execute("PRAGMA table_info(templates)")}
    if cols and "strength" not in cols:
        con.execute("ALTER TABLE templates ADD COLUMN strength TEXT")
        con.commit()

    if args.rebuild:
        con.executescript("DELETE FROM files; DELETE FROM templates; DELETE FROM tags;")
        con.commit()

    known = {row[0]: (row[1], row[2]) for row in con.execute("SELECT path, mtime, size FROM files")}

    sources = [(Path(args.templates), "official")]
    if args.pr_dir:
        sources.append((Path(args.pr_dir), "pr"))

    seen_paths, changed, total, skipped = set(), 0, 0, 0
    dupes = 0
    for root, source in sources:
        for path, rel, src in collect(root, source):
            total += 1
            seen_paths.add(str(path))
            try:
                st = path.stat()
            except OSError:
                continue
            prev = known.get(str(path))
            if prev and abs(prev[0] - st.st_mtime) < 1 and prev[1] == st.st_size:
                skipped += 1
                continue
            rec = parse_template(path, rel, src)
            if not rec:
                continue
            # An open-PR template that shares its ID with an official template is
            # an update of a template already indexed. Indexing both would select
            # the same check twice for every host and double the requests.
            if src == "pr":
                dup = con.execute("SELECT 1 FROM templates WHERE id = ? AND source != 'pr' LIMIT 1",
                                  (rec["id"],)).fetchone()
                if dup:
                    con.execute("DELETE FROM tags WHERE path = ?", (rec["path"],))
                    con.execute("DELETE FROM templates WHERE path = ?", (rec["path"],))
                    con.execute("DELETE FROM files WHERE path = ?", (rec["path"],))
                    dupes += 1
                    continue
            con.execute("DELETE FROM tags WHERE path = ?", (rec["path"],))
            con.execute("DELETE FROM templates WHERE path = ?", (rec["path"],))
            con.execute(
                "INSERT OR REPLACE INTO templates "
                "(id,path,name,severity,protocol,product,vendor,cve,cvss,epss,source,strength) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (rec["id"], rec["path"], rec["name"], rec["severity"], rec["protocol"],
                 rec["product"], rec["vendor"], rec["cve"], rec["cvss"], rec["epss"],
                 rec["source"], rec["strength"]))
            con.executemany("INSERT INTO tags (template_id, path, tag) VALUES (?,?,?)",
                            [(rec["id"], rec["path"], t) for t in rec["tags"]])
            con.execute("INSERT OR REPLACE INTO files (path, mtime, size) VALUES (?,?,?)",
                        (rec["path"], st.st_mtime, st.st_size))
            changed += 1

    # Drop entries whose files disappeared (e.g. a rebuilt PR dir).
    for stale in set(known) - seen_paths:
        con.execute("DELETE FROM tags WHERE path = ?", (stale,))
        con.execute("DELETE FROM templates WHERE path = ?", (stale,))
        con.execute("DELETE FROM files WHERE path = ?", (stale,))
    con.commit()

    n_tpl = con.execute("SELECT COUNT(*) FROM templates").fetchone()[0]
    n_str = dict(con.execute("SELECT COALESCE(strength,'?'), COUNT(*) FROM templates GROUP BY 1").fetchall())
    n_tag = con.execute("SELECT COUNT(DISTINCT tag) FROM tags").fetchone()[0]
    n_src = dict(con.execute("SELECT source, COUNT(*) FROM templates GROUP BY source").fetchall())
    print(f"[index] {total} template file(s) scanned, {changed} parsed, {skipped} unchanged (cached), {dupes} PR duplicate(s) of official templates skipped")
    print(f"[index] db={db}  templates={n_tpl}  distinct tags={n_tag}  by source={n_src}")
    print(f"[index] matcher strength: {n_str}")


if __name__ == "__main__":
    main()