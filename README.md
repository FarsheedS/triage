# triage/ — post-recon automation

Pure-script (no LLM) post-processing for a [`metho`](https://github.com/FarsheedS/metho)
recon scan. It **mines the data metho already wrote** and turns it into what you need next:
what to look at now, what to scan, and what to audit by hand.

## Mine, don't re-recon

It does **not** repeat recon. No port scanning, no DNS resolution, no subdomain
enumeration, no re-probing hosts for discovery. It reads `results/` and reasons over it.

The only network work is opt-out-able and is *not* recon: targeted Nuclei, the quick
sensitive-path probe (one GET per well-known path), the opt-in quick checks (`--checks`),
and downloading JS assets and source maps the crawl already found.

## Defaults (read before scanning)

This is a recon/low-hanging-fruit tool: **open and wide**, not security-hardened.

- **Target rate:** `--rate-limit` defaults to **60 requests/second** and is applied to
  every network stage: Nuclei, quick checks, JS downloads and `--brute` commands.
  Above 5 rps is a heads-up warning, not a block; pass `--rate-limit 5` for programs
  with a 5 req/s cap.
- **Noisy nuclei groups are throttled separately (ON by default):** templates tagged
  `default-login` / `fuzz` (credential attempts) and OAST/interactsh templates are split
  into their own `noisy-*` run groups and run at `--noisy-rate-limit` (default **5**,
  concurrency 1) so they are less likely to get the source IP blocked. They stay in the
  plan; override the rate with `--noisy-rate-limit N` (clamped to `--rate-limit`).
- **Scope is heads-up only:** `--scope-roots mcdonalds.com,mcd.com` (or `scope_roots`
  in `--config`) is used only to *warn* about hosts outside the roots — out-of-scope
  hosts / URLs / JS assets are still mined and reported (the operator decides whether to go
  further). The one exception is the prepared active checks: URLs on hosts outside the
  roots are written to `brute/*_out-of-scope.txt`, not to the lists `brute/commands.sh`
  runs, so injection payloads are never sent to third parties by default. Default roots
  fall back to metho's roots.
- **Every protocol, OAST and tag is selectable:** no `-pt http`, no `-ni`, no severity
  filter; the planner selects every template class (info/low severity included). Only what
  cannot test the target is excluded, in `config/tech_map.yaml` and passed by `run.sh` to
  the executor: `file`/`code` protocols (they run on the analyst's machine), `dos`
  (load), `creds-stuffing` / `token-spray` (credential attacks) and `osint` templates
  (they query third-party sites, not the target).
- **Headless (browser) templates are opt-in** with `--headless`: nuclei skips them without
  it and downloads a headless browser on first use. The count skipped is logged.
- **Open-PR templates are ON by default** (`--pr-templates`): valid open (not-yet-merged)
  PR templates are fetched and indexed alongside the official corpus for the tech-aware
  selection; use `--no-pr-templates` to skip them.
- **TLS verification is on** for the quick checks and the prepared active checks; set
  `TRIAGE_INSECURE=1` only if a target needs it. (The sensitive-path probe, the JS stage and
  nuclei verify TLS themselves and ignore that variable.)
- Open-PR template fetch is cached per day in `<out>/pr-templates` (`PR_TEMPLATES_CACHE_HOURS`,
  default 24); `--no-pr-templates` disables it. `--deep`, `--brute`, `--checks` are opt-in
  (`--brute` with
  `--no-scans` is allowed — just a heads-up). `--deep` also routes its `default-login` sweep
  through `--noisy-rate-limit` (concurrency 1), excludes `default-login`/`fuzz` from its
  generic and CVE broad sweeps, and uses the current `panel` tag for the generic sweep.
  OOB/interactsh CVE templates cannot be tag-filtered and still run at `--rate-limit` in
  the deep CVE sweep (logged as a heads-up when `--deep` runs).
- Secret scanning is local pattern matching only (`trufflehog --no-verification`).

## Usage

```bash
triage/run.sh <results_dir>                         # mine + targeted scans + ranking (minutes to an hour: scales with plan size and --rate-limit)
triage/run.sh <results_dir> --no-scans              # zero network, seconds — the everyday triage
triage/run.sh <results_dir> --no-scans --scope-roots example.com
triage/run.sh <results_dir> --checks --rate-limit 5 # + CORS / robots.txt / sitemap.xml checks
triage/run.sh <results_dir> --brute                 # + EXECUTE the prepared checks (rate-limited)
triage/run.sh <results_dir> --deep                  # + broad nuclei sweep across every live host
triage/run.sh <results_dir> --no-secrets            # skip the JS download + secret scan
triage/run.sh <results_dir> --no-probe             # skip the sensitive-path probe
triage/run.sh <results_dir> --probe-limit 150       # cap probe at the 150 most interesting hosts
triage/run.sh <results_dir> --no-pr-templates      # skip open-PR template fetch/index
triage/run.sh <results_dir> --headless               # + nuclei headless (browser) templates
triage/run.sh <results_dir> --config triage.yaml    # target-specific config (copy default)
triage/run.sh <results_dir> --out DIR --top 15 --rate-limit 5
```

Output goes to `<project>/hunt/<date>/`. **Read `REPORT.md` first** — it is deliberately
short. Everything it references is a sibling file. Suffix every run with the date; runs
never overwrite each other, so you can diff two runs' `signals*.tsv` to see what changed.

## Pipeline

| # | Stage | Network | What it does |
|---|-------|---------|--------------|
| 0 | `lib/doctor.sh` | no | Preflight. In a scanning run a missing `~/nuclei-templates` is fatal on purpose (otherwise nuclei silently finds nothing); under `--no-scans` it is only a warning. |
| 1 | `lib/skim.py` | no | Mines `results/` for leads: risky ports, direct origins, WAF-blocked internal tools, discovered endpoints (graphql/swagger/.env/.git/admin), **auth flows** (login/register/reset/oauth/upload), **redirect parameters**, versioned software, and **data gaps**. Also writes `ASSETS.md`, `paths.csv`, `gaps.md`. Falls back to per-root `phase1/*/katana` files for older metho results. |
| 2 | `lib/fetch_pr_templates.sh` + `lib/nuclei_index.py` | yes/no | By default (disable with `--no-pr-templates`): fetches + validates open-PR templates (all protocol dirs). The validated dir is installed only after every template compiles (with `.fetched_at`) and reused for `PR_TEMPLATES_CACHE_HOURS` (default 24) — a failed, empty or all-invalid refresh keeps the previous cache. `--no-pr-templates` skips indexing without deleting the cache. Then indexes all official ~14k templates + valid PR templates into SQLite with tags, product/vendor, CVE, CVSS and **matcher strength**. Index cached by `(path, mtime, size)`. |
| 2b | `lib/quickchecks.sh` | yes | Opt-in (`--checks`). **CORS** reflection, **robots.txt** paths, **sitemap.xml** inventory. Follows an on-host advertised sitemap (an off-host one is skipped with a heads-up) and records every `<loc>`; child sitemaps are followed only on the same host. Rate-limited. Runs before planning so its URLs can feed path mining. |
| 2c | `lib/merge_extra_paths.py` | no | Mines the robots.txt / sitemap.xml URLs collected in 2b with the same path patterns as skim, merges new rows into `paths.csv` and emits `signals.checks.paths.tsv`. Runs before `plan_targets.py` so discovered endpoints can select path-specific templates. |
| 3 | `lib/plan_targets.py` | no | Picks templates per live host from fingerprint + hostname + discovered endpoints (including the merged robots/sitemap paths). Emits an explicit `-t` list per run group, audited in `target_plan.tsv` (the `noisy` column marks templates routed to `noisy-*` groups). |
| 4 | `lib/run_nuclei.sh` | yes | One nuclei process per run group, with that group's own template list; rate `--rate-limit` (noisy `noisy-*` groups use `--noisy-rate-limit`), all protocols/OAST/tags allowed. |
| 5 | `lib/parse_nuclei.py` | no | Dedupes on `template-id\|matched-at` → `nuclei/findings.tsv` + `signals.nuclei.tsv`. |
| 5c | `lib/sensitive_probe.sh` | yes | One plain GET per well-known sensitive path (`.env`, `.git/HEAD`, backups, swagger, actuator, phpinfo, …) on every live host **including CDN-fronted ones**, interesting names first, capped by `--probe-limit`. A hit requires a content signature, so soft-404 pages are not reported. Redirects are not followed. Hosts outside `--scope-roots` are reported as a heads-up (not dropped). |
| 6 | `lib/js_secrets.sh` + `lib/merge_secrets.py` + `lib/js_extract.py` | yes | Downloads crawled JS (sequential, rate-limited, size-capped; out-of-scope assets are a heads-up only), fetches the source maps the bundles declare (`sourceMappingURL`) and `<script>.map` for application scripts into `secrets/sourcemaps/` (0600), writes each map's original source text out one entry per line
into `secrets/sourcemaps_src/` (the scanners miss secrets inside a single-line map), extracts API routes from bundles and maps (`js_endpoints.tsv`), runs trufflehog (no verification) + gitleaks over bundles and maps, classifies hits → `secrets/js_values.tsv`. |
| 7 | `lib/brute_prep.py` | no | Prepares **surgical** active checks — **injectable-param URLs** (query preserved, for nuclei -dast / dalfox / sqlmap), **unauth/IDOR probes** (data endpoints → one GET), **GraphQL endpoints** — and a ready-to-run, rate-limited `commands.sh`. No blind dir-brute or DNS spray by design. |
| 8 | `lib/prioritize.py` | no | Tiered ranking (A/B/C) over every signal. |
| 9 | `lib/report.py` | no | Assembles `REPORT.md`. |

## Self-test

`triage/selftest.sh <results_dir>` runs the QA harness: it checks that everything compiles
and parses, the fast path is **deterministic** and quick, bad input/rate/config are
rejected cleanly, re-runs don't duplicate signals, nuclei guards are present, tools
degrade gracefully when absent, and the generated `brute/commands.sh` is cwd-independent.
It asserts invariants, not target-specific numbers, so it is valid on any recon dir.
Exits non-zero if any check fails — run it after changing the pipeline.

## Why template selection works this way

`nuclei -tags cve` loads ~4,000 templates and sprays them; `nuclei -as` re-runs Wappalyzer
that httpx already ran. Instead we reproduce `-as` deterministically from the fingerprint:

- httpx `tech[]` / `cpe` → normalise the way nuclei's own `automaticscan.go` does →
  match template tags/products.
- Hostname hints and **discovered endpoints** fill the gap for CDN-fronted hosts.
- `config/tech_map.yaml` holds every judgement call: what not to match on, false-positive
  denylists, per-host overrides, budgets, and `scope_roots`.
- **Curated core first:** `generic_core` in `config/tech_map.yaml` lists 45 high-yield exposure checks (git, credentials, backups, swagger, debug pages, admin consoles). They are resolved by template path (a core entry is selected even without a generic tag;
  entries matching no template are reported at plan time), rank ahead of every other
  generic template and run at **every** live host, CDN-fronted included; the per-host cap
  never crowds them out. The rest of the generic pool (ranked by strength, CVSS, severity, then path — never database order) runs only at self-hosted hosts.
- **Never selected:** `file` and `code` templates (they run on the analyst's machine, not the target) and templates tagged `dos`, `creds-stuffing`, `token-spray` or `osint`. Set once in `exclude_protocols` / `exclude_tags`; `run.sh` passes the same lists to the executor.
- **Unfinished runs:** without `results/final/` (run still in progress or ended before consolidation) triage mines the per-root `phase1/<root>/` files and records that caveat in `gaps.md`.
- Selection is ranked by **matcher strength**; pure `detect`-strength templates are
  excluded; every other protocol, OAST and tag is selectable (open recon tool).
- **What is sent to a host, in order:**
  - the curated core (always);
  - for a host whose CNAME points at a takeover-prone platform, the `takeover` templates;
  - its own product checks (panels, user enumeration, default logins) before that product's
    CVE checks;
  - generic extras that fit any host (exposures, misconfiguration) before CVE templates and
    before default logins for specific appliances.
- **Generic budget:** `max_generic_per_host: 75` = the 45 core checks plus the 30 top-ranked
  extras. The extras are the same for every self-hosted host; raise the value to widen
  coverage (requests grow in proportion). Web-server tokens (`apache`, `nginx`, `iis`,
  `microsoft`) never select templates by themselves: they would spray one product family's
  CVEs at hosts that merely run that server.
- **Hosts blocked at the edge** (401/403/429 from the root page on a CDN-fronted host) get
  the core only: the edge answers every extra probe the same way.
- Keep target-specific overrides in a separate `--config` file, never in the shared default.

## Signals — how results are assembled

Each stage writes its **own** signals file, so re-running one stage can never duplicate or
strand rows:

```
hunt/<date>/signals.tsv           stage 1 (rewritten every run)
hunt/<date>/signals.nuclei.tsv    stage 5
hunt/<date>/signals.secrets.tsv   stage 6
hunt/<date>/signals.checks.tsv    stage 2b (CORS / robots / sitemap checks)
hunt/<date>/signals.checks.paths.tsv stage 2c (robots/sitemap path mining)
hunt/<date>/signals.probe.tsv     stage 5c (sensitive paths)
hunt/<date>/signals.jsendpoints.tsv stage 6 (JS routes, source maps)
```

`common.load_all_signals()` reads the union; `prioritize.py` and `report.py` consume that.
Every row is `severity  category  target  evidence  action`.

What drives the ranking (`lib/prioritize.py` holds the weights):

- **What a host serves outranks what it is called:** `interesting-product` (MOVEit,
  Metabase, FortiGate, Magento, Oracle E-Business Suite, admin planes, VPNs, ...) is a high
  signal; `interesting-hostname` is high only when something is served there (a telling name
  on a 404/410/5xx host is medium).
- **Every live host appears in the ranking:** a host with nothing else to say gets one
  `live-host` row instead of being silently omitted.
- **Takeover:** a CNAME with no address behind it is `cname-unresolved` (high when the
  platform is takeover-prone); a provider's "nothing is hosted here" page is a critical
  `takeover`; a CNAME that still resolves to a takeover-prone platform is only a medium lead.
  The full list of CNAME records is `cname_records.tsv`.
- **Federated sign-in** (`saml-flow`) and **server-side fetch parameters** (`ssrf-param`) are
  leads of their own; `redirect-param` no longer counts `ref=` or `callback=`.
- **Hostnames whose DNS lookup timed out** are listed in `gaps.md`; those naming a tool are a
  medium `dns-timeout` lead.

A stage skipped in a run has its previous outputs removed first, so the report never shows
findings of a scan that did not run; skipped and failed stages are listed in
`RUN-NOTES.txt` and in the report's "Run notes" section.

## Secrets

Downloaded bundles, source maps and scanner output live in `secrets/` (0700; files 0600).
Values are unverified local pattern hits kept in `secrets/js_values.tsv` (mode 0600) for
manual inspection. Each hit is classified `candidate` (credential-shaped) or `low-fp`
(identifier-shaped — e.g. `X-Gitlab-*` / hyphenated words). No verification requests are
made to providers; a hit is a lead, not a finding.

## Layout

```
triage/
  run.sh                    entrypoint
  config/tech_map.yaml      all shared judgement calls, in one reviewable file
  lib/                      the stages above + fetch_pr_templates.sh, pr_cache.sh,
                            merge_extra_paths.py, gitleaks-js.toml
```

Outputs land in `hunt/<date>/`, never here.

## Requirements

`python3`, `nuclei` (+ a populated `~/nuclei-templates` — `nuclei -update-templates`),
`jq`, `curl`; optional: `trufflehog`, `gitleaks`, `dalfox`, `sqlmap`, `gh` (for
open-PR template fetch, ON by default; `--no-pr-templates` to skip). `lib/doctor.sh`
reports what is missing and whether it matters.
