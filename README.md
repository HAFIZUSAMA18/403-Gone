# 403-Gone

**Deep 403 Investigation & Validation Engine** — a research-first command-line tool for investigating HTTP `403 Forbidden` responses and validating possible access-control discrepancies.

403-Gone is designed to do more than change a request until it gets a `200 OK`. It builds a baseline, forms and tests hypotheses, compares response evidence, replays interesting results, and attempts to identify the smallest condition that explains a confirmed difference.

> **Authorized use only.** Run this tool only against systems you own or are explicitly authorized to assess. A response that differs from `403` is not, by itself, proof of an access-control bypass.

## At a glance

- **Version:** 1.3.0
- **Runtime:** Python 3.9+
- **Distribution:** Single-file Python CLI (`403gone.py`)
- **Core dependencies:** Python standard library
- **Optional dependencies:** `rich` for enhanced terminal output; `httpx` for the HTTP/2 differential axis

## What it does

403-Gone investigates why a resource returns `403` and whether a defensible trust-boundary, routing, or parser discrepancy changes access to that resource.

Its workflow is:

`RESEARCH → HYPOTHESIS → SELECT → TEST → OBSERVE → REPLAY → ABLATE → CLASSIFY → REPORT`

The tool includes the following capabilities:

- **Raw HTTP/1.x transport:** uses sockets and TLS to send request-target representations without normal URL-library normalization. This supports diagnostics involving encoded paths, dot segments, semicolons, duplicate headers, and absolute-form request targets.
- **403 eligibility checks:** checks whether the canonical target consistently returns `403` across fresh connections. Unstable baselines can be skipped rather than treated as bypasses.
- **Baseline calibration:** compares candidate responses with parent, impossible-sibling, and root-path responses to help distinguish the protected resource from homepages, SPA fallbacks, soft-404 pages, login redirects, and WAF challenges.
- **Passive technology fingerprinting:** looks for WAF, CDN, server, and framework signals. These signals inform technique selection; they are not proof of a vulnerability.
- **Technique registry and hypothesis tracking:** records technique prerequisites, triggers, expected and negative signals, confirmation requirements, and research references. Hypothesis confidence is updated as evidence is collected.
- **Response comparison and false-positive checks:** considers status, body length, body hashes, normalized content, title, content type, redirects, and body similarity rather than relying only on status codes.
- **Replay and ablation:** replays candidate results and tests which condition is necessary, helping identify the minimal condition behind a response difference.
- **Root-cause grouping:** clusters related representations and separates finding confidence from severity.
- **Structured evidence and reports:** supports terminal, Markdown, JSON, JSONL, CSV, and self-contained HTML reports, plus a full per-probe CSV investigation log.

## Technique coverage

The technique registry includes diagnostics for:

- Path normalization and alternate path representations
- Percent-encoding and multi-encoding differences
- HTTP method behavior
- Client IP and forwarding headers
- Host and authority handling
- User-Agent, Origin, and Referer trust
- `X-Original-URL` and `X-Rewrite-URL` routing behavior
- HTTP version differences
- Absolute-form request targets
- Hop-by-hop and duplicate-header interpretation
- Frontend/backend parser-differential research signals

The request-smuggling/parser-differential area is research-oriented: the tool can flag evidence for manual investigation, but it does **not** automatically perform request-smuggling exploitation.

## Requirements and installation

Python 3.9 or newer is required. The core functionality uses the Python standard library.

1. Download or clone the repository.
2. Make sure the script is named `403gone.py` (or adjust the commands below to match your filename).
3. Run the help command:

```bash
python3 403gone.py --help
```

Optional packages:

```bash
# Rich terminal formatting
python3 -m pip install rich

# HTTP/2 differential testing
python3 -m pip install httpx
```

Both packages are optional. Without `httpx`, the HTTP/2 axis is reported as unavailable rather than silently pretending it ran.

## Quick start

### Check one URL

Use only a target that is in scope and authorized for testing. TLS certificate verification is enabled in this example:

```bash
python3 403gone.py -u https://example.com/admin --verify-tls
```

### Run a broader investigation and save Markdown

```bash
python3 403gone.py \
  -u https://example.com/admin \
  --deep \
  --verify-tls \
  --rate 1 \
  --markdown \
  -o report.md
```

### Scan a list of authorized targets

Create `targets.txt` with one URL per line. Blank lines and lines beginning with `#` are ignored.

```text
https://example.com/admin
https://app.example.org/internal/
```

Then run:

```bash
python3 403gone.py \
  -l targets.txt \
  --deep \
  --verify-tls \
  --rate 1 \
  --json \
  -o findings.json
```

### Read targets from standard input

```bash
cat targets.txt | python3 403gone.py --json -o findings.json
```

### Run the built-in checks

```bash
# Unit tests, adversarial false-positive checks, and a live lab subset
python3 403gone.py --self-test

# In-process vulnerable test application
python3 403gone.py --lab
```

## Investigation modes

| Option | Description |
|---|---|
| `--quick` | Rapid triage using the top techniques. |
| `--deep` | Broader evidence-backed coverage and technique combinations. |
| `--research` | Displays the hypothesis and technique-selection view for each target when terminal output is rendered. |
| `--technique VALUE` | Restricts testing to a technique family or technique ID. Repeatable. |
| `--exclude VALUE` | Excludes a technique family or technique ID. Repeatable. |
| `--replay N` | Sets the number of confirmation replays for candidates. |
| `--self-test` | Runs the built-in unit tests and live lab subset. |
| `--lab` | Runs the in-process lab scenarios end to end. |

## Command-line reference

Run `python3 403gone.py --help` for the complete help text. The main options are grouped below.

### Target input

| Option | Description |
|---|---|
| `-u`, `--url URL` | Add a target URL. Can be repeated. |
| `-l`, `--list FILE` | Read target URLs from a file, one per line. |
| Standard input | When no URL or list is provided, target URLs can be read from a pipe. |
| `--scheme {https,http}` | Default scheme for targets that do not specify one. Defaults to `https`. |

### Request and safety controls

| Option | Description |
|---|---|
| `-H`, `--header 'Name: value'` | Add an extra request header. Repeatable. |
| `--cookie VALUE` | Set the Cookie request header. Treat the value as a secret. |
| `--proxy HOST:PORT` | Send requests through an HTTP proxy. |
| `--timeout SECONDS` | Per-request timeout. Default: 12 seconds. |
| `--retries N` | Transport retries. Default: 2. |
| `--rate SECONDS` | Minimum delay between requests to the same host. Default: 0 seconds. Use a positive value for responsible live testing. |
| `--concurrency N` | Concurrent targets. Default: 1. |
| `--max-requests N` | Global request budget. Default: 600. |
| `--per-target-budget N` | Per-target request budget. Default: 220. |
| `--http2` | Include the HTTP/2 differential axis; requires `httpx`. |
| `--verify-tls` | Verify TLS certificates. **Certificate verification is off by default; enable this for normal live assessments.** |
| `--allow-private` | Permit private or loopback targets. Only use when explicitly authorized; private targets are blocked by default. |
| `--unsafe-methods` | Opt in to state-changing HTTP methods. Method results are classified as behavior evidence, not proof of successful state-changing exploitation. |

### Report output

Choose one primary structured format per run:

| Option | Description |
|---|---|
| `--markdown` | Generate a Markdown report. |
| `--json` | Generate JSON. |
| `--jsonl` | Generate JSON Lines, one finding per line. |
| `--csv` | Generate a context-rich findings CSV. |
| `--html` | Generate a self-contained HTML report. |
| `-o`, `--output FILE` | Write the selected structured report to a file. |
| `--log-csv FILE` | Write the full per-probe investigation log, including technique activity and transitions. |

Other output options:

| Option | Description |
|---|---|
| `--verbose` | Enable verbose output. |
| `--quiet`, `-q` | Suppress live per-technique progress output. |
| `--no-progress` | Alias for `--quiet`. |
| `--no-banner` | Hide the banner and notice. |
| `--no-color` | Disable ANSI colors. |
| `--version` | Print the version and exit. |

## How to interpret results

A status change is only a lead for investigation. Before treating a result as an access-control issue, review the evidence and confirm that:

1. The canonical resource consistently returned `403` during baseline checks.
2. The candidate response is meaningfully different from calibrated homepage, soft-404, login, SPA, and challenge responses.
3. The response represents the intended protected resource, rather than an unrelated page or generic success response.
4. The result survives replay and the relevant condition is isolated as far as possible.
5. The impact is limited to what the evidence demonstrates.

The tool intentionally distinguishes states such as `INTERESTING`, `TENTATIVE`, `LIKELY_BYPASS`, `CONFIRMED_BYPASS`, `FALSE_POSITIVE`, and `METHOD_BEHAVIOUR_EVIDENCE`. Review the report's confidence, severity, root-cause explanation, reproduction details, and limitations before drawing conclusions.

A `CONFIRMED_BYPASS` is confirmation of access to the returned representation under the tested conditions. It does not establish permission to perform privileged actions, modify data, or access other resources.

## Safety model and responsible use

403-Gone is designed to be read-oriented and non-destructive by default:

- `GET`, `HEAD`, `OPTIONS`, and `TRACE` are the default safe-method set.
- State-changing methods require the explicit `--unsafe-methods` option and are reported as method-behavior evidence.
- Private, loopback, link-local, and reserved destinations are blocked unless `--allow-private` is supplied.
- Request budgets, timeouts, retries, per-host pacing, and a circuit breaker limit repeated requests. Rate limiting and connection failures do not cause the tool to increase its aggression.
- IP and trust values are tested as request headers. The tool does not directly request cloud metadata services or turn a finding into SSRF exploitation.
- Candidate bypasses are validated only to the extent of confirming the returned representation; the tool is not intended to continue into privileged actions.
- Authorization values, cookies, tokens, session identifiers, and other recognized secrets are redacted from generated evidence and PoCs.

These safeguards do not replace authorization, scope review, or operator judgment. Keep request rates conservative, follow the target program's rules, and stop if testing causes instability or unexpected impact.

### Important TLS default

The current CLI defaults to **TLS certificate verification off**. For normal testing, pass `--verify-tls`. Do not treat `-k`-style behavior as a secure default for production assessments.

## Validation performed for this source version

The provided `403gone.py` v1.3.0 source was checked locally during preparation of this README:

- `python3 -m py_compile 403gone.py` — passed.
- `python3 403gone.py --self-test` — **121 tests passed**.
- `python3 403gone.py --lab` — **31 of 31 lab scenarios passed**.

These are results for the supplied source at the time this README was prepared; rerun the checks after making changes.

## Limitations

- This is an investigative aid, not a guarantee that every `403` condition can be diagnosed or bypassed.
- HTTP/2 testing is optional and depends on `httpx` being installed.
- Parser-differential/request-smuggling signals are for manual investigation; they are not an automated exploitation feature.
- Target behavior can vary by account state, network location, CDN/WAF policy, and time. Reproduce and review findings in the relevant authorized context.
- A finding's severity depends on what data or functionality is actually exposed, not only on its HTTP status code.

## Contributing

Contributions, bug reports, and reproducible false-positive or false-negative cases are welcome. When submitting a report, include the Python version, command used, relevant sanitized output, and steps to reproduce in the local lab where possible. Remove tokens, cookies, credentials, private URLs, and other sensitive information before sharing logs.

## License

The supplied source file does not include a standard open-source license. Its module header currently describes the license as **“authorized security testing / research use only.”** That phrase is not a complete standard open-source license grant.

Before describing this repository as open source, choose an appropriate license, add the corresponding `LICENSE` file, and make sure you have the rights to publish and license all included material. Making a repository public does not, by itself, grant others permission to reuse, modify, or redistribute its code.

---

**Project:** 403-Gone  
**Purpose:** Deep 403 investigation and validation for authorized web security research.
