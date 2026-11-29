# AI Repository Security Reviewer

A command-line tool that takes a public GitHub repository URL, reviews its Python source for potential security issues using two cooperating LLM agents, and writes a JSON report a developer can act on. Every reported file, line range and quote is verified by deterministic code against the exact commit that was reviewed.

## Contents

1. [Scope](#scope)
2. [Prerequisites](#prerequisites)
3. [Installation](#installation)
4. [Configuration](#configuration)
5. [Usage](#usage)
6. [Report format](#report-format)
7. [Architecture](#architecture)
8. [Repository size and processing limits](#repository-size-and-processing-limits)
9. [Safe operation](#safe-operation)
10. [Logging](#logging)
11. [Testing](#testing)
12. [Tradeoffs](#tradeoffs)
13. [Known limitations](#known-limitations)
14. [Next improvement](#next-improvement)
15. [Time spent](#time-spent)
16. [Project layout](#project-layout)

## Scope

- **Reviewed language: Python.** The brief says candidates "may support one programming language" and to document scope. This project reads that as the language of the repositories being reviewed. The tool itself is also written in Python 3.11.
- **Extensible, with some work.** Language support lives in the `[languages.<name>]` config table (file extensions, vulnerability categories, prompt hints). Only Python is provided and tested. Adding another language also needs per-language risk patterns and, for function-level chunking, a parser; see [Next improvement](#next-improvement).
- **Config files.** A small allowlist of config file types (`.env*`, `.ini`, `.cfg`, `.toml`, `.yaml`, `.yml`, `.json`, set in `[selection]`) is reviewed for hardcoded secrets and insecure settings, but only alongside at least one `.py` file. Lock files such as `package-lock.json` are excluded.
- **Mixed-language repositories.** Non-Python files are not reviewed. They are counted as skipped in `coverage`, and the report's `limitations` says how many were of unsupported types.
- **Zero Python files.** The review ends with status `failed` and error code `NO_REVIEWABLE_FILES`, so an unsupported repository never looks like a clean result. If at least one Python file is reviewable, the review proceeds however small Python's share is.
- **Static review only.** Repository code is never executed, imported, installed or run.
- **Not in scope:** UI, hosting, database, Docker, dynamic analysis, automatic patching, private repositories.

## Prerequisites

| Requirement | Detail |
|---|---|
| Python | **3.11 or newer.** The standard-library `tomllib` module (used for config) was added in 3.11. Developed on 3.11.9. |
| Git | Recommended. The tool shallow-clones the repository with the `git` command-line program. If `git` is missing, the clone fails or it times out, the tool falls back to downloading a GitHub source archive (see [Architecture](#architecture)). |
| Network access | Needed to reach `github.com` / `api.github.com` / `codeload.github.com` and the DeepSeek API. Tests do not need network access. |
| DeepSeek API key | Required for real reviews. Not needed to run the tests. |
| GitHub token | Optional. Only raises the GitHub API rate limit for the preflight check and the archive fallback. |
| Disk space | Enough for a temporary shallow clone of the target repository. The temp directory is deleted after each run. |
| Operating system | Developed and tested on Windows with Python 3.11.9. Other platforms have not been tested. |

## Installation

Run these from the project root. This creates an isolated virtual environment and install the pinned dependencies from `requirements.txt`.

### pip and venv

```bash
# 1. Check versions
python --version        # must report 3.11 or newer
git --version

# 2. Create the virtual environment
python -m venv .venv

# 3. Activate it
source .venv/bin/activate          # macOS / Linux
# .venv\Scripts\Activate.ps1       # Windows PowerShell
# .venv\Scripts\activate.bat       # Windows cmd

# 4. Install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If your default `python` is older than 3.11, call the right interpreter explicitly, for example `python3.11 -m venv .venv`.

### Verify the installation

```bash
python -m repo_security_reviewer --help
pytest -q
```

### Dependencies

`requirements.txt` is a full `pip freeze` of the development environment, with exact versions. The packages the tool imports directly are `pydantic` (v2), `typer`, `openai` (used as the HTTP client for the DeepSeek OpenAI-compatible API), `httpx` (GitHub API and archive download), `python-dotenv`, and `pytest` for the tests.

## Configuration

A TOML config file is **required**: the tool exits with code 2 if it is missing or invalid. There are no built-in defaults for the settings below; `config.example.toml` holds the starting values. The only command-line options are the config path, the output path and verbosity (see [Usage](#usage)). Unknown keys in the TOML are an error, so a typo is not silently ignored.

### Secrets (environment or local `.env`)

Credentials are never read from the config file and never committed.

```bash
# macOS / Linux
export DEEPSEEK_API_KEY="your-key-here"
export GITHUB_TOKEN="optional-token"      # optional

# Windows PowerShell
$env:DEEPSEEK_API_KEY = "your-key-here"
```

A local `.env` file in the working directory is also loaded (through `python-dotenv`), so the same two variables can live there. The key is never logged and never written to the report; the tests check both. It is also removed from the environment passed to `git`.

### Config file

Copy the example and edit it:

```bash
cp config.example.toml config.toml
```

`config.example.toml` contains no credentials. Set investigator_model and reviewer_model to model names available on your DeepSeek account (python scripts/smoke_deepseek.py lists them).

```toml
[llm]
base_url = 'https://api.deepseek.com'
investigator_model = 'deepseek-flash'   # list names with scripts/smoke_deepseek.py
reviewer_model = 'deepseek-flash'
timeout_seconds = 60
max_retries = 2
temperature = 0.0
thinking = false
max_output_tokens = 8192

[limits]
max_file_bytes = 200000
max_files_considered = 5000
max_chunk_chars = 60000
max_total_chars = 800000
max_model_calls = 40              # counts every attempt, including retries
reserved_for_review = 12          # calls kept back for the Reviewer
max_candidates_per_review_call = 5
max_repo_size_mb = 300
clone_timeout_seconds = 120
preflight_timeout_seconds = 10

[selection]
ignore_dirs = ['.git', '.venv', 'venv', 'env', 'node_modules', 'site-packages', '__pycache__', 'dist', 'build', '.tox', '.mypy_cache']
deprioritize_dirs = ['tests', 'test', 'docs', 'examples']
review_config_files = true        # only reviewed alongside at least one .py file
config_file_patterns = ['.env*', '*.ini', '*.cfg', '*.toml', '*.yaml', '*.yml', '*.json']
config_exclude_names = ['package-lock.json', 'composer.lock']

[evidence]
max_line_span = 30
max_quote_chars = 600
min_quote_chars = 6

[languages.python]
extensions = ['.py']
categories = ['hardcoded-secret', 'command-injection', 'sql-injection', 'code-injection', 'unsafe-deserialization', 'path-traversal', 'ssrf', 'insecure-crypto', 'tls-verification-disabled', 'debug-mode-enabled', 'xss', 'insecure-config']
prompt_hints = 'Look for eval/exec/compile on external input, pickle/marshal/yaml.load deserialization, subprocess or os.system with shell use or user input, SQL built by string formatting, open() on user-controlled paths, requests with verify=False, hardcoded tokens and passwords, weak hashes such as md5 or sha1 for passwords, debug=True in Flask or Django settings, render_template_string with user input.'
```

`reserved_for_review` must be smaller than `max_model_calls`. The default limits are initial values and have not been tuned across several repositories.

## Usage

```bash
# Review a repository, print the JSON report to stdout
python -m repo_security_reviewer https://github.com/OWNER/REPO

# Write the report to a file, with an explicit config file
python -m repo_security_reviewer https://github.com/OWNER/REPO \
    --config config.toml \
    --output report.json
```

| Flag | Meaning |
|---|---|
| `--config PATH` | Path to the TOML config file (default `config.toml`) |
| `--output, -o PATH` | Write the JSON report to a file instead of stdout |
| `--verbose, -v` | DEBUG-level logging |

**Output streams.** The JSON report goes to stdout (or `--output`). Logs go to stderr and to a file under `logs/`, never to stdout, so the report can be piped safely.

**Exit codes.**

| Code | Meaning |
|---|---|
| 0 | Review `completed` (zero findings is still `completed`) |
| 3 | Review `incomplete` (a report was produced but coverage was lost) |
| 1 | Review `failed` (no usable review) |
| 2 | Configuration error (missing or invalid config, missing API key) or the output file could not be written |

An example report from a real run is in `examples/example.json`. It reviews my repository (`AbdulrahmanQht/TracePilot-Ai`) and, as the report's own limitations say, contains verbatim quotes, including a hardcoded secret found in that repository. That repository is mostly Java and TypeScript, so only its Python and config files (25 of 261 files) were in scope; the report's `coverage` and `limitations` show the rest as skipped.

## Report format

Top-level fields:

| Field | Description |
|---|---|
| `schema_version` | Version of the report schema (`"1.0"`) |
| `repository_url` | The URL that was given |
| `commit_sha` | The **reviewed commit SHA** (null only when the review failed before one was known) |
| `status` | `completed`, `incomplete` or `failed` |
| `error` | `code` and `message` when `failed`, otherwise null |
| `findings` | List of findings (below) |
| `coverage` | What was and was not reviewed (below) |
| `incomplete_reasons` | Plain-language reasons, present when `status` is `incomplete` |
| `limitations` | Plain-language statements of what this review could not do |

Each **finding**: `id`, `title`, `severity`, `category`, `file_path`, `line_start`, `line_end` (1-indexed, inclusive), `quote` (exact text from the file), `explanation` (why this is a security risk), `remediation`, `confidence`.

**Coverage** fields: `files_discovered`, `files_reviewable`, `files_reviewed`; `skipped_files` (path and reason; at most 200 entries per source and 500 in total) and `skipped_counts` (exact counts by reason); `chunks_planned`, `chunks_completed`, `chunks_failed`; `model_calls_used`, `model_calls_limit`, `limits_reached`; `candidates_found`, `candidates_rejected_by_validator` (count by reason code), `candidates_rejected_by_reviewer`, `candidates_unreviewed`.

### Status definitions

| Status | Meaning |
|---|---|
| `completed` | Every selected file was reviewed, no limit was hit, and no model call failed after retries. Zero findings is allowed. |
| `incomplete` | A report exists but coverage was lost: a limit was hit, a chunk failed, or files or candidates went unreviewed. `coverage` and `incomplete_reasons` say why. |
| `failed` | No usable review: invalid or inaccessible URL, clone and archive failure, authentication failure, all model calls failed, or no reviewable files. |

The report model enforces these rules in code: `completed` requires a commit SHA and no error or reasons, `incomplete` requires a commit SHA and at least one reason, `failed` requires an error and has no findings. A completed review with zero findings is therefore distinguishable from a failed or incomplete one.

### Severity levels

| Severity | Definition |
|---|---|
| Critical | Attacker-controlled input visibly reaches code execution, command or SQL injection, or authentication bypass with severe impact, in the code shown to the reviewer |
| High | Serious weakness exploitable under plausible conditions, or an apparently real hardcoded credential |
| Medium | Weakness needing specific conditions or with limited impact (for example weak cryptography, unsafe deserialization of semi-trusted data) |
| Low | Hardening issue or defense-in-depth gap |

The Reviewer is instructed not to assign Critical unless the untrusted-input path is visible in the context it was given. Severity is a model judgment on limited context, not a verified exploit.

## Architecture

```
GitHub URL
   |
   v
[repo_source]  validate URL -> API preflight -> shallow git clone -> commit SHA
   |                                   (if git is missing, fails or times out:
   |                                    pinned GitHub source archive instead)
   v
[selection]    classify files -> skip/score -> chunk (line-numbered) under size limits
   |
   v
[Investigator agent]  per chunk: candidate findings (file, lines, quote, category, hypothesis)
   |
   v
[validation]   deterministic: file, line range and quote must match the snapshot; failures dropped
   |
   v
[dedupe]       deterministic: merge same file + category + overlapping lines
   |
   v
[Reviewer agent]  per file batch: confirm or reject, severity, explanation, remediation
   |
   v
[pipeline]     assemble -> validate schema -> status -> JSON (stdout or --output)
```

### Agents and what they exchange

| Agent | Responsibility | Receives | Returns |
|---|---|---|---|
| Investigator | High-recall scan of one chunk of code | Line-numbered code in a delimited data block | Candidate findings: file path, line range, exact quote, category, title, hypothesis, severity guess |
| Reviewer | Precision pass on validated candidates, one file at a time (highest-severity files first, up to `max_candidates_per_review_call` candidates per call) | Each candidate as an unverified claim, the code around it (its enclosing function or class, else a window of about 40 lines each side), the file's imports, the file path | Verdict (confirmed or rejected), severity, confidence, explanation of the risk, remediation |

The Reviewer cannot change evidence fields (file, lines, quote). Validated evidence stays fixed from validation to the final report; extra fields in a verdict are ignored.

### Benefits and costs versus a single agent

These are reasoned, not measured:

- **Benefits:** separating recall (Investigator) from precision (Reviewer) gives a second look that can reject false positives; the Reviewer sees focused context instead of a whole chunk; each stage can be tested and tuned separately.
- **Costs:** more model calls and latency; an Investigator error can anchor the Reviewer; errors can compound across stages; the call budget is shared between the two.
- No comparison against a single-agent baseline was run, so the benefit is not measured.

### Verified evidence

The validator accepts a candidate only if all of the following hold:

1. `file_path` is relative, contains no `..` or backslash, belongs to the reviewed snapshot, and was among the files shown to the model in that chunk.
2. `1 <= line_start <= line_end <= number of lines`, with a span of at most 30 lines.
3. The quote is between 6 and 600 characters.
4. The quote is a contiguous substring of the text of lines `line_start` to `line_end`.
5. The only normalization is line endings (CRLF to LF). No trimming or case folding.
6. The category is one of the configured categories for the language.

After validation the line range is tightened to the lines the quote actually occupies. Candidates that fail are excluded from `findings`, counted by reason code in `coverage`, and logged with the reason. Valid evidence alone does not show a vulnerability, which is why the Reviewer's explanation is required for every reported finding.

### Design choices

- **No agent framework.** Two sequential agents do not need one. A small `DeepSeekClient` (OpenAI-compatible API) keeps retries, timeouts, JSON repair and the call budget explicit and testable.
- **Tolerant parsing of model output.** Both agents' replies are parsed as lists of plain objects and each item is validated on its own, so one malformed candidate or verdict is dropped and counted without losing the rest. A reply that is not usable at all gets one repair attempt, then the chunk or batch is recorded as failed.
- **Module separation.** Repository access, model interaction, evidence validation and orchestration are separate modules that depend only on the shared schemas, so each can be tested alone.

## Repository size and processing limits

**File selection.** Python files (plus the config allowlist) are scored with deterministic signals: risky path names (for example auth, settings, routes), regex hits for risky operations (`eval`, `exec`, `pickle`, `yaml.load`, `subprocess` with `shell=True`, `os.system`, string-built SQL, secret-like assignments), and `.env` files. Tests, docs and examples are deprioritized rather than excluded. Ties are broken by path, so the order does not depend on how the files were discovered. Files are skipped, with a recorded reason, if they are binary, symlinks or other special files, generated or minified, in ignored directories, have unsafe path characters, or exceed the size limit.

**Chunking.** Files are packed in score order into chunks under `max_chunk_chars`. Oversized files are split at top-level function or class boundaries using Python's `ast`, falling back to line windows with a 5-line overlap. Code is sent with line numbers.

**Explicit limits.** See the `[limits]` table in [Configuration](#configuration). Model calls are counted per attempt, including retries and JSON repair attempts. The Investigator cannot use the `reserved_for_review` calls. A repository over `max_repo_size_mb` or 50,000 files is refused.

**When a limit is hit.** The affected stage stops, the limit is recorded in `coverage.limits_reached`, unreviewed files and candidates are listed with reasons, and the status becomes `incomplete`. Candidates the Reviewer did not get to are not reported as findings.

**Extending to larger repositories** (not implemented):

1. Build a repository map and per-file summaries to choose files by relevance instead of heuristics.
2. Add call-graph and import context so the Reviewer can reason across files.
3. Use a static analyzer such as Semgrep or CodeQL to generate candidates, with the LLM acting as triage.
4. Cache results by file hash and review incrementally per commit.
5. Run model calls in parallel with rate limiting.

## Safe operation

1. **Static review only.** Repository files are read as text. They are never imported, executed, compiled or installed. No dependencies are installed and no repository scripts run.
2. **Clone handling.** `git` is invoked with a list of arguments (no shell), `--depth 1 --no-tags`, a `--` separator before the URL, an empty hooks directory (`core.hooksPath`), terminal prompts disabled (`GIT_TERMINAL_PROMPT=0`), LFS downloads skipped, a timeout, and no stdin. The API key and GitHub token are removed from git's environment. Submodules are not fetched. The temporary clone is deleted after the run.
3. **Archive fallback.** If `git` is missing, fails or times out, the tool resolves the default branch head to a commit SHA through the GitHub API and downloads the archive pinned to that SHA. Redirects are not followed automatically; the target must be `https://codeload.github.com`. The GitHub token goes to `api.github.com` only, never to the download host. Archive members are read in memory and never extracted to disk. Members with `..`, absolute paths or backslashes, links, and special files are skipped, and decompression is bounded by the repository size and file-count limits. The report says when the archive route was used.
4. **Filesystem handling.** In a cloned folder, symlinks (including to directories) are not followed, special files are never opened, and `.git` is skipped. `ast.parse` is wrapped to tolerate syntax errors and resource exhaustion on hostile input.
5. **URL validation.** Only `https://github.com/OWNER/REPO` forms are accepted (optionally with `.git` or a trailing slash). Other hosts, schemes, ports, credentials, extra path segments, queries, fragments, whitespace and option-like names are rejected before any network or subprocess call.
6. **Untrusted repository content.** Repository text is placed in delimited data blocks using a per-run random boundary. The system prompt states that everything inside is untrusted data and that instructions found in code, comments, strings or READMEs must be ignored. READMEs and docs are not sent to the model. The Reviewer's claim text, file path and imports are wrapped the same way.
7. **No tools for the agents.** They return JSON only, so injected text has no action surface.
8. **Validated output.** Model output is parsed against schemas with enums and length caps, then checked by the evidence validator. A fabricated path, line range, quote or category fails normal validation.
9. **Credentials.** Read only from the environment or a local `.env`, never from the config file, never written to the report, never committed. `example.env` lists the two variable names with no values; copy it to `.env` and fill them in.

**Limits of this approach.** Injected text in a repository can still influence a model's verdict, for example by persuading it to reject a real finding, and the evidence validator cannot detect that. The model provider receives the reviewed code, which is acceptable for public repositories. Explanation text is model-generated and should be treated as untrusted if rendered elsewhere.

**Secrets in reports.** The brief requires an exact quote, so a report can contain a real credential found in the reviewed repository. Treat report files as sensitive. Quotes and code are not written to the logs.

## Logging

Diagnostics are kept separate from the JSON report. Logs are plain text, one line per event: `time | level | module | message`.

- **Where:** stderr, and a file per UTC day at `logs/YYYY-MM-DD.log`. Timestamps use the machine's local time zone. `--verbose` switches both to DEBUG.
- **Stages:** start and end of each pipeline stage, with duration.
- **Model calls:** one line per successful call with agent, model, attempt number, latency, input and output token counts (if the response reports them), and calls used out of the limit; warnings for retries, truncated output and failures.
- **Rejections:** candidates rejected by the validator are logged with title, file, lines and reason code; the Reviewer's rejections are logged with the length of its reason only, because the reason text is model-written and could repeat a secret.
- **Not logged:** API keys, tokens, code, quotes, prompts and raw model responses.

## Testing

All tests run offline, with no model credentials and no real git remote. A shared fixture blocks network sockets and unsets the API key so an accidental real call fails loudly.

```bash
pytest -q
```

Tests use a scripted `FakeLLM`, a scripted fake OpenAI client, a faked HTTP layer, in-memory tar archives, and small local fixture repositories (`vulnerable_repo`, `clean_repo`, `unsupported_repo`, `mixed_repo`).

Last run (Windows, Python 3.11.9): **402 passed, 5 skipped**. The collected count (407) is higher than the number of test functions because many are parametrized cases.

| Required case | Test |
|---|---|
| Successful review producing a valid report | `test_pipeline.py`: scripted agents; asserts status `completed`, expected finding, schema-valid report, SHA present |
| Rejection of wrong file, line range or quote | `test_pipeline.py`, `test_validation.py`: parametrized cases; asserts exclusion and coverage counts |
| Malformed model output | `test_llm_client.py`: non-JSON, wrong schema, empty output; asserts repair attempt then recorded failure |
| Model timeout or request failure | `test_llm_client.py`: typed errors past the retry limit; retry-then-success; no retry on authentication errors |
| Completed review with no findings | `test_pipeline.py`: clean fixture; asserts `completed`, empty findings, files reviewed greater than zero |

Additional tests:

| Area | File |
|---|---|
| No reviewable files gives `failed`; every chunk failing; authentication failure; Reviewer failure | `test_pipeline.py` |
| Call-budget exhaustion gives `incomplete` (investigation and review); file and character limits; reserved calls; retries and repairs counted | `test_budget.py` |
| Deduplication | `test_dedupe.py` |
| File ordering, selection limits, filters, chunking | `test_selection.py` |
| URL validation; clone command and error mapping; fallback triggering; archive host and redirect checks; traversal, link, special-file and bomb handling; binary and symlink handling | `test_repo_source.py` |
| Credentials and repository secrets absent from logs and report | `test_secrets.py` |
| Injection text stays inside the data block and still goes through normal validation | `test_injection.py` |
| Schema invariants and tolerant parsing | `test_schemas.py` |

**Skipped tests.** Five tests skip on Windows: four need to create symlinks (which needs developer mode or administrator rights) and one needs named pipes (`os.mkfifo`, POSIX only). They run on Linux and macOS.

## Tradeoffs

- **Python only, config-extensible:** deeper, testable review for one language instead of shallow review of many.
- **Shallow clone with an archive fallback:** a simple, consistent snapshot, and the tool still works without `git`, at the cost of a second code path whose results can differ slightly (files excluded from archives by `.gitattributes`).
- **Two agents instead of one:** possible precision gain, at the cost of calls and latency.
- **Reviewer sees one file:** keeps context small and cost bounded, but cannot judge cross-file reachability.
- **Hard limits with honest reporting:** a bounded cost and runtime, at the cost of incomplete coverage on large repositories.
- **Own LLM client instead of a framework:** explicit control and fewer dependencies, at the cost of writing the retry and parsing logic.

## Known limitations

1. Detection quality has not been benchmarked. The only real run is the example report: 9 candidates, 2 rejected by the Reviewer, 7 findings, no validator rejections, 7 of 40 model calls. There was no ground truth, so precision and recall are unknown, and the findings have not been independently checked beyond the evidence validation.
2. The Reviewer sees a single file, so vulnerabilities that depend on code in other files may be missed or misjudged.
3. Python inside notebooks (`.ipynb`) and extensionless scripts is not reviewed.
4. Prompt injection in repository content cannot be fully ruled out as an influence on verdicts.
5. Reports may contain real secrets found in the repository.
6. Submodules are not fetched, and the archive fallback can miss files excluded by `export-ignore`.
7. Large repositories are reviewed only up to the configured limits.
8. Only the default branch head is reviewed.
9. Model output varies between runs, so results are not guaranteed to repeat.

## Next improvement

**Main next step: support more languages.** The example report shows why: the reviewed repository was mostly Java and TypeScript, so 234 of 261 files were skipped as unsupported types and only 25 were in scope. Review should cover the languages a repository actually uses. Adding a language is a config entry (extensions, vulnerability categories, prompt hints) plus a few pieces that are Python-specific today:

1. Risk scoring: the regexes for risky calls and secret-like assignments are Python-shaped and would need a per-language set (for example `Runtime.exec`, `child_process`, string-built SQL in Java and JavaScript, `innerHTML`).
2. Chunk boundaries and Reviewer context: these use Python's `ast`. For other languages they currently fall back to line windows with overlap and a window around the candidate. A tree-sitter parser would restore function-level boundaries.
3. Import extraction and fixtures: add per-language import patterns and a small vulnerable fixture and prompt-injection fixture for each language, so the existing tests cover it.

**Further improvements, taken from the known limitations:**

| Limitation | Improvement |
|---|---|
| Detection quality not benchmarked | Build a small labeled benchmark of repositories with known vulnerabilities, measure precision and recall, and run a single-agent baseline to measure what the Reviewer adds. |
| The Reviewer sees one file | Resolve imports and include the definitions of called functions, so reachability and sanitization can be judged across files. |
| Notebooks and extensionless scripts not reviewed | Read the code cells of `.ipynb` files and detect scripts by shebang line. |
| Prompt injection can influence verdicts | Flag candidates whose evidence text contains instruction-like phrases and list them in the report for a human to check. |
| Reports can contain real secrets | Add an opt-in flag that masks secret-like values in `quote` while keeping the file and line, with the exact quote remaining the default. |
| Only the default branch is reviewed | Add a `--ref` option for a branch, tag or commit SHA, still recorded as the reviewed SHA. |
| Submodules not fetched; archive can miss files | Report submodule paths from `.gitmodules` as skipped content in `coverage`. |
| Large repositories reviewed only up to limits | The scaling steps listed under "Extending to larger repositories": repository map, static-analyzer candidates, caching by file hash, parallel calls. |
| Results vary between runs | Cache reviewed files by content hash, and optionally repeat uncertain candidates and keep only those confirmed more than once. |

## Time spent

About 7.5 hours in total: roughly 4.5 hours on the first day (12:00 PM  to 4:30 PM) and roughly 3 hours on the second day.

## Project layout

```
repo_security_reviewer/
  __init__.py        # package marker
  __main__.py        # entry point (python -m repo_security_reviewer)
  cli.py             # Typer command, flags, exit codes
  config.py          # TOML and env loading, config and limits models
  schemas.py         # report, finding, coverage, candidate and verdict schemas
  repo_source.py     # URL validation, preflight, clone, archive fallback, safe file walk
  selection.py       # classification, scoring, chunking
  llm_client.py      # DeepSeek client, retry, timeout, JSON repair, call budget
  prompts.py         # prompt builders and delimiters
  agents.py          # Investigator and Reviewer
  validation.py      # evidence validation and deduplication
  pipeline.py        # orchestration, report assembly and status logic
  logging_setup.py   # console and file logging
tests/
  conftest.py        # offline guard (blocks network, unsets API key), shared fixtures
  fakes.py           # FakeLLM, fake OpenAI client, scripted replies
  helpers.py         # repo, symlink and tar builders
  test_*.py          # pipeline, validation, llm_client, budget, dedupe, selection,
                     # repo_source, secrets, injection, schemas, smoke
  fixtures/          # small local repositories used by tests
examples/
  example.json       # report from a real run
scripts/
  smoke_deepseek.py  # manual DeepSeek access check and model listing (not part of the tests)
config.example.toml
example.env          # placeholder env file
requirements.txt
pytest.ini
.gitignore
README.md
```