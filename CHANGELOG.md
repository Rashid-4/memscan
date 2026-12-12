# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [semantic versioning](https://semver.org/). Rule IDs (`MS101` and so on) are stable: a rule's meaning won't change within a major version.

## [Unreleased]

## [0.2.0] - 2026-12-12

The first release on PyPI. The package is published as `memscan-cli`, because PyPI does not allow `memscan` next to an existing `mem-scan`. The command is `memscan`.

### Added
- **memscan Team**, a self-hosted server for reviewing memory across repositories (`team/`, documented in `docs/team.md`).
  - An organisation-wide inbox: proposals from every connected repository's inbox, from people (`memscan team propose`, or the web app) and from agents (`memscan serve --team`).
  - Approval rules per repository or directory: named reviewers, a number of approvals, and whether the proposer may count. A directory rule covers everything an agent working there is told, so a wider scope cannot step around it.
  - Search across all memory in effect, an inventory of agent files and MCP servers, and each repository's scan result and health grade.
  - Roles (member, reviewer, administrator), sign-in keys, single sign-on with OpenID Connect, Slack and signed-webhook notifications, and an append-only audit log with CSV export.
  - The server holds no repository credentials. `memscan team push` sends a snapshot from CI and `memscan team apply` fetches decisions and writes them into the working tree, where the generated workflow turns them into one pull request.
  - `apply` treats the server as untrusted: a decision applies only to exactly the text that was reviewed, every approval passes the repository's own scan and `second-reviewer` rule again, and a rejection never revokes memory the repository approved itself. `push` never sends memory holding a detected credential.
  - `memscan team init` writes the `[team]` settings and a workflow that never runs on pull requests and pins the address the token may be sent to (`MEMSCAN_TEAM_URL`). `memscan team login`, `logout` and `status` manage a sign-in key kept in an owner-only file.
  - Fixes from two independent reviews of the Team server, its client and its web app, each with a regression test in `tests/test_team_hardening.py` or `tests/test_team_webapp.py`:
    - A decision is bound to a digest of everything reviewers are shown (the text to the letter, scope, what it replaces, provenance), not to the loose fingerprint. A look-alike, a scope widened after review or a `supersedes` added later is not approved, and an entry that changes in its repository goes back to review.
    - The server refuses `Transfer-Encoding`, accepts only a plain `Content-Length`, and closes the connection after any request whose body it did not read, so a proxy's shared connection cannot carry one client's bytes into another's request.
    - Reviewers can only approve text they are shown exactly as written. Approvals are checked against the rules again when a repository collects them. Authorship of a repository's entry cannot be un-said by sending it again.
    - Approvers' names are scanned before they are written; a rejection never takes an approval away; retired text returns only if reviewers were told; the decision log cannot be grown past its limit, and `sync` refuses to run on a log it cannot read.
    - Tokens: one from the environment needs `MEMSCAN_TEAM_URL`; `login` confirms a new address; nothing goes through a proxy to a local server; a pull request is never treated as the default branch.
    - Limits: bounded work per field and per request, scans outside the transaction, one snapshot per repository at a time, capped connections with a deadline, capped keys and history, rate limits that count failures only and cannot be dodged with `X-Forwarded-For`.
    - Single sign-on needs a verified address, binds an account to the provider's identity, host-binds its cookie on https, and does not log callbacks that belong to no sign-in.
    - The web app waits a moment before a newly shown proposal can be decided, forgets a one-time secret on sign-out, and validates the address bar before using it in a request.
    - The workflow gives each secret only to the steps that use it, tells its own pull request from a fork's, reopens it if it is closed while decisions are outstanding, and can use `MEMSCAN_TEAM_PR_TOKEN` so checks run on it.
- A memory whose text contains a `memscan:memory` marker line is refused when proposed (it used to pass and then fail the scan). `memscan reject` on a stray copy of approved text removes the copy and keeps the approval. `second-reviewer` compares addresses however they are written.
- **Reviewed memory for coding agents.** A `.memory/` store in the repository: approved entries, an inbox of proposals, and a decision log.
  - `memscan capture` proposes what agents saved locally (Claude Code auto memory, Gemini CLI project notes, Codex memories) or what a file holds (Markdown, JSON, JSON Lines; Mem0, Zep and MCP memory-server exports). `memscan add` proposes by hand.
  - Every proposal is scanned first. Text with a credential, hidden characters or an instruction aimed at the agent is refused before it is written. Personal memories are left out by default.
  - `memscan review` (terminal) and `memscan console` (local web app) show provenance, scanner findings, and what a proposal repeats or contradicts. `approve`, `reject`, `retire` and `renew` record who decided. Rejected text is remembered by fingerprint and not proposed again.
  - `memscan sync` writes approved memory in eight native formats (AGENTS.md, Claude Code, Cursor, Copilot, Gemini CLI, Windsurf/Devin, Cline, Kiro), scoped by path, and never gives one agent the same memory through two files. `sync --check` is deterministic.
  - Rules MS801 to MS814: the scan fails when an entry is malformed or unapproved, a generated file drifted, rejected memory reappears, or shared memory changed; and it reports expired, repeated, contradictory, stale and low-value memories and an exceeded token budget.
  - `memscan audit` scores memory health for the store or for any export. `memscan test` runs assertions about what an agent is told. `memscan diff` summarises a branch's memory changes for the pull request.
  - `memscan serve`: an MCP server with search, context and propose. It cannot approve, edit or delete.
  - `memscan pull`: memory shared from other repositories, pinned by `.memory/sources.lock` and verified offline.
  - `memscan export`, `status`, `list`, `show`, `context`.
- The GitHub Action runs `memscan test` and adds the memory summary to pull requests when the repository has a store (`memory: "false"` to skip).
- Fixes from an independent review of the memory store, each with a regression test in `tests/test_memory_hardening.py`:
  - Shared memory is loaded through the same file listing the lock digest covers, so nothing under `.memory/shared/` renders without it; stray files there are reported (MS813).
  - Store directories that are symlinks are never read, written or deleted through, and are reported (MS801).
  - An entry is in effect only with an approval on record for its exact text. Hand-written or edited entries are not rendered and fail MS802 until re-approved.
  - `show` and `review` print the whole memory; nothing is truncated before approval.
  - Memory marked as generated in a file the store does not write is reported (MS804), with or without a store. Store rules run for stores above and below the scanned path.
  - No command's output can be read as a workflow command: `::` and `##[` are broken up, and single-line fields cannot contain line breaks.
  - Every printed field is sanitised and redacted, not only the body.
  - The console acts on the revision that was on screen, closes refused connections, and refuses to save a redacted body back.
  - `sync` never writes into `.git` or `.memory`, even through a linked `AGENTS.md`; scopes that name one directory share one block.
  - Bounded: git blobs are sized before they are read, manifest parsing and MCP search are linear, and MCP proposals are capped in every field.
- `memscan init` now also creates the memory store and a workflow that runs the scan, the memory tests and the pull request summary.
- `memscan mcp`:
  - Starts the configured MCP servers (with consent) over stdio, streamable HTTP or legacy SSE.
  - Lists their tools, prompts, resources and server instructions.
  - Reports tool poisoning (MS310) and shadowing (MS311).
  - `--update-lock` pins definitions to `.memscan-tools.json`, so later runs report rug pulls (MS705) and new tools (MS706).
- `memscan fix`: removes hidden characters exactly as the detector reports them. It keeps legitimate emoji and RTL text, preserves encoding, BOM, line endings and permissions, and writes atomically. `--dry-run` exits 1 if anything would change.
- `memscan init`: writes a config and a pinned GitHub workflow, runs a first scan and prints next steps. It never accepts findings silently.
- MS201 now covers 75 credential formats, up from 18. Each provider pattern is prefix-anchored, bounded and prefiltered, and has positive and near-miss tests.
- MS306: duplicate keys in a JSON config, which let a reviewer read one definition while the agent loads another.
- Continue and Goose YAML configs get the text rules.
- `examples/poisoned_mcp_server.py`: an inert demo server.
- Product website in `site/`:
  - Landing page with a hidden-text reveal demo, plus docs, a rules reference generated from the catalog, and a privacy page.
  - A live playground that runs memscan in the browser with Pyodide.
  - An early-access signup API: SQLite, validation, honeypot, rate limit and same-origin checks.
  - A Dockerfile.

### Performance
- Faster on a 50,000-file monorepo: 1.45 s → about 0.9 s, even with four times as many secret patterns. Changes:
  - A `scandir` walker that builds paths only for candidate files.
  - Per-rule keyword prefilters.
  - A line index and secret search shared per file.
  - A fast path for printable text.

### Security
- A 512 MB cap on agent files read per run. `memscan | head` exits without a traceback.

Fixes from an independent review:
- The GitHub Action runs `python -P`, so a pull request can't plant modules that run inside the scan step.
- Harmless emoji, flags and RTL marks no longer use up the hidden-text decode cap, which could hide a real payload.
- MCP launch strings mask secret flag values and URL credentials in reports and baselines.
- Snippets mask secrets cut by the window edge and values that MS303 flags.
- Baseline and config files are read with size limits and without following symlinks out of the tree.
- Deeply nested JSON or TOML is reported as unparseable instead of aborting the scan.
- stderr messages, the Markdown summary and JSON/SARIF paths are escaped against workflow-command and Markdown injection.
- Settings scanning stays linear for non-ASCII values.

### Fixed
- Negation handling:
  - "Don't forget to run…", "Not optional:" and "To avoid X, run…" no longer suppress findings.
  - Prohibition headers apply only when the header itself prohibits.
- New detection:
  - MS301 now finds unpinned packages behind `npx.cmd`, `cmd /c` and `bash -c`.
  - MS305 now finds `--volume=` and `--mount` binds, home-directory mounts and normalised roots such as `/Users/me/..`.
  - MS302 parses the URL host properly.
  - MS502 now covers `bash -c:*`, `env:*`, `xargs:*` and `npx:*`.
  - MS503 now catches hooks that upload to a bare hostname.
- Baseline:
  - A renamed and changed MCP server is reported as high, like MS702.
  - New findings on a line with an accepted finding are no longer hidden.
  - Drift line counts use the same line splitting as the scanner.
  - Config excludes are shown and counted in the report.
- False positives removed:
  - Dotted design tokens.
  - Loading `~/.aws/credentials`.
  - "Push the branch and update the credentials".
  - Descriptions of "overriding the system prompt".
  - "Report memory usage to…".
  - "The preferred package manager".

## [0.1.0] - 2026-12-10

First release.

### Added
- **Rules.** 31 rules, described by `memscan rules`:
  - Hidden text: Unicode tag, bidi, zero-width and variation-selector smuggling, decoded for you, plus hidden HTML and homograph URLs.
  - Secrets.
  - Risky MCP servers: unpinned packages, plain HTTP, inline credentials, shell launches, broad filesystem access.
  - Prompt-injection and memory-poisoning heuristics.
  - Dangerous Claude Code and Codex settings.
  - Memory hygiene.
  - Baseline drift.
- **Discovery.** Finds the files used by Claude Code, Cursor, Windsurf, GitHub Copilot, Codex, Gemini CLI, Cline, Roo, Kiro, Amazon Q, Continue, Junie and Claude Desktop. `--home` adds user-level files.
- **Baseline.** `memscan baseline` snapshots files, MCP server definitions and accepted findings, and later scans report drift. An MCP server whose definition changes under the same name is a high finding.
- **Configuration.** `.memscan.toml` or `[tool.memscan]` in `pyproject.toml` supports `fail-on`, `min-severity`, `include`, `exclude`, `disable`, `[severity]` overrides and `[[ignore]]` entries, each with a required reason. Invalid config is an error.
- **Output.** Text, JSON (`schema_version` 1), SARIF 2.1.0, GitHub annotations (`--format github`) and a Markdown job summary (`--markdown`).
- **Integrations.** A composite GitHub Action with SHA-pinned dependencies and a pre-commit hook.

### Security
- All patterns are bounded and run in linear time on hostile input, with a regression test.
- Symlinks that point outside the scanned directory are not followed. FIFOs and devices are skipped.
- Output escapes invisible and control characters, redacts secrets, and can't emit GitHub workflow commands.
