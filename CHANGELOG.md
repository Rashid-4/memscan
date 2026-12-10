# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [semantic versioning](https://semver.org/). Rule IDs (`MS101` and so on) are stable: a rule's meaning won't change within a major version.

## [Unreleased]

### Added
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
