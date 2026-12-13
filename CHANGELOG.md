# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [semantic versioning](https://semver.org/). Rule IDs (`MS101` and so on) are stable: a rule's meaning won't change within a major version.

## [Unreleased]

## [0.4.1] - 2026-12-13

The website is live at https://memscan.dev, and the console and the Team app carry the new mark. Nothing in the scanner or the memory commands changed.

### Website
- **Deploys to Railway.** `railway.toml` builds `site/Dockerfile` and deploys again only when the site's sources change; the README has the commands and the three variables the service needs. The server reads the visitor's address from the header a platform's proxy sets (`MEMSCAN_SITE_CLIENT_IP_HEADER=X-Real-IP` on Railway, where a forged value was checked to be overwritten), so the signup limit is per visitor there, and where a platform mounts its volume as root the server starts as root, hands its data files to an unprivileged user and stops being root before it serves anything (`--run-as`, set in the image).
- **One address.** A request for the site's other name (`www.example.com` when the pages say `example.com`, or the reverse) is redirected to the same page at the canonical address.
- **Written for search results.** Every page has a title and a description short enough to be shown whole (the build stops if one is not), structured data that says what the page says and nothing more (the program, its FAQ, breadcrumbs; no ratings, because there are none), and its own social preview text. The sitemap carries dates, `robots.txt` keeps crawlers out of the API, and `/llms.txt` describes the site for assistants.
- **Icons where they are asked for**: `/favicon.ico`, an Apple touch icon, and a web manifest with 192 and 512 pixel icons.
- **A new mark and wordmark.** The icon is redrawn (a continuous-curve shape, light from behind the point the brackets hold) and the name is set in the display face. The stylesheet no longer repaints the mark flat on dark pages.

### Console and Team app
- The new mark, in the favicon, the rail and the sign-in screen. Every copy is written from one drawing by `team/tools/sync_brand_mark.py`, and a test fails if one drifts.

## [0.4.0] - 2026-12-12

The Team server gains access per repository, editable proposals, roles from single sign-on groups and more notifications. On the command line, one change: `memscan team apply` carries an expiry set on the server.

### Team server
- **Access per repository.** Each person has the repositories they may work in, as names or patterns (`acme/web`, `acme/*`, `*`); everyone starts with all of them and administrators always have all. To anyone else a repository is not there: not in lists, counts, search or rules, and one of its proposals asked for by number answers as a number that was never used does. An approval counts only while its reviewer may still work in the repository. Set under **People → Manage** or with `memscan-team user repos EMAIL PATTERN...`.
- **A proposal can be edited before it is decided**: its text, kind, paths and an expiry, by a reviewer, an administrator or one of its proposers (**Edit**, or `E`). The result is a new proposal that is scanned again and has no reviews, and whoever edits becomes one of its proposers, so nobody edits a proposal and then gives the one approval it needs. Entries in a repository's inbox are still edited in the repository.
- **Roles from the identity provider's groups.** With `[oidc] groups_claim` and `[oidc.roles]`, a person's groups decide at every sign-in whether they get in and as what; someone no group vouches for is shut out (account disabled, sessions ended, keys revoked) and let back when one does. `create_accounts` adds people with a mapped group on first sign-in, and `require` makes the provider the only way in for people, so sign-in keys are refused. A different identity holding the same address is refused before its groups are looked at, and the only administrator is never demoted or shut out by a sign-in.
- **Three more notifications**: `repo.stale` when a repository has not pushed for `[notify] stale_days` (7 unless set), which the Repositories page also shows; `proposal.skipped` when a repository's CI could not carry a decision out, with its reason; and `proposal.overridden` when a repository approved, itself, a text that reviewers rejected. Each is sent once.
- An administrator can see anyone's sign-in keys (label and dates, never the key) and revoke one in the web app, and a rule can be changed in place, keeping its number.
- The database is schema 3 and is upgraded in place when the server first opens it. Back it up first: an older server refuses a newer database.
- The Team server is MIT licensed, like the rest of the repository (`team/LICENSE`). Until now it carried no licence.
- Its container image is built and run in CI: started as an unprivileged user with its data in a volume, signed in to, and stopped with `SIGTERM`.

### Command line
- `memscan team apply` carries the expiry reviewers gave a proposal on the Team server, so upgrade `memscan-cli` in a repository's CI along with the server. Version 0.3.0 leaves such a decision out and says why (`the decision does not match what was reviewed`); everything else about an edited proposal works with it.

### Website
- **One command puts the site online**: `SITE_DOMAIN=... SITE_CONTACT=... docker compose -f site/deploy/compose.yml up -d --build` builds the site for that address, runs its signup server and puts Caddy in front for HTTPS. The address and the contact come from the environment (`MEMSCAN_SITE_URL`, `MEMSCAN_SITE_CONTACT`), so no file is edited, and a value that cannot be right stops the build.
- The site's server can write its request log to a file that starts afresh each day and is deleted after thirty (`--access-log`), which is the retention the privacy page states. The image turns it on.
- The site's image and the one-command deployment are built and brought up in CI, behind Caddy with HTTPS.

## [0.3.0] - 2026-12-12

Fixes from an end-to-end audit of 0.2.0 by three independent testers (the command line, the Team server, and every claim in the documentation), each with a regression test.

### Scanner
- **A file could be hidden from the scan with one byte.** An agent file containing a NUL byte was taken for a binary and dropped without a word, so a planted instruction passed. Every agent file is now scanned as text whatever bytes it holds, with a warning for NUL; a control byte that splits a phrase is read past and reported as high (MS103), as zero-width characters already were.
- **Plain text behind a UTF-16 mark was not seen.** A file starting with a UTF-16 byte-order mark, or with UTF-16 padding, followed by ordinary text decoded to noise, while an agent reading it as UTF-8 was given every word. Such a file is now scanned both ways, and the second reading is reported as `FILE (read as UTF-8)`. UTF-16 without a mark is recognised.
- `vendor/` is scanned: committed third-party code can carry an `AGENTS.md` that agents load. `*.prompt.md`, `*.instructions.md`, `*.chatmode.md` and `*.agent.md` are scanned wherever they are, not only under `.github/`.
- `memscan --home` also reads the places `memscan capture` does: Gemini CLI's project notes, Codex's `memories_v2` and `$CODEX_HOME`.
- **A path that does not exist is an error** (exit code 2) for `scan`, `baseline`, `mcp`, `fix` and `files`. It used to scan nothing and pass, so `memscan statsu` or a mistyped path in CI was a green check. A name close to a command says which command was meant.
- `--config-ref COMMIT` reads the config and, for a scan, the baseline as they are committed at a git commit, so a pull request cannot weaken the settings it is checked with. Nothing is checked out; it works from a subdirectory; a config that is a symlink at that commit is refused.
- `memscan mcp`: a server that could not be inspected is no longer a pass (exit code 1, whatever `--fail-on` says); an unknown `--server` name, a `--timeout` that is not above zero and a named `--lock` file that does not exist are errors.
- `memscan fix` leaves approved entries, shared memory and the files memscan generates alone, and says so: rewriting them turned a passing scan into a failing one.
- A `[tool.memscan]` that is not a table is an error instead of being ignored, and `tool = 5` in `pyproject.toml` is no longer an internal error.

### Memory store
- **One writer at a time.** Every command that changes the store takes `.memory/.write.lock`; a second one waits up to ten seconds. Two `memscan approve` runs at once used to write two entries with one id. A lock left by a killed command is taken over, and `memscan init` tells git to ignore the file.
- **A decision log whose last line had no newline** had the next decision appended to that line, making both unreadable: an approval was reported as made and then not found. The missing newline is added first.
- **Approving text that another entry already holds** revoked the other entry's approval. It is now refused, naming the existing memory; the console answers 409.
- **A read-only decision log** no longer leaves a store half changed: the decision is recorded before any file moves.
- Text with no letters or digits is refused. An entry like that, once retired or rejected, made every blank or punctuation-only line of twenty characters in an agent file a high MS805.
- `memscan init` keeps a `[tool.memscan]` config in `pyproject.toml` rather than writing a `.memscan.toml` that took over from it, writes no workflow below the top of a repository (GitHub would never run it), and its closing notes mention `memscan baseline`. The workflow it writes uses the repository's default branch and still runs the memory tests and summary when the scan fails.
- When `CLAUDE.md` and `AGENTS.md` are one file (a symlink or a hard link), Claude Code is no longer given every memory twice.
- `memory_search` over MCP returns memory scoped to a path too, saying where it applies.
- `memscan pull` removes shared memory whose source is no longer configured. `memscan capture --from` an export restores scope, agents, tags, expiry and type from JSON, and type and path scope from Markdown.
- A file that should be cleared is reported once (MS804), not twice. Ids match in any case; ids given together with `--all` or `--expired` are an error; `memscan review` asks again on an answer it does not know; `memscan console --no-open` prints its address when the output is piped.
- `memscan console`, the Team server and the website's server no longer look up the machine's full host name when they start. Where reverse DNS is slow (some Macs, many CI runners) that held the start up for twenty seconds or more before an address was printed.
- Every option of every command has help text, and a test keeps it so.

### Team server
- **Schema 2.** An existing database is brought up to date in place the first time this version opens it, and says so. Older builds then refuse it, so take a backup first (docs/team.md, "Backup, restore and upgrade").
- The inbox and memory search are paged: a hundred at a time, with the real total and **Show more**. A busy repository no longer hides the others' proposals (the list stopped at 300), and search no longer stops silently at 100.
- A proposal rejected on the server whose text the repository approved itself now reads "Rejected here, but in effect in the repository" (`overridden`), with `proposal.overridden` in the audit log, instead of a plain rejection.
- When a rule is removed or a role changes, open proposals whose approvals now meet their rules are approved at once instead of waiting for ever.
- Where several rules apply and one lets the proposer approve, their approval is taken for that rule only; such a proposal could not be approved before.
- Audit log: the CSV export no longer writes `'` into empty cells; proposals arriving with a push are recorded (`proposal.created`); rule numbers are never reused; a failed sign-in records the address it came from.
- The server stops cleanly on SIGTERM and SIGINT (requests under way get ten seconds, the write-ahead log is folded in, one line is logged) and no longer dies on SIGHUP.
- Start-up failures are one line and exit status 2: port in use, unusable `host`, unwritable data directory, newer database. IPv6 listen addresses work.
- `[oidc]` is checked at start-up (https issuer, no empty table, domain names); a provider that cannot be reached is logged.
- Rules that name someone who cannot approve, or carry an unknown field, are refused.
- A decision the repository skipped is shown as skipped with its reason, not as "in a pull request". A rejection reason is 300 characters everywhere and kept whole.
- A relative `data` path starts at the settings file, and every `memscan-team` command needs `--config`.
- A replaced repository token or revoked sign-in key is told why. Unsupported methods are answered in JSON. `/api/health` answers at an IP address, for load balancers and container platforms, and returns 503 when the database cannot be written.
- New commands: `memscan-team user list | role | disable | enable | keys | revoke` and `repo list | token | remove`, all written to the audit log.
- `memscan team push` says how many memories or inbox entries the server left out, and when a rejection was not followed in the repository.
- `memscan team push` and `apply` read the branch from GitLab CI, Jenkins, CircleCI, Bitbucket, Buildkite and Azure Pipelines as well as GitHub Actions, and stop with an error on a detached HEAD that nothing names, instead of treating it as the default branch.
- `memscan serve --team` without a saved sign-in serves anyway and keeps proposals in the repository's inbox.
- The time allowed for one call to a Team server (two minutes) now covers the whole call. It used to start counting only once the headers had arrived, so a server that sent its status line and headers a byte at a time could hold `memscan team push` or `apply`, and the CI job running it, for as long as it liked.
- The Team server writes a request's log line before it sends the answer, so the line is there by the time the caller has the answer.

### Documentation and website
- A **Commands** page on the website, generated from the program's own argument parser, so every command and option is documented by existing.
- The documentation gains sections on starting from an existing `CLAUDE.md` or `AGENTS.md`, environment variables, size limits, troubleshooting, and upgrading and removing memscan (`agents = []` followed by `memscan sync` takes back everything it wrote).
- Corrected: the sample config no longer names a baseline that does not exist yet (every scan stopped with exit code 2 until one was created); the README's pre-commit example pinned a tag that was never published; the lead no longer says `capture` reads Cursor's and Copilot's memory (they keep it in their own services; those agents propose through the MCP server); the list of scanned files and of skipped directories is complete; the statements about what uses the network now include the `memscan team` commands; the approver is `$MEMSCAN_AUTHOR`, then the git identity, then the login name; a changed MCP server is only detected once a baseline is committed.
- The recommended way to keep a pull request from weakening the scan's own settings is now `--config-ref` (the Action's `config-ref` input), replacing `config: none`, which also reset the `[memory]` settings and so failed any repository that had changed them.
- `CONTRIBUTING.md`, issue templates and a pull request template.
- The social preview image matches the redesigned site.

### Website server
- The image built from `site/Dockerfile` could not build: the site build reads `LICENSE`, which was not copied. A test now builds the site from exactly what the Dockerfile copies. A `.dockerignore` keeps local databases and build output out of both images.
- A request the server refused without reading its body left those bytes on the connection, where they were read as the next request. It now closes the connection after refusing.
- Behind a proxy, the signup rate limit used the first `X-Forwarded-For` entry, which the client chooses. It now uses the entry the proxy added.
- `python -P site/server.py delete ADDRESS` removes one signup, for deletion requests.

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
