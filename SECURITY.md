# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, not in public issues. If this repository is on GitHub, use **Security → Report a vulnerability**. Otherwise, contact the maintainers privately. Include a minimal file or repository that reproduces the problem and the memscan version (`memscan --version`).

We aim to acknowledge reports within 3 working days and to ship a fix or mitigation for confirmed high-severity issues within 14 days.

## What counts as a vulnerability

memscan reads files that an attacker may control, for example a pull request in CI. These are in scope:

- A scanned file that makes memscan hang, use unbounded memory, crash with a traceback instead of exit code 2, or read files outside the scanned tree.
- A scanned file that gets raw control characters, secret values or GitHub workflow commands (`::...`) into memscan's output.
- A scanned file or config that injects commands into `action.yml` or the workflows.
- Anything that gets text into a file `memscan sync` writes without that text being a valid, approved entry, or that makes the scan pass while a generated file, an entry or shared memory has been tampered with.
- A repository, config, manifest or lock file that makes `memscan sync`, `pull` or `console` write, delete or read outside the repository, or run a command.
- A web page that can read from or act on a running `memscan console` (cross-site requests, DNS rebinding, script injection through memory text).
- An MCP client that can approve, edit or delete memory through `memscan serve`, crash it, or get non-protocol output onto its stdout.
- In memscan Team: anyone acting beyond their role or their repository's token; a decision reported as approved without the approval rules being met; a web page that can read from or act on the server in a signed-in person's browser; script or markup injection through memory text, names or the audit log; or a request that makes the server hang or use unbounded memory.
- A Team server (or anyone answering in its place) that makes `memscan team apply` write text the repository's own scan would refuse, approve text other than what was reviewed, revoke the repository's own approvals, or write outside `.memory/` and the agent files; or a change to `.memscan.toml` that makes CI send its token to another host.

These are not vulnerabilities; please open a normal issue instead:

- A prompt-injection phrasing that the heuristic rules miss. The injection rules are deliberately heuristic, and new bypasses are welcome as feature requests with an example.
- A false positive.

## Hardening notes for users

- **Protect your config, baseline and memory.** In CI, `.memscan.toml`, `.memscan-baseline.json` and `.memory/` come from the branch under test, so a malicious change could also weaken them. Put all three under `CODEOWNERS` review. For the settings and the baseline you can also run the scan with `--config-ref` (the action's `config-ref` input) set to the pull request's base commit, so both come from the branch being merged into. `config: none` ignores every setting, the `[memory]` ones included, so it only suits a repository that uses the defaults.
- **Approval is a record, not a lock.** An entry counts as approved only when `.memory/decisions.log` holds an approval for its exact text, so a file dropped into `entries/` or edited after approval is caught. Someone who can edit both the entry and the log can still forge one, and the approver's name comes from git config or `$MEMSCAN_AUTHOR`. Branch protection on `.memory/` is what makes approval mean something; `second-reviewer = true` adds a check that the approver is not the proposer.
- **Team server.** Run it behind a TLS-terminating proxy, on a host only your organisation can reach if you can. Keep the `data` directory private and backed up. Give each repository its own token, store it as a CI secret, and rotate it from the web app if it may have leaked. See [docs/team.md](docs/team.md) for what the server and the repository each check.
- **Pin the action.** Reference it by release tag or commit SHA, not a moving branch.
- **Know the limits.** A clean scan means "nothing obvious", not "safe". The scan does not start MCP servers; `memscan mcp` does, with your consent, to read the tool descriptions they serve.
