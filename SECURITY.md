# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, not in public issues. If this repository is on GitHub, use **Security → Report a vulnerability**. Otherwise, contact the maintainers privately. Include a minimal file or repository that reproduces the problem and the memscan version (`memscan --version`).

We aim to acknowledge reports within 3 working days and to ship a fix or mitigation for confirmed high-severity issues within 14 days.

## What counts as a vulnerability

memscan reads files that an attacker may control, for example a pull request in CI. These are in scope:

- A scanned file that makes memscan hang, use unbounded memory, crash with a traceback instead of exit code 2, or read files outside the scanned tree.
- A scanned file that gets raw control characters, secret values or GitHub workflow commands (`::...`) into memscan's output.
- A scanned file or config that injects commands into `action.yml` or the workflows.

These are not vulnerabilities; please open a normal issue instead:

- A prompt-injection phrasing that the heuristic rules miss. The injection rules are deliberately heuristic, and new bypasses are welcome as feature requests with an example.
- A false positive.

## Hardening notes for users

- **Protect your config and baseline.** In CI, `.memscan.toml` and `.memscan-baseline.json` come from the branch under test, so a malicious change could also weaken them. Put both under `CODEOWNERS` review, or run the action with `config: none` and a baseline taken from the default branch.
- **Pin the action.** Reference it by release tag or commit SHA, not a moving branch.
- **Know the limits.** A clean scan means "nothing obvious", not "safe". memscan does not run MCP servers or inspect the tool descriptions they serve at runtime.
