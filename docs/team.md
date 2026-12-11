# memscan Team

One place to review what agents are told, across every repository.

`memscan` on its own keeps a reviewed memory store in each repository, and review happens there: in the terminal, the console, or a pull request. That works for one repository. With twenty, nobody knows where proposals are waiting, who is allowed to approve what, or which repositories are failing the scan.

memscan Team is a server you run yourself. It gives an organisation:

- **One inbox.** Proposals from every repository, and from people and agents on their own machines.
- **Approval rules.** Who must approve, and how many of them, per repository or directory.
- **Search and inventory.** Every memory in effect, every agent file and every MCP server, in one view.
- **The state of every scan.** Which repositories pass, which fail, and what was found.
- **Notifications.** Slack or a signed webhook when there is something to review or a scan starts failing.
- **Single sign-on** with OpenID Connect, and an **audit log** you can export.

## How it fits together

Git stays the source of truth. The server never has write access to a repository, and it holds no repository credentials.

```
 repository CI ──(1) push: snapshot of the store and the scan──▶ ┌─────────────┐
 people, agents ─(2) propose: text that passed the local scan──▶ │ Team server │ ◀── reviewers (web app)
 repository CI ◀─(3) apply: decisions, with the exact text ───── └─────────────┘
       │
       └─(4) writes .memory/ and agent files, opens a pull request ──▶ merge ──▶ in effect
```

1. On every push to the default branch, the repository's CI runs `memscan team push`. The server learns what that repository's agents are told, what is waiting in its inbox, and the result of its scan.
2. Proposals reach the server from the repository's own inbox (through the snapshot), from `memscan team propose` on someone's machine, from an agent through `memscan serve --team`, or from the web app.
3. Reviewers decide in the web app. The repository's CI runs `memscan team apply` on a schedule and fetches every decision that is not yet on the default branch.
4. `apply` writes the approved entries, records the rejections, and updates the agent files. The workflow commits that to the branch `memscan/team-decisions` and opens a pull request. Merging it puts the memory in effect; the next push tells the server so.

Nothing the server sends is taken on trust. See [What the repository checks](#what-the-repository-checks).

## Run the server

The server needs Python 3.11 or newer and nothing else. It stores everything in one SQLite file.

```bash
python -m pip install . ./team            # from a checkout of this repository
memscan-team --config team.toml user add ada@example.com --name "Ada Lovelace" --role admin
memscan-team --config team.toml serve
```

`user add` prints that person's first sign-in key, once. Copy [`team/team.example.toml`](../team/team.example.toml) to start your settings file:

| Setting | Meaning |
| --- | --- |
| `base_url` | The address people and CI use, such as `https://memory.example.com`. Requests for any other `Host` are refused. |
| `data` | Directory for `team.sqlite3`. Back it up; it is the only state. |
| `host`, `port` | What to listen on. Default `127.0.0.1:8770`. |
| `trust_proxy` | Take the client address from the last entry of `X-Forwarded-For`, the one your proxy appends. Set it when, and only when, every request comes through one proxy of your own. Without it, behind a proxy, every client shares one rate limit. |
| `[oidc]` | Single sign-on. See below. |
| `[notify]` | Slack and webhook notifications. See below. |

**Put a TLS-terminating reverse proxy in front of it** (Caddy, nginx, your platform's load balancer). With an `https://` `base_url` the session cookie is `Secure` and host-bound, and HSTS is sent. The server itself speaks plain HTTP and should listen on the loopback interface or a private network only.

With Docker, from the repository root:

```bash
docker build -f team/Dockerfile -t memscan-team .
docker run -d -p 127.0.0.1:8770:8770 -v memscan-team-data:/data \
  -v "$PWD/team.toml:/etc/memscan-team/team.toml:ro" memscan-team
docker exec <container> memscan-team --config /etc/memscan-team/team.toml user add ada@example.com --role admin
```

In that `team.toml`, set `host = "0.0.0.0"` and `data = "/data"`.

Other administration commands:

```bash
memscan-team --config team.toml user key ada@example.com    # another sign-in key for someone
memscan-team --config team.toml user unlink ada@example.com # let a new single sign-on identity claim the account
memscan-team --config team.toml repo add acme/web           # connect a repository, print its CI token
memscan-team --config team.toml audit > audit.csv           # the audit log as CSV
```

**Backups.** Copy the `data` directory, or run `sqlite3 team.sqlite3 ".backup backup.sqlite3"` while the server is running. Losing the database loses pending proposals, rules, people and the audit log, but no memory: everything approved is in the repositories.

## Connect a repository

1. An administrator connects it in the web app (**Repositories → Connect a repository**) or with `memscan-team repo add acme/web`. Either prints the repository's CI token once.
2. Save the token as the Actions secret `MEMSCAN_TEAM_TOKEN` in that repository.
3. In the repository, which already has a store from `memscan init`:

   ```bash
   memscan team init --url https://memory.example.com --repo acme/web
   ```

   This adds a `[team]` table to `.memscan.toml` and writes `.github/workflows/memscan-team.yml`.
4. Allow the workflow to open pull requests: **Settings → Actions → General → Workflow permissions → Allow GitHub Actions to create and approve pull requests**.
5. Commit both files.

The workflow runs on every push to the default branch, twice an hour, and on demand. Each run:

- sends the snapshot (`memscan team push`);
- writes every outstanding decision into a fresh checkout (`memscan team apply`);
- commits the result to `memscan/team-decisions` and opens or updates one pull request, or closes it when nothing is outstanding.

A pull request opened with the workflow's own token does not start other workflows, so your checks (including `memscan` itself) would not run on it. Save a GitHub App token or a fine-grained personal access token with write access to contents and pull requests as the secret `MEMSCAN_TEAM_PR_TOKEN`, and the workflow uses that instead.

The branch `memscan/team-decisions` belongs to the workflow. It is rebuilt from the default branch on every run and holds exactly the decisions that are still outstanding, so:

- do not add commits to it by hand; they are overwritten;
- to drop a decision, reopen or reject it on the server, and the next run removes it from the pull request;
- if you close the pull request while approved decisions are outstanding, the next run opens it again.

The job only runs for the default branch, even when started by hand from another one, and it never runs on pull requests.

The same commands work in any CI system. Set `MEMSCAN_TEAM_TOKEN` and `MEMSCAN_TEAM_URL`, run `memscan team push` and `memscan team apply` on the default branch, and commit what changed.

### `[team]` settings

```toml
[team]
url = "https://memory.example.com"   # https only; http is accepted for localhost
repo = "acme/web"                    # the repository's name on the server
branch = "main"                      # the branch the server is told about and decisions are applied to
```

The token is never in the file. It comes from `MEMSCAN_TEAM_TOKEN`, or from the key `memscan team login` saved for that address. A token in the environment is only used when `MEMSCAN_TEAM_URL` says which server it is for.

## Propose

```bash
memscan team login --url https://memory.example.com  # once per machine; asks for your sign-in key
memscan team propose "Use pnpm, not npm." --type convention --path "apps/web/**"
memscan team propose --from claude                   # what Claude Code saved for this repository
memscan team propose --from notes.md --dry-run       # show what would be sent
```

The text is checked against the repository's store and scanned on your machine first. Text the scanner flags is not sent anywhere, and neither is anything holding a credential, whatever the repository's `block-on` setting allows.

The first time, `login` wants the address spelled out with `--url`: the one in `.memscan.toml` could have been changed by a branch you checked out, and your key should not go to an address you have not confirmed.

Agents can propose as they work. In the agent's MCP configuration:

```json
{ "mcpServers": { "memory": { "command": "memscan", "args": ["serve", "--team"] } } }
```

With `--team`, `memory_propose` sends the proposal to the server instead of writing it to the repository's inbox. If the server cannot be reached, the proposal is kept in the inbox, and reaches the server with the next push.

Anyone signed in can also propose from the web app.

## Review

The inbox lists every open proposal, grouped by repository. Each one shows everything a decision covers:

- the text in full, its kind, and which paths and agents it is for;
- any memory it would retire when approved (`supersedes`), by its text;
- who proposed it, through which agent, and from where. For an entry in a repository, the author is what the repository states;
- what the scanner found;
- whether the repository rejected or retired the same text before, so approving it is a deliberate reversal;
- which rules apply and how far each is from being met.

If an entry changes in its repository after it was proposed (its text, its scope, anything in that list), the proposal starts again and earlier reviews are dropped. Reviews are for what is on screen, not for what it later becomes.

- **Approve** records your approval. The proposal is approved when every rule that applies is met.
- **Reject** decides at once. The reason is kept with the rejection in the repository's decision log. Once the repository has recorded it, the same text is proposed again only on request: `memscan team propose --again`, or `memscan add --again` in the repository.
- Text the scanner flags at high severity or above cannot be approved. Neither can text that cannot be shown exactly as it is written, because something in it looks like a credential and is redacted, or it holds invisible characters: reviewers only approve what they can read. Reject it, or fix it in the repository.
- A proposal has to be on screen for a moment before it can be decided, so a held key or a double click never decides the next one unread.
- An administrator can **reopen** a decision that is not on the repository's default branch yet. The reviews are cleared, and the repository's next CI run drops the decision from its pull request.

`J` and `K` move through the list, `A` approves and `R` rejects.

What a proposal's state means:

| State | Meaning |
| --- | --- |
| Waiting for review | No decision yet. |
| Approved, waiting for the repository | Decided. The repository's CI has not picked it up yet. |
| Approved, in a pull request | CI has written it to `memscan/team-decisions`. |
| In effect | It is on the default branch, and agents are told it. |
| Rejected | Decided. Recorded in the repository once its pull request is merged. |
| Withdrawn in the repository | The entry left the repository's inbox before it was approved there. |

If a repository cannot carry a decision out, it says why and the proposal shows the reason: for example, the repository's own scanner blocks the text, or the entry was edited after it was reviewed.

### Roles

| Role | Can |
| --- | --- |
| Member | Read proposals, memory, rules and repository status; propose; manage their own sign-in keys (up to 20). |
| Reviewer | Also approve and reject. |
| Administrator | Also manage people, repositories and rules, reopen decisions, and read and export the audit log. |

### Approval rules

With no rule, a proposal needs one approval from a reviewer who did not propose it.

A rule names repositories (`acme/web`, or a pattern such as `acme/*`), optionally a directory, optionally the reviewers whose approvals count, and how many are needed. When several rules apply to a proposal, all of them must be met.

A rule for a directory covers **everything an agent working in that directory is told**: memory scoped to the directory, memory with a wider or overlapping scope, and memory with no scope at all. Otherwise proposing with a wider scope would step around the rule. To require particular reviewers only for memory about one area, keep that area in its own repository, or scope the rule to the repository.

The person who proposed a memory does not count towards a rule unless the rule says they may. For an entry that came from a repository's inbox, the proposer is the author the repository states, and everyone it has ever stated for that text: sending an entry again under another name does not un-say the first one. That statement is the repository's, not a verified identity. Where the separation has to hold even against someone who can write to the repository, use a rule that needs two approvals.

Approvals are checked against the rules again each time a repository collects its decisions. If an approval no longer meets them, because an approver was disabled or is no longer a reviewer, or a stricter rule was added, the proposal goes back to review instead of to the repository.

## Single sign-on

```toml
[oidc]
issuer = "https://accounts.google.com"
client_id = "..."
client_secret = "..."                 # or MEMSCAN_TEAM_OIDC_SECRET
allowed_domains = ["example.com"]
default_role = "member"
```

Register `<base_url>/auth/oidc/callback` as the redirect URI with your provider. The server uses the authorization code flow with PKCE.

- With `allowed_domains`, anyone the provider vouches for in those domains is added on first sign-in with `default_role` (`member` or `reviewer`; administrators are always made by hand).
- Without it, only people an administrator has already added can sign in.
- The provider has to say the address is verified (`email_verified: true`). Some providers never send that claim, Microsoft Entra ID among them; for those set `require_verified_email = false`, and only where people cannot choose their own address.
- After the first sign-in, an account belongs to that identity at the provider (its issuer and subject), not to whoever later holds the address. If someone's identity is recreated, an administrator runs `memscan-team user unlink EMAIL`.

Sign-in keys keep working alongside single sign-on. They are what `memscan team login` uses.

## Notifications

```toml
[notify]
slack_webhook = "https://hooks.slack.com/services/..."   # or MEMSCAN_TEAM_SLACK_WEBHOOK
webhook = "https://example.com/hooks/memscan"
webhook_secret = "..."                                   # or MEMSCAN_TEAM_WEBHOOK_SECRET
```

Events: `proposal.created`, `proposal.approved`, `proposal.rejected`, `gate.failed`, `gate.recovered`.

The webhook receives JSON such as:

```json
{"at": "2026-12-11T13:37:53Z", "event": "proposal.created", "repo": "acme/web",
 "text": "1 new memory proposal in acme/web to review.", "url": "https://memory.example.com/#/inbox"}
```

With a secret, each delivery carries `X-Memscan-Signature: sha256=<hex>`, the HMAC-SHA256 of the request body. Deliveries are made in the background, retried once, and never hold up a request. Destinations must be `https://`.

## The audit log

Every sign-in, failed sign-in, proposal, review, decision, push, rule change, key and role change is recorded with who did it and when. Rows are only ever added. It names everyone on the server, so only administrators can read it: under **Activity**, as a CSV export there, or with `memscan-team audit`. Cells that a spreadsheet would run as a formula are neutralised in the export.

## What the repository checks

`memscan team apply` treats the server as untrusted input:

- An approval applies only to **exactly what was reviewed**. The server records a digest of everything reviewers are shown: the text to the letter, its kind, scope, expiry, what it replaces, and where it came from. An entry in the repository's inbox must match that digest. A look-alike with different capitalisation, a scope widened after the review, or a `supersedes` added later is skipped, and the server is told why.
- Every approval goes through **the repository's own scan** again, with the approvers' names in the entry. A server cannot get text into `.memory/` that `memscan add` would refuse, in the memory or in who is said to have approved it.
- The repository's **`second-reviewer` setting** still holds: at least one approver must not be the author.
- A rejection **never revokes** memory the repository approved itself.
- Text the repository **rejected or retired** comes back only if the reviewers were told so when they approved it.
- Entries are written only inside `.memory/`, through the same code as `memscan approve`.
- The times written are the server's, so applying the same decisions twice writes the same bytes, and the pull request only changes when the decisions do.
- The decision log never grows past the size it can be read back at, and one run records at most 200 rejections of text the repository never held.
- Nothing a server answers is printed raw or passed on to an agent: `memscan serve --team` tells the agent what happened in fixed sentences.

`memscan team push` never sends an entry that holds a detected credential, in its text or any other field; the snapshot is not what copies a secret to another system. `memscan team push --dry-run` prints exactly what would be sent. Push and apply do nothing on a pull request, whatever its branch is called.

**Where the token may go.** `[team] url` is in a file a pull request can change. So:

- the generated workflow never runs on pull requests, gives each secret only to the steps that use it, and sets `MEMSCAN_TEAM_URL` to the address chosen at `team init`;
- `memscan` refuses to send a token to any other address, does not use a token from the environment at all unless `MEMSCAN_TEAM_URL` is set, and does not follow redirects;
- a key saved by `memscan team login` is only ever sent to the address it was saved for, and `login` does not send a key to an address you have not confirmed.

For stronger separation, store the token as an [environment secret](https://docs.github.com/en/actions/deployment/targeting-different-environments/using-environments-for-deployment) restricted to the default branch.

## What the server protects

- **Sessions.** The cookie is `HttpOnly` and `SameSite=Strict` (and `Secure` with the `__Host-` prefix on https). Every change made from a browser needs the session's CSRF token and must come from the server's own origin. Sessions last twelve hours, and end when the person is disabled or the key that opened them is revoked.
- **Tokens.** Sign-in keys and repository tokens are long random strings, shown once and stored only as SHA-256 hashes. A repository's token can push and read decisions for that repository and nothing else. It cannot review.
- **Untrusted input.** Snapshots and proposals are size-capped, type-checked and scanned again on arrival, before any transaction opens, and a repository sends one snapshot at a time. Text is stored in the form it is shown in: nothing hidden or bidirectional, no terminal escapes, credentials redacted. The web app never uses `innerHTML`, and the content security policy allows scripts and styles from the server only.
- **Requests.** Where a request ends is never open to interpretation: `Transfer-Encoding` is refused, `Content-Length` must be a plain number, and the connection is closed after any request whose body was not read in full. A proxy that reuses connections therefore cannot be made to attach one client's cookie to bytes another client sent.
- **Guessing and flooding.** Failed sign-ins and wrong tokens are rate-limited per address; a valid key always works, so nobody can lock others out. Connections are capped, and each request has a minute to complete. Sign-in callbacks that belong to no sign-in in progress are refused without a row in the audit log.
- **The network.** Requests for another `Host` are refused, which stops DNS rebinding. Outbound requests (identity provider, notifications) go only to `https://` addresses from the settings file and never follow redirects. Text in Slack notifications is escaped, so memory cannot mention a channel or forge a link.

## API

The CLI uses a small JSON API. Send `Authorization: Bearer <token>`.

| Request | Token | Purpose |
| --- | --- | --- |
| `GET /api/v1/whoami` | any | Who this token is. |
| `POST /api/v1/repos/{repo}/snapshot` | that repository's | Replace what is known about the repository. |
| `POST /api/v1/repos/{repo}/proposals` | a person's, or that repository's | Send up to 200 proposals. |
| `GET /api/v1/repos/{repo}/decisions` | that repository's | Every decision not yet on the default branch. |
| `POST /api/v1/repos/{repo}/applied` | that repository's | Report what CI applied and what it skipped, with reasons. |
| `GET /api/health` | none | Liveness. |

The web app uses `/api/...` routes with the session cookie. They accept a person's sign-in key as a bearer token too, for scripting; a repository token is refused there. `/api/events` and `/api/events.csv` are for administrators.

## Limits

- One server process and one SQLite file. That suits an organisation's review traffic; it is not built to be scaled out.
- Decisions reach a repository when its CI next runs: within half an hour with the generated workflow, or at once with **Run workflow**.
- The server shows a repository as of its last push from the default branch.
- GitHub Actions is the only CI the generated workflow targets. The commands themselves work anywhere.
