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
cp team/team.example.toml team.toml       # then set base_url and data in it
memscan-team --config team.toml user add ada@example.com --name "Ada Lovelace" --role admin
memscan-team --config team.toml serve
```

Start from [`team/team.example.toml`](../team/team.example.toml), and set at least `base_url` and `data` before the first command: the example's `data` is `/var/lib/memscan-team`, which an ordinary user cannot create, and `user add` says so and stops. Every command takes `--config`. The settings file is what says where the database is, so a command without it is refused instead of starting a second, empty database wherever it was run.

`user add` prints that person's first sign-in key, once.

**Signing in.** Open `base_url` in a browser, paste the sign-in key and press **Sign in**. That is all a person needs; send them the address and their key over a channel you trust. The same key works for `memscan team login` on their machine and as a bearer token for the [API](#api). With [single sign-on](#single-sign-on) set up, the page also offers **Continue with single sign-on**.

| Setting | Meaning |
| --- | --- |
| `base_url` | The address people and CI use, such as `https://memory.example.com`. Requests for any other `Host` are refused (except a health check, see [Running it](#running-it)). |
| `data` | Directory for `team.sqlite3` and its write-ahead log. A relative path starts at the settings file, not at the directory a command is run from. Back it up; it is the only state. |
| `host`, `port` | What to listen on. Default `127.0.0.1:8770`. |
| `trust_proxy` | Take the client address from the last entry of `X-Forwarded-For`, the one your proxy appends. Set it when, and only when, every request comes through one proxy of your own. Without it, behind a proxy, every client shares one rate limit. |
| `[oidc]` | Single sign-on. See below. |
| `[notify]` | Slack and webhook notifications. See below. |

**Put a TLS-terminating reverse proxy in front of it** (Caddy, nginx, your platform's load balancer). With an `https://` `base_url` the session cookie is `Secure` and host-bound, and HSTS is sent. The server itself speaks plain HTTP and should listen on the loopback interface or a private network only.

With Docker, from the repository root:

```bash
docker build -f team/Dockerfile -t memscan-team .
docker run -d --name memscan-team -p 127.0.0.1:8770:8770 -v memscan-team-data:/data \
  -v "$PWD/team.toml:/etc/memscan-team/team.toml:ro" memscan-team
docker exec memscan-team memscan-team --config /etc/memscan-team/team.toml user add ada@example.com --role admin
```

In that `team.toml`, set `host = "0.0.0.0"` and `data = "/data"`, and leave `port` at 8770: the image's health check asks there (publish it on another port with `-p` if you need to). `docker stop` sends `SIGTERM`, which stops the server cleanly.

### Administration from the command line

Everything an administrator does to people and repositories in the web app can also be done on the server itself, with no account and while the server is running. Each command is written to the audit log as `cli`.

```bash
memscan-team --config team.toml user list                        # everyone: role, active or disabled, number of keys
memscan-team --config team.toml user role grace@example.com reviewer
memscan-team --config team.toml user disable grace@example.com   # sessions end, keys are refused; 'user enable' undoes it
memscan-team --config team.toml user key ada@example.com         # another sign-in key for someone
memscan-team --config team.toml user keys ada@example.com        # their keys, each with a number
memscan-team --config team.toml user revoke ada@example.com 7    # revoke key number 7; sessions it opened end
memscan-team --config team.toml user repos mei@example.com 'acme/web' 'acme/tools-*'   # the repositories they may work in
memscan-team --config team.toml user unlink ada@example.com      # let a new single sign-on identity claim the account
memscan-team --config team.toml repo add acme/web                # connect a repository, print its CI token
memscan-team --config team.toml repo list
memscan-team --config team.toml repo token acme/web              # a new CI token; the old one stops working at once
memscan-team --config team.toml repo remove acme/web --yes       # disconnect: its proposals and reviews here are deleted
memscan-team --config team.toml audit > audit.csv                # the audit log as CSV
```

The last administrator cannot be disabled or demoted. A person is never deleted, only disabled, so that the audit log and the reviews they gave keep their name. Approval rules are managed in the web app or through the [API](#api).

### Running it

- **Stopping.** `SIGTERM` (what `docker stop`, Kubernetes and systemd send) and `SIGINT` (Ctrl-C) stop the server cleanly: it takes no new requests, gives the ones under way ten seconds to finish, folds the write-ahead log into `team.sqlite3`, logs one line (`memscan Team stopped (SIGTERM): every request under way had finished.`) and exits with status 0. Settings are read at start-up only: restart the server to apply a change. `SIGHUP` does not reload them; the server logs that and carries on.
- **Start-up errors** are one line and exit status 2: a port already in use, a `host` that is not an address of the machine, a data directory that cannot be written, a database written by a newer version.
- **Health checks.** `GET /api/health` answers `{"ok": true, "status": "ok"}` when the process is up and its database can be written to, and `503` when it cannot (a full or read-only disk). It is the one request that does not have to name the server: it is also answered when `Host` is an IP address, which is how a load balancer, Docker and a Kubernetes probe ask. A check that sends some other *name* in `Host` must be set to send `base_url`'s host instead; names are refused so that a page cannot reach the server by pointing its own domain at it.
- **Logs** go to standard error: one line for each request (time, client address, method, path, status), a traceback for an internal error, and one line when a notification could not be delivered or single sign-on cannot reach its provider.

### Backup, restore and upgrade

The database is `team.sqlite3` **and** the files beside it, `team.sqlite3-wal` and `team.sqlite3-shm`. While the server runs, recent changes are in the `-wal` file and reach `team.sqlite3` only now and then. **Copying `team.sqlite3` alone while the server is running gives you an old database**: it can be missing every proposal of the last hours and still open without complaint.

- **Back up while it runs** with SQLite's own online backup, which reads a consistent copy through the write-ahead log:

  ```bash
  sqlite3 /var/lib/memscan-team/team.sqlite3 ".backup '/backups/team-2026-12-12.sqlite3'"
  ```

  The result is one file that is whole. Without the `sqlite3` tool: `python3 -c "import sqlite3,sys; a=sqlite3.connect(sys.argv[1]); b=sqlite3.connect(sys.argv[2]); a.backup(b); b.close(); a.close()" team.sqlite3 backup.sqlite3`.
- **Or stop the server first** (`SIGTERM`), then copy `team.sqlite3`. A clean stop leaves that one file complete. If `-wal` is still there (the server was killed), copy all three files together.
- **Restore:** stop the server; move the old `team.sqlite3`, `team.sqlite3-wal` and `team.sqlite3-shm` out of the data directory (a leftover `-wal` from another database would be applied to the restored one); copy the backup in as `team.sqlite3`, readable by the server's user only; start the server. People, keys, repository tokens, rules, proposals and the audit log are as they were when the backup was taken. Sessions that were open then are valid again until they expire; decisions made since are gone from the server, but anything a repository already merged is still in the repository, and its next push tells the server so.
- **Upgrade:** take a backup, stop the server, install the new version, start it. A database from an older version is brought up to date when the server (or any `memscan-team` command) first opens it, in one transaction, and says so on standard error: `brought the database up to date (schema 2 to 3)`. After that an older version refuses to open it (`was written by a newer memscan Team`), so **going back means restoring the backup** taken before the upgrade. Upgrade `memscan` in the repositories' CI in step with the server: the generated workflow pins the version it was written with.

Losing the database loses pending proposals, rules, people and the audit log, but no memory: everything approved is in the repositories.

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

A CI job usually checks out a commit by itself (a detached HEAD), so git cannot say which branch it is. `memscan` then goes by what the CI system says: GitHub Actions, GitLab CI, Jenkins, CircleCI, Bitbucket Pipelines, Buildkite and Azure Pipelines are understood, including their way of saying that a job is for a pull or merge request, which never counts as the default branch. Where nothing says which branch a detached checkout is, `push` and `apply` stop with an error instead of guessing; run the step only for the default branch and pass `--any-branch`.

A snapshot holds at most 5000 memories and 500 entries waiting in the inbox for one repository. When a repository has more, the server says how many it left out and `memscan team push` prints it; the rest of the inbox follows with later pushes, as the first entries are decided.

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

With `--team`, `memory_propose` sends the proposal to the server instead of writing it to the repository's inbox. If the server cannot be reached, the proposal is kept in the inbox, and reaches the server with the next push. The same happens for someone who has not run `memscan team login` on their machine: the agent still gets its memory tools, proposals go to the inbox, and `memscan` says so once when it starts.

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
- **Reject** decides at once. The reason (up to 300 characters) is kept, whole, with the rejection in the repository's decision log. Once the repository has recorded it, the same text is proposed again only on request: `memscan team propose --again`, or `memscan add --again` in the repository.
- Text the scanner flags at high severity or above cannot be approved. Neither can text that cannot be shown exactly as it is written, because something in it looks like a credential and is redacted, or it holds invisible characters: reviewers only approve what they can read. Reject it, or fix it in the repository.
- A proposal has to be on screen for a moment before it can be decided, so a held key or a double click never decides the next one unread.
- An administrator can **reopen** a decision that is not on the repository's default branch yet. The reviews are cleared, and the repository's next CI run drops the decision from its pull request.

`J` and `K` move through the list, `A` approves, `R` rejects and `E` edits.

### Editing a proposal

A proposal that was sent to the server (from the web app, `memscan team propose` or an agent) can be changed while it waits for review: its text, its kind, the paths it is for, and a date on which it expires. A reviewer, an administrator or one of its proposers may do it, with **Edit** on the proposal or `E`.

An edit does what a changed entry in a repository does. The result is a new proposal with a new number: it is scanned again, the reviews of the earlier text are dropped, and it has to be read before it can be decided. Text the scanner flags is refused and the proposal is left as it was. Whoever edits becomes its author, and everyone who wrote an earlier version stays one of its proposers, so nobody can edit a proposal and then be the one approval it needs. The audit log records `proposal.edited` with who did it and which proposal it replaced.

An expiry set in an edit reaches the repository with `memscan-cli` newer than 0.3.0 in its CI. Version 0.3.0 does not know that a proposal sent to the server can carry one: it leaves that decision out, says why (`the decision does not match what was reviewed`), and the proposal shows the reason here until the repository is upgraded. Edits to the text, kind and paths work with 0.3.0.

A proposal that is an entry in a repository's inbox is not edited here, because the repository is where that entry lives: change it there, and the next push brings the change (and starts its review again).

What a proposal's state means:

| State | Meaning |
| --- | --- |
| Waiting for review | No decision yet. |
| Approved, waiting for the repository | Decided. The repository's CI has not picked it up yet. |
| Approved, in a pull request | CI has written it to `memscan/team-decisions`. |
| In effect | It is on the default branch, and agents are told it. |
| Rejected | Decided. Recorded in the repository once its pull request is merged. |
| Rejected here, but in effect in the repository | Reviewers rejected it here, and the repository approved the same text itself (`memscan approve`, merged). Git is the source of truth, so its agents are told it. The proposal says so, and the audit log records `proposal.overridden`. Retire the memory in the repository if it should go. |
| Withdrawn in the repository | The entry left the repository's inbox before it was approved there. |
| Approved (or rejected), but the repository skipped it | The repository's CI could not carry the decision out, and says why: its own scanner blocks the text, the entry was edited after it was reviewed, its `second-reviewer` setting was not met. The decision is not in its pull request. It is tried again on every run, so fix the cause in the repository, or have an administrator reopen the proposal. |

The inbox and the memory search fetch a hundred at a time. Each says how many there are in all and offers **Show more**; the number beside **Inbox** is always the number waiting, not the number fetched.

### Roles

| Role | Can |
| --- | --- |
| Member | Read proposals, memory, rules and repository status; propose; edit what they proposed while it waits; manage their own sign-in keys (up to 20). |
| Reviewer | Also approve, reject and edit proposals. |
| Administrator | Also manage people (roles, repositories, keys), repositories and rules, reopen decisions, and read and export the audit log. |

All of it within the repositories that person may work in; see below.

### Who may work in which repository

Each person has a list of repositories they may work in, as names or patterns: `acme/web`, `acme/*`, or `*` for all, which is what everyone starts with. Administrators always have all of them.

For someone who may not work in a repository, it is not there. Its proposals are not in their inbox or its counts, its memory is not in their search, it is not in their list of repositories, and they cannot propose to it, review in it or edit in it. Asking for one of its proposals by number gives the answer a number that was never used gives (`404`, "no such proposal"), so nothing can be learned by trying numbers. The totals on every page count only what that person can see, and approval rules for repositories they cannot see are not shown to them.

An administrator sets it under **People → Manage**, or with `memscan-team user repos EMAIL PATTERN...`, and every change is in the audit log (`user.access`). An approval counts only while the reviewer who gave it may still work in that repository, and an approval rule cannot name a reviewer who may not work in any repository it covers.

Under **People → Manage** an administrator also sees that person's sign-in keys (what each is called, when it was made and last used, never the key itself) and can revoke one.

### Approval rules

With no rule, a proposal needs one approval from a reviewer who did not propose it.

A rule names repositories (`acme/web`, or a pattern such as `acme/*`), optionally a directory, optionally the reviewers whose approvals count, and how many are needed. When several rules apply to a proposal, all of them must be met.

A rule for a directory covers **everything an agent working in that directory is told**: memory scoped to the directory, memory with a wider or overlapping scope, and memory with no scope at all. Otherwise proposing with a wider scope would step around the rule. To require particular reviewers only for memory about one area, keep that area in its own repository, or scope the rule to the repository.

A rule can be changed in place (**Rules → Edit**): it keeps its number, the change is checked exactly as a new rule is, and the audit log records what it was (`rule.changed`). Open proposals are looked at again afterwards.

A rule can only name people who can approve: reviewers and administrators who are not disabled. A rule that named anyone else could never be met, so it is refused, as is a rule with a field the server does not know (a misspelt `min_approvals` must not become a rule that needs one approval).

The person who proposed a memory does not count towards a rule unless the rule says they may. Where several rules apply and one of them lets the proposer approve, their approval is taken and counts towards that rule only; the others still need someone else. For an entry that came from a repository's inbox, the proposer is the author the repository states, and everyone it has ever stated for that text: sending an entry again under another name does not un-say the first one. That statement is the repository's, not a verified identity. Where the separation has to hold even against someone who can write to the repository, use a rule that needs two approvals.

Approvals are checked against the rules again each time a repository collects its decisions. If an approval no longer meets them, because an approver was disabled or is no longer a reviewer, or a stricter rule was added, the proposal goes back to review instead of to the repository.

It works the other way too. When a rule is removed, or someone's role changes, every open proposal is checked again, and one whose approvals now meet its rules is approved there and then (the audit log says `its approvals now meet the rules`). Nothing waits for a review that nobody has left to give.

## Single sign-on

```toml
[oidc]
issuer = "https://accounts.google.com"
client_id = "..."
client_secret = "..."                 # or MEMSCAN_TEAM_OIDC_SECRET
allowed_domains = ["example.com"]
default_role = "member"
```

Register `<base_url>/auth/oidc/callback` as the redirect URI with your provider, as a confidential web application (one with a client secret). The server uses the authorization code flow with PKCE and asks for the scopes `openid email profile`.

The settings are checked when the server starts, as far as that is possible without asking the provider: all three of `issuer`, `client_id` and `client_secret` must be there, `issuer` must be an `https://` address, `allowed_domains` holds domain names such as `example.com`, and an `[oidc]` table with nothing in it is an error, not single sign-on switched off. What can only be found out by asking (the provider is unreachable, or is not the issuer it says) shows the person a failed sign-in and puts a line in the server's log: `memscan-team: single sign-on is not working: ...`.

- With `allowed_domains`, anyone the provider vouches for in those domains is added on first sign-in with `default_role` (`member` or `reviewer`; administrators are always made by hand).
- `allowed_domains` is also a limit: nobody outside those domains signs in through the provider, **including someone an administrator added by hand**. A contractor with another address signs in with a sign-in key. This is deliberate. With a provider that many organisations share (Google, Microsoft), the domain list is the only thing that says which of its accounts are yours, and an account added by hand must not be a way around it.
- Without it, only people an administrator has already added can sign in.
- The provider has to say the address is verified (`email_verified: true`). Some providers never send that claim, Microsoft Entra ID among them; for those set `require_verified_email = false`, and only where people cannot choose their own address.
- After the first sign-in, an account belongs to that identity at the provider (its issuer and subject), not to whoever later holds the address. A different identity with the same address is refused before anything else is looked at, so its groups cannot change the account's role or have it disabled. If someone's identity is recreated, an administrator runs `memscan-team user unlink EMAIL`.

Sign-in keys keep working alongside single sign-on, unless you set `require` (below). They are what `memscan team login` uses.

### Groups and roles from the provider

```toml
[oidc]
issuer = "https://login.example.com"
client_id = "..."
client_secret = "..."
allowed_domains = ["example.com"]
groups_claim = "groups"        # the claim in the ID token that lists a person's groups
create_accounts = true         # add someone with a mapped group, in an allowed domain, on first sign-in
require = true                 # people sign in through the provider only

[oidc.roles]                   # group name = role
"memory-admins" = "admin"
"tech-leads" = "reviewer"
"engineering" = "member"
```

With `groups_claim` set, the provider's groups decide who gets in and as what, at every sign-in:

- A person's role becomes the highest one any of their groups maps to. A change is in the audit log as made by `sso`.
- Someone none of whose groups is mapped is refused. If they have an account, it is disabled, its sessions end and its sign-in keys are revoked (`user.shut_out`). When a group vouches for them again, the account is enabled again at their next sign-in; an account an administrator disabled by hand stays disabled whatever the groups say.
- Without `create_accounts`, only people an administrator has already added can sign in, as before. With it, a person with a mapped group **and** an address in `allowed_domains` gets an account on their first sign-in, with the role their groups give. `create_accounts` needs `allowed_domains`: with a provider that other organisations use too, the domain is what says an account is yours.
- The only administrator is never demoted or shut out by a sign-in, so the server always has someone who can run it. If their groups stop saying administrator, that sign-in is refused (they are not let in with a role the provider did not give), the audit log says so (`user.kept`), and the fix is at the provider: map one of their groups to `admin`, or make someone else an administrator first.
- Groups decide whether someone gets in and their role, not which repositories they may work in. An account made at a first sign-in starts with every repository, like any new account; an administrator narrows it under **People → Manage**.
- The claim is read with care: it must be a list of names (one name as plain text is taken as a list of one). Anything else is no groups. At most 1000 names of at most 200 characters are read, and `[oidc.roles]` may name 200 groups. Names are compared exactly.

`require = true` makes the provider the only way in for people: the sign-in page offers single sign-on and nothing else, and a person's sign-in key is refused everywhere, in the browser and as a bearer token. Removing someone at the provider then ends their access when their session does, twelve hours at most. A repository's CI token is not a person's key and works as before. Two things follow: `memscan team login` and `memscan team propose` cannot be used on such a server (people propose in the web app, or with `memscan add` in the repository, whose next push brings the entry to the inbox; `memscan serve --team` keeps agents' proposals in the repository's inbox in the same way), and the first administrator is made with `memscan-team user add EMAIL --role admin` and then signs in through the provider.

All of these settings are checked when the server starts: `groups_claim` and `[oidc.roles]` go together, every role is `admin`, `reviewer` or `member`, and `create_accounts` and `require` are `true` or `false`.

## Notifications

```toml
[notify]
slack_webhook = "https://hooks.slack.com/services/..."   # or MEMSCAN_TEAM_SLACK_WEBHOOK
webhook = "https://example.com/hooks/memscan"
webhook_secret = "..."                                   # or MEMSCAN_TEAM_WEBHOOK_SECRET
```

`[notify]` also takes `stale_days` (7 unless you set it; 0 turns it off): how many days a repository may go without pushing a snapshot before that is reported.

| Event | Sent when |
| --- | --- |
| `proposal.created` | New proposals arrived for a repository. |
| `proposal.approved`, `proposal.rejected` | A proposal was decided. |
| `proposal.skipped` | A repository's CI could not carry a decision out. The text carries its reason, and `url` leads to the proposal. Sent once for each new reason, not on every run. |
| `proposal.overridden` | A repository approved, itself, a text that reviewers rejected here, and its agents are told it. Sent once. |
| `gate.failed`, `gate.recovered` | A repository's scan started failing, or passes again. |
| `repo.stale` | A repository has not pushed a snapshot for `stale_days` (or was connected and never pushed for that long): what the server shows for it may be out of date, and decisions are not reaching it. Sent once; its next push clears it, and only then can it be reported again. The server looks every fifteen minutes. |

A repository that has gone quiet is also marked on the **Repositories** page and on its own page, with how long it has been.

The webhook receives JSON such as:

```json
{"at": "2026-12-11T13:37:53Z", "event": "proposal.created", "repo": "acme/web",
 "text": "1 new memory proposal in acme/web to review.", "url": "https://memory.example.com/#/inbox"}
```

With a secret, each delivery carries `X-Memscan-Signature: sha256=<hex>`, the HMAC-SHA256 of the request body. Deliveries are made in the background, retried once, and never hold up a request. Destinations must be `https://`.

## The audit log

Every sign-in, failed sign-in, proposal, review, decision, push, rule change, key and role change is recorded with who did it and when. That includes proposals that arrive from a repository's inbox with a push (`proposal.created`, by `ci:<repository>`), decisions the server takes itself (`system`), and everything done with `memscan-team` on the server (`cli`). A failed sign-in records the address it came from (the connection's, or the one your proxy reports with `trust_proxy`) and, when the key exists but its owner is disabled, whose key it was; a key is never written down. Changes to who may work where (`user.access`), edits to proposals (`proposal.edited`) and rules (`rule.changed`), what single sign-on did to an account (`sso` as the actor; `user.shut_out`) and a repository reported as quiet (`repo.stale`) are all there too. Proposals and rules keep their numbers for ever: `#12` and `rule 3` always mean the same thing, also after they are gone. Rows are only ever added. It names everyone on the server, so only administrators can read it: under **Activity**, as a CSV export there, or with `memscan-team audit`. Cells that a spreadsheet would run as a formula are neutralised in the export.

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

A token that no longer works is told why: a repository token that was replaced or whose repository was disconnected, a sign-in key that was revoked or whose account is disabled. The answer goes by the kind of token that was sent, never by whether it once existed.

The web app uses `/api/...` routes with the session cookie. They accept a person's sign-in key as a bearer token too, for scripting; a repository token is refused there.

| Request | Who | Purpose |
| --- | --- | --- |
| `POST /api/session` `{"key": "..."}` | anyone | Sign in a browser: sets the session cookie and returns `csrf`. `DELETE` signs out. |
| `GET /api/overview` | any person | Every repository with its scan state and counts. |
| `GET /api/proposals?status=&repo=&limit=&before=` | any person | One page of proposals, newest first, with `total` and `more`. `status` is `open` (the default), `decided`, `all` or one state; `limit` is at most 200; `before` is the id of the last proposal already fetched. |
| `GET /api/proposals/{id}` | any person | One proposal. |
| `POST /api/proposals/{id}/review` `{"verdict": "approve" or "reject", "comment": "..."}` | reviewer | Record a review. |
| `POST /api/proposals/{id}/reopen` `{}` | administrator | Undo a decision that is not on the default branch yet. |
| `POST /api/proposals/{id}/edit` `{"text", "type", "paths", "expires"}` (any of them) | a reviewer, an administrator, or one of its proposers | Change a proposal that is waiting for review; the answer is the new proposal. |
| `GET /api/memories?q=&repo=&limit=&offset=` | any person | One page of the memory in effect that matches, with `total`. |
| `GET /api/repos/{repo}` | any person | One repository: its memory, scan findings, agent files and MCP servers. |
| `POST /api/repos` `{"slug": "acme/web"}` | administrator | Connect a repository; returns its token once. |
| `POST /api/repos/{repo}/token` `{}` | administrator | A new token; the old one stops working. |
| `DELETE /api/repos/{repo}` | administrator | Disconnect it; its proposals and reviews are deleted. |
| `GET /api/rules` | any person | The approval rules. |
| `POST /api/rules` `{"repo", "path", "reviewers", "min_approvals", "allow_self", "note"}` | administrator | Add a rule. |
| `POST /api/rules/{id}` (the whole rule, as when adding) | administrator | Change a rule in place. It keeps its number. |
| `DELETE /api/rules/{id}` | administrator | Remove a rule. |
| `GET /api/users` | administrator | Everyone, with role, state and number of keys. |
| `POST /api/users` `{"email", "name", "role"}` | administrator | Add a person; returns their first key once. |
| `POST /api/users/{id}` `{"role": ...}`, `{"disabled": true}` or `{"repos": ["acme/*"]}` | administrator | Change a role, disable or enable, or say which repositories they may work in. |
| `GET /api/users/{id}/keys` | administrator | That person's sign-in keys: label, created, last used. Never a key. |
| `POST /api/users/{id}/keys` `{"label": "..."}` | that person, or an administrator | A new sign-in key, returned once. |
| `GET /api/keys`, `DELETE /api/keys/{id}` | any person | Your own keys; revoke one. An administrator may revoke anyone's. |
| `GET /api/events?limit=&before=`, `GET /api/events.csv` | administrator | The audit log, and its export. |

With a bearer token nothing else is needed. With the session cookie, as a browser sends it, every request that changes something must also carry the header `X-Memscan-CSRF` with the `csrf` value that `POST /api/session` (or `GET /api/config`) returned, and must come from the server's own origin. A request body is JSON with `Content-Type: application/json`; `{}` where there is nothing to say. Errors are `{"ok": false, "error": "..."}` with a fitting status, also for a method the server does not support.

## Limits

- One server process and one SQLite file. That suits an organisation's review traffic; it is not built to be scaled out.
- Decisions reach a repository when its CI next runs: within half an hour with the generated workflow, or at once with **Run workflow**.
- The server shows a repository as of its last push from the default branch.
- GitHub Actions is the only CI the generated workflow targets. The commands themselves work anywhere.
- Within the repositories a reviewer may work in, any reviewer can reject any proposal; rules decide whose approvals count, not who may reject.
- A proposal that is an entry in a repository's inbox is edited in the repository, not on the server.
- Single sign-on groups set a person's role, not the repositories they may work in.
- A session opened through single sign-on lasts up to twelve hours. Removing someone at the provider does not end a session that is already open; disabling them on the server does, at once.
