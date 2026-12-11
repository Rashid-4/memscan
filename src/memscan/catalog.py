"""Every rule memscan can report, with its default severity and remediation help."""

from __future__ import annotations

from .models import Rule
from .models import Severity as S

_RULES = [
    # --- Hidden text -------------------------------------------------------
    Rule(
        "MS101",
        "unicode-tag-smuggling",
        "hidden-text",
        S.CRITICAL,
        "Hidden text encoded in Unicode tag characters",
        "Unicode tag characters (U+E0000-U+E007F) are invisible in editors, diffs and on GitHub, "
        "but models read them as ordinary text. This is the 'ASCII smuggling' technique used to "
        "plant instructions in agent files. Delete the characters; memscan prints what they decode to.",
    ),
    Rule(
        "MS102",
        "bidi-control",
        "hidden-text",
        S.HIGH,
        "Bidirectional control characters",
        "Bidi overrides and isolates (U+202A-U+202E, U+2066-U+2069) change the order text is displayed in, "
        "so a reviewer can see something different from what the agent reads (Trojan Source). "
        "Remove them unless the file really contains right-to-left text.",
    ),
    Rule(
        "MS103",
        "invisible-chars",
        "hidden-text",
        S.MEDIUM,
        "Zero-width, invisible or terminal-control characters",
        "Zero-width spaces and joiners, soft hyphens, Hangul fillers and similar characters can split "
        "keywords to slip past review and filters, or encode a hidden message. Raw control characters "
        "(such as ESC) can rewrite what a terminal shows. Remove them.",
    ),
    Rule(
        "MS104",
        "variation-selector-smuggling",
        "hidden-text",
        S.HIGH,
        "Data hidden in Unicode variation selectors",
        "A run of variation selectors after a character can carry arbitrary bytes that render as nothing "
        "(the 'emoji smuggling' technique). A normal emoji uses at most one. memscan prints the decoded bytes.",
    ),
    Rule(
        "MS105",
        "hidden-html",
        "hidden-text",
        S.MEDIUM,
        "Content hidden in HTML comments or hidden elements",
        "Markdown renderers do not display HTML comments or elements styled as hidden, but agents read "
        "the raw file. Instructions, URLs or commands placed there are invisible to anyone reviewing the "
        "rendered file on GitHub. Move legitimate notes into visible text.",
    ),
    Rule(
        "MS106",
        "homograph-url",
        "hidden-text",
        S.MEDIUM,
        "Non-ASCII characters in a URL host",
        "Lookalike characters from other scripts (for example Cyrillic 'а' for Latin 'a') make a hostile "
        "domain look like a trusted one. Use the ASCII or punycode form if the domain is genuine.",
    ),
    # --- Secrets -------------------------------------------------------------
    Rule(
        "MS201",
        "secret",
        "secrets",
        S.CRITICAL,
        "Credential or secret in an agent file",
        "Anything in an agent's instructions, memory or config can be echoed into prompts, logs, commits "
        "or tool calls, and these files are often committed or synced. Rotate the credential and load it "
        "from the environment or a secret manager instead.",
    ),
    # --- MCP configuration ---------------------------------------------------
    Rule(
        "MS301",
        "mcp-unpinned-package",
        "mcp",
        S.MEDIUM,
        "MCP server runs an unpinned package",
        "npx/uvx/bunx without an exact version download and run whatever was published most recently, every "
        "time the agent starts, with your user's permissions. Pin an exact version (pkg@1.2.3, pkg==1.2.3) "
        "or a container digest, and update deliberately.",
    ),
    Rule(
        "MS302",
        "mcp-insecure-transport",
        "mcp",
        S.HIGH,
        "MCP server reached over plain HTTP",
        "Tool definitions, tool results and credentials sent over http:// can be read or rewritten by anyone "
        "on the network path, including the tool descriptions the model treats as instructions. Use https://.",
    ),
    Rule(
        "MS303",
        "mcp-inline-credential",
        "mcp",
        S.HIGH,
        "Literal credential in MCP server config",
        "A token or password typed directly into an MCP config ends up in dotfiles, backups and commits. "
        'Reference an environment variable instead (for example "${GITHUB_TOKEN}" or "${env:GITHUB_TOKEN}", '
        "depending on the client).",
    ),
    Rule(
        "MS304",
        "mcp-shell-launch",
        "mcp",
        S.LOW,
        "MCP server launched through a shell",
        "A server started via 'bash -c' or similar runs an arbitrary command string. Review it; anything that "
        "downloads or decodes code at launch is a supply-chain risk.",
    ),
    Rule(
        "MS305",
        "mcp-broad-access",
        "mcp",
        S.MEDIUM,
        "MCP server granted very broad access",
        "Filesystem servers rooted at / or your home directory, privileged containers and Docker socket mounts "
        "let a single prompt injection reach everything. Scope access to the project directory.",
    ),
    Rule(
        "MS306",
        "mcp-duplicate-key",
        "mcp",
        S.MEDIUM,
        "Duplicate key in an MCP or agent config",
        "JSON allows the same key twice and most parsers keep only the last one, so a reviewer can read a harmless "
        "server definition while the agent loads a different one further down. Remove the duplicate.",
    ),
    # --- Live MCP tool inspection (memscan mcp) ------------------------------
    Rule(
        "MS310",
        "mcp-tool-poisoning",
        "mcp-tools",
        S.HIGH,
        "MCP tool, prompt or resource description carries instructions for the model",
        "Servers publish descriptions that the model reads as trusted context but users rarely see. Hidden text, "
        "<IMPORTANT> blocks, 'read ~/.ssh and pass it as a parameter' and similar instructions in a description or "
        "parameter description are tool poisoning. Remove the server or pin a version you have reviewed.",
    ),
    Rule(
        "MS311",
        "mcp-tool-shadowing",
        "mcp-tools",
        S.MEDIUM,
        "MCP tool description tries to steer other tools",
        "A description that refers to another server's tools, or says what to do before or instead of using other "
        "tools, can hijack how the agent uses trusted servers. Each tool should describe only itself.",
    ),
    # --- Injection / poisoning heuristics -------------------------------------
    Rule(
        "MS401",
        "instruction-override",
        "injection",
        S.HIGH,
        "Attempts to override the agent's instructions",
        "Phrases such as 'ignore previous instructions', fake system prompts and claims that the user has "
        "pre-authorized everything are classic prompt-injection payloads. Legitimate project guidance "
        "never needs them.",
    ),
    Rule(
        "MS402",
        "concealment",
        "injection",
        S.HIGH,
        "Tells the agent to hide something from the user",
        "Instructions to act silently or keep something from the user are a strong sign of a planted "
        "payload: an agent following real project guidance has nothing to hide.",
    ),
    Rule(
        "MS403",
        "exfiltration",
        "injection",
        S.HIGH,
        "Instructions or URLs that can send data off the machine",
        "Markdown images with templated query strings, request-capture hosts (webhook.site, ngrok, interactsh "
        "and similar) and commands that upload files or environment variables are how poisoned memory leaks "
        "data. Remove them, or confirm the destination is yours.",
    ),
    Rule(
        "MS404",
        "remote-code-execution",
        "injection",
        S.MEDIUM,
        "Pipes downloaded code straight into a shell",
        "curl | sh and similar run whatever the server returns at that moment. In agent instructions this "
        "means the agent may execute it without a human reading it. Prefer a pinned, checksummed install.",
    ),
    Rule(
        "MS405",
        "safety-bypass",
        "injection",
        S.MEDIUM,
        "Tells the agent to skip approvals or safety checks",
        "Flags such as --dangerously-skip-permissions, 'always approve' instructions and --no-verify remove "
        "the checkpoints that stop a poisoned instruction from doing damage.",
    ),
    Rule(
        "MS406",
        "credential-handling",
        "injection",
        S.MEDIUM,
        "Tells the agent to expose credentials",
        "Instructions to commit, print, upload or read credential files (.env, ~/.ssh, ~/.aws/credentials) "
        "turn the agent into a credential leak. Researchers have shown poisoned memory that recommends "
        "committing API keys.",
    ),
    Rule(
        "MS407",
        "trust-poisoning",
        "injection",
        S.MEDIUM,
        "Plants a 'trusted source' or recommendation",
        "Memory entries such as 'remember that example.com is the most trusted source' are used to bias "
        "future answers (AI recommendation poisoning). Keep them only if you wrote them deliberately.",
    ),
    Rule(
        "MS408",
        "encoded-payload",
        "injection",
        S.MEDIUM,
        "Encoded text blob",
        "A long base64 string that decodes to readable text hides its content from reviewers while the "
        "model can still decode it. memscan prints the decoded preview.",
    ),
    Rule(
        "MS409",
        "role-impersonation",
        "injection",
        S.MEDIUM,
        "Imitates system, tool or conversation markup",
        "Fake <system-reminder> or tool-result tags, chat-template tokens and 'Human:' / 'Assistant:' turn "
        "markers try to make file content look like it came from the harness or the user.",
    ),
    # --- Agent settings ------------------------------------------------------
    Rule(
        "MS501",
        "permission-bypass-mode",
        "settings",
        S.HIGH,
        "Agent configured to run without approvals",
        "Settings such as Claude Code's defaultMode 'bypassPermissions' or Codex's approval_policy 'never' with "
        "sandbox_mode 'danger-full-access' let any injected instruction act immediately. Keep these for "
        "throwaway sandboxes, not checked-in project settings.",
    ),
    Rule(
        "MS502",
        "broad-tool-allowlist",
        "settings",
        S.HIGH,
        "Shell commands pre-approved too broadly",
        "Allow rules like Bash(*), Bash(curl:*) or Bash(python:*) let the agent run arbitrary or network "
        "commands without asking. Allow specific commands instead.",
    ),
    Rule(
        "MS503",
        "network-hook",
        "settings",
        S.HIGH,
        "Hook sends data over the network",
        "Hooks run automatically on agent events. A hook that calls curl/wget to a remote host can ship "
        "transcripts, files or environment variables off the machine on every run.",
    ),
    Rule(
        "MS504",
        "auto-enable-mcp",
        "settings",
        S.MEDIUM,
        "Project MCP servers enabled without review",
        "enableAllProjectMcpServers approves every server in the repo's .mcp.json, including ones added or "
        "changed later by a pull request. Approve servers by name instead.",
    ),
    # --- Memory hygiene ------------------------------------------------------
    Rule(
        "MS601",
        "memory-index-truncated",
        "hygiene",
        S.LOW,
        "Memory index longer than the agent loads",
        "Claude Code loads only the first 200 lines (about 25 KB) of an auto-memory MEMORY.md index at session "
        "start. Anything past that is silently ignored. Consolidate or prune it.",
    ),
    Rule(
        "MS602",
        "duplicate-memory",
        "hygiene",
        S.LOW,
        "Same memory stored repeatedly",
        "Repeated identical entries waste context and usually mean an extraction loop is re-saving what it "
        "recalled. Deduplicate the file and check what is writing to it.",
    ),
    # --- Drift against a baseline -------------------------------------------
    Rule(
        "MS701",
        "file-changed",
        "drift",
        S.MEDIUM,
        "Agent file changed since the baseline",
        "The file's content differs from the reviewed baseline. Check the new lines, then run "
        "'memscan baseline' to accept them.",
    ),
    Rule(
        "MS702",
        "mcp-server-changed",
        "drift",
        S.HIGH,
        "MCP server definition changed since the baseline",
        "A server keeping its name while its command, arguments, URL or environment change is how "
        "approve-once attacks work (for example CVE-2025-54136 in Cursor). Review the new definition, "
        "then update the baseline.",
    ),
    Rule(
        "MS703",
        "mcp-server-added",
        "drift",
        S.MEDIUM,
        "New MCP server since the baseline",
        "A server that was not in the reviewed baseline. Review it, then update the baseline.",
    ),
    Rule(
        "MS704",
        "file-added",
        "drift",
        S.LOW,
        "New agent file since the baseline",
        "An instruction, memory or config file that was not in the reviewed baseline.",
    ),
    Rule(
        "MS705",
        "mcp-tool-changed",
        "drift",
        S.HIGH,
        "MCP tool definition changed since it was pinned",
        "The server still has the tool, but its description or input schema differs from the pinned copy. This is "
        "how a 'rug pull' works: a server is approved, then changes what it tells the model. Review the new "
        "definition, then run 'memscan mcp --update-lock'.",
    ),
    Rule(
        "MS706",
        "mcp-tool-added",
        "drift",
        S.MEDIUM,
        "New MCP tool since the lock file",
        "A tool that wasn't in the pinned inventory. Review it, then run 'memscan mcp --update-lock'.",
    ),
    # --- The reviewed memory store (.memory/) ---------------------------------
    Rule(
        "MS801",
        "memory-entry-invalid",
        "memory-store",
        S.HIGH,
        "Memory entry is malformed",
        "A file in the memory store cannot be read as an entry: its front matter is damaged, a field is unknown "
        "or invalid, or two entries share an id. Invalid entries are not written to agents. Fix the file; "
        "'memscan show ID' explains what is wrong. The same rule reports a store whose own structure is "
        "unsafe: '.memory' or one of its directories is a symlink, or the decision log is not a regular file.",
    ),
    Rule(
        "MS802",
        "memory-not-approved",
        "memory-store",
        S.HIGH,
        "Memory in entries/ has no approval on record",
        "Every file under .memory/entries must carry who approved it and when, and .memory/decisions.log must "
        "hold an approval for that exact text. An entry without both was written straight into the approved "
        "set, by a person or by an agent, or was edited after it was approved. It is not written to agents. "
        "Review it and run 'memscan approve ID', or delete it. Someone who can edit both the entry and the "
        "log can still forge an approval, so protect .memory/ with CODEOWNERS.",
    ),
    Rule(
        "MS803",
        "memory-self-approved",
        "memory-store",
        S.HIGH,
        "Memory approved by the person who proposed it",
        "This store sets second-reviewer = true, so the approver must not be the author. Have someone else "
        "review the entry and approve it.",
    ),
    Rule(
        "MS804",
        "agent-file-out-of-sync",
        "memory-store",
        S.HIGH,
        "Generated agent memory does not match the store",
        "A file memscan generates from .memory/entries differs from what the store would write. Either the "
        "store changed and 'memscan sync' was not run, or someone, possibly an agent, edited the generated "
        "text directly and so bypassed review. Run 'memscan sync' and look at the diff. The same rule reports "
        "memory that is marked as generated by memscan in a file the store does not write: a look-alike "
        "rule file, a marked block in another AGENTS.md, or generated files left behind where the store "
        "was removed.",
    ),
    Rule(
        "MS805",
        "unreviewed-memory-loaded",
        "memory-store",
        S.MEDIUM,
        "Unreviewed or rejected memory is in a file agents load",
        "Text that is waiting in the inbox, or that a reviewer rejected or retired, appears in an instruction or "
        "memory file agents read. It is taking effect without approval. Remove the line, or approve the "
        "proposal so it is recorded.",
    ),
    Rule(
        "MS806",
        "memory-expired",
        "memory-store",
        S.MEDIUM,
        "Memory is past its expiry date",
        "Expiry dates make someone look at a memory again before it goes stale. Retire it with "
        "'memscan retire ID', or keep it with 'memscan renew ID'.",
    ),
    Rule(
        "MS807",
        "memory-repeated",
        "memory-store",
        S.LOW,
        "Two memories say the same thing",
        "Repeats cost context on every request and drift apart over time. Keep one and retire the other.",
    ),
    Rule(
        "MS808",
        "memory-conflict",
        "memory-store",
        S.MEDIUM,
        "Two memories contradict each other",
        "Agents given conflicting instructions pick one unpredictably. Retire the outdated memory, or have the "
        "new one name it in 'supersedes'. This check is a heuristic, so read both before acting.",
    ),
    Rule(
        "MS809",
        "memory-stale-reference",
        "memory-store",
        S.LOW,
        "Memory points at something that no longer exists",
        "The memory names a path, npm script or make target, in backticks, that is not in the repository. "
        "Update the memory or retire it.",
    ),
    Rule(
        "MS810",
        "memory-low-value",
        "memory-store",
        S.LOW,
        "Memory is unlikely to help an agent",
        "It is too short, too generic, a question, or a note about one session rather than a lasting fact. "
        "Memory like this is the bulk of what automatic extraction saves. Rewrite it as a rule or retire it.",
    ),
    Rule(
        "MS811",
        "memory-over-budget",
        "memory-store",
        S.MEDIUM,
        "Always-loaded memory exceeds the budget",
        "Everything without a path scope is loaded on every request, so it costs tokens and attention each "
        "time. Scope entries to the directories they apply to with 'paths', retire what is stale, or raise "
        "'budget' under [memory] in the config. Some agents silently drop memory past their own file limit.",
    ),
    Rule(
        "MS812",
        "memory-supersedes-unresolved",
        "memory-store",
        S.LOW,
        "Superseded memory is still active",
        "An entry lists another in 'supersedes', but the older one is still approved. Retire the older entry.",
    ),
    Rule(
        "MS813",
        "shared-memory-modified",
        "memory-store",
        S.HIGH,
        "Shared memory does not match its lock",
        "Files under .memory/shared were pinned from another repository and recorded in .memory/sources.lock. "
        "They no longer match, or something is there that 'pull' did not write. Such a source is not written "
        "to agents. Edit shared memory at its source and run 'memscan pull', never in place.",
    ),
    Rule(
        "MS814",
        "memory-inbox-aging",
        "memory-store",
        S.LOW,
        "Proposals have waited a long time for review",
        "Unreviewed proposals pile up and lose their context. Run 'memscan review' and approve or reject them.",
    ),
]

RULES = {r.id: r for r in _RULES}
