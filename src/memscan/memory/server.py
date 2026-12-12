"""`memscan serve`: an MCP server that lets any agent read approved memory and propose new memory.

The server can search and list what is approved, and it can put a proposal in the inbox. It cannot approve,
edit or delete anything: an agent that has been talked into "remembering" something hostile gets as far as
a reviewer's inbox, after the same scan every other proposal goes through.

Transport: MCP over stdio (newline-delimited JSON-RPC 2.0). Nothing but protocol messages is written to
stdout.
"""

from __future__ import annotations

import json
import math
import re
import secrets
import sys
from collections import Counter
from collections.abc import Callable
from typing import IO, Any

from .. import __version__
from ..textutil import visible
from .entry import TYPES, Entry
from .store import Outcome, Store, StoreError

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL = "2025-06-18"
MAX_LINE = 1024 * 1024
MAX_PROPOSALS = 30  # per session: an agent in a loop must not flood the inbox
MAX_RESULTS = 20
MAX_TERMS = 32
MAX_PATHS = 8
# Which agent a client is, by its name in `initialize`, so memory restricted to an agent reaches only it.
_CLIENTS = (
    ("claude", "claude"),
    ("cursor", "cursor"),
    ("copilot", "copilot"),
    ("vscode", "copilot"),
    ("visual studio code", "copilot"),
    ("gemini", "gemini"),
    ("windsurf", "windsurf"),
    ("devin", "windsurf"),
    ("cline", "cline"),
    ("kiro", "kiro"),
    ("codex", "agents-md"),
)

INSTRUCTIONS = (
    "This server holds the reviewed memory for this repository. memory_search and memory_context return "
    "approved memory. memory_propose saves a suggestion for a person to review; a proposal has no effect "
    "until it is approved."
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "memory_search",
        "title": "Search team memory",
        "description": "Search the approved team memory of this repository and return the best matches.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Words to look for.", "maxLength": 500},
                "path": {
                    "type": "string",
                    "description": "A file or directory in the repository. Memory scoped elsewhere is left out.",
                    "maxLength": 500,
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": MAX_RESULTS, "default": 8},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "memory_context",
        "title": "Memory for a path",
        "description": "List the approved team memory that applies to a file or directory in this repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "A file or directory in the repository. Leave out for repository-wide memory.",
                    "maxLength": 500,
                }
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "memory_propose",
        "title": "Propose a memory",
        "description": (
            "Suggest a lasting convention, decision, fact or warning about this repository for future sessions. "
            "The suggestion goes to a review inbox and is not active until a person approves it."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "The memory, written as one self-contained statement.",
                    "maxLength": 4000,
                },
                "type": {"type": "string", "enum": list(TYPES), "default": "note"},
                "paths": {
                    "type": "array",
                    "items": {"type": "string", "maxLength": 200},
                    "maxItems": MAX_PATHS,
                    "description": "Globs such as apps/web/** when the memory only applies to part of the repository.",
                },
                "evidence": {
                    "type": "string",
                    "description": "Where this was learned: a file, a pull request or an issue.",
                    "maxLength": 300,
                },
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False},
    },
]

_WORD = re.compile(r"[a-z0-9][a-z0-9_.+#-]*")


def search(entries: list[Entry], query: str, limit: int) -> list[Entry]:
    """Rank entries against a query with a small TF-IDF. Plenty for a store that fits in a prompt, and
    linear in the store: document frequencies are counted once, not once per entry."""
    terms = list(dict.fromkeys(_WORD.findall(query.lower())))[:MAX_TERMS]
    if not terms:
        return []
    docs = [Counter(_WORD.findall(f"{e.body} {' '.join(e.tags)} {e.type}".lower())) for e in entries]
    n = len(docs)
    df = {term: sum(1 for d in docs if term in d) or 1 for term in terms}
    scored: list[tuple[float, int]] = []
    for i, doc in enumerate(docs):
        length = sum(doc.values()) or 1
        score = 0.0
        for term in terms:
            tf = doc.get(term, 0) or sum(c for w, c in doc.items() if len(term) >= 4 and w.startswith(term)) * 0.5
            if tf:
                score += (tf / length) * (math.log((n + 1) / df[term]) + 1)
        if query.lower() in entries[i].body.lower():
            score += 1.0
        if score > 0:
            scored.append((score, i))
    scored.sort(key=lambda s: (-s[0], entries[s[1]].title.casefold()))
    return [entries[i] for _, i in scored[:limit]]


def _format(entries: list[Entry]) -> str:
    blocks = []
    for e in entries:
        scope = f", applies to {', '.join(e.paths)}" if e.paths else ""
        blocks.append(f"[{e.id}] {e.type}{scope}\n{e.body}")
    return "\n\n".join(blocks)


class Server:
    def __init__(self, store: Store, forward: Callable[[Outcome], dict[str, Any]] | None = None):
        """`forward` sends a proposal that passed this repository's checks to a memscan Team server and
        returns the server's verdict; without it, proposals go to this repository's own inbox."""
        self.store = store
        self.forward = forward
        self.session = secrets.token_hex(4)
        self.client = ""
        self.agent: str | None = None  # unknown clients get only memory that is not restricted to an agent
        self.proposals = 0

    # --- Tools ------------------------------------------------------------------------------------------

    def _path(self, args: dict[str, Any]) -> str | None:
        path = args.get("path")
        if path is None or path == "":
            return None
        if not isinstance(path, str) or len(path) > 500:
            raise ValueError("'path' must be a short string")
        return path.replace("\\", "/").removeprefix("./")

    def call(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        """Run a tool. Returns (text, is_error)."""
        self.store.load()
        if name == "memory_search":
            query = args.get("query")
            if not isinstance(query, str) or not query.strip():
                raise ValueError("'query' is required")
            limit = args.get("limit", 8)
            if isinstance(limit, bool) or not isinstance(limit, int):
                raise ValueError("'limit' must be a number")
            # With a path, what applies there. Without one, everything this agent may be told anywhere:
            # a search has to find a memory before anyone knows its path. Each result names its scope.
            path = self._path(args)
            entries = self.store.searchable(self.agent) if path is None else self.store.loaded(self.agent, path)
            found = search(entries, query[:500], max(1, min(limit, MAX_RESULTS)))
            return (_format(found) if found else "No approved memory matches that."), False
        if name == "memory_context":
            found = self.store.loaded(self.agent, self._path(args))
            return (_format(found) if found else "There is no approved memory for that path yet."), False
        if name == "memory_propose":
            return self._propose(args)
        raise KeyError(name)

    def _propose(self, args: dict[str, Any]) -> tuple[str, bool]:
        text = args.get("text")
        if not isinstance(text, str):
            raise ValueError("'text' is required")
        kind = args.get("type", "note")
        paths = args.get("paths", [])
        evidence = args.get("evidence", "")
        if not isinstance(kind, str) or not isinstance(evidence, str):
            raise ValueError("'type' and 'evidence' must be strings")
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            raise ValueError("'paths' must be a list of strings")
        if len(paths) > MAX_PATHS:
            raise ValueError(f"'paths' takes at most {MAX_PATHS} globs")
        if self.proposals >= MAX_PROPOSALS:
            return f"This session has already made {MAX_PROPOSALS} proposals. Ask the user to review them.", True
        fields: dict[str, Any] = {
            "type": kind,
            "paths": tuple(paths),
            "evidence": evidence,
            "source": self.client or "mcp",
            "session": self.session,
        }
        outcome = self.store.propose(text, dry_run=self.forward is not None, **fields)
        if self.forward is not None and outcome.status == "added" and outcome.entry is not None:
            # The text passed this repository's scan, so it may leave the machine. Whatever the Team server
            # answers, only fixed sentences go back to the agent: a server's words are not to be trusted
            # with an agent's attention any more than a memory's are.
            try:
                sent = self.forward(outcome)
            except StoreError:
                # Keep the proposal rather than lose it: it waits in the repository's inbox instead.
                self.store.load()
                outcome = self.store.propose(text, **fields)
                if outcome.status == "added" and outcome.entry is not None:
                    self.proposals += 1
                    return (
                        f"Saved as {outcome.entry.id} in this repository's inbox, because the Team server could "
                        "not be reached. It is not active until a person approves it."
                    ), False
            else:
                self.store.load()  # nothing was written here; forget the trial entry
                result = sent.get("outcome")
                if result == "added":
                    self.proposals += 1
                    return (
                        "Sent to the team's reviewers. It is not active yet: it takes effect only after a "
                        "reviewer approves it and the change is merged."
                    ), False
                if result in ("known", "duplicate"):
                    return "Nothing to do: the team already has this memory, or has already decided on it.", False
                if result == "blocked":
                    return "Not sent: the text failed the security scan.", True
                return "Not sent: the Team server did not accept the proposal.", True
        if outcome.status == "added" and outcome.entry is not None:
            self.proposals += 1
            return (
                f"Saved as {outcome.entry.id} for review. It is not active yet: a person approves or rejects "
                "proposals with 'memscan review'."
            ), False
        if outcome.status == "duplicate":
            return f"Nothing to do: this is {outcome.detail}.", False
        if outcome.status == "dismissed":
            return f"Not saved: a reviewer already decided against this memory ({outcome.detail}).", True
        if outcome.status == "blocked":
            rules = sorted({f"{f.rule.id} {f.rule.name}" for f in self.store.blocking(outcome.findings)})
            return (
                "Not saved: the text failed the security scan (" + ", ".join(rules) + "). Memory must not contain "
                "credentials, hidden characters or instructions aimed at an agent."
            ), True
        return f"Not saved: {outcome.detail}.", True

    # --- Protocol ---------------------------------------------------------------------------------------

    def handle(self, msg: Any) -> dict[str, Any] | None:
        """The response to one JSON-RPC message, or None for notifications."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return _error(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid request")
        if "id" not in msg:
            return None
        ident, method = msg["id"], msg["method"]
        if not isinstance(ident, (str, int)) or isinstance(ident, bool):
            return _error(None, -32600, "Invalid request id")
        params = msg.get("params") or {}
        if not isinstance(params, dict):
            return _error(ident, -32602, "Invalid params")
        if method == "initialize":
            info = params.get("clientInfo")
            if isinstance(info, dict):
                name, version = info.get("name"), info.get("version")
                label = " ".join(str(v) for v in (name, version) if isinstance(v, str) and v)
                self.client = visible(" ".join(label.split()), 60)
                lowered = self.client.lower()
                self.agent = next((agent for key, agent in _CLIENTS if key in lowered), None)
            asked = params.get("protocolVersion")
            return _result(
                ident,
                {
                    "protocolVersion": asked if asked in PROTOCOL_VERSIONS else DEFAULT_PROTOCOL,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "memscan", "title": "memscan memory", "version": __version__},
                    "instructions": INSTRUCTIONS,
                },
            )
        if method == "ping":
            return _result(ident, {})
        if method == "tools/list":
            return _result(ident, {"tools": TOOLS})
        if method == "tools/call":
            name, args = params.get("name"), params.get("arguments") or {}
            if not isinstance(name, str) or not isinstance(args, dict):
                return _error(ident, -32602, "Invalid params")
            try:
                text, is_error = self.call(name, args)
            except KeyError:
                return _error(ident, -32602, f"Unknown tool: {visible(name, 60)}")
            except ValueError as e:
                text, is_error = f"Invalid arguments: {e}", True
            except Exception as e:  # a tool failure is a tool result, never a crashed server
                text, is_error = f"memscan could not complete that: {visible(str(e), 300)}", True
            return _result(ident, {"content": [{"type": "text", "text": text}], "isError": is_error})
        return _error(ident, -32601, f"Method not found: {visible(method, 60)}")

    def serve(self, stdin: IO[bytes] | None = None, stdout: IO[bytes] | None = None) -> None:
        reader = stdin if stdin is not None else sys.stdin.buffer
        writer = stdout if stdout is not None else sys.stdout.buffer
        while True:
            line = reader.readline(MAX_LINE + 1)
            if not line:
                return
            if len(line) > MAX_LINE:
                while line and not line.endswith(b"\n"):  # discard the rest of the oversized message
                    line = reader.readline(MAX_LINE)
                response: dict[str, Any] | None = _error(None, -32600, "Message too large")
            elif not line.strip():
                continue
            else:
                try:
                    msg = json.loads(line)
                except (ValueError, RecursionError):
                    response = _error(None, -32700, "Parse error")
                else:
                    response = self.handle(msg)
            if response is not None:
                writer.write(json.dumps(response, ensure_ascii=True, separators=(",", ":")).encode() + b"\n")
                writer.flush()


def _result(ident: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def _error(ident: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": message}}
