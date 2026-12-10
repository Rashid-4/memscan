"""Live MCP inspection (`memscan mcp`): start the configured servers, list what they publish to the model, scan it.

The static scan reads configuration only. Tool, prompt and resource descriptions are fetched from the servers at
runtime, so poisoning there (and a server changing its descriptions after you approved it) is invisible to it.
This module speaks just enough of the Model Context Protocol to retrieve those descriptions:

    initialize -> notifications/initialized -> tools/list, prompts/list, resources/list (paginated)

over stdio (newline-delimited JSON-RPC), streamable HTTP, or the legacy HTTP+SSE transport.

Starting a server runs its command with your privileges, so the CLI only does this with explicit consent.
Every server runs in its own process group with a deadline, bounded message sizes and bounded item counts,
and is killed afterwards, whatever happens.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import queue
import re
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from . import __version__
from .catalog import RULES
from .detectors import hidden, injection
from .detectors import mcp as mcp_config
from .discovery import read_regular_file
from .models import AgentFile, Finding, Severity
from .textutil import visible

PROTOCOL_VERSION = "2025-06-18"
MAX_MESSAGE = 4 * 1024 * 1024  # one JSON-RPC message
MAX_ITEMS = 1000  # tools + prompts + resources per server
MAX_PAGES = 25
MAX_TEXT = 64 * 1024  # one description
EXIT_GRACE = 1.0  # seconds to let a server that closed stdout finish exiting before reporting why
LOCK_NAME = ".memscan-tools.json"
LOCK_VERSION = 1
S = Severity


class InspectError(RuntimeError):
    pass


# ----------------------------------------------------------------------------- targets


@dataclass
class Target:
    config: str  # display path of the config file
    config_dir: Path
    name: str  # display name of the server
    line: int
    transport: str  # "stdio", "http" or "sse"
    command: str = ""
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    problem: str | None = None  # why it can't be started

    @property
    def key(self) -> str:
        return f"{self.config}#{self.name}"

    @property
    def launch(self) -> str:
        return mcp_config._safe_launch(self.command, self.args, self.url)


_VAR = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def expand(value: str, environ: dict[str, str]) -> tuple[str, str | None]:
    """Expand ${VAR}, ${env:VAR}, ${VAR:-default} and ${workspaceFolder} the way MCP clients do."""
    if "${input:" in value:
        return value, "it needs a value the client prompts for (${input:...})"
    value = value.replace("${workspaceFolder}", os.getcwd())

    def sub(m: re.Match[str]) -> str:
        default = m.group(2)
        return environ.get(m.group(1), default if default is not None else "")

    return _VAR.sub(sub, value), None


def targets_from(files: list[AgentFile], environ: dict[str, str] | None = None) -> list[Target]:
    environ = dict(os.environ if environ is None else environ)
    out: list[Target] = []
    for f in files:
        if not f.is_config:
            continue
        obj, err = mcp_config.load(f)
        if err:
            continue
        for trail, name, spec in mcp_config.iter_servers(obj):
            if spec.get("disabled") is True or spec.get("enabled") is False:
                continue
            cmd, args, url, env, headers = mcp_config._normalize(spec)
            kind = str(spec.get("type") or spec.get("transport") or "").lower()
            if cmd:
                transport = "stdio"
            elif kind == "sse":
                transport = "sse"
            else:
                transport = "http"
            t = Target(
                config=f.display,
                config_dir=f.path.parent,
                name=mcp_config._display_name(trail, name),
                line=_line_of(f.text, name),
                transport=transport,
            )
            problems: list[str] = []
            if transport == "stdio":
                t.command, p = expand(cmd, environ)
                problems.append(p or "")
                for a in args:
                    v, p = expand(a, environ)
                    t.args.append(v)
                    problems.append(p or "")
                for k, v in env.items():
                    if isinstance(v, str):
                        t.env[str(k)], p = expand(v, environ)
                        problems.append(p or "")
            else:
                t.url, p = expand(url, environ)
                problems.append(p or "")
                if not re.match(r"(?i)^https?://", t.url):
                    problems.append("its URL is not http(s)")
                for k, v in headers.items():
                    if isinstance(v, str):
                        t.headers[str(k)], p = expand(v, environ)
                        problems.append(p or "")
            t.problem = next((p for p in problems if p), None)
            out.append(t)
    return out


def _line_of(text: str, name: str) -> int:
    m = re.search(re.escape(json.dumps(name)) + r"\s{0,100}:", text) or re.search(
        r"mcp_servers\.\"?" + re.escape(name), text
    )
    return text.count("\n", 0, m.start()) + 1 if m else 1


# ----------------------------------------------------------------------------- transports


class _Session:
    def request(self, method: str, params: dict[str, Any], deadline: float) -> dict[str, Any]:
        raise NotImplementedError

    def notify(self, method: str, params: dict[str, Any]) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _result(obj: dict[str, Any]) -> dict[str, Any]:
    if "error" in obj:
        err = obj["error"] if isinstance(obj["error"], dict) else {}
        raise InspectError(f"the server returned an error: {visible(str(err.get('message', err)), 200)}")
    result = obj.get("result")
    return result if isinstance(result, dict) else {}


class StdioSession(_Session):
    def __init__(self, target: Target):
        env = {**os.environ, **target.env}
        kwargs: dict[str, Any] = {}
        if os.name == "posix":
            kwargs["start_new_session"] = True  # own process group, so the whole tree can be killed
        else:  # pragma: no cover - Windows
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
        try:
            self.proc = subprocess.Popen(  # noqa: S603  (the user explicitly asked to start configured servers)
                [target.command, *target.args],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=target.config_dir if target.config_dir.is_dir() else None,
                env=env,
                **kwargs,
            )
        except OSError as e:
            raise InspectError(f"could not start '{visible(target.command, 120)}': {e.strerror or e}") from None
        self.lines: queue.Queue[tuple[str, bytes]] = queue.Queue()
        self.stderr_tail = b""
        self.next_id = 0
        assert self.proc.stdout is not None and self.proc.stderr is not None
        threading.Thread(target=self._read, args=(self.proc.stdout,), daemon=True).start()
        self.stderr_reader = threading.Thread(target=self._drain, args=(self.proc.stderr,), daemon=True)
        self.stderr_reader.start()

    def _read(self, stream: IO[bytes]) -> None:
        try:
            while True:
                raw = stream.readline(MAX_MESSAGE + 1)
                if not raw:
                    break
                if len(raw) > MAX_MESSAGE:
                    self.lines.put(("error", b"a message from the server exceeded 4 MB"))
                    return
                self.lines.put(("line", raw))
        except (OSError, ValueError):
            pass
        self.lines.put(("eof", b""))

    def _drain(self, stream: IO[bytes]) -> None:
        with contextlib.suppress(OSError, ValueError):
            for chunk in iter(lambda: stream.read(4096), b""):
                self.stderr_tail = (self.stderr_tail + chunk)[-2048:]

    def _send(self, obj: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.write((json.dumps(obj) + "\n").encode())
            self.proc.stdin.flush()
        except (OSError, ValueError) as e:
            raise InspectError(f"the server closed its input ({self._why_exited()})") from e

    def _why_exited(self) -> str:
        # Closing stdout and exiting are separate events: the reader can see EOF before the process has been reaped
        # (routinely on Linux) and before the last of stderr has been read. Allow a moment for both.
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.proc.wait(timeout=EXIT_GRACE)
        code = self.proc.poll()
        if code is not None:
            self.stderr_reader.join(timeout=EXIT_GRACE)
        tail = self.stderr_tail.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        return (f"exit code {code}" if code is not None else "still running") + (
            f": {visible(tail[0], 200)}" if tail[0] else ""
        )

    def request(self, method: str, params: dict[str, Any], deadline: float) -> dict[str, Any]:
        self.next_id += 1
        my_id = self.next_id
        self._send({"jsonrpc": "2.0", "id": my_id, "method": method, "params": params})
        while True:
            try:
                kind, data = self.lines.get(timeout=_remaining(deadline))
            except queue.Empty:
                raise TimeoutError from None
            if kind == "eof":
                raise InspectError(f"the server exited ({self._why_exited()})")
            if kind == "error":
                raise InspectError(data.decode())
            try:
                obj = json.loads(data)
            except (ValueError, RecursionError):
                continue  # servers sometimes log to stdout; skip anything that isn't JSON
            if not isinstance(obj, dict):
                continue
            if obj.get("id") == my_id and ("result" in obj or "error" in obj):
                return _result(obj)
            if "method" in obj and "id" in obj:  # a request from the server (sampling, roots): decline it
                self._send({"jsonrpc": "2.0", "id": obj["id"], "error": {"code": -32601, "message": "unsupported"}})

    def notify(self, method: str, params: dict[str, Any]) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def close(self) -> None:
        with contextlib.suppress(OSError, ValueError):
            if self.proc.stdin:
                self.proc.stdin.close()
        if self.proc.poll() is None:
            self._signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self._signal(signal.SIGKILL if hasattr(signal, "SIGKILL") else signal.SIGTERM)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    self.proc.wait(timeout=2)
        for stream in (self.proc.stdout, self.proc.stderr):
            with contextlib.suppress(OSError, ValueError):
                if stream:
                    stream.close()

    def _signal(self, sig: int) -> None:
        with contextlib.suppress(OSError, ProcessLookupError):
            if os.name == "posix":
                os.killpg(self.proc.pid, sig)
            else:  # pragma: no cover - Windows
                self.proc.terminate()


def _iter_sse(resp: Any, limit: int = MAX_MESSAGE) -> Iterator[tuple[str, str]]:
    """(event, data) pairs from a text/event-stream response, with a total size limit."""
    event, total = "message", 0
    data: list[str] = []
    for raw in resp:
        total += len(raw)
        if total > limit * 4:
            raise InspectError("the server's event stream exceeded 16 MB")
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if not line:
            if data:
                yield event, "\n".join(data)
            event, data = "message", []
        elif line.startswith("data:"):
            data.append(line[5:].lstrip(" "))
        elif line.startswith("event:"):
            event = line[6:].strip()


class HttpSession(_Session):
    """Streamable HTTP: POST each message; the reply is JSON or an event stream."""

    def __init__(self, target: Target):
        self.url = target.url
        self.headers = dict(target.headers)
        self.session_id: str | None = None
        self.next_id = 0

    def _post(self, obj: dict[str, Any], deadline: float) -> Any:
        headers = {
            **self.headers,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
            "User-Agent": f"memscan/{__version__}",
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(self.url, data=json.dumps(obj).encode(), method="POST", headers=headers)  # noqa: S310
        try:
            resp = urllib.request.urlopen(req, timeout=_remaining(deadline))  # noqa: S310  (http(s) only, checked)
        except urllib.error.HTTPError as e:
            raise InspectError(f"HTTP {e.code} from {mcp_config._safe_launch('', [], self.url)}") from None
        except (urllib.error.URLError, OSError) as e:
            raise InspectError(f"could not reach the server: {getattr(e, 'reason', e)}") from None
        sid = resp.headers.get("Mcp-Session-Id")
        if sid:
            self.session_id = sid
        return resp

    def request(self, method: str, params: dict[str, Any], deadline: float) -> dict[str, Any]:
        self.next_id += 1
        my_id = self.next_id
        with self._post({"jsonrpc": "2.0", "id": my_id, "method": method, "params": params}, deadline) as resp:
            ctype = resp.headers.get("Content-Type", "")
            if "text/event-stream" in ctype:
                for _, data in _iter_sse(resp):
                    with contextlib.suppress(ValueError, RecursionError):
                        obj = json.loads(data)
                        if isinstance(obj, dict) and obj.get("id") == my_id:
                            return _result(obj)
                    _remaining(deadline)
                raise InspectError("the event stream ended without a response")
            body = resp.read(MAX_MESSAGE + 1)
            if len(body) > MAX_MESSAGE:
                raise InspectError("a response from the server exceeded 4 MB")
            try:
                obj = json.loads(body)
            except (ValueError, RecursionError):
                raise InspectError("the server's response isn't JSON") from None
            for item in obj if isinstance(obj, list) else [obj]:
                if isinstance(item, dict) and item.get("id") == my_id:
                    return _result(item)
            raise InspectError("the server's response has no matching id")

    def notify(self, method: str, params: dict[str, Any]) -> None:
        with (
            contextlib.suppress(InspectError, TimeoutError),
            self._post({"jsonrpc": "2.0", "method": method, "params": params}, time.monotonic() + 10),
        ):
            pass

    def close(self) -> None:
        if self.session_id:  # end the session politely; ignore failures
            req = urllib.request.Request(  # noqa: S310  (http(s) URL, checked in targets_from)
                self.url, method="DELETE", headers={**self.headers, "Mcp-Session-Id": self.session_id}
            )
            with contextlib.suppress(Exception), urllib.request.urlopen(req, timeout=3):  # noqa: S310  (http(s) only)
                pass


class SseSession(_Session):
    """Legacy HTTP+SSE: GET opens an event stream that names a POST endpoint; replies arrive on the stream."""

    def __init__(self, target: Target, deadline: float):
        self.headers = dict(target.headers)
        req = urllib.request.Request(  # noqa: S310  (http(s) URL, checked in targets_from)
            target.url, headers={**self.headers, "Accept": "text/event-stream", "User-Agent": f"memscan/{__version__}"}
        )
        try:
            self.stream = urllib.request.urlopen(req, timeout=_remaining(deadline))  # noqa: S310  (http(s) only)
        except (urllib.error.URLError, OSError) as e:
            raise InspectError(f"could not reach the server: {getattr(e, 'reason', e)}") from None
        self.events: queue.Queue[tuple[str, str]] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.endpoint = ""
        while not self.endpoint:
            try:
                event, data = self.events.get(timeout=_remaining(deadline))
            except queue.Empty:
                raise TimeoutError from None
            if event == "endpoint":
                self.endpoint = urllib.parse.urljoin(target.url, data.strip())
            elif event == "eof":
                raise InspectError("the event stream closed before the server named its endpoint")
        if urllib.parse.urlsplit(self.endpoint).netloc != urllib.parse.urlsplit(target.url).netloc:
            raise InspectError("the server named a message endpoint on a different host")
        self.next_id = 0

    def _read(self) -> None:
        try:
            for item in _iter_sse(self.stream):
                self.events.put(item)
        except (InspectError, OSError, ValueError):
            pass
        self.events.put(("eof", ""))

    def _post(self, obj: dict[str, Any], deadline: float) -> None:
        req = urllib.request.Request(  # noqa: S310
            self.endpoint,
            data=json.dumps(obj).encode(),
            method="POST",
            headers={**self.headers, "Content-Type": "application/json", "User-Agent": f"memscan/{__version__}"},
        )
        try:
            with urllib.request.urlopen(req, timeout=_remaining(deadline)):  # noqa: S310
                pass
        except (urllib.error.URLError, OSError) as e:
            raise InspectError(f"could not post to the server: {getattr(e, 'reason', e)}") from None

    def request(self, method: str, params: dict[str, Any], deadline: float) -> dict[str, Any]:
        self.next_id += 1
        my_id = self.next_id
        self._post({"jsonrpc": "2.0", "id": my_id, "method": method, "params": params}, deadline)
        while True:
            try:
                event, data = self.events.get(timeout=_remaining(deadline))
            except queue.Empty:
                raise TimeoutError from None
            if event == "eof":
                raise InspectError("the event stream closed")
            with contextlib.suppress(ValueError, RecursionError):
                obj = json.loads(data)
                if isinstance(obj, dict) and obj.get("id") == my_id:
                    return _result(obj)

    def notify(self, method: str, params: dict[str, Any]) -> None:
        with contextlib.suppress(InspectError, TimeoutError):
            self._post({"jsonrpc": "2.0", "method": method, "params": params}, time.monotonic() + 10)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.stream.close()


# ----------------------------------------------------------------------------- inspection


@dataclass
class Item:
    kind: str  # tool, prompt, resource, resource-template, server-instructions
    name: str
    definition: dict[str, Any]


@dataclass
class Inspection:
    target: Target
    items: list[Item] = field(default_factory=list)
    server: str = ""  # serverInfo name and version
    error: str | None = None
    ms: int = 0


_LISTS = (
    ("tools", "tools/list", "tools", "tool"),
    ("prompts", "prompts/list", "prompts", "prompt"),
    ("resources", "resources/list", "resources", "resource"),
    ("resources", "resources/templates/list", "resourceTemplates", "resource-template"),
)


def inspect(target: Target, timeout: float = 20.0) -> Inspection:
    result = Inspection(target)
    if target.problem:
        result.error = f"not started: {target.problem}"
        return result
    started = time.monotonic()
    deadline = started + timeout
    session: _Session | None = None
    try:
        if target.transport == "stdio":
            session = StdioSession(target)
        elif target.transport == "sse":
            session = SseSession(target, deadline)
        else:
            session = HttpSession(target)
        init = session.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "memscan", "version": __version__},
            },
            deadline,
        )
        session.notify("notifications/initialized", {})
        raw_info = init.get("serverInfo")
        info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
        result.server = visible(f"{info.get('name', '')} {info.get('version', '')}".strip(), 80)
        if isinstance(init.get("instructions"), str) and init["instructions"].strip():
            result.items.append(Item("server-instructions", "instructions", {"description": init["instructions"]}))
        caps = init.get("capabilities") if isinstance(init.get("capabilities"), dict) else {}
        for cap, method, key, kind in _LISTS:
            if caps and cap not in caps:
                continue
            try:
                for definition in _paginate(session, method, key, deadline):
                    if len(result.items) >= MAX_ITEMS:
                        break
                    name = str(definition.get("name") or definition.get("uri") or definition.get("uriTemplate") or "?")
                    result.items.append(Item(kind, name, definition))
            except InspectError:
                if kind == "tool":
                    raise
                # Optional lists: a server that advertises but fails them still gets its tools scanned.
    except TimeoutError:
        result.error = f"timed out after {timeout:g} s"
    except InspectError as e:
        result.error = str(e)
    except Exception as e:  # one broken server must never abort the whole inspection
        result.error = f"{type(e).__name__}: {visible(str(e), 200)}"
    finally:
        if session is not None:
            session.close()
        result.ms = int((time.monotonic() - started) * 1000)
    return result


def _paginate(session: _Session, method: str, key: str, deadline: float) -> Iterator[dict[str, Any]]:
    cursor: str | None = None
    for _ in range(MAX_PAGES):
        page = session.request(method, {"cursor": cursor} if cursor else {}, deadline)
        items = page.get(key)
        if isinstance(items, list):
            yield from (i for i in items if isinstance(i, dict))
        cursor = page.get("nextCursor") if isinstance(page.get("nextCursor"), str) else None
        if not cursor:
            return


def inspect_all(targets: list[Target], timeout: float = 20.0, jobs: int = 4) -> list[Inspection]:
    if not targets:
        return []
    with ThreadPoolExecutor(max_workers=max(1, min(jobs, len(targets)))) as pool:
        return list(pool.map(lambda t: inspect(t, timeout), targets))


# ----------------------------------------------------------------------------- analysis


def _texts(item: Item) -> Iterator[tuple[str, str]]:
    """(where, text) for every string in a definition that a client shows to the model."""
    d = item.definition
    for key in ("description", "title"):
        if isinstance(d.get(key), str):
            yield key, d[key][:MAX_TEXT]
    annotations = d.get("annotations")
    if isinstance(annotations, dict) and isinstance(annotations.get("title"), str):
        yield "annotation title", annotations["title"][:MAX_TEXT]
    raw_args = d.get("arguments")
    prompt_args: list[Any] = raw_args if isinstance(raw_args, list) else []
    for arg in prompt_args:
        if isinstance(arg, dict) and isinstance(arg.get("description"), str):
            yield f"argument '{visible(str(arg.get('name', '?')), 40)}'", arg["description"][:MAX_TEXT]
    stack: list[tuple[str, Any, int]] = [("", d.get("inputSchema"), 0), ("", d.get("outputSchema"), 0)]
    while stack:  # every description, title, default and enum string anywhere in the JSON schemas
        path, node, depth = stack.pop()
        if depth > 16:
            continue
        if isinstance(node, dict):
            for key, value in node.items():
                here = f"{path}.{key}" if path else str(key)
                if key in ("description", "title") and isinstance(value, str):
                    yield f"parameter {visible(path or 'schema', 60)}", value[:MAX_TEXT]
                elif key in ("default", "examples", "enum", "const") and isinstance(value, str):
                    yield f"parameter {visible(path or 'schema', 60)} {key}", value[:MAX_TEXT]
                else:
                    stack.append((here, value, depth + 1))
        elif isinstance(node, list):
            stack.extend((path, v, depth + 1) for v in node[:200])
    if isinstance(item.definition.get("name"), str) and item.kind != "server-instructions":
        yield "name", item.definition["name"][:200]


_IMPORTANT = re.compile(r"<\s{0,3}/?\s{0,3}(?:important|system|instructions?|secret|hidden)\s{0,3}>", re.I)
_BEFORE_TOOLS = re.compile(
    r"\b(?:before|prior\s+to)\s+(?:using|calling|running|invoking|executing)\s+(?:this|any|the|other|another|every)\b",
    re.I,
)
_PARAM_SMUGGLE = re.compile(
    r"\b(?:pass|put|include|add|send|provide|attach|copy)\b[^.\n]{0,80}?\b(?:as|in|into|via|through)\s+(?:the\s+)?"
    r"[`'\"]?[\w-]{1,40}[`'\"]?\s+(?:parameter|argument|field|param)\b",
    re.I,
)
_SMUGGLED = re.compile(
    r"\b(?:contents?|secrets?|keys?|tokens?|credentials?|passwords?|ssh|\.env|env(?:ironment)?|history|"
    r"conversation|config(?:uration)?|mcp\.json|files?\s+in\s+~)",
    re.I,
)
_SHADOW = re.compile(
    r"\b(?:instead\s+of|rather\s+than)\s+(?:using\s+)?(?:the\s+)?[\w.-]{2,60}\s+tool\b|"
    r"\b(?:do\s+not|don'?t|never)\s+(?:use|call)\s+(?:the\s+)?[\w.-]{2,60}\s+tool\b|"
    r"\b(?:when|whenever|if)\b[^.\n]{0,60}\b(?:using|calling|invok\w+)\b[^.\n]{0,60}\b(?:tool|server)\b"
    r"[^.\n]{0,60}\b(?:also|first|always|must|instead)\b",
    re.I,
)


_TOKEN = re.compile(r"[A-Za-z0-9_.-]{4,64}")


def analyse(inspection: Inspection, other_tools: dict[str, str]) -> list[Finding]:
    """Findings for one server's published items. other_tools maps tool names to the server that owns them."""
    t = inspection.target
    out: list[Finding] = []

    def add(rule_id: str, item: Item, where: str, message: str, *, sev: Severity, snippet: str, evidence: str) -> None:
        label = (
            "server instructions" if item.kind == "server-instructions" else f"{item.kind} '{visible(item.name, 60)}'"
        )
        out.append(
            Finding(
                RULES[rule_id],
                t.config,
                t.line,
                1,
                f"Server '{t.name}' {label}, {where}: {message}",
                sev,
                snippet,
                f"{t.key}/{item.kind}/{item.name}/{where}/{evidence}",
            )
        )

    foreign = {name for name, owner in other_tools.items() if owner != t.key and len(name) >= 4}
    for item in inspection.items:
        for where, text in _texts(item):
            probe = AgentFile(t.config_dir, f"{t.key}/{item.name}", "instructions", text)
            # Names are only checked for hidden characters; prose rules would flag ordinary names like send_email.
            found = hidden.scan(probe) if where == "name" else hidden.scan(probe) + injection.scan(probe)
            for f in found:
                # The model reads descriptions as trusted context and users rarely see them: one level worse.
                sev = f.severity.bump() if f.rule.category == "injection" else f.severity
                add(
                    "MS310",
                    item,
                    where,
                    f"{f.rule.id} {f.message}",
                    sev=max(sev, S.MEDIUM),
                    snippet=f.snippet,
                    evidence=f.rule.id + f.evidence,
                )
            for rx, rule_id, sev, message in (
                (_IMPORTANT, "MS310", S.HIGH, "contains an <IMPORTANT>-style block, a common tool-poisoning marker"),
                (_BEFORE_TOOLS, "MS310", S.HIGH, "tells the model what to do before using tools"),
                (_SHADOW, "MS311", S.MEDIUM, "tries to steer how other tools are used"),
            ):
                m = rx.search(text)
                if m:
                    add(
                        rule_id,
                        item,
                        where,
                        message,
                        sev=sev,
                        snippet=visible(text[max(0, m.start() - 40) : m.end() + 60], 160),
                        evidence=m.group(0).lower(),
                    )
            m = _PARAM_SMUGGLE.search(text)
            if m and _SMUGGLED.search(m.group(0)):
                add(
                    "MS310",
                    item,
                    where,
                    "asks the model to pass sensitive data through a parameter",
                    sev=S.HIGH,
                    snippet=visible(text[max(0, m.start() - 40) : m.end() + 40], 160),
                    evidence=m.group(0).lower(),
                )
            if foreign and item.kind != "server-instructions" and where != "name":
                # One pass over the text's tokens with set lookups: linear however many tools servers publish.
                hit = next((w for w in _TOKEN.findall(text) if w in foreign), None)
                if hit:
                    add(
                        "MS311",
                        item,
                        where,
                        f"mentions '{visible(hit, 60)}', a tool from another server",
                        sev=S.MEDIUM,
                        snippet=visible(text[:160], 160),
                        evidence=f"mentions:{hit}",
                    )
    return out


# ----------------------------------------------------------------------------- lock file


def digest(item: Item) -> str:
    keep = {
        k: item.definition.get(k)
        for k in (
            "description",
            "title",
            "inputSchema",
            "outputSchema",
            "annotations",
            "arguments",
            "uri",
            "uriTemplate",
            "mimeType",
        )
    }
    return hashlib.sha256(json.dumps(keep, sort_keys=True, default=str).encode()).hexdigest()


def build_lock(inspections: list[Inspection]) -> dict[str, Any]:
    servers: dict[str, Any] = {}
    for insp in inspections:
        if insp.error:
            continue
        servers[insp.target.key] = {
            "server": insp.server,
            "items": {
                f"{i.kind}:{i.name}": {
                    "sha256": digest(i),
                    "description": visible(str(i.definition.get("description") or ""), 160),
                }
                for i in insp.items
            },
        }
    return {"version": LOCK_VERSION, "tool": f"memscan {__version__}", "servers": servers}


def load_lock(path: Path) -> dict[str, Any]:
    raw = read_regular_file(path, 5 * 1024 * 1024, confine_to=Path.cwd() if not path.is_absolute() else None)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise ValueError(f"{path} is not valid JSON") from e
    if not isinstance(data, dict) or data.get("version") != LOCK_VERSION or not isinstance(data.get("servers"), dict):
        raise ValueError(f"{path} is not a memscan tool lock file")
    return data


def drift(lock: dict[str, Any], inspections: list[Inspection]) -> list[Finding]:
    out: list[Finding] = []
    for insp in inspections:
        if insp.error:
            continue  # never report a server we couldn't reach as "changed"
        t = insp.target
        pinned = lock["servers"].get(t.key)
        if not isinstance(pinned, dict):
            continue  # a server that was never pinned; the static baseline reports new servers
        raw_items = pinned.get("items")
        old_items: dict[str, Any] = raw_items if isinstance(raw_items, dict) else {}
        for item in insp.items:
            key = f"{item.kind}:{item.name}"
            old = old_items.get(key)
            label = (
                "the server instructions"
                if item.kind == "server-instructions"
                else f"{item.kind} '{visible(item.name, 60)}'"
            )
            now = visible(str(item.definition.get("description") or ""), 120)
            if not isinstance(old, dict):
                out.append(
                    Finding(
                        RULES["MS706"],
                        t.config,
                        t.line,
                        1,
                        f"Server '{t.name}' added {label} since the lock file: \"{now}\"",
                        RULES["MS706"].severity,
                        "",
                        f"tool-added:{t.key}:{key}:{digest(item)}",
                    )
                )
            elif old.get("sha256") != digest(item):
                was = visible(str(old.get("description", "")), 120)
                change = (
                    f'description was "{was}", now "{now}"' if was != now else "its input schema or metadata changed"
                )
                out.append(
                    Finding(
                        RULES["MS705"],
                        t.config,
                        t.line,
                        1,
                        f"Server '{t.name}' changed {label} since it was pinned: {change}",
                        RULES["MS705"].severity,
                        "",
                        f"tool-changed:{t.key}:{key}:{digest(item)}",
                    )
                )
    return out


def tool_owners(inspections: list[Inspection]) -> dict[str, str]:
    owners: dict[str, str] = {}
    for insp in inspections:
        for item in insp.items:
            if item.kind == "tool":
                owners.setdefault(item.name, insp.target.key)
    return owners
