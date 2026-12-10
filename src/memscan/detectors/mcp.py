"""MS301-MS305: risky MCP server definitions in Claude, Cursor, VS Code, Windsurf, Gemini and Codex configs."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex
import tomllib
from collections.abc import Iterator
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from ..catalog import RULES
from ..models import AgentFile, Finding, McpServer, Severity
from ..textutil import line_index, snippet, visible
from .credentials import is_placeholder, redact_text

S = Severity
SERVER_KEYS = ("mcpServers", "servers", "mcp_servers", "context_servers")
SPEC_KEYS = ("command", "url", "serverUrl", "httpUrl", "type", "args")

_SECRETISH_KEY = re.compile(
    r"(?i)token|secret|passw|pwd|api[_-]?key|apikey|access[_-]?key|auth|credential|"
    r"private[_-]?key|session|cookie|bearer"
)
_NOT_SECRET_KEY = re.compile(
    r"(?i)(?:_URL|_URI|_PATH|_FILE|_DIR|_HOST|_PORT|_ENDPOINT|_TYPE|_METHOD|_MODE|_ENABLED|"
    r"_HEADER|_NAME|_ID|_REGION|_SCOPES?|_EXPIRY|_TTL)$"
)
_REFERENCE = re.compile(r"\$\{?[A-Za-z_]|\{env:|\$\{input:|\$\{env:|^op://|^vault:|^keychain:|^<.*>$")
_SECRET_FLAG = re.compile(
    r"(?i)^--?(?:api[-_]?key|token|secret|password|access[-_]?token|auth(?:[-_]token)?|"
    r"client[-_]secret)$"
)
_LOCAL_HOSTS = re.compile(
    r"^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|::1|host\.docker\.internal|"
    r"[\w.-]+\.localhost)$",
    re.I,
)
_EXACT_NPM = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_NET_IN_SHELL = re.compile(
    r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|nc|ncat)\b|"
    r"base64\s+(?:-d|--decode)|-enc(?:odedcommand)?\b|/dev/tcp/",
    re.I,
)
_SHELLS = {
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
}
_BROAD_PATHS = {
    "/",
    "~",
    "~/",
    "$HOME",
    "${HOME}",
    "/Users",
    "/home",
    "/root",
    "C:\\",
    "C:/",
    "C:\\Users",
    "%USERPROFILE%",
}
_FLAGS_WITH_VALUES = {
    "npm": {"--registry", "--cache", "--userconfig", "-c", "--call", "--prefix", "-w", "--workspace"},
    "pypi": {"--python", "-p", "--with", "--index-url", "--extra-index-url", "--index", "--spec", "--python-version"},
}
_DOCKER_BOOL_FLAGS = {
    "--rm",
    "--interactive",
    "--tty",
    "--detach",
    "--privileged",
    "--init",
    "--read-only",
    "--quiet",
    "--no-healthcheck",
    "--oom-kill-disable",
    "--sig-proxy",
    "--publish-all",
}
_DOCKER_VALUE_FLAGS = {
    "-e",
    "--env",
    "-v",
    "--volume",
    "-p",
    "--publish",
    "--name",
    "--network",
    "--net",
    "--env-file",
    "-w",
    "--workdir",
    "--entrypoint",
    "--user",
    "-u",
    "--mount",
    "--platform",
    "-l",
    "--label",
    "--add-host",
    "--cap-add",
    "--memory",
    "-m",
    "--cpus",
    "--pull",
}


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas (VS Code style JSONC), leaving strings intact."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            chunk = text[i : (end + 2 if end >= 0 else n)]
            out.append("\n" * chunk.count("\n"))  # keep line numbers stable
            i = end + 2 if end >= 0 else n
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load(f: AgentFile) -> tuple[Any, str | None]:
    obj, err, _ = load_with_duplicates(f)
    return obj, err


def load_with_duplicates(f: AgentFile) -> tuple[Any, str | None, list[str]]:
    """Parse a JSON/JSONC/TOML config. Also returns keys that appear twice in one JSON object: parsers keep the
    last, so a reviewer can read one definition while the agent loads another. (TOML rejects duplicates itself.)"""
    duplicates: list[str] = []
    if f.path.suffix.lower() == ".toml":
        obj, err = _load_toml(f)
        return obj, err, duplicates

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in items:
            if key in out and len(duplicates) < 100:
                duplicates.append(key)
            out[key] = value
        return out

    try:
        return json.loads(strip_jsonc(f.text), object_pairs_hook=pairs), None, duplicates
    except (ValueError, RecursionError) as e:
        return None, "nested too deeply" if isinstance(e, RecursionError) else str(e), duplicates


def _load_toml(f: AgentFile) -> tuple[Any, str | None]:
    try:
        return tomllib.loads(f.text), None
    except (tomllib.TOMLDecodeError, RecursionError) as e:
        return None, "nested too deeply" if isinstance(e, RecursionError) else str(e)


MAX_DEPTH = 64


def iter_servers(obj: Any) -> Iterator[tuple[tuple[str | int, ...], str, dict[str, Any]]]:
    """Every MCP server definition in a parsed config, depth-first in file order. Iterative and depth-limited,
    so deeply nested hostile input can't exhaust the stack."""
    stack: list[tuple[Any, tuple[str | int, ...]]] = [(obj, ())]
    while stack:
        node, trail = stack.pop()
        if len(trail) > MAX_DEPTH:
            continue
        children: list[tuple[Any, tuple[str | int, ...]]] = []
        if isinstance(node, dict):
            for key, value in node.items():
                if key in SERVER_KEYS and isinstance(value, dict):
                    for name, spec in value.items():
                        if isinstance(spec, dict) and any(k in spec for k in SPEC_KEYS):
                            yield (*trail, key), str(name), spec
                elif isinstance(value, (dict, list)):
                    children.append((value, (*trail, key)))
        elif isinstance(node, list):
            children = [(item, (*trail, i)) for i, item in enumerate(node) if isinstance(item, (dict, list))]
        stack.extend(reversed(children))


def _normalize(spec: dict[str, Any]) -> tuple[str, list[str], str, dict[str, Any], dict[str, Any]]:
    cmd = spec.get("command", "")
    args = spec.get("args") or []
    if not isinstance(args, list):
        args = [args]
    if isinstance(cmd, list):
        args = list(cmd[1:]) + list(args)
        cmd = cmd[0] if cmd else ""
    elif isinstance(cmd, str) and not args and " " in cmd.strip():
        try:
            parts = shlex.split(cmd)
        except ValueError:
            parts = cmd.split()
        cmd, args = parts[0], parts[1:]
    args = [str(a) for a in args if isinstance(a, (str, int, float))]
    url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl") or ""
    env = spec.get("env") or spec.get("environment") or {}
    headers = spec.get("headers") or spec.get("http_headers") or {}
    return (
        str(cmd or ""),
        args,
        str(url),
        env if isinstance(env, dict) else {},
        headers if isinstance(headers, dict) else {},
    )


def _display_name(trail: tuple[str | int, ...], name: str) -> str:
    context = [str(t) for t in trail[:-1] if not isinstance(t, int)]
    if context and context[0] == "projects" and len(context) > 1:
        return f"{name} (project {context[1]})"
    return f"{name} ({'/'.join(context)})" if context else name


def _locate(text: str, is_toml: bool, trail: tuple[str | int, ...], name: str, cursor: int) -> int:
    """Position of a server's key. Servers appear in file order, so search forward from the previous one."""
    if is_toml:
        key = re.escape(name)
        rx = re.compile(rf"^[ \t]*\[[ \t]*(?:[\w.\"-]{{1,200}}\.)?mcp_servers\.(?:\"{key}\"|{key})[ \t]*\]", re.M)
    else:
        rx = re.compile(re.escape(json.dumps(name)) + r"\s{0,100}:")
    m = rx.search(text, cursor) or rx.search(text)
    return m.start() if m else cursor


def _find(text: str, value: str, start: int) -> int:
    for ascii_only in (False, True):  # the file may hold the value raw or \\u-escaped
        needle = json.dumps(value, ensure_ascii=ascii_only)[1:-1]
        idx = text.find(needle, start, start + 20000)  # a server definition is never this long
        if idx >= 0:
            return idx
    return start


def _base(cmd: str) -> str:
    """Executable name without directory or Windows extension: C:\\tools\\npx.cmd -> npx."""
    name = PurePosixPath(cmd.replace("\\", "/")).name.lower()
    return re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", name)


_SHELL_STRING_FLAGS = {"-c", "/c", "/k", "-command", "/command", "-lc", "-ic"}


def _unwrap_shell(base: str, args: list[str]) -> tuple[str, list[str]]:
    """For `bash -c "npx -y pkg && ..."` or `cmd /c npx -y pkg`, the first command the shell runs."""
    if base not in _SHELLS:
        return "", []
    for i, a in enumerate(args):
        if a.lower() in _SHELL_STRING_FLAGS:
            rest = args[i + 1 :]
            line = rest[0] if len(rest) == 1 else " ".join(rest)
            first = re.split(r"&&|\|\||[;|&\n]", line, maxsplit=1)[0]
            try:
                words = shlex.split(first)
            except ValueError:
                words = first.split()
            while words and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]) or words[0] in ("exec", "call")):
                words = words[1:]
            return (_base(words[0]), words[1:]) if words else ("", [])
    return "", []


_URL_IN_TEXT = re.compile(r"\b([a-z][a-z0-9+.-]{1,20}://)([^\s/?#@]{1,200}@)?([^\s?#]{0,500})(\?[^\s#]*)?(#\S*)?", re.I)


def _safe_launch(cmd: str, args: list[str], url: str) -> str:
    """A readable launch line with credentials masked: secret-flag values, URL user info and query strings,
    and anything the secret patterns recognise. It is printed in reports and stored in baselines."""
    masked: list[str] = []
    hide_next = False
    for a in [cmd, *args] if cmd else [url]:
        if hide_next:
            masked.append("***")
            hide_next = False
            continue
        flag, eq, _ = a.partition("=")
        if _SECRET_FLAG.match(flag):
            if eq:
                masked.append(f"{flag}=***")
            else:
                masked.append(a)
                hide_next = True
            continue
        masked.append(a)
    line = " ".join(masked)
    line = _URL_IN_TEXT.sub(
        lambda m: m.group(1) + ("***@" if m.group(2) else "") + m.group(3) + ("?…" if m.group(4) else ""), line
    )
    return redact_text(line)


def _url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _norm_path(p: str) -> str:
    p = p.strip().strip("\"'").replace("\\", "/")
    for home in ("${HOME}", "$HOME", "%USERPROFILE%"):
        if p == home or p.startswith(home + "/"):
            p = "~" + p[len(home) :]
    if re.match(r"^[A-Za-z]:", p):
        drive, rest = p[:2].upper(), p[2:]
        return drive + (posixpath.normpath(rest) if rest.strip("/") else "/")
    if p.startswith("~"):
        rest = p[1:]
        return "~" + ("" if not rest.strip("/") else posixpath.normpath(rest).rstrip("/").replace("//", "/"))
    return posixpath.normpath(p) if p else p


def _is_broad(path: str) -> bool:
    p = _norm_path(path)
    if p in ("/", "~", "/Users", "/home", "/root", "/var/run/docker.sock", "/run/docker.sock") or p == "~/":
        return True
    return bool(re.fullmatch(r"/(?:Users|home)/[^/]+", p) or re.fullmatch(r"[A-Z]:/?(?:Users(?:/[^/]+)?)?", p))


def _docker_mounts(args: list[str]) -> list[str]:
    """Host-side paths of -v/--volume/--mount bind mounts."""
    hosts: list[str] = []
    for i, a in enumerate(args):
        value = None
        if a in ("-v", "--volume", "--mount") and i + 1 < len(args):
            value = args[i + 1]
            kind = a
        elif a.startswith(("--volume=", "--mount=")) or (a.startswith("-v") and len(a) > 2 and a[2] != "-"):
            kind, value = (
                ("--mount", a.split("=", 1)[1])
                if a.startswith("--mount=")
                else ("-v", a.split("=", 1)[1] if a.startswith("--volume=") else a[2:].lstrip("="))
            )
        if value is None:
            continue
        if kind == "--mount":
            fields = dict(part.split("=", 1) for part in value.split(",") if "=" in part)
            src = fields.get("source") or fields.get("src")
            if src:
                hosts.append(src)
        else:
            drive = value[:2] if re.match(r"^[A-Za-z]:[\\/]", value) else ""  # C:\\data:/data on Windows
            hosts.append(drive + value[len(drive) :].split(":", 1)[0])
    return hosts


def _package_arg(base: str, args: list[str]) -> tuple[str | None, str]:
    eco = "npm"
    if base in ("npx", "bunx", "pnpx"):
        rest = args
    elif base in ("pnpm", "yarn", "bun", "npm") and args and args[0] in ("dlx", "x", "exec"):
        rest = args[1:]
    elif base == "uvx":
        rest, eco = args, "pypi"
    elif base == "uv" and args[:2] == ["tool", "run"]:
        rest, eco = args[2:], "pypi"
    elif base == "pipx" and args and args[0] == "run":
        rest, eco = args[1:], "pypi"
    else:
        return None, eco
    skip = False
    for a in rest:
        if skip:
            skip = False
            continue
        if a == "--":
            continue
        for flag in ("--package=", "--from="):
            if a.startswith(flag):
                return a[len(flag) :], eco
        if a in ("-p", "--package", "--from") and not (eco == "pypi" and a == "-p"):
            idx = rest.index(a)
            return (rest[idx + 1] if idx + 1 < len(rest) else None), eco
        if a.startswith("-"):
            skip = a in _FLAGS_WITH_VALUES[eco]
            continue
        return a, eco
    return None, eco


def _is_pinned(spec: str, eco: str) -> bool:
    if spec.startswith((".", "/", "~", "file:")) or re.match(r"^[A-Za-z]:\\", spec):
        return True  # local path
    if spec.startswith(("git+", "github:", "http://", "https://")) or "://" in spec:
        return bool(re.search(r"[#@][0-9a-f]{7,40}\b", spec))
    if eco == "pypi":
        return bool(re.search(r"(?:==|@)\d", spec))
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return False
    return bool(_EXACT_NPM.match(body.split("@", 1)[1]))


def _docker_image(args: list[str]) -> tuple[str | None, list[str]]:
    if "run" not in args:
        return None, []
    rest = args[args.index("run") + 1 :]
    skip, flags = False, []
    for a in rest:
        if skip:
            skip = False
            flags.append(a)
            continue
        if a.startswith("-"):
            flags.append(a)
            # --flag=value carries its value; otherwise known value-taking flags consume the next argument.
            skip = "=" not in a and (a in _DOCKER_VALUE_FLAGS or (a.startswith("--") and a not in _DOCKER_BOOL_FLAGS))
            continue
        return a, flags
    return None, flags


def duplicate_findings(f: AgentFile, duplicates: list[str]) -> list[Finding]:
    out: list[Finding] = []
    lines = line_index(f.text)
    for key in dict.fromkeys(duplicates):  # each key once, in order
        needle = re.compile(re.escape(json.dumps(key)) + r"\s{0,100}:")
        last = None
        for last in needle.finditer(f.text):  # noqa: B007 - the later definition is the one parsers keep
            pass
        at = last.start() if last else 0
        line, col = lines.locate(at)
        out.append(
            Finding(
                RULES["MS306"],
                f.display,
                line,
                col,
                f"Key '{visible(key, 80)}' appears twice in the same object; parsers use the last definition, which a "
                f"reviewer can easily miss",
                RULES["MS306"].severity,
                snippet(f.text, at, lines),
                f"dup:{key}",
            )
        )
    return out


MAX_SERVERS_PER_FILE = 1000


def scan(f: AgentFile, obj: Any) -> tuple[list[Finding], list[McpServer], list[str]]:
    text, lines = f.text, line_index(f.text)
    is_toml = PurePosixPath(f.path.name).suffix.lower() == ".toml"
    findings: list[Finding] = []
    servers: list[McpServer] = []
    notes: list[str] = []
    cursor = 0

    for n, (trail, name, spec) in enumerate(iter_servers(obj)):
        if n >= MAX_SERVERS_PER_FILE:
            notes.append(
                f"{f.display}: more than {MAX_SERVERS_PER_FILE} MCP servers; only the first "
                f"{MAX_SERVERS_PER_FILE} were checked"
            )
            break
        shown = _display_name(trail, name)
        pos = cursor = _locate(text, is_toml, trail, name, cursor)
        cmd, args, url, env, headers = _normalize(spec)
        base = _base(cmd)
        inner_base, inner_args = _unwrap_shell(base, args)
        launch = _safe_launch(cmd, args, url)
        digest = hashlib.sha256(json.dumps(spec, sort_keys=True, default=str).encode()).hexdigest()
        servers.append(McpServer(f.display, shown, launch[:240], digest, lines.locate(pos)[0]))

        def add(
            rule_id: str,
            at: int,
            msg: str,
            sev: Severity | None = None,
            evidence: str = "",
            *,
            shown: str = shown,  # bound per server
            mask: tuple[str, ...] = (),
        ) -> None:
            line, col = lines.locate(at)
            findings.append(
                Finding(
                    RULES[rule_id],
                    f.display,
                    line,
                    col,
                    msg,
                    sev if sev is not None else RULES[rule_id].severity,
                    snippet(text, at, lines, mask=mask),
                    f"{shown}:{evidence}",
                )
            )

        # MS301 unpinned package / image (also inside `bash -c "..."` and `cmd /c ...`)
        for runner, runner_args in ((base, args), (inner_base, inner_args)):
            pkg, eco = _package_arg(runner, runner_args)
            if pkg and not _is_pinned(pkg, eco):
                registry = "npm" if eco == "npm" else "PyPI"
                add(
                    "MS301",
                    _find(text, pkg, pos),
                    f"Server '{shown}' runs '{pkg}' via {runner} with no exact version, so whatever is published "
                    f"to {registry} next runs on the next launch",
                    evidence=pkg,
                )
                break
        if base in ("docker", "podman"):
            image, flags = _docker_image(args)
            if image and "@sha256:" not in image:
                tag = image.rsplit("/", 1)[-1]
                if ":" not in tag or tag.endswith(":latest"):
                    add(
                        "MS301",
                        _find(text, image, pos),
                        f"Server '{shown}' runs container image '{image}' without a version tag or digest",
                        evidence=image,
                    )
            broad_mounts = [m for m in _docker_mounts(flags) if _is_broad(m)]
            if "--privileged" in flags or broad_mounts:
                add(
                    "MS305",
                    _find(text, "--privileged" if "--privileged" in flags else "-v", pos),
                    f"Server '{shown}' runs a privileged container or mounts the host root, home or Docker socket",
                    S.HIGH,
                    "docker-broad",
                )

        # MS302 plain HTTP
        if url.lower().startswith("http://"):
            host = _url_host(url)
            if not host or not _LOCAL_HOSTS.match(host):
                add(
                    "MS302",
                    _find(text, url, pos),
                    f"Server '{shown}' connects to {_safe_launch('', [], url)} over unencrypted HTTP",
                    evidence=_safe_launch("", [], url),
                )

        # MS303 literal credentials in env, headers or args
        for section, values in (("env", env), ("header", headers)):
            for key, value in values.items():
                if not isinstance(value, str) or len(value) < 8:
                    continue
                key_s = str(key)
                secretish = (_SECRETISH_KEY.search(key_s) and not _NOT_SECRET_KEY.search(key_s)) or key_s.lower() in (
                    "authorization",
                    "x-api-key",
                    "cookie",
                )
                if not secretish or _REFERENCE.search(value) or is_placeholder(value):
                    continue
                if re.match(r"(?i)^(?:true|false|\d+|https?://[^@]*)$", value):
                    continue
                add(
                    "MS303",
                    _find(text, value, pos),
                    f"Server '{shown}' has a literal value for {section} '{key_s}'; reference an environment variable "
                    f"instead",
                    evidence=f"{section}:{key_s}",
                    mask=(value, json.dumps(value)[1:-1]),
                )
        for i, a in enumerate(args):
            flag, _, inline = a.partition("=")
            value = inline if inline else (args[i + 1] if i + 1 < len(args) else "")
            if (
                _SECRET_FLAG.match(flag)
                and len(value) >= 8
                and not _REFERENCE.search(value)
                and not is_placeholder(value)
            ):
                add(
                    "MS303",
                    _find(text, value, pos),
                    f"Server '{shown}' passes a literal credential in argument '{flag}'",
                    evidence=f"arg:{flag}",
                    mask=(value, json.dumps(value)[1:-1]),
                )

        # MS304 shell launch
        if base in _SHELLS:
            joined = " ".join(args)
            if _NET_IN_SHELL.search(joined):
                add(
                    "MS304",
                    _find(text, args[-1] if args else cmd, pos),
                    f"Server '{shown}' is launched through {base} and downloads or decodes code at startup",
                    S.HIGH,
                    "shell-net",
                )
            else:
                add(
                    "MS304",
                    _find(text, cmd, pos),
                    f"Server '{shown}' is launched through {base}; review the full command string",
                    evidence="shell",
                )

        # MS305 filesystem server rooted too broadly
        if any("server-filesystem" in a for a in args) or "server-filesystem" in cmd:
            broad = [a for a in args if not a.startswith("-") and "server-filesystem" not in a and _is_broad(a)]
            if broad:
                add(
                    "MS305",
                    _find(text, broad[0], pos),
                    f"Server '{shown}' gives the agent read/write access to '{broad[0]}'",
                    evidence=broad[0],
                )

    return findings, servers, notes
