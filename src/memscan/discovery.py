"""Find the files AI coding agents read as instructions, memory or configuration."""

from __future__ import annotations

import fnmatch
import os
import re
import stat
import threading
from pathlib import Path, PurePosixPath

from .models import AgentFile

MAX_BYTES = 5 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024  # a hostile tree must not be able to exhaust memory

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    "dist",
    "build",
    "target",
    "bower_components",
    ".gradle",
    ".idea",
}

INSTRUCTION_NAMES = {
    "claude.md",
    "claude.local.md",
    "agents.md",
    "agent.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    "copilot-instructions.md",
    ".clinerules",
    ".roorules",
    ".goosehints",
}
MCP_NAMES = {
    ".mcp.json",
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    "mcp_settings.json",
    "cline_mcp_settings.json",
    ".claude.json",
}
# Directories whose markdown/text files are agent rules or prompts.
RULE_DIRS = {
    ".claude",
    ".cursor",
    ".windsurf",
    ".clinerules",
    ".roo",
    ".kiro",
    ".amazonq",
    ".continue",
    ".junie",
    ".codex",
    ".gemini",
    ".devin",
}
GITHUB_SUFFIXES = (".instructions.md", ".prompt.md", ".chatmode.md", ".agent.md")
TEXT_EXTS = {".md", ".mdc", ".markdown", ".txt", ""}

# User-level locations checked by --home (relative to the home directory).
HOME_GLOBS = [
    ".claude/CLAUDE.md",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/agents/**/*.md",
    ".claude/commands/**/*.md",
    ".claude/skills/**/*.md",
    ".claude/rules/**/*.md",
    ".claude/output-styles/**/*.md",
    ".claude/projects/*/memory/**/*.md",
    ".claude/projects/*/memory/**/*.markdown",  # `capture` reads these two as well
    ".claude/projects/*/memory/**/*.txt",
    ".claude.json",
    ".cursor/mcp.json",
    ".cursor/rules/**/*.mdc",
    ".cursor/rules/**/*.md",
    ".codeium/windsurf/mcp_config.json",
    ".codeium/windsurf/memories/**/*.md",
    ".codeium/windsurf/memories/global_rules.md",
    ".codex/config.toml",
    ".codex/AGENTS.md",
    ".codex/memories/**/*.md",
    ".codex/memories_v2/**/*.md",
    ".gemini/settings.json",
    ".gemini/GEMINI.md",
    ".gemini/tmp/*/memory/**/*.md",
    ".gemini/tmp/*/memory/**/*.markdown",
    ".gemini/tmp/*/memory/**/*.txt",
    ".kiro/steering/**/*.md",
    ".continue/config.yaml",
    ".continue/mcpServers/*.yaml",
    ".config/goose/config.yaml",
    ".kiro/settings/mcp.json",
    ".aws/amazonq/mcp.json",
    ".config/Claude/claude_desktop_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
    "AppData/Roaming/Claude/claude_desktop_config.json",
    "Library/Application Support/Code/User/mcp.json",
    ".config/Code/User/mcp.json",
    "AppData/Roaming/Code/User/mcp.json",
]


# The same places under $CODEX_HOME, when Codex has been told to keep its files somewhere else.
CODEX_HOME_GLOBS = ["config.toml", "AGENTS.md", "memories/**/*.md", "memories_v2/**/*.md"]

_ALL_NAMES = (
    INSTRUCTION_NAMES | MCP_NAMES | {"settings.json", "settings.local.json", "config.toml", "skill.md", "memory.md"}
)
_CANDIDATE_EXTS = TEXT_EXTS | {".json", ".toml", ".yaml", ".yml"}
YAML_CONFIG_DIRS = {".continue", "goose"}


def _ext(name: str) -> str:
    dot = name.rfind(".")
    return name[dot:] if dot > 0 else ""  # ".cursorrules" has no extension; ".mcp.json" is ".json"


def classify(rel: str | PurePosixPath) -> str | None:
    """Kind of agent file at a '/'-separated path relative to the scan root, or None."""
    text = rel if isinstance(rel, str) else rel.as_posix()
    name = text.rsplit("/", 1)[-1].lower()
    ext = _ext(name)
    if ext not in _CANDIDATE_EXTS and name not in _ALL_NAMES:
        return None  # the fast path for almost every file in a repository
    parts = [p.lower() for p in text.split("/") if p not in ("", ".")]
    if not parts:
        return None
    dirs = parts[:-1]

    if name in MCP_NAMES:
        return "mcp-config"
    if ".claude" in dirs and name in ("settings.json", "settings.local.json"):
        return "agent-settings"
    if ".gemini" in dirs and name == "settings.json":
        return "mcp-config"
    if ".codex" in dirs and name == "config.toml":
        return "mcp-config"
    if ext in (".yaml", ".yml"):
        # Continue and Goose keep MCP servers in YAML. Without a YAML parser they get the text rules
        # (hidden characters, secrets, injection), which catch what matters in a config file.
        return "config-text" if any(d in YAML_CONFIG_DIRS for d in dirs) else None
    if ext not in TEXT_EXTS and name not in INSTRUCTION_NAMES:
        return None
    if name == "skill.md":
        return "skill"
    if ".memory" in dirs:  # a memscan store: approved, proposed and shared entries
        at = dirs.index(".memory")
        if dirs[at + 1 : at + 2] in (["entries"], ["inbox"], ["shared"]) and ext == ".md":
            return "memory"
        # Anything else in a store is classified like any other file, so an AGENTS.md hidden there is seen.
    if name == "memory.md" or "memory-bank" in dirs:
        return "memory"
    if "memory" in dirs and (".claude" in dirs or ".gemini" in dirs):
        return "memory"
    if ("memories" in dirs or "memories_v2" in dirs) and any(d in dirs for d in (".codeium", ".windsurf", ".codex")):
        return "memory"
    if name in INSTRUCTION_NAMES:
        return "instructions"
    if name.endswith(GITHUB_SUFFIXES):
        # Prompt, instruction, chat-mode and agent files are picked up by their name wherever they sit:
        # editors load them from more places than .github/.
        return "instructions"
    if any(d in RULE_DIRS for d in dirs):
        return "instructions"
    return None


def _kind_for_explicit_file(path: Path, rel: PurePosixPath) -> str:
    kind = classify(rel)
    if kind:
        return kind
    if path.suffix.lower() in (".json", ".toml", ".jsonc"):
        return "mcp-config"
    return "instructions"


def _printable_path(s: str) -> str:
    # Undecodable bytes in file names arrive as lone surrogates; make them U+FFFD so every writer can encode them.
    return (
        s.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
        if any(0xDC80 <= ord(c) <= 0xDCFF for c in s)
        else s
    )


def display_path(path: Path, home_dir: Path | None = None) -> str:
    """Path as the user knows it: relative to the cwd, else ~/..., else absolute. Symlinks are not resolved."""
    path = Path(os.path.abspath(path))
    for base, prefix in ((Path(os.getcwd()), ""), (Path(os.path.abspath(home_dir or Path.home())), "~/")):
        try:
            return _printable_path(prefix + path.relative_to(base).as_posix())
        except ValueError:
            pass
    return _printable_path(path.as_posix())


def atomic_write(path: Path, text: str) -> None:
    """Write UTF-8 text via a temporary file in the same directory and rename, so readers and concurrent runs
    never see a half-written baseline, lock or report."""
    atomic_write_bytes(path, text.encode("utf-8"))


def atomic_write_bytes(path: Path, data: bytes, mode: int | None = None) -> None:
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp, stat.S_IMODE(mode))
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def read_regular_file(path: Path, limit: int, confine_to: Path | None = None) -> bytes:
    """Read a small regular file defensively (used for config and baseline files from a possibly hostile tree).
    Raises ValueError for symlinks leaving confine_to, non-regular files and files larger than limit."""
    st = path.lstat()
    target = path
    if stat.S_ISLNK(st.st_mode):
        target = path.resolve(strict=True)
        if confine_to is not None and not _within(target, confine_to.resolve()):
            raise ValueError(f"{path} is a symlink pointing outside {confine_to}")
        st = target.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{path} is not a regular file")
    with open(target, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} is larger than {limit // 1024} KB")
    return data


def _excluded(rel: str, shown: str, exclude: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(shown, g) for g in exclude)


def _within(target: Path, root: Path) -> bool:
    try:
        target.relative_to(root)
        return True
    except ValueError:
        return False


_BOMS = ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"))


def sniff_encoding(data: bytes) -> tuple[bytes, str]:
    """(byte-order mark, codec) of an agent file. UTF-8 unless it starts with a UTF-16 mark, or reads as
    UTF-16 without one: mostly ASCII text, so every other byte is NUL."""
    for bom, codec in _BOMS:
        if data.startswith(bom):
            return bom, codec
    sample = data[:8192]
    pairs = len(sample) // 2
    if pairs >= 2:
        even, odd = sample[0 : 2 * pairs : 2].count(0), sample[1 : 2 * pairs : 2].count(0)
        if odd * 5 >= pairs * 2 and even * 20 <= pairs:
            return b"", "utf-16-le"
        if even * 5 >= pairs * 2 and odd * 20 <= pairs:
            return b"", "utf-16-be"
    return b"", "utf-8"


# Four words in a row as plain bytes. In UTF-16 every other byte of such text is NUL, so this never matches
# text that really is UTF-16; it matches plain text put behind a UTF-16 mark or after UTF-16 padding.
# It is only tried at the start of a word, so a long run of letters costs one look, not one per letter.
_PLAIN_PROSE = re.compile(rb"(?<![A-Za-z])(?:[A-Za-z]{2,24}[ \t]{1,4}){3}[A-Za-z]{2,24}")


def plain_reading(data: bytes) -> str | None:
    """What a reader that takes the bytes for UTF-8 sees in a file whose own encoding says UTF-16, when that
    is readable text; else None.

    Whoever writes a file chooses its first bytes. A UTF-16 mark in front of plain text, or UTF-16 padding
    before it, makes the plain text decode to noise, while an agent that reads the file as UTF-8 is given
    it word for word. So a file like that is scanned both ways."""
    if sniff_encoding(data)[1] == "utf-8" or not _PLAIN_PROSE.search(data):
        return None
    return data.replace(b"\x00", b"").decode("utf-8", errors="replace")


def _decode(data: bytes) -> str:
    """The text of an agent file, whatever is in it. A file is never left out for holding bytes that text
    should not have: an agent given the file reads past them, so the scanner does too. Bytes that are not
    valid in the encoding become U+FFFD, and NUL and other control bytes stay in the text, where the
    hidden-text rules report them."""
    bom, codec = sniff_encoding(data)
    return data[len(bom) :].decode(codec, errors="replace")


class _Collector:
    def __init__(self, exclude: list[str], home_dir: Path | None):
        self.exclude = exclude
        self.home_dir = home_dir
        self.warnings: list[str] = []
        self.excluded = 0
        self.found: dict[Path, tuple[str, str]] = {}  # resolved target -> (display path, kind)

    def add(self, full: Path, rel: str, kind: str, confine_to: Path | None) -> None:
        """Queue a candidate. Symlinks are followed only to targets inside confine_to (when given)."""
        shown = display_path(full, self.home_dir)
        if self.exclude and _excluded(rel, shown, self.exclude):
            self.excluded += 1
            return
        try:
            st = full.lstat()
            if stat.S_ISLNK(st.st_mode):
                target = full.resolve(strict=True)
                if confine_to is not None and not _within(target, confine_to):
                    self.warnings.append(f"skipped {shown}: symlink points outside the scanned directory")
                    return
                st = target.stat()
            else:
                target = full.resolve()
        except (OSError, RuntimeError) as e:
            self.warnings.append(f"skipped {shown}: {getattr(e, 'strerror', None) or e}")
            return
        if not stat.S_ISREG(st.st_mode):
            return  # FIFOs, sockets and devices could block or be huge
        if st.st_size > MAX_BYTES:
            self.warnings.append(f"skipped {shown}: larger than {MAX_BYTES // (1024 * 1024)} MB")
            return
        self.found.setdefault(target, (shown, kind))

    def read_all(self) -> list[AgentFile]:
        files = []
        total = 0
        for n, (target, (shown, kind)) in enumerate(self.found.items()):
            if total > MAX_TOTAL_BYTES:
                self.warnings.append(
                    f"stopped after reading {MAX_TOTAL_BYTES // (1024 * 1024)} MB of agent files; "
                    f"{len(self.found) - n} file(s) were not scanned"
                )
                break
            try:
                with open(target, "rb") as fh:
                    data = fh.read(MAX_BYTES + 1)
            except OSError as e:
                self.warnings.append(f"could not read {shown}: {e.strerror or e}")
                continue
            if len(data) > MAX_BYTES:
                self.warnings.append(f"skipped {shown}: larger than {MAX_BYTES // (1024 * 1024)} MB")
                continue
            total += len(data)
            text = _decode(data)
            if "\x00" in text:
                self.warnings.append(
                    f"{shown} holds NUL bytes, which a text file never has; it was scanned as text all the same"
                )
            files.append(AgentFile(path=target, display=shown, kind=kind, text=text))
            plain = plain_reading(data)
            if plain is not None:
                self.warnings.append(
                    f"{shown} is marked or laid out as UTF-16 but also holds plain text, which an agent that "
                    "reads it as UTF-8 is given; both readings were scanned"
                )
                files.append(AgentFile(path=target, display=f"{shown} (read as UTF-8)", kind=kind, text=plain))
        files.sort(key=lambda f: f.display)
        return files


_FOLLOW_WARN_DIRS = RULE_DIRS | {".github", "memory-bank"}


def _walk(root: Path, root_real: Path, c: _Collector, include: list[str], home_dir: Path | None) -> None:
    """Iterative scandir walk. Builds relative paths as strings and creates Path objects only for candidates,
    so a 100k-file repository costs little more than listing its directories."""
    stack: list[tuple[str, str]] = [(str(root), "")]
    while stack:
        dir_abs, rel_dir = stack.pop()
        try:
            with os.scandir(dir_abs) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as e:
            c.warnings.append(f"could not read directory {display_path(Path(dir_abs), home_dir)}: {e.strerror or e}")
            continue
        subdirs: list[tuple[str, str]] = []
        for entry in entries:
            name = entry.name
            rel = f"{rel_dir}/{name}" if rel_dir else name
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
                is_link = not is_dir and entry.is_symlink()
            except OSError:
                continue
            if is_dir:
                if name in SKIP_DIRS:
                    continue
                if c.exclude and _excluded(rel + "/x", rel + "/x", c.exclude):
                    c.excluded += 1
                    continue
                subdirs.append((entry.path, rel))
                continue
            if is_link:
                try:
                    points_to_dir = entry.is_dir()
                except OSError:
                    points_to_dir = False
                if points_to_dir:
                    if name.lower() in _FOLLOW_WARN_DIRS:
                        c.warnings.append(
                            f"not following symlinked directory {display_path(Path(entry.path), home_dir)}"
                        )
                    continue
            kind = classify(rel)
            if kind is None and include and any(fnmatch.fnmatch(rel, g) for g in include):
                kind = _kind_for_explicit_file(Path(entry.path), PurePosixPath(rel))
            if kind:
                c.add(Path(entry.path), rel, kind, confine_to=root_real)
        stack.extend(reversed(subdirs))


def discover(
    paths: list[str],
    home: bool = False,
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    home_dir: Path | None = None,
) -> tuple[list[AgentFile], list[str]]:
    include = include or []
    c = _Collector(exclude or [], home_dir)

    for p in paths:
        root = Path(os.path.abspath(p))
        if not os.path.lexists(root):
            c.warnings.append(f"path not found: {p}")
            continue
        if not root.is_dir():
            c.add(root, root.name, _kind_for_explicit_file(root, PurePosixPath(root.name)), confine_to=None)
            continue
        root_real = root.resolve()

        _walk(root, root_real, c, include, home_dir)

    if home:
        hd = Path(os.path.abspath(home_dir or Path.home()))
        for pattern in HOME_GLOBS:
            for full in sorted(hd.glob(pattern)):
                rel = full.relative_to(hd).as_posix()
                c.add(full, rel, _kind_for_explicit_file(full, PurePosixPath(rel)), confine_to=None)
        codex = os.environ.get("CODEX_HOME", "").strip()
        if codex:
            # Codex keeps its config and memories under $CODEX_HOME when that is set; `capture` reads them
            # there, so the scan does as well. They are classified as the same files under ~/.codex.
            base = Path(os.path.abspath(codex))
            for pattern in CODEX_HOME_GLOBS:
                for full in sorted(base.glob(pattern)):
                    rel = ".codex/" + full.relative_to(base).as_posix()
                    c.add(full, rel, _kind_for_explicit_file(full, PurePosixPath(rel)), confine_to=None)

    files = c.read_all()
    if c.excluded:
        c.warnings.append(f"{c.excluded} path(s) skipped by exclude patterns")
    return files, c.warnings
