"""The few git calls memscan makes, with hostile repositories and URLs in mind.

Entries are read straight from git objects (`ls-tree` and `cat-file`), never from a checkout, so nothing in
another commit or another repository is ever written to the working tree or executed.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

MAX_FILES = 5000
MAX_BLOB = 64 * 1024
_REF = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./@^~{}-]{0,200}\Z")
_SHA = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?\Z")
_URL = re.compile(r"(?:https://|ssh://|git@[A-Za-z0-9.-]+:)[A-Za-z0-9@:/._~%+-]+\Z")


class GitError(Exception):
    pass


def git_exe() -> str | None:
    """The git to run, as an absolute path, or None. A git found inside the current directory is refused:
    Windows looks there before PATH, and the current directory is the repository being worked on."""
    found = shutil.which("git")
    if not found:
        return None
    found = os.path.abspath(found)
    try:
        real, cwd = Path(found).resolve(), Path.cwd().resolve()
    except OSError:
        return None
    return None if real.parent == cwd or cwd in real.parents else found


def _env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") or k in ("GIT_SSH", "GIT_SSH_COMMAND")}
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https:ssh", "LC_ALL": "C"})
    return env


def run(args: list[str], cwd: Path, *, timeout: float = 30, stdin: bytes | None = None) -> bytes:
    git = git_exe()
    if git is None:
        raise GitError("git is not installed")
    cmd = [git, "-c", f"core.hooksPath={os.devnull}", "-c", "protocol.ext.allow=never", *args]
    try:
        done = subprocess.run(  # noqa: S603
            cmd, cwd=cwd, input=stdin, capture_output=True, timeout=timeout, check=False, env=_env()
        )
    except FileNotFoundError:
        raise GitError("git is not installed") from None
    except subprocess.TimeoutExpired:
        raise GitError(f"git {args[0]} timed out after {timeout:.0f} s") from None
    except OSError as e:
        raise GitError(f"could not run git: {e.strerror or e}") from None
    if done.returncode != 0:
        tail = done.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or ["failed"]
        raise GitError(f"git {args[0]}: {tail[0][:200]}")
    return done.stdout


def is_sha(ref: str) -> bool:
    return bool(_SHA.match(ref))


def valid_ref(ref: str) -> bool:
    return bool(_REF.match(ref)) and ".." not in ref


def valid_url(url: str) -> bool:
    """Only https and ssh remotes. 'ext::', 'file://' and option-like strings can run commands or read
    local files, and a source URL comes from a config file that a pull request can change."""
    if not _URL.match(url) or len(url) > 300:
        return False
    return "://-" not in url and "@-" not in url and not url.startswith("git@-")  # a host is never an option


def resolve(cwd: Path, ref: str) -> str:
    """The commit a ref names."""
    if not valid_ref(ref):
        raise GitError(f"'{ref[:60]}' is not a usable git ref")
    try:
        out = run(["rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}"], cwd)
    except GitError:
        raise GitError(f"git cannot find the commit '{ref}' (in CI, fetch it or use fetch-depth: 0)") from None
    sha = out.decode("ascii", "replace").strip()
    if not is_sha(sha):
        raise GitError(f"git returned an unexpected commit id for '{ref}'")
    return sha


def files_at(cwd: Path, commit: str, directory: str) -> dict[str, bytes]:
    """Content of every .md blob under directory at commit, keyed by path. Never touches the working tree.

    Sizes come from the tree listing, and only blobs within MAX_BLOB are requested, so a commit holding
    huge files costs nothing to read."""
    if not is_sha(commit):
        raise GitError("internal error: files_at needs a resolved commit")
    listing = run(["ls-tree", "-r", "-l", "-z", commit, "--", directory], cwd)
    wanted: list[tuple[str, str]] = []  # (object id, path)
    for record in listing.decode("utf-8", "replace").split("\0"):
        meta, tab, name = record.partition("\t")
        fields = meta.split()
        if not tab or len(fields) != 4 or fields[1] != "blob" or not fields[3].isdigit():
            continue
        if int(fields[3]) > MAX_BLOB or not is_sha(fields[2]):
            continue
        if not name.lower().endswith(".md") or "\n" in name or name.rsplit("/", 1)[-1].startswith("."):
            continue
        wanted.append((fields[2], name))
        if len(wanted) >= MAX_FILES:
            break
    if not wanted:
        return {}
    request = "".join(f"{oid}\n" for oid, _ in wanted).encode("ascii")
    raw = run(["cat-file", "--batch"], cwd, stdin=request, timeout=60)
    out: dict[str, bytes] = {}
    pos = 0
    for _oid, name in wanted:
        end = raw.find(b"\n", pos)
        if end < 0:
            break
        header = raw[pos:end].split()
        pos = end + 1
        if len(header) != 3 or not header[2].isdigit():
            continue  # "<object> missing"
        size = int(header[2])
        if header[1] == b"blob" and size <= MAX_BLOB:
            out[name] = raw[pos : pos + size]
        pos += size + 1
    return out


def file_at(cwd: Path, commit: str, path: str, limit: int) -> bytes | None:
    """One file at a commit, or None if it is missing, not a blob or over the limit."""
    if not is_sha(commit):
        raise GitError("internal error: file_at needs a resolved commit")
    listing = run(["ls-tree", "-l", "-z", commit, "--", path], cwd)
    for record in listing.decode("utf-8", "replace").split("\0"):
        meta, tab, name = record.partition("\t")
        fields = meta.split()
        if tab and name == path and len(fields) == 4 and fields[1] == "blob" and fields[3].isdigit():
            if int(fields[3]) > limit or not is_sha(fields[2]):
                return None
            return run(["cat-file", "blob", fields[2]], cwd, timeout=60)
    return None


def top_level(cwd: Path) -> Path:
    """The top directory of the git work tree that cwd is in."""
    out = run(["rev-parse", "--show-toplevel"], cwd).decode("utf-8", "replace").strip()
    if not out:
        raise GitError("this is not inside a git work tree")
    return Path(out)


def kind_at(cwd: Path, commit: str, path: str) -> tuple[str, int] | None:
    """(mode, size) of the blob at a path in a commit, or None if the commit has no file there. The mode
    tells a regular file ('100644', '100755') from a symlink ('120000'), whose blob is only its target."""
    if not is_sha(commit):
        raise GitError("internal error: kind_at needs a resolved commit")
    listing = run(["ls-tree", "-l", "-z", commit, "--", path], cwd)
    for record in listing.decode("utf-8", "replace").split("\0"):
        meta, tab, name = record.partition("\t")
        fields = meta.split()
        if tab and name == path and len(fields) == 4 and fields[1] == "blob" and fields[3].isdigit():
            return fields[0], int(fields[3])
    return None


_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}\Z")


def default_branch(root: Path) -> str:
    """The repository's default branch: where origin's HEAD points, else the branch being built or checked
    out (also one with no commit yet), else main. `memscan team init` works it out the same way. Only a
    plain branch name is returned, because it is written into a workflow file."""
    found = ""
    try:
        ref = run(["symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"], root)
        found = ref.decode("utf-8", "replace").strip().removeprefix("origin/")
    except GitError:
        found = os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME", "")
    for args in (["rev-parse", "--abbrev-ref", "HEAD"], ["symbolic-ref", "--quiet", "--short", "HEAD"]):
        if found and found != "HEAD":
            break
        try:
            found = run(args, root).decode("utf-8", "replace").strip()
        except GitError:
            found = ""
    return found if _BRANCH.match(found) and ".." not in found and found != "HEAD" else "main"


def clone_bare(url: str, ref: str, dest: Path) -> str:
    """Fetch one commit of a remote into dest without checking anything out. Returns the commit id."""
    if not valid_url(url):
        raise GitError("only https:// and ssh remotes are allowed as memory sources")
    if ref and not valid_ref(ref):
        raise GitError(f"'{ref[:60]}' is not a usable git ref")
    run(["init", "--quiet", "--bare", str(dest)], dest.parent)
    run(["fetch", "--quiet", "--depth", "1", "--no-tags", "--end-of-options", url, ref or "HEAD"], dest, timeout=180)
    return resolve(dest, "FETCH_HEAD")
