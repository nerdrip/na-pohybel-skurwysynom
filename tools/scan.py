"""Offline release checks. Read only files inside the project, never run payloads."""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 192 << 20
MAX_FILES = 4000
PATTERNS = {
    "private-key": rb"-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----",
    "provider-key": rb"(?:\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}|gh[pousr]_[A-Za-z0-9_]{32,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{20,})",
    "authorization": rb"(?i:bearer|authorization:\s{0,6}basic)[ \t]+[A-Za-z0-9_./+~-]{20,}",
    "credential": rb"""(?i:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)["']?\s{0,6}[:=]\s{0,6}["']?[A-Za-z0-9_/+=.~-]{14,}""",
    "inline-credential": rb"(?:https?|smtps|postgres|mysql)://[A-Za-z0-9_-]{1,80}:[^/\s@]{4,128}@",
    "jwt": rb"eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}",
    "private-ip": rb"(?<![.\d])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}(?![.\d])",
    "user-directory": rb"(?i:[A-Z]:[\\/]Users[\\/][^\s/\\]{2,64}[\\/])",
}
CHECKS = {k: re.compile(v) for k, v in PATTERNS.items()}
SENSITIVE = re.compile(r"(?:^|/)(?:\.env(?:\..*)?|[^/]+\.(?:pem|pfx|p12|key|log|pcap|jwk|db|sqlite|sqlite3|kdbx|dump))$", re.I)


def findings(data: bytes):
    """Report only rule names. Never format secret values or surrounding text."""
    # Strings in Go ELF and bytecode can include reference IPs and templates.
    # Scan for concrete credential formats even when the file is binary.
    binary = b"\x00" in data[:4096]
    for name, check in CHECKS.items():
        if binary and name in ("private-ip", "credential", "user-directory"):
            continue
        if check.search(data):
            yield name


def checked(cmd, **kwargs):
    env = dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local", GIT_NO_LAZY_FETCH="1",
               GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", LC_ALL="C")
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=120, env=env, **kwargs).stdout


def member(name, mode, size):
    name = name.removeprefix("./").rstrip("/")
    if not name or name == ".":
        if stat.S_ISDIR(mode):
            return ""
        raise ValueError("invalid root member")
    if (str(PurePosixPath(name)) != name or name.startswith("/") or
            ".." in name.split("/") or "\\" in name or ":" in name or
            any(ord(c) < 32 for c in name) or not 0 <= size <= LIMIT or
            not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)) or mode & 0o6022):
        raise ValueError("unsafe member")
    return name


def newc(payload):
    """Parse rpm2cpio output in memory. Never unpack files onto the host."""
    stream = io.BytesIO(payload)
    for _ in range(MAX_FILES):
        header = stream.read(110)
        if len(header) != 110 or header[:6] not in (b"070701", b"070702"):
            raise ValueError("invalid cpio header")
        fields = [int(header[i:i+8], 16) for i in range(6, 110, 8)]
        mode, size, n = fields[1], fields[6], fields[11]
        if not 1 <= n <= 4096 or size > LIMIT:
            raise ValueError("invalid cpio length")
        raw = stream.read(n)
        if len(raw) != n or not raw.endswith(b"\0"):
            raise ValueError("invalid cpio name")
        name = raw[:-1].decode("utf-8")
        stream.read((-stream.tell()) % 4)
        if name == "TRAILER!!!":
            return
        data = stream.read(size)
        if len(data) != size:
            raise ValueError("truncated cpio")
        stream.read((-stream.tell()) % 4)
        yield member(name, mode, size), data
    raise ValueError("cpio entry limit")


def archives(path):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as z:
            if len(z.infolist()) > MAX_FILES or sum(x.file_size for x in z.infolist()) > LIMIT:
                raise ValueError("zip resource limit")
            for entry in z.infolist():
                yield member(entry.filename, entry.external_attr >> 16, entry.file_size), z.read(entry)
    elif path.suffix == ".rpm":
        checked(["rpm", "--checksig", "--nosignature", str(path)])
        yield "@rpm-scriptlets", checked(["rpm", "-qp", "--scripts", str(path)])
        yield from newc(checked(["rpm2cpio", str(path)]))
    elif path.suffix == ".deb":
        for op, prefix in [("--ctrl-tarfile", "@control/"), ("--fsys-tarfile", "")]:
            data = checked(["dpkg-deb", op, str(path)])
            if len(data) > LIMIT:
                raise ValueError("deb resource limit")
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
                for i, item in enumerate(archive):
                    if i >= MAX_FILES or not (item.isfile() or item.isdir()):
                        raise ValueError("unexpected deb member")
                    mode = item.mode | (stat.S_IFDIR if item.isdir() else stat.S_IFREG)
                    name = member(item.name, mode, item.size)
                    yield prefix + name, archive.extractfile(item).read() if item.isfile() else b""


def package_files(path):
    seen = set()
    for name, data in archives(path):
        if name in seen or SENSITIVE.search(name) or name.endswith((".rpm", ".deb", ".zip")):
            raise ValueError("duplicate or forbidden package content")
        seen.add(name)
        yield name, data


def git_objects(root):
    """Include all local objects, even blobs no longer referenced by HEAD."""
    git = ["git", "-c", "safe.directory=" + str(root), "--no-replace-objects", "-C", str(root)]
    listing = checked(git + ["cat-file", "--batch-all-objects", "--batch-check"])
    for line in listing.splitlines():
        obj, kind, size = line.decode("ascii").split()
        if not re.fullmatch(r"[a-f0-9]{40,64}", obj) or int(size) > LIMIT:
            raise ValueError("unsupported git object")
        if kind in {"blob", "tree", "commit", "tag"}:
            yield obj, checked(git + ["cat-file", kind, obj])


def scan(root=ROOT):
    alerts = set()
    totals = {"files": 0, "package_members": 0, "git_objects": 0}
    cache = {}

    def inspect(name, data, check_name=True):
        if check_name and SENSITIVE.search(name) and not name.endswith(".env.example"):
            alerts.add(("sensitive-filename", name))
        digest = hashlib.sha256(data).digest()
        if digest not in cache:
            cache[digest] = tuple(findings(data))
        alerts.update((rule, name) for rule in cache[digest])

    for base, directories, files in os.walk(root, followlinks=False):
        if Path(base) == root and ".git" in directories:
            directories.remove(".git")
        if any((Path(base)/d).is_symlink() for d in directories):
            raise ValueError("symlink directory")
        for filename in sorted(files):
            path = Path(base) / filename
            name = path.relative_to(root).as_posix()
            if path.is_symlink() or not path.is_file() or path.stat().st_size > LIMIT:
                raise ValueError("unsafe workspace file")
            # Build may contain the synthetic SQLite fixture. Its bytes are
            # checked, but shipping this name inside a package is disallowed.
            inspect(name, path.read_bytes(), not name.startswith("build/"))
            totals["files"] += 1
            if name.startswith("dist/") and path.suffix in {".zip", ".rpm", ".deb"}:
                for item, data in package_files(path):
                    inspect(name + "/" + item, data)
                    totals["package_members"] += 1
    if (root / ".git").exists():
        for obj, data in git_objects(root):
            inspect("object/" + obj, data, False)
            totals["git_objects"] += 1
    return totals, alerts


def main():
    try:
        totals, alerts = scan()
    except Exception as e:
        print("scan incomplete:", type(e).__name__, file=sys.stderr)
        return 2
    print("scan", totals, "history=" + ("local" if (ROOT / ".git").exists() else "unavailable"))
    for rule, name in sorted(alerts):
        tag = hashlib.sha256(name.encode()).hexdigest()[:12]
        print("review", rule, "file-id", tag, file=sys.stderr)
    print("findings", len(alerts))
    return int(bool(alerts))


if __name__ == "__main__":
    sys.exit(main())
