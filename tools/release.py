"""Generate an offline, unsigned release inventory for the local build."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import quote

import package_plesk
import packages
from scan import ROOT, checked, findings, package_files, scan

DIST = ROOT / "dist"
EXECUTABLES = ("nps-agent", "npsctl", "nps-hub", "nps-update")
OUTPUTS = {"sbom.cdx.json", "provenance.json", "SHA256SUMS"}
VERSION = packages.VERSION
MANIFESTS = {"nps-agent": packages.AGENT, "nps-hub": packages.HUB, "nps-update": packages.UPDATER}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return (json.dumps(obj, indent=2, ensure_ascii=True, sort_keys=True) + "\n").encode()


def tool(*args):
    return checked(list(args), cwd=ROOT).decode("utf-8").strip()


def licenses(directory):
    """Report top-level notices by digest. Never infer a license for NPS."""
    paths = sorted(p for p in directory.iterdir() if p.name.startswith(("LICENSE", "NOTICE", "COPYING")))
    properties, result = [], []
    for path in paths:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 2**20:
            raise ValueError("unreadable license")
        data = path.read_bytes()
        properties.append({"name": "nps:notice:" + path.name, "value": "sha256:" + sha(data)})
        if path.name != "LICENSE":
            continue
        text = b" ".join(data.lower().split())
        if b"apache license version 2.0" in text:
            label = "Apache-2.0"
        elif b"permission is hereby granted, free of charge" in text and b'the software is provided "as is"' in text:
            label = "MIT"
        elif b"redistribution and use in source and binary forms" in text and b"neither the name" in text:
            label = "BSD-3-Clause"
        else:
            label = ""
        if label:
            result.append({"license": {"id": label, "acknowledgement": "declared"}})
    if not result:
        properties.append({"name": "nps:license-review", "value": "required"})
    return {"properties": properties, **({"licenses": result} if result else {})}


def modules():
    tool("go", "mod", "verify")
    fmt = "{{if .Module}}{{.Module.Path}}\t{{.Module.Version}}\t{{.Module.Dir}}{{end}}"
    lines = tool("go", "list", "-mod=readonly", "-deps", "-f", fmt, *("./cmd/" + exe for exe in EXECUTABLES))
    entries = {}
    for line in sorted(set(lines.splitlines())):
        if not line:
            continue
        name, version, directory = line.split("\t")
        if name == "nps":
            continue
        entries[name, version] = Path(directory)
    return entries


def dependencies(path, module_dirs, sums):
    lines = tool("go", "version", "-m", str(path)).splitlines()
    if not lines or "\tpath\tnps/cmd/" + path.name not in lines:
        raise ValueError("wrong binary identity")
    version = lines[0].split()[-1]
    if not re.fullmatch(r"go1\.\d+(?:\.\d+)?", version):
        raise ValueError("unsupported Go toolchain")
    deps = []
    attrs = {}
    for line in lines[1:]:
        cols = line.strip().split("\t")
        if cols[0] == "=>":
            raise ValueError("module replacement not allowed")
        if cols[0] == "build" and "=" in cols[1]:
            key, value = cols[1].split("=", 1)
            if key in {"-trimpath", "CGO_ENABLED", "GOOS", "GOARCH", "GOAMD64"}:
                attrs[key] = value
        if cols[0] != "dep":
            continue
        _, name, ver, checksum = cols
        if (name, ver) not in module_dirs or " ".join((name, ver, checksum)) not in sums:
            raise ValueError("binary dependency not in verified module list")
        purl = "pkg:golang/" + quote(name, safe="/") + "@" + quote(ver, safe=".-")
        part = dict(type="library", name=name, version=ver, purl=purl, **{"bom-ref": purl},
                    **licenses(module_dirs[name, ver]))
        part["properties"].append({"name": "nps:go:sum", "value": checksum})
        deps.append(part)
    if attrs.get("GOOS") != "linux" or attrs.get("GOARCH") != "amd64":
        raise ValueError("unsupported target")
    if version != tool("go", "env", "GOVERSION"):
        raise ValueError("compiler differs from local toolchain")
    deps.append({"type": "library", "name": "Go standard library", "version": version,
                 "bom-ref": "stdlib:" + version, **licenses(Path(tool("go", "env", "GOROOT")))})
    return deps, attrs


def artifacts(require_packages):
    paths = [ROOT / "bin" / name for name in EXECUTABLES]
    paths.append(DIST / "nps-plesk.zip")
    for suffix in (".deb", ".rpm"):
        candidates = sorted(DIST.glob("*" + suffix))
        expected = {name + (f"_{VERSION}-1_amd64.deb" if suffix == ".deb" else f"-{VERSION}-1.x86_64.rpm")
                    for name in MANIFESTS}
        if require_packages and expected != {p.name for p in candidates}:
            raise ValueError("missing required package")
        paths.extend(candidates)
    for p in paths:
        if p.resolve() != p or not p.is_file() or not re.fullmatch(r"[a-zA-Z0-9._+~-]+", p.name):
            raise ValueError("missing or unsafe output path")
    if paths[len(EXECUTABLES)].read_bytes() != package_plesk.package():
        raise ValueError("Plesk ZIP differs from current sources")
    return paths


def inventory(paths):
    dirs = modules()
    sums = set((ROOT / "go.sum").read_text().splitlines())
    parts, edges, checksums, binaries = {}, [], {}, {}
    root_deps = []
    for path in paths:
        name = path.relative_to(ROOT).as_posix()
        data = path.read_bytes()
        checksums[name] = sha(data)
        root_deps.append(name)
        part = {"type": "application" if path.name in EXECUTABLES else "file",
                "bom-ref": name, "name": path.name, "version": VERSION,
                "hashes": [{"alg": "SHA-256", "content": checksums[name]}]}
        refs = set()
        if path.name in EXECUTABLES:
            deps, attrs = dependencies(path, dirs, sums)
            binaries[path.name] = attrs
            for dep in deps:
                parts[dep["bom-ref"]] = dep
                refs.add(dep["bom-ref"])
        elif path.suffix in {".deb", ".rpm"}:
            component = next((key for key in MANIFESTS if path.name.startswith((key+"-", key+"_"))), None)
            manifest = MANIFESTS.get(component)
            if not manifest:
                raise ValueError("unexpected distribution package")
            if path.suffix == ".deb":
                manifest = {f: src for f, src in manifest.items()
                            if src not in {"LICENSE", "THIRD_PARTY_NOTICES.txt"}}
            found = set()
            copyright_file = f"usr/share/doc/{component}/copyright"
            copyright_seen = False
            for filename, body in package_files(path):
                if filename in manifest:
                    if body != (ROOT / manifest[filename]).read_bytes():
                        raise ValueError("package differs from source manifest")
                    found.add(filename)
                elif path.suffix == ".deb" and filename == copyright_file:
                    if body != packages.debian_copyright((ROOT / "LICENSE").read_bytes(),
                                                        (ROOT / "THIRD_PARTY_NOTICES.txt").read_bytes()):
                        raise ValueError("unexpected Debian copyright file")
                    copyright_seen = True
                elif body and not filename.startswith(("@control/", "@rpm-scriptlets")):
                    raise ValueError("unapproved package file")
                if body.startswith(b"\x7fELF"):
                    actual = "bin/" + Path(filename).name
                    if checksums.get(actual) != sha(body):
                        raise ValueError("unrecognized or changed packaged binary")
                    refs.add(actual)
            if not refs or found != set(manifest) or (path.suffix == ".deb" and not copyright_seen):
                raise ValueError("incomplete package")
        parts[name] = part
        edges.append({"ref": name, "dependsOn": sorted(refs)})
    edges.append({"ref": "nps", "dependsOn": sorted(root_deps)})
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"component": {"type": "application", "name": "NPS", "version": VERSION,
                                       "licenses": [{"license": {"id": "Apache-2.0"}}],
                                       "bom-ref": "nps"}},
           "components": [parts[k] for k in sorted(parts)], "dependencies": edges}
    return checksums, bom, binaries


def observed_head(root):
    git = ["git", "-c", "safe.directory=" + str(root), "-C", str(root)]
    try:
        commit = tool(*git, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    except subprocess.CalledProcessError as e:
        if e.returncode != 1:
            raise
        # A newly initialized repository has a symbolic HEAD but no branch
        # object yet. Broken or detached references should still fail.
        branch = tool(*git, "symbolic-ref", "--quiet", "HEAD")
        if not branch.startswith("refs/heads/"):
            raise ValueError("unexpected HEAD reference")
        try:
            tool(*git, "show-ref", "--verify", "--quiet", branch)
        except subprocess.CalledProcessError as missing:
            if missing.returncode == 1:
                return "uncommitted"
            raise
        raise ValueError("HEAD is not a commit")
    if not re.fullmatch(r"[a-f0-9]{40,64}", commit):
        raise ValueError("invalid HEAD")
    return commit


def provenance(checksums, binaries):
    paths = [ROOT / name for name in ("Makefile", "go.mod", "go.sum", "buildenv.Dockerfile", "LICENSE", "THIRD_PARTY_NOTICES.txt")]
    for directory in ("cmd", "internal", "contracts", "tools", "packaging", "plesk"):
        paths.extend(p for p in (ROOT / directory).rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    sources = [{"name": p.relative_to(ROOT).as_posix(), "digest": {"sha256": sha(p.read_bytes())}}
               for p in sorted(paths) if p.is_file()]
    submitted = [{"name": name, "digest": {"sha256": value}} for name, value in sorted(checksums.items())]
    context = {"platform": "local", "signed": False, "go": tool("go", "version"),
               "python": tool("python3", "--version"), "php": tool("php", "-r", "echo PHP_VERSION;"),
               "binaryBuildSettings": binaries, "scope": "post-build inventory, no builder attestation"}
    if (ROOT / ".git").exists():
        context["observedHead"] = observed_head(ROOT)
    return {"_type": "https://in-toto.io/Statement/v1", "subject": submitted,
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"buildDefinition": {"buildType": "urn:nps:build:local-make:v1",
                           "externalParameters": {"version": VERSION},
                           "internalParameters": context, "resolvedDependencies": sources},
                          "runDetails": {"builder": {"id": "urn:nps:builder:local-unverified"}}}}


def atomic(name, data):
    if name not in OUTPUTS or DIST.is_symlink() or list(findings(data)):
        raise ValueError("unsafe metadata")
    with tempfile.NamedTemporaryFile(dir=DIST, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, DIST / name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-packages", action="store_true")
    args = parser.parse_args()
    try:
        paths = artifacts(args.require_packages)
        _, alerts = scan()
        if alerts:
            raise ValueError("secret scan failed, see tools/scan.py")
        sums, bom, binaries = inventory(paths)
        sbom = encode(bom)
        sums["dist/sbom.cdx.json"] = sha(sbom)
        record = encode(provenance(sums, binaries))
        sums["dist/provenance.json"] = sha(record)
        atomic("sbom.cdx.json", sbom)
        atomic("provenance.json", record)
        atomic("SHA256SUMS", "".join(f"{digest}  {name}\n" for name, digest in sorted(sums.items())).encode())
        for name, digest in sums.items():
            if sha((ROOT / name).read_bytes()) != digest:
                raise ValueError("release verification failed")
        print("verified", len(sums), "SHA-256 entries,", len(bom["components"]), "components, unsigned local output")
    except Exception as e:
        print("release incomplete:", type(e).__name__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
