"""Materialize checksum-verified compatibility patches in an ignored Cargo cache."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / ".dependency-cache"
MAX_ARCHIVE = 8 * 1024 * 1024
MAX_EXTRACTED = 32 * 1024 * 1024


def tree_digest(directory):
    digest = hashlib.sha256()
    total = 0
    entries = 0
    for path in sorted(directory.rglob("*"), key=lambda p: p.relative_to(directory).as_posix()):
        entries += 1
        if entries > 4096:
            raise ValueError("Dependency cache exceeds its entry budget")
        if path.is_symlink() or path.is_junction():
            raise ValueError("Dependency cache contains a link")
        if path.is_file():
            total += path.stat().st_size
            if total > MAX_EXTRACTED:
                raise ValueError("Dependency cache exceeds its source-size budget")
            digest.update(path.relative_to(directory).as_posix().encode())
            digest.update(b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).hexdigest().encode())
            digest.update(b"\0")
        elif not path.is_dir():
            raise ValueError("Dependency cache contains a special file")
    return digest.hexdigest()


def unpack(data, destination, package_id):
    total = 0
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            relative = PurePosixPath(member.name)
            if (relative.is_absolute() or ".." in relative.parts
                    or not relative.parts or relative.parts[0] != package_id
                    or relative.as_posix() != member.name.rstrip("/")
                    or "\\" in member.name or ":" in member.name):
                raise ValueError("Unsafe dependency archive path")
            if not member.isfile() and not member.isdir():
                raise ValueError("Dependency archive contains a link or special file")
            if member.name in seen:
                raise ValueError("Duplicate dependency archive path")
            seen.add(member.name)
            if len(seen) > 4096:
                raise ValueError("Dependency archive exceeds its entry budget")
            target = destination.joinpath(*relative.parts[1:])
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            total += member.size
            if member.size < 0 or total > MAX_EXTRACTED:
                raise ValueError("Dependency archive exceeds extraction budget")
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source:
                contents = source.read(member.size + 1)
            if len(contents) != member.size:
                raise ValueError("Incomplete dependency archive member")
            target.write_bytes(contents)
            target.chmod(0o755 if member.mode & 0o111 else 0o644)


def apply_edits(directory, edits):
    for edit in edits:
        matches = sorted(directory.glob(edit["glob"]))
        changes = 0
        for path in matches:
            if not path.is_file() or path.is_symlink():
                raise ValueError("Invalid dependency edit target")
            contents = path.read_text(encoding="utf-8")
            changes += contents.count(edit["before"])
            path.write_bytes(contents.replace(edit["before"], edit["after"]).encode())
        if changes != edit["count"] or changes == 0:
            raise ValueError(f"Dependency patch context changed: {edit['glob']} expected {edit['count']}, got {changes}")


def add_patch_files(directory, package):
    resources = ROOT / "scripts/patches"
    for addition in package.get("files", []):
        source_name = addition["source"]
        relative = PurePosixPath(addition["path"])
        if (not re.fullmatch(r"[a-z0-9_-]+\.rs", source_name)
                or relative.is_absolute() or ".." in relative.parts
                or relative.as_posix() != addition["path"]
                or not relative.parts or relative.parts[0] != "src"
                or relative.suffix != ".rs" or "\\" in addition["path"] or ":" in addition["path"]):
            raise ValueError("Unsafe dependency patch addition")
        source = resources / source_name
        target = directory.joinpath(*relative.parts)
        if (source.is_symlink() or not source.is_file() or source.stat().st_size > 64 * 1024
                or source.resolve().parent != resources.resolve()
                or not target.resolve().is_relative_to(directory.resolve())
                or target.exists() or target.is_symlink()):
            raise ValueError("Invalid dependency patch addition source or destination")
        target.parent.mkdir(parents=True, exist_ok=True)
        # Git checkouts may use CRLF on Windows. Materialize these text resources
        # with LF so the pinned dependency tree is identical on every platform.
        target.write_bytes(source.read_text(encoding="utf-8").encode("utf-8"))


def archive_bytes(package):
    package_id = f"{package['name']}-{package['version']}"
    cargo_home = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))
    cached = sorted((cargo_home / "registry/cache").glob(f"*/{package_id}.crate"))
    if cached:
        if cached[0].stat().st_size > MAX_ARCHIVE:
            raise ValueError("Cached dependency archive exceeds download budget")
        data = cached[0].read_bytes()
    else:
        url = f"https://static.crates.io/crates/{package['name']}/{package_id}.crate"
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read(MAX_ARCHIVE + 1)
        if len(data) > MAX_ARCHIVE:
            raise ValueError("Dependency archive exceeds download budget")
    if hashlib.sha256(data).hexdigest() != package["archiveSha256"]:
        raise ValueError(f"Official archive checksum mismatch: {package_id}")
    return data


def manifest():
    policy = json.loads((ROOT / "scripts/dependency-patches.json").read_text())
    if policy["schema"] != 1 or not 1 <= len(policy["packages"]) <= 32:
        raise ValueError("Invalid dependency patch manifest")
    names = set()
    for package in policy["packages"]:
        if not re.fullmatch(r"[a-z0-9-]+", package["name"]) or not re.fullmatch(r"\d+\.\d+\.\d+", package["version"]):
            raise ValueError("Invalid dependency package identity")
        if package["name"] in names:
            raise ValueError("Duplicate dependency package identity")
        names.add(package["name"])
        if len(package.get("files", [])) > 8:
            raise ValueError("Dependency patch exceeds its source addition budget")
        for field in ("archiveSha256", "treeSha256"):
            if not re.fullmatch(r"[0-9a-f]{64}", package[field]):
                raise ValueError("Dependency patch manifest lacks a pinned checksum")
    return policy


def prepare(check_only=False):
    policy = manifest()
    if CACHE.is_symlink() or CACHE.is_junction():
        raise ValueError("Dependency cache cannot be a link")
    if not check_only:
        CACHE.mkdir(exist_ok=True)
    verified = []
    for package in policy["packages"]:
        package_id = f"{package['name']}-{package['version']}"
        target = CACHE / package_id
        if target.is_symlink() or target.is_junction():
            raise ValueError("Dependency package cannot be a link")
        if not target.exists():
            if check_only:
                raise ValueError("Dependency cache is absent; run python scripts/prepare-dependencies.py")
            # Inherit the workspace ACL. Python's private temporary-directory
            # ACL on Windows would prevent the normal user/compiler reading a
            # package later renamed out of that temporary directory.
            scratch = CACHE / f"prepare-{uuid.uuid4().hex}"
            scratch.mkdir()
            try:
                temporary = scratch / package_id
                temporary.mkdir()
                unpack(archive_bytes(package), temporary, package_id)
                apply_edits(temporary, package["edits"])
                add_patch_files(temporary, package)
                if tree_digest(temporary) != package["treeSha256"]:
                    raise ValueError(f"Patched dependency checksum mismatch: {package_id}")
                temporary.rename(target)
            finally:
                if scratch.resolve().parent != CACHE.resolve():
                    raise ValueError("Unsafe dependency scratch cleanup path")
                shutil.rmtree(scratch)
        if tree_digest(target) != package["treeSha256"]:
            raise ValueError(f"Dependency cache was modified: {package_id}")
        verified.append({"name": package["name"], "version": package["version"],
                         "treeSha256": package["treeSha256"], "archiveSha256": package["archiveSha256"],
                         "advisory": package.get("advisory")})
    return verified


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Verify without downloading or modifying the cache")
    parser.add_argument("--json", action="store_true", help="Emit verified package identities for the advisory gate")
    options = parser.parse_args()
    verified_packages = prepare(options.check)
    print(json.dumps(verified_packages) if options.json else f"Verified {len(verified_packages)} patched dependencies in .dependency-cache/.")
