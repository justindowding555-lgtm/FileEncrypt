"""Security boundaries for the generated dependency cache (standard library only)."""
import importlib.util
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("dependency_patches", ROOT / "scripts/prepare-dependencies.py")
deps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deps)


def archive(name, contents=b"data", kind=tarfile.REGTYPE):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as writer:
        entry = tarfile.TarInfo(name)
        entry.type = kind
        entry.size = len(contents) if kind == tarfile.REGTYPE else 0
        entry.linkname = "outside"
        writer.addfile(entry, io.BytesIO(contents) if entry.isfile() else None)
    return output.getvalue()


class PatchTests(unittest.TestCase):
    def test_archive_paths_and_links_cannot_escape(self):
        with tempfile.TemporaryDirectory() as scratch:
            destination = Path(scratch)
            for name, kind in [("pkg/../escape", tarfile.REGTYPE), ("pkg/./alias", tarfile.REGTYPE),
                               ("pkg//alias", tarfile.REGTYPE), ("/absolute", tarfile.REGTYPE),
                               ("other/file", tarfile.REGTYPE), ("pkg\\escape", tarfile.REGTYPE),
                               ("pkg/file:stream", tarfile.REGTYPE), ("pkg/link", tarfile.SYMTYPE),
                               ("pkg/hardlink", tarfile.LNKTYPE)]:
                with self.subTest(name=name), self.assertRaises(ValueError):
                    deps.unpack(archive(name, kind=kind), destination, "pkg")

    def test_patch_requires_the_exact_expected_context(self):
        with tempfile.TemporaryDirectory() as scratch:
            destination = Path(scratch)
            deps.unpack(archive("pkg/source.rs", b"old\n"), destination, "pkg")
            edit = {"glob": "source.rs", "before": "old", "after": "new", "count": 2}
            with self.assertRaisesRegex(ValueError, "context changed"):
                deps.apply_edits(destination, [edit])

    def test_modified_or_added_sources_change_the_verified_tree(self):
        with tempfile.TemporaryDirectory() as scratch:
            destination = Path(scratch)
            deps.unpack(archive("pkg/source.rs"), destination, "pkg")
            original = deps.tree_digest(destination)
            (destination / "source.rs").write_bytes(b"changed")
            self.assertNotEqual(original, deps.tree_digest(destination))
            (destination / "source.rs").write_bytes(b"data")
            self.assertEqual(original, deps.tree_digest(destination))
            (destination / "build.rs").write_bytes(b"unexpected")
            self.assertNotEqual(original, deps.tree_digest(destination))

    def test_patch_additions_cannot_escape_or_replace_sources(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            resources = root / "scripts/patches"
            resources.mkdir(parents=True)
            (resources / "fixture.rs").write_bytes(b"fn fixture() {}\n")
            destination = root / "package"
            destination.mkdir()
            for path in ["../escape.rs", "src/../escape.rs", "/escape.rs", "src\\escape.rs", "src/file:stream.rs"]:
                package = {"files": [{"source": "fixture.rs", "path": path}]}
                with patch.object(deps, "ROOT", root), self.subTest(path=path), self.assertRaises(ValueError):
                    deps.add_patch_files(destination, package)
            existing = destination / "src/existing.rs"
            existing.parent.mkdir()
            existing.write_bytes(b"original")
            package = {"files": [{"source": "fixture.rs", "path": "src/existing.rs"}]}
            with patch.object(deps, "ROOT", root), self.assertRaises(ValueError):
                deps.add_patch_files(destination, package)
            self.assertEqual(existing.read_bytes(), b"original")

    def test_patch_additions_use_only_scoped_resources_and_affect_the_tree_hash(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            resources = root / "scripts/patches"
            resources.mkdir(parents=True)
            contents = b"fn fixture() {}\n"
            (resources / "fixture.rs").write_bytes(contents)
            destination = root / "package"
            destination.mkdir()
            original = deps.tree_digest(destination)
            package = {"files": [{"source": "../outside.rs", "path": "src/added.rs"}]}
            with patch.object(deps, "ROOT", root), self.assertRaises(ValueError):
                deps.add_patch_files(destination, package)
            package["files"][0]["source"] = "fixture.rs"
            with patch.object(deps, "ROOT", root):
                deps.add_patch_files(destination, package)
            self.assertEqual((destination / "src/added.rs").read_bytes(), contents)
            self.assertNotEqual(original, deps.tree_digest(destination))

    def test_fresh_patch_trees_match_for_lf_and_crlf_checkout_resources(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            resources = root / "scripts/patches"
            resources.mkdir(parents=True)
            source = resources / "channel.rs"
            contents = b"// patched channel\nfn channel() {}\n"
            expected = root / "expected"
            (expected / "src").mkdir(parents=True)
            (expected / "src/channel.rs").write_bytes(contents)
            expected_digest = deps.tree_digest(expected)
            package = {"name": "fixture", "version": "1.0.0", "edits": [],
                       "files": [{"source": "channel.rs", "path": "src/channel.rs"}],
                       "treeSha256": expected_digest, "archiveSha256": "0" * 64}
            policy = {"schema": 1, "packages": [package]}
            for line_ending in [b"\n", b"\r\n"]:
                with self.subTest(line_ending=line_ending):
                    source.write_bytes(contents.replace(b"\n", line_ending))
                    cache = root / ("crlf" if line_ending == b"\r\n" else "lf")
                    with patch.object(deps, "ROOT", root), patch.object(deps, "CACHE", cache), \
                            patch.object(deps, "manifest", return_value=policy), \
                            patch.object(deps, "archive_bytes", return_value=archive("fixture-1.0.0/", kind=tarfile.DIRTYPE)):
                        deps.prepare()
                        self.assertEqual(deps.tree_digest(cache / "fixture-1.0.0"), expected_digest)
                        deps.prepare(check_only=True)
                        (cache / "fixture-1.0.0/src/channel.rs").write_bytes(b"tampered\n")
                        with self.assertRaisesRegex(ValueError, "cache was modified"):
                            deps.prepare(check_only=True)

    def test_official_archive_checksums_and_complete_patched_trees_are_pinned(self):
        policy = deps.manifest()
        packages = {p["name"]: p for p in policy["packages"]}
        self.assertEqual(set(packages), {"soup3-sys"})
        exceptions = json.loads((ROOT / "scripts/dependency-exceptions.json").read_text())["exceptions"]
        self.assertEqual(
            [(entry["id"], entry["package"], entry["version"]) for entry in exceptions],
            [("RUSTSEC-2026-0543", "chrono", "0.4.45")],
        )
        self.assertTrue(all("macroEntries" not in p for p in packages.values()))


if __name__ == "__main__":
    unittest.main()
