"""Security boundaries for the generated dependency cache (standard library only)."""
import importlib.util
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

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

    def test_official_archive_checksums_and_complete_patched_trees_are_pinned(self):
        policy = deps.manifest()
        self.assertEqual({p["name"] for p in policy["packages"]}, {"glib", "glib-macros", "gtk3-macros"})
        self.assertEqual(json.loads((ROOT / "scripts/dependency-exceptions.json").read_text())["exceptions"], [])
        glib = policy["packages"][0]
        self.assertEqual(glib["advisory"], "RUSTSEC-2024-0429")
        self.assertIn("&mut p", glib["edits"][1]["after"])


if __name__ == "__main__":
    unittest.main()
