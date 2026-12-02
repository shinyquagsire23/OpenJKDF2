"""Asset-free behavioral checks for the verification helpers (synthetic inputs)."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("verification", Path(__file__).with_name("windows_x64_verification.py"))
v = importlib.util.module_from_spec(spec)


class VerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec.loader.exec_module(v)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def compile(self, name, source, *flags):
        c = self.root / (name + ".c")
        c.write_text(source)
        out = self.root / name
        subprocess.run(["x86_64-w64-mingw32-gcc", str(c), "-o", str(out), *flags], check=True,
                       capture_output=True, timeout=30)
        return out

    def test_command_deadline_stops_child(self):
        marker = self.root / "finished.txt"
        command = [sys.executable, "-c",
                   "import pathlib,sys,time; time.sleep(1); "
                   "pathlib.Path(sys.argv[1]).write_text('completed')", str(marker)]
        started = time.monotonic()
        # Exercise the real subprocess, shortening only the configured deadline.
        with patch.object(v, "COMMAND_TIMEOUT_SECONDS", 0.1, create=True):
            with self.assertRaisesRegex(RuntimeError, "deadline"):
                v.run(command)
        self.assertLess(time.monotonic() - started, 3)
        # A timed-out command must not keep running and write its final output.
        time.sleep(1.1)
        self.assertFalse(marker.exists())

    def test_child_environment_disables_optional_git_locks_only_in_child(self):
        with patch.dict(os.environ, {"GIT_OPTIONAL_LOCKS": "1"}):
            result = v.run([sys.executable, "-c",
                            "import os; print(os.environ['GIT_OPTIONAL_LOCKS'])"])
            self.assertEqual(result.strip(), "0")
            self.assertEqual(os.environ["GIT_OPTIONAL_LOCKS"], "1")

    def test_command_deadline_stops_descendants_with_inherited_output(self):
        marker = self.root / "grandchild-finished.txt"
        started = self.root / "grandchild-started.txt"
        child_code = ("import pathlib,sys,time; pathlib.Path(sys.argv[2]).write_text('ready'); "
                      "time.sleep(1.5); pathlib.Path(sys.argv[1]).write_text('completed')")
        parent_code = ("import subprocess,sys,time; "
                       "subprocess.Popen([sys.executable,'-c',sys.argv[1],sys.argv[2],sys.argv[3]]); "
                       "time.sleep(10)")
        command = [sys.executable, "-c", parent_code, child_code, str(marker), str(started)]
        with patch.object(v, "COMMAND_TIMEOUT_SECONDS", 0.5):
            with self.assertRaisesRegex(RuntimeError, "deadline"):
                v.run(command)
        self.assertTrue(started.exists(), "Grandchild fixture did not reach its wait")
        time.sleep(1.7)
        self.assertFalse(marker.exists(), "Timed-out command left a live descendant")

    def test_command_failure_keeps_exit_status_and_stderr(self):
        with self.assertRaises(subprocess.CalledProcessError) as raised:
            v.run([sys.executable, "-c",
                   "import sys; print('inspection failed', file=sys.stderr); sys.exit(7)"])
        self.assertEqual(raised.exception.returncode, 7)
        self.assertEqual(raised.exception.stderr.strip(), "inspection failed")

    def test_failed_tree_cleanup_returns_without_waiting_for_descendant_output(self):
        child_code = "import time; time.sleep(2)"
        parent_code = ("import subprocess,sys,time; "
                       "subprocess.Popen([sys.executable,'-c',sys.argv[1]]); time.sleep(10)")
        # Only the OS tree-termination failure is simulated. Both processes and
        # their inherited output handles are real; the descendant exits itself.
        failure = (patch.object(v.subprocess, "run", side_effect=OSError("cleanup fixture"))
                   if os.name == "nt" else
                   patch.object(v.os, "killpg", side_effect=OSError("cleanup fixture")))
        started = time.monotonic()
        try:
            with failure, patch.object(v, "COMMAND_TIMEOUT_SECONDS", 0.2):
                with self.assertRaisesRegex(RuntimeError, "cleanup incomplete"):
                    v.run([sys.executable, "-c", parent_code, child_code])
            self.assertLess(time.monotonic() - started, 1.5)
        finally:
            time.sleep(2.1)

    def test_real_pe_and_case_insensitive_transitive_closure(self):
        dll = self.compile("Example.DLL", "__declspec(dllexport) int answer(void) {return 42;}",
                           "-shared", "-Wl,--out-implib," + str(self.root / "libexample.a"))
        exe = self.compile("example.exe", "__declspec(dllimport) int answer(void); int main(void) {return answer()!=42;}",
                           "-L" + str(self.root), "-lexample")
        stage, records = self.root / "stage", self.root / "records"
        stage.mkdir()
        records.mkdir()
        v.stage_pe([exe], [self.root], stage, records)
        self.assertEqual(sorted(p.name for p in stage.iterdir()), ["Example.DLL", "example.exe"])
        receipt = json.loads((records / "PE.json").read_text())
        self.assertEqual(receipt["example.exe"]["machine"], "0x8664")
        self.assertIn("example.dll", [s.lower() for s in receipt["example.exe"]["imports"]])
        self.assertTrue(any(s.lower() == "kernel32.dll" for s in receipt["Example.DLL"]["imports"]))
        dll.unlink()
        stage2 = self.root / "missing"
        stage2.mkdir()
        with self.assertRaisesRegex(RuntimeError, "Missing non-system dependency"):
            v.stage_pe([exe], [], stage2, records)

    @unittest.skipUnless(os.name == "posix", "the cross-build runs on Ubuntu")
    def test_cmake_versioned_executable_symlink(self):
        exe = self.compile("game.exe-6.0", "int main(void) {return 0;}")
        link = self.root / "game.exe"
        link.symlink_to(exe.name)
        stage, records = self.root / "stage", self.root / "records"
        stage.mkdir()
        records.mkdir()
        receipt = v.stage_pe([link], [], stage, records)
        self.assertEqual(receipt["game.exe"]["sha256"], v.sha256(exe))
        self.assertFalse((stage / "game.exe").is_symlink())

    def test_conflicting_dll_candidates_fail_in_either_seed_order(self):
        dll = self.compile("Example.dll", "__declspec(dllexport) int answer(void) {return 42;}",
                           "-shared", "-Wl,--out-implib," + str(self.root / "libexample.a"))
        exe = self.compile("consumer.exe", "__declspec(dllimport) int answer(void); int main(void) {return answer();}",
                           "-L" + str(self.root), "-lexample")
        other = self.root / "other-build"
        other.mkdir()
        (other / "Example.dll").write_bytes(dll.read_bytes() + b"other build")
        for index, seeds in enumerate(([exe, dll], [dll, exe])):
            stage = self.root / f"stage-{index}"
            stage.mkdir()
            with self.subTest(first=seeds[0].name), self.assertRaisesRegex(RuntimeError, "Ambiguous"):
                v.stage_pe(seeds, [self.root], stage, self.root)

    def test_bad_architecture_and_missing_inspector_fail(self):
        # Header-only synthetic PE, never executed. Test the independent header gate.
        data = bytearray(160)
        data[:2] = b"MZ"
        data[60:64] = (64).to_bytes(4, "little")
        data[64:68] = b"PE\0\0"
        data[68:70] = (0x14c).to_bytes(2, "little")
        data[88:90] = (0x10b).to_bytes(2, "little")
        path = self.root / "synthetic-x86.exe"
        path.write_bytes(data)
        with self.assertRaisesRegex(RuntimeError, "AMD64/PE32"):
            v.pe_header(path)
        path.write_bytes(b"MZ")
        with self.assertRaisesRegex(RuntimeError, "Truncated"):
            v.pe_header(path)
        with self.assertRaises(FileNotFoundError):
            v.run([str(self.root / "absent-objdump"), "-p", str(path)])

    def test_system_allowlist_and_missing_license(self):
        self.assertTrue(v.system_dll("KERNEL32.DLL"))
        self.assertTrue(v.system_dll("api-ms-win-core-file-l1-1-0.dll"))
        self.assertFalse(v.system_dll("unknown-runtime.dll"))
        self.assertFalse(v.system_dll("libstdc++-6.dll"))
        records = self.root / "records"
        records.mkdir()
        license = self.root / "LICENSE"
        license.write_text("Synthetic license fixture\n")
        receipt = v.copy_licenses(self.root, records, ["LICENSE"])
        self.assertEqual(receipt["LICENSE"], v.sha256(license))
        self.assertEqual((records / "licenses/LICENSE").read_text(), "Synthetic license fixture\n")
        with self.assertRaises(FileNotFoundError):
            v.copy_licenses(self.root, records, ["missing-LICENSE"])
        license.write_text("")
        with self.assertRaisesRegex(RuntimeError, "Empty license"):
            v.copy_licenses(self.root, records, ["LICENSE"])

    def test_recursive_submodule_receipts_and_commit_mismatch(self):
        child = self.root / "dependency"
        child.mkdir()
        parent = self.root / "parent"
        parent.mkdir()
        for path in (child, parent):
            v.run(["git", "init", "-q", str(path)])
            v.run(["git", "-C", str(path), "config", "user.name", "Synthetic Fixture"])
            v.run(["git", "-C", str(path), "config", "user.email", "fixture@example.invalid"])
            (path / "source.txt").write_text("Synthetic source fixture\n")
            v.run(["git", "-C", str(path), "add", "."])
            v.run(["git", "-C", str(path), "commit", "-qm", "synthetic fixture"])
        v.run(["git", "-c", "protocol.file.allow=always", "-C", str(parent),
               "submodule", "add", "-q", str(child), "lib/dependency"])
        v.run(["git", "-C", str(parent), "commit", "-qam", "synthetic submodule"])
        receipt = v.source_receipt(parent, pristine=True)
        self.assertEqual(receipt["submodules"][0]["path"], "lib/dependency")
        self.assertEqual(receipt["submodules"][0]["expected_commit"],
                         v.run(["git", "-C", str(child), "rev-parse", "HEAD"]).strip())
        dependency = parent / "lib/dependency"
        (dependency / "source.txt").write_text("Synthetic build patch\n")
        with self.assertRaisesRegex(RuntimeError, "not pristine"):
            v.source_receipt(parent, pristine=True)
        patched = v.source_receipt(parent, pristine=False)
        self.assertIn("Synthetic build patch", patched["submodules"][0]["diff"])
        v.run(["git", "-C", str(dependency), "-c", "user.name=Synthetic Fixture",
               "-c", "user.email=fixture@example.invalid", "commit", "-qam", "drift fixture"])
        with self.assertRaisesRegex(RuntimeError, "Submodule commit mismatch"):
            v.source_receipt(parent, pristine=False)
        v.run(["git", "-C", str(parent), "add", "lib/dependency"])
        with self.assertRaisesRegex(RuntimeError, "Submodule commit mismatch"):
            v.source_receipt(parent, pristine=False)
        v.run(["git", "-C", str(parent), "reset", "--", "lib/dependency"])
        v.run(["git", "-C", str(dependency), "checkout", "HEAD^"])
        shutil.rmtree(dependency)
        with self.assertRaisesRegex(RuntimeError, "Uninitialized submodule"):
            v.source_receipt(parent, pristine=False)

    def test_hash_verification_detects_changed_file(self):
        path = self.root / "record.txt"
        path.write_text("abc")
        manifest = {"record.txt": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
        self.assertEqual(v.sha256(path), manifest["record.txt"])
        v.verify_hashes(self.root, manifest)
        path.write_text("changed\n")
        with self.assertRaisesRegex(RuntimeError, "Hash mismatch"):
            v.verify_hashes(self.root, manifest)

    def test_source_receipts_and_dirty_source_gate(self):
        v.run(["git", "init", "-q", str(self.root)])
        v.run(["git", "-C", str(self.root), "config", "user.name", "Synthetic Fixture"])
        v.run(["git", "-C", str(self.root), "config", "user.email", "fixture@example.invalid"])
        file = self.root / "source.c"
        file.write_text("int synthetic_fixture;\n")
        v.run(["git", "-C", str(self.root), "add", "source.c"])
        v.run(["git", "-C", str(self.root), "commit", "-qm", "synthetic fixture"])
        receipt = v.source_receipt(self.root, pristine=True)
        self.assertEqual(receipt["status"], "")
        self.assertEqual(receipt["submodules"], [])
        file.write_text("int changed_fixture;\n")
        with self.assertRaisesRegex(RuntimeError, "not pristine"):
            v.source_receipt(self.root, pristine=True)
        receipt2 = v.source_receipt(self.root, pristine=False)
        self.assertIn("changed_fixture", receipt2["diff"])
        self.assertEqual(receipt2["commit"], receipt["commit"])


if __name__ == "__main__":
    unittest.main()
