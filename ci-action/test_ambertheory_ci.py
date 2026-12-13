# SPDX-License-Identifier: MIT OR Apache-2.0
"""What can be checked without root or a kernel: the receipt verifier, against keys OpenSSL made.

    python3 -m unittest ci-action/test_ambertheory_ci.py

The enforcing path is not tested here. It is proven by running the action on a runner whose kernel
boots with BPF-LSM; see README.md for which runners that has been done on.
"""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ambertheory_ci as ci  # noqa: E402


@unittest.skipUnless(shutil.which("openssl"), "openssl makes the test key")
class ReceiptVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.key = os.path.join(cls.dir, "key.pem")
        subprocess.run(["openssl", "genrsa", "-out", cls.key, "2048"], check=True, capture_output=True)
        cls.public = subprocess.run(["openssl", "rsa", "-in", cls.key, "-RSAPublicKey_out", "-outform", "DER"],
                                    check=True, capture_output=True).stdout

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def sign(self, text):
        return base64.b64encode(subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.key],
                                               input=text.encode(), check=True, capture_output=True).stdout).decode()

    def receipt(self, mission="ci-1-abcd", exit_code=0, counted=0, workspace=""):
        canonical = (f"{ci.OUTCOME_PREFIX}|mission={mission}|cgroup=42|enforcing=true|uid=2000000|exit={exit_code}"
                     f"|counted={counted}|reported={counted}|dropped=0|workspace={workspace}|workspaceRemoved=n/a")
        return {
            "schema": ci.RECEIPT_SCHEMA, "missionId": mission, "exitCode": exit_code, "enforcing": True,
            "violationsCounted": counted, "outcomeCanonical": canonical, "outcomeSignature": self.sign(canonical),
            "outcomeKeyId": hashlib.sha256(self.public).hexdigest(),
            "outcomePublicKey": base64.b64encode(self.public).decode(),
        }

    def test_a_signed_receipt_verifies(self):
        self.assertEqual(ci.check_receipt(self.receipt())["exit"], "0")

    def test_an_edited_outcome_is_refused(self):
        receipt = self.receipt(exit_code=1)
        receipt["outcomeCanonical"] = receipt["outcomeCanonical"].replace("exit=1", "exit=0")
        receipt["exitCode"] = 0
        with self.assertRaisesRegex(ci.Refused, "does not verify"):
            ci.check_receipt(receipt)

    def test_a_readable_field_that_disagrees_with_the_signed_text_is_refused(self):
        for name, value in (("exitCode", 0), ("violationsCounted", 0), ("missionId", "another"), ("enforcing", False)):
            receipt = self.receipt(exit_code=7, counted=2)
            receipt[name] = value
            with self.assertRaisesRegex(ci.Refused, "signed text says"):
                ci.check_receipt(receipt)

    def test_a_key_id_that_is_not_the_keys_digest_is_refused(self):
        receipt = self.receipt()
        receipt["outcomeKeyId"] = "0" * 64
        with self.assertRaisesRegex(ci.Refused, "not the digest"):
            ci.check_receipt(receipt)

    def test_an_unsigned_receipt_is_refused(self):
        receipt = self.receipt()
        del receipt["outcomeSignature"]
        with self.assertRaisesRegex(ci.Refused, "did not sign"):
            ci.check_receipt(receipt)

    def test_a_separator_inside_a_value_cannot_forge_a_field(self):
        # The daemon writes a '|' inside a value as \p, so this workspace cannot plant its own exit=0.
        receipt = self.receipt(exit_code=9, workspace="/w\\pexit=0")
        self.assertEqual(ci.check_receipt(receipt)["exit"], "9")
        self.assertEqual(ci.parse_outcome(receipt["outcomeCanonical"])["workspace"], "/w|exit=0")

    def test_the_command_line_verifies_a_file(self):
        path = os.path.join(self.dir, "receipt.json")
        with open(path, "w") as handle:
            json.dump(self.receipt(), handle)
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ambertheory_ci.py")
        done = subprocess.run([sys.executable, script, "verify", path], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("VERIFIED", done.stdout)


class Refusals(unittest.TestCase):
    def test_a_path_that_leaves_the_workspace_is_refused(self):
        with tempfile.TemporaryDirectory() as workspace:
            workspace = os.path.realpath(workspace)
            os.symlink("/etc", os.path.join(workspace, "out"))
            for path in ("../x", "out", "out/passwd", "/etc/passwd"):
                with self.assertRaises(ci.Refused, msg=path):
                    ci._inside(workspace, path)
            self.assertEqual(ci._inside(workspace, "."), workspace)

    def test_widening_never_follows_or_changes_a_link(self):
        with tempfile.TemporaryDirectory() as workspace, tempfile.NamedTemporaryFile() as outside:
            workspace = os.path.realpath(workspace)
            os.chmod(outside.name, 0o600)
            os.mkdir(os.path.join(workspace, "out"), 0o755)
            inner = os.path.join(workspace, "out", "kept.txt")
            open(inner, "w").close()
            os.chmod(inner, 0o644)
            os.symlink(outside.name, os.path.join(workspace, "out", "link"))
            saved = ci._open_for_lease(workspace, ["out"])
            self.assertEqual(os.stat(outside.name).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(inner).st_mode & 0o777, 0o646)
            ci._hand_back(workspace, saved, (os.getuid(), os.getgid()))
            self.assertEqual(os.stat(inner).st_mode & 0o777, 0o644)
            self.assertEqual(os.stat(os.path.join(workspace, "out")).st_mode & 0o777, 0o755)

    def test_the_ceiling_names_only_what_the_step_named(self):
        ceiling = ci._ceiling(["/usr/bin/env"], ["example.org:443"], "/w", 60)
        self.assertEqual(ceiling["allowedWorkingDirectories"], ["/w"])
        self.assertEqual(ceiling["allowedEgressHosts"], ["example.org:443"])
        self.assertEqual(ceiling["allowedEgress"], [])
        self.assertIn("/usr/bin/", ceiling["allowedExecPrefixes"])

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "the refusal is for a caller without root")
    def test_without_root_no_step_runs(self):
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ambertheory_ci.py")
        done = subprocess.run([sys.executable, script, "run", "--daemon", "/bin/true", "--workspace", ".",
                               "--run", "true"], capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)
        self.assertIn("as root", done.stderr)


if __name__ == "__main__":
    unittest.main()
