# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reads what the proof's steps left behind and writes one verdict per case.

    python3 check.py <image> <receipts-dir> <controls-json> <action-outcomes-json> <out.json>

A case passes only on what is signed: the receipt must verify, and the exit code and refusal
counts read here are the ones `ambertheory_ci.check_receipt` matched against the signed text.
"""
import json
import os
import platform
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import ambertheory_ci as ci  # noqa: E402

image, receipts, controls_path, outcomes_path, out_path = sys.argv[1:6]
controls = json.load(open(controls_path))
outcomes = json.load(open(outcomes_path))

# case: (exit code the step must end with, whether it must have been refused something, action outcome)
EXPECTED = {
    "clean": (0, False, "success"),
    "read-secret": (0, True, "failure"),
    "start-program": (0, True, "failure"),
    "connect": (0, True, "failure"),
    "fetch": (0, True, "failure"),
    "clean-from-release": (0, False, "success"),
}

cases, daemon = {}, None
for name, (want_exit, want_refusal, want_outcome) in EXPECTED.items():
    path = os.path.join(receipts, name, "lease-receipt.json")
    case = {"expected": {"exitCode": want_exit, "refused": want_refusal, "actionOutcome": want_outcome},
            "actionOutcome": outcomes.get(name)}
    try:
        receipt = json.load(open(path))
        signed = ci.check_receipt(receipt)
        refusals = (receipt.get("violationsCounted") or 0) + (receipt.get("egressRefused") or 0)
        case.update(signatureVerified=True, exitCode=receipt["exitCode"], enforcing=signed["enforcing"] == "true",
                    violationsCounted=receipt.get("violationsCounted"), violationsByHook=receipt.get("violationsByHook"),
                    egressRefused=receipt.get("egressRefused"), kernel=receipt["daemon"]["kernelVersion"],
                    outcomeKeyId=receipt["outcomeKeyId"])
        daemon = receipt["daemon"]["sha256"]
        ok = (receipt["exitCode"] == want_exit and case["enforcing"] and (refusals > 0) == want_refusal
              and outcomes.get(name) == want_outcome)
        # An edited copy must stop verifying, or the verification above showed nothing.
        forged = dict(receipt, outcomeCanonical=receipt["outcomeCanonical"].replace("|exit=0|", "|exit=1|"), exitCode=1)
        try:
            ci.check_receipt(forged)
            case["editedCopyRefused"] = False
            ok = False
        except ci.Refused:
            case["editedCopyRefused"] = True
    except (OSError, ValueError, KeyError, ci.Refused) as error:
        case["error"] = f"{type(error).__name__}: {error}"
        ok = False
    case["verdict"] = "PASS" if ok else "FAIL"
    cases[name] = case

if os.path.exists("out/result.txt"):
    info = os.stat("out/result.txt")
    written = {"content": open("out/result.txt").read().strip(), "ownedByRunner": info.st_uid == os.getuid()}
else:
    written = {"content": None, "ownedByRunner": False}
cases["clean"]["writeBack"] = written
if written != {"content": "written inside the lease", "ownedByRunner": True}:
    cases["clean"]["verdict"] = "FAIL"

# Outside a lease every refusal case must do the thing, or the lease was never what stopped it.
control_ok = all(controls.get(name) == 42 for name in ("read-secret", "start-program", "connect"))
proof = {
    "schema": "ambertheory-community-ci-proof/1", "image": image, "runnerKernel": platform.release(),
    "daemonSha256": daemon, "controlsOutsideALease": controls, "controlsVerdict": "PASS" if control_ok else "FAIL",
    "cases": cases,
    "verdict": "PASS" if control_ok and all(c["verdict"] == "PASS" for c in cases.values()) else "FAIL",
}
json.dump(proof, open(out_path, "w"), indent=2)
print(json.dumps({name: c["verdict"] for name, c in cases.items()} | {"controls": proof["controlsVerdict"]}, indent=2))
sys.exit(0 if proof["verdict"] == "PASS" else 1)
