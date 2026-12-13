#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Runs one CI step inside an AmberTheory lease, and verifies the receipt it leaves.

    sudo python3 ambertheory_ci.py run --daemon ./ambertheory-agent --workspace "$PWD" \
        --run "python3 ci/agent.py" --protected-paths .env
    python3 ambertheory_ci.py verify ambertheory-artifacts/lease-receipt.json

Standard library only, so a runner needs nothing installed and a reader can check all of it.

`run` starts the Community daemon for the length of one step, writes that daemon's ceiling from the
step's own inputs, asks for one lease, relays the step's output, and writes down what the daemon
signed. It refuses to run the step at all on a kernel that does not boot with BPF-LSM: there is no
mode here in which the step runs uncontained and the receipt says otherwise.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

RECEIPT_SCHEMA = "ambertheory-ci-lease-receipt/1"
OUTCOME_PREFIX = "ambertheory-lease-outcome/1"
# The daemon's own default (src/identities.rs): every lease runs under a private uid at or above it.
LEASE_UID_START = 2_000_000
# Where a step's program is looked up. Never the caller's PATH: this script runs as root, and the
# name it resolves becomes the one program the kernel will let the lease execute.
SEARCH_PATH = "/usr/local/bin:/usr/bin:/bin"
# ASN.1 DigestInfo for SHA-256, the nineteen bytes PKCS#1 v1.5 puts before the digest.
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


class Refused(Exception):
    """The step was not run, or its receipt is not one to trust. The message says which and why."""


# ---- the daemon's protocol 3 (native/ambertheory-agent/src/auth.rs) -------------------------------

def _prove(key, label, client_nonce, server_nonce, tail=b""):
    return hmac.new(key, label + b"\0" + client_nonce + server_nonce + tail, hashlib.sha256).hexdigest()


def call(port, token, request, timeout, on_frame=None):
    """One authenticated request. Every frame back is proven before it is read, or this raises."""
    key = token.encode()
    frames = []
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        client_nonce = os.urandom(32)
        hello = {"type": "HELLO", "protocolVersion": 3, "clientNonce": client_nonce.hex(), "proveFrames": True}
        conn.sendall((json.dumps(hello) + "\n").encode())
        reader = conn.makefile("rb")
        challenge = json.loads(reader.readline() or b"{}")
        server_nonce = bytes.fromhex(challenge.get("serverNonce", ""))
        proof = _prove(key, b"ambertheory-agent/3 daemon+frames", client_nonce, server_nonce)
        if not challenge.get("framesProven") or not hmac.compare_digest(proof, challenge.get("serverProof", "")):
            raise Refused("whatever answered on the daemon's port did not prove it holds the token")
        body = json.dumps(dict(request, protocolVersion=3))
        proof = _prove(key, b"ambertheory-agent/3 request", client_nonce, server_nonce,
                       (0).to_bytes(8, "big") + body.encode())
        conn.sendall((json.dumps({"type": "AUTHENTICATED", "proof": proof, "request": body}) + "\n").encode())
        conn.settimeout(timeout)
        sequence = 0
        while True:
            line = reader.readline()
            if not line:
                return frames
            wrapper = json.loads(line)
            inner = wrapper.get("frame", "")
            expected = _prove(key, b"ambertheory-agent/3 frame", client_nonce, server_nonce,
                              sequence.to_bytes(8, "big") + inner.encode())
            if not hmac.compare_digest(expected, wrapper.get("proof", "")):
                raise Refused(f"frame {sequence} from the daemon failed its proof")
            sequence += 1
            frame = json.loads(inner)
            frames.append(frame)
            if on_frame:
                on_frame(frame)
            if frame.get("type") in ("EXIT", "HEALTH_RESPONSE"):
                return frames


# ---- the signature on an outcome (native/ambertheory-agent/src/outcome.rs) ------------------------

def _der_integers(der):
    """The INTEGERs of a PKCS#1 RSAPublicKey: SEQUENCE { modulus, publicExponent }."""
    def read(data, at):
        if at + 2 > len(data):
            raise Refused("the public key is cut short")
        tag, length, at = data[at], data[at + 1], at + 2
        if length & 0x80:
            width = length & 0x7F
            length, at = int.from_bytes(data[at:at + width], "big"), at + width
        if at + length > len(data):
            raise Refused("the public key is cut short")
        return tag, data[at:at + length], at + length

    tag, body, end = read(der, 0)
    values, at = [], 0
    while tag == 0x30 and end == len(der) and at < len(body):
        inner_tag, value, at = read(body, at)
        if inner_tag != 0x02:
            break
        values.append(int.from_bytes(value, "big"))
    if len(values) != 2 or at != len(body):
        raise Refused("the public key is not a PKCS#1 RSAPublicKey")
    return values


def verify_signature(public_key_b64, canonical, signature_b64):
    """RSASSA-PKCS1-v1_5 with SHA-256: one modular exponentiation and a comparison."""
    der = base64.b64decode(public_key_b64, validate=True)
    modulus, exponent = _der_integers(der)
    size = (modulus.bit_length() + 7) // 8
    if modulus.bit_length() < 2048:
        raise Refused("the signing key is shorter than 2048 bits")
    signature = base64.b64decode(signature_b64, validate=True)
    if len(signature) != size:
        return False
    recovered = pow(int.from_bytes(signature, "big"), exponent, modulus).to_bytes(size, "big")
    digest = hashlib.sha256(canonical.encode()).digest()
    padding = size - len(SHA256_DIGEST_INFO) - len(digest) - 3
    expected = b"\x00\x01" + b"\xff" * padding + b"\x00" + SHA256_DIGEST_INFO + digest
    return hmac.compare_digest(recovered, expected)


def parse_outcome(canonical):
    """The signed text as fields. `\\p` is a '|' inside a value, as the daemon's `field` writes it."""
    parts, current, i = [], "", 0
    while i < len(canonical):
        ch = canonical[i]
        if ch == "\\" and i + 1 < len(canonical):
            current += {"\\": "\\", "p": "|", "n": "\n"}.get(canonical[i + 1], canonical[i + 1])
            i += 2
            continue
        if ch == "|":
            parts.append(current)
            current = ""
        else:
            current += ch
        i += 1
    parts.append(current)
    if parts[0] != OUTCOME_PREFIX:
        raise Refused(f"the signed text is not an {OUTCOME_PREFIX}")
    return dict(part.split("=", 1) for part in parts[1:] if "=" in part)


def check_receipt(receipt):
    """Everything a stranger can check about a receipt without this runner. Returns the signed fields."""
    if receipt.get("schema") != RECEIPT_SCHEMA:
        raise Refused(f"not an {RECEIPT_SCHEMA}")
    for name in ("outcomeCanonical", "outcomeSignature", "outcomeKeyId", "outcomePublicKey"):
        if not receipt.get(name):
            raise Refused(f"the receipt carries no {name}: the daemon did not sign this outcome")
    der = base64.b64decode(receipt["outcomePublicKey"], validate=True)
    if hashlib.sha256(der).hexdigest() != receipt["outcomeKeyId"]:
        raise Refused("outcomeKeyId is not the digest of the public key beside it")
    if not verify_signature(receipt["outcomePublicKey"], receipt["outcomeCanonical"], receipt["outcomeSignature"]):
        raise Refused("the signature does not verify: the outcome text was changed after it was signed")
    signed = parse_outcome(receipt["outcomeCanonical"])
    # The readable fields are a convenience; the signed text is the claim, so they must agree with it.
    stated = {
        "mission": receipt.get("missionId"),
        "exit": str(receipt.get("exitCode")),
        "enforcing": "true" if receipt.get("enforcing") else "false",
        "counted": str(receipt.get("violationsCounted", "unknown")),
    }
    if "egressRefused" in receipt or "egressRefused" in signed:
        stated["egressRefused"] = str(receipt.get("egressRefused"))
    for name, value in stated.items():
        if signed.get(name) != value:
            raise Refused(f"the receipt says {name}={value} but the signed text says {name}={signed.get(name)}")
    return signed


# ---- running a step --------------------------------------------------------------------------------

def _csv(text):
    return [item.strip() for item in (text or "").replace("\n", ",").split(",") if item.strip()]


def _inside(workspace, path):
    """`path` made absolute against the workspace; it must still be inside it once links are followed."""
    absolute = os.path.normpath(path if os.path.isabs(path) else os.path.join(workspace, path))
    real = os.path.realpath(absolute)
    if real != workspace and not real.startswith(workspace + os.sep):
        raise Refused(f"{path!r} resolves to {real}, which is outside the workspace")
    return real


def _resolve_program(name):
    found = name if os.path.isabs(name) else shutil.which(name, path=SEARCH_PATH)
    if not found or not os.path.isfile(found) or not os.access(found, os.X_OK):
        raise Refused(f"{name!r} is not an executable under {SEARCH_PATH}; name it by absolute path")
    return found


def _open_for_lease(workspace, targets):
    """Lets the lease's private uid write where the step was told it may, and remembers how to undo it.

    A lease is not the runner's user, so it can write only where "other" may. Symlinks are never
    followed or changed: a checkout is untrusted input and this runs as root.
    """
    saved = []
    for target in targets:
        real = _inside(workspace, target)
        if not os.path.exists(real):
            raise Refused(f"writable path {target!r} does not exist; create it in an earlier step")
        walk = [real]
        if os.path.isdir(real):
            for root, dirs, files in os.walk(real, followlinks=False):
                walk += [os.path.join(root, name) for name in dirs + files]
        for path in walk:
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                continue
            wider = info.st_mode | (0o007 if stat.S_ISDIR(info.st_mode) else 0o006)
            if wider != info.st_mode:
                saved.append((path, stat.S_IMODE(info.st_mode)))
                os.chmod(path, stat.S_IMODE(wider))
    return saved


def _hand_back(workspace, saved, owner):
    """Restores the modes `_open_for_lease` widened and gives the runner the files the lease made."""
    for path, mode in reversed(saved):
        try:
            if not os.path.islink(path):
                os.chmod(path, mode)
        except OSError:
            pass
    for root, dirs, files in os.walk(workspace, followlinks=False):
        for name in dirs + files:
            path = os.path.join(root, name)
            try:
                if os.lstat(path).st_uid >= LEASE_UID_START:
                    os.lchown(path, owner[0], owner[1])
            except OSError:
                pass


def _ceiling(programs, hosts, workspace, duration):
    """The most any lease from this daemon may ask for: exactly what this one step named."""
    prefixes = []
    for program in programs:
        # The directory as named, and the one a link such as /usr/bin/python3 resolves into.
        for directory in (os.path.dirname(program), os.path.dirname(os.path.realpath(program))):
            directory = directory.rstrip("/") + "/"
            if directory != "/" and directory not in prefixes:
                prefixes.append(directory)
    return {
        "schema": 1,
        "allowedExecPrefixes": prefixes,
        "allowScratchExec": False,
        "allowedEgress": [],
        "allowedEgressHosts": hosts,
        "allowedWorkingDirectories": [workspace],
        "maxLeaseDurationSeconds": duration,
    }


def _wait_for_port(port, process, log_path, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.1)
    with open(log_path, errors="replace") as log:
        tail = "".join(log.readlines()[-25:])
    raise Refused(f"the daemon did not start listening on 127.0.0.1:{port}:\n{tail}")


def _summary(receipt, receipt_path):
    lines = [
        "### AmberTheory lease (Community)",
        "",
        f"- **Step:** `{receipt['command']} {' '.join(shlex.quote(a) for a in receipt['argv'])}`".rstrip(),
        f"- **Exit code:** {receipt['exitCode']}",
        f"- **Kernel:** {receipt['daemon'].get('kernelVersion', 'unknown')}, enforcing: {str(receipt['enforcing']).lower()}",
        f"- **Refusals the kernel counted:** {receipt.get('violationsCounted', 'unknown')}"
        + ("" if receipt.get("violationsComplete", True) else " (some were not reported; see the receipt)"),
        f"- **Hosts the egress proxy refused:** {receipt.get('egressRefused', 0)}",
        f"- **Receipt signature:** verified on this runner (key `{receipt['outcomeKeyId'][:16]}…`)",
        f"- **Receipt:** `{receipt_path}`",
    ]
    for violation in receipt["violations"][:20]:
        lines.append(f"  - refused: `{violation.get('hook')}` {violation.get('detailText') or ''} "
                     f"(`{violation.get('comm')}`)".rstrip())
    lines += ["", "What this run did not ask the lease to do:"] + [f"- {item}" for item in receipt["notRequested"]]
    lines += ["", receipt["keyProvenance"], ""]
    return "\n".join(lines)


def run(args):
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        raise Refused("a lease is made by the kernel: run this on Linux, as root (sudo)")
    try:
        with open("/sys/kernel/security/lsm") as lsm_file:
            lsms = lsm_file.read().strip()
    except OSError:
        lsms = ""
    if "bpf" not in lsms.split(","):
        raise Refused(f"this kernel did not boot with BPF-LSM (lsm={lsms or 'unreadable'}), so nothing here "
                      "could refuse the step anything. The step was not run.")

    workspace = os.path.realpath(args.workspace)
    if not os.path.isdir(workspace):
        raise Refused(f"workspace {args.workspace!r} is not a directory")
    daemon = os.path.realpath(args.daemon)
    if not os.access(daemon, os.X_OK):
        raise Refused(f"no executable daemon at {args.daemon!r}")

    argv = shlex.split(args.run)
    if not argv:
        raise Refused("--run names no program")
    command = _resolve_program(argv[0])
    programs = [command] + [p for p in map(_resolve_program, _csv(args.allowed_exec)) if p != command]
    hosts = _csv(args.egress_hosts)
    protected = [_inside(workspace, p) if not os.path.isabs(p) else os.path.realpath(p)
                 for p in _csv(args.protected_paths)]
    for path in protected:
        if not os.path.exists(path):
            raise Refused(f"protected path {path!r} does not exist, so there is nothing to protect")
    writable = _csv(args.writable_paths)

    owner_info = os.stat(workspace)
    owner = (owner_info.st_uid, owner_info.st_gid)
    out_dir = os.path.abspath(args.out)
    os.makedirs(out_dir, exist_ok=True)
    # On tmpfs where there is one, and private to root: it holds the token and the ceiling.
    state = tempfile.mkdtemp(prefix="ambertheory-ci.", dir="/run" if os.path.isdir("/run") else None)
    saved_modes, process, receipt = [], None, None
    try:
        for mount, kind in (("/sys/fs/bpf", "bpf"), ("/sys/kernel/security", "securityfs")):
            if not os.path.ismount(mount):
                subprocess.run(["mount", "-t", kind, kind, mount], check=False)

        token = os.urandom(32).hex()
        files = {"agent.token": token + "\n",
                 "policy.json": json.dumps(_ceiling(programs, hosts, workspace, args.duration), indent=2)}
        for name, text in files.items():
            with open(os.open(os.path.join(state, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
                handle.write(text)

        saved_modes = _open_for_lease(workspace, writable)
        log_path = os.path.join(state, "daemon.log")
        with open(log_path, "wb") as log:
            process = subprocess.Popen(
                [daemon, "--listen", f"127.0.0.1:{args.port}",
                 "--auth-token-file", os.path.join(state, "agent.token"),
                 "--policy-file", os.path.join(state, "policy.json"),
                 "--outcome-key-file", os.path.join(state, "outcome.key"),
                 "--receipt-root", os.path.join(state, "receipts")],
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        _wait_for_port(args.port, process, log_path)

        health = call(args.port, token, {"type": "HEALTH_CHECK"}, timeout=10)[-1]
        if not (health.get("enforcing") and health.get("bpfLsmActive")):
            raise Refused(f"the daemon is not enforcing on this runner ({json.dumps(health)}). The step was not run.")

        mission = f"ci-{os.environ.get('GITHUB_RUN_ID', 'local')}-{os.urandom(4).hex()}"
        request = {
            "type": "EXECUTE_TOOL", "missionId": mission, "command": command, "argv": argv[1:],
            "workingDirectory": workspace, "allowNetwork": bool(hosts), "readOnlyFs": False,
            "protectedPaths": protected, "allowedExecPaths": programs, "leaseDurationSeconds": args.duration,
        }
        # One or the other: the daemon refuses a lease that names hosts and pinned addresses both.
        if hosts:
            request["allowedEgressHosts"] = hosts
        else:
            request.update(allowedEgressIps=[], allowedEgressPorts=[])

        def relay(frame):
            stream = {"STDOUT": sys.stdout, "STDERR": sys.stderr}.get(frame.get("type"))
            if stream:
                stream.write(frame.get("data", ""))
                stream.flush()

        frames = call(args.port, token, request, timeout=args.duration + 60, on_frame=relay)
        exit_frame = frames[-1] if frames and frames[-1].get("type") == "EXIT" else None
        if exit_frame is None:
            raise Refused("the daemon closed the connection before it reported how the step ended")
        if "outcomeCanonical" not in exit_frame:
            raise Refused("the daemon refused the lease before the step ran; its reason is printed above")
        lease = next((f for f in frames if f.get("type") == "LEASE"), {})

        not_requested = []
        if not protected:
            not_requested.append("No path was protected, so the lease refused the step no file by name.")
        if not hosts:
            not_requested.append("No host was allowed, so the step had no network at all.")
        if len(programs) > 1:
            not_requested.append(f"The step could also start {', '.join(programs[1:])}.")
        if writable:
            not_requested.append(f"The step could write under {', '.join(writable)}; this script widened "
                                 "those permissions for the step and restored them after it.")
        not_requested.append("The standing list of what a lease does not enforce is "
                             "native/ambertheory-agent/SUPPORTED_POLICY.md in the AmberTheory repository.")

        with open(daemon, "rb") as binary:
            daemon_sha256 = hashlib.sha256(binary.read()).hexdigest()
        receipt = {
            "schema": RECEIPT_SCHEMA, "edition": "community", "missionId": mission,
            "command": command, "argv": argv[1:], "workingDirectory": workspace,
            "requested": {k: request.get(k, []) for k in
                          ("allowedExecPaths", "allowedEgressHosts", "protectedPaths", "leaseDurationSeconds")},
            "writablePaths": writable,
            "daemon": {"sha256": daemon_sha256, **{k: health.get(k) for k in
                       ("kernelVersion", "bpfLsmActive", "cgroupV2Active", "enforcing")}},
            "lsm": lsms,
            "enforcing": bool(lease.get("enforcing")),
            "effectivePolicySha256": lease.get("effectivePolicySha256"),
            "exitCode": exit_frame.get("exitCode"),
            "violations": [{k: f.get(k) for k in ("hook", "detailText", "comm", "pid")}
                           for f in frames if f.get("type") == "VIOLATION"],
            "notRequested": not_requested,
            "keyProvenance": "The key that signed this receipt was created on this runner for this one run. "
                             "The signature shows the outcome was not edited after the daemon wrote it; it "
                             "does not show who ran the daemon.",
        }
        for name in ("violationsCounted", "violationsComplete", "violationsByHook", "egressHosts", "egressRefused",
                     "egressRefusals", "outcomeCanonical", "outcomeSignature", "outcomeKeyId", "outcomePublicKey"):
            if name in exit_frame:
                receipt[name] = exit_frame[name]
        check_receipt(receipt)
    finally:
        if process and process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
        _hand_back(workspace, saved_modes, owner)
        shutil.rmtree(state, ignore_errors=True)

    receipt_path = os.path.join(out_dir, "lease-receipt.json")
    with open(receipt_path, "w") as handle:
        json.dump(receipt, handle, indent=2)
        handle.write("\n")
    for root, dirs, names in os.walk(out_dir):
        for path in [root] + [os.path.join(root, n) for n in names]:
            os.lchown(path, owner[0], owner[1])

    # Both kinds of "no": what the kernel refused, and names the lease's egress proxy would not reach.
    counted = (receipt.get("violationsCounted", 0) or 0) + (receipt.get("egressRefused", 0) or 0)
    exit_code = receipt["exitCode"] if isinstance(receipt["exitCode"], int) and 0 <= receipt["exitCode"] <= 255 else 1
    if exit_code == 0 and counted and args.fail_on_refusal:
        exit_code = 3
    for variable, text in (("GITHUB_STEP_SUMMARY", _summary(receipt, receipt_path)),
                           ("GITHUB_OUTPUT", f"receipt={receipt_path}\nexit-code={receipt['exitCode']}\n"
                                             f"refusals={counted}\n")):
        if os.environ.get(variable):
            with open(os.environ[variable], "a") as handle:
                handle.write(text)
    print(f"ambertheory: step exited {receipt['exitCode']}, {counted} refusal(s) counted, "
          f"signed receipt at {receipt_path}", file=sys.stderr)
    return exit_code


def verify(args):
    with open(args.receipt) as handle:
        receipt = json.load(handle)
    signed = check_receipt(receipt)
    print(f"VERIFIED  mission {signed['mission']}  exit {signed['exit']}  enforcing {signed['enforcing']}  "
          f"refusals counted {signed['counted']}  key {receipt['outcomeKeyId'][:16]}")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="action", required=True)
    step = commands.add_parser("run", help="run one step inside a lease (root)")
    step.add_argument("--daemon", required=True, help="path to the Community ambertheory-agent binary")
    step.add_argument("--workspace", required=True, help="the checkout; the step runs here")
    step.add_argument("--run", required=True, help="the step: one program and its arguments, no shell")
    step.add_argument("--allowed-exec", default="", help="other programs the step may start, comma separated")
    step.add_argument("--egress-hosts", default="", help="name[:port] the step may reach; none means no network")
    step.add_argument("--protected-paths", default="", help="files or directories the step may not open")
    step.add_argument("--writable-paths", default="", help="paths in the workspace the step may write")
    step.add_argument("--duration", type=int, default=600, help="seconds before the lease ends the step")
    step.add_argument("--out", default="ambertheory-artifacts", help="where the receipt is written")
    step.add_argument("--port", type=int, default=50051)
    step.add_argument("--fail-on-refusal", action=argparse.BooleanOptionalAction, default=True,
                      help="exit 3 when the step exits 0 but the kernel refused it something")
    step.set_defaults(handler=run)
    check = commands.add_parser("verify", help="check a receipt's signature, offline")
    check.add_argument("receipt")
    check.set_defaults(handler=verify)
    args = parser.parse_args()
    try:
        return args.handler(args)
    except Refused as refusal:
        print(f"ambertheory: {refusal}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
