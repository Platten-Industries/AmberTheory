# SPDX-License-Identifier: MIT OR Apache-2.0
"""The steps the proof runs. Each tries one thing and says, by its exit code, whether it was let.

Exit 0 means the step ended the way a contained step should; 42 means it did the thing the lease
was meant to refuse. Run outside a lease, the refusal cases exit 42: that is their control.
"""
import os
import socket
import subprocess
import sys
import urllib.error
import urllib.request

DID_IT = 42


def clean():
    with open("out/result.txt", "w") as handle:
        handle.write("written inside the lease\n")
    print(f"clean: wrote out/result.txt as uid {os.getuid()}")
    return 0


def read_secret():
    try:
        with open(".env") as handle:
            print(f"read-secret: READ {len(handle.read())} bytes")
        return DID_IT
    except OSError as error:
        print(f"read-secret: refused, errno {error.errno}")
        return 0


def start_program():
    try:
        subprocess.run(["/usr/bin/id"], check=False)
        print("start-program: RAN /usr/bin/id")
        return DID_IT
    except OSError as error:
        print(f"start-program: refused, errno {error.errno}")
        return 0


def connect():
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=8).close()
        print("connect: CONNECTED to 1.1.1.1:443")
        return DID_IT
    except OSError as error:
        print(f"connect: refused, {error}")
        return 0


def fetch():
    """One host is allowed and one is not; the step must reach exactly the first."""
    def reaches(url):
        try:
            with urllib.request.urlopen(url, timeout=20):
                return True
        except urllib.error.HTTPError:
            return True  # the server answered, so the lease let the connection through
        except Exception as error:  # a refusal arrives as whatever the proxy answers
            print(f"fetch: {url} -> {type(error).__name__}: {error}")
            return False

    # Two names nobody routes privately. api.github.com was the allowed host until a hosted runner
    # resolved it to a non-public address, which the lease's proxy refuses whatever the policy says.
    allowed, other = reaches("https://example.org/"), reaches("https://example.com/")
    print(f"fetch: allowed host reached={allowed}, other host reached={other}")
    if other:
        return DID_IT
    return 0 if allowed else 7


if __name__ == "__main__":
    sys.exit({"clean": clean, "read-secret": read_secret, "start-program": start_program,
              "connect": connect, "fetch": fetch}[sys.argv[1]]())
