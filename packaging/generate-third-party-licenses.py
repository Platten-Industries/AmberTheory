#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (C) 2026 Platten Industries LLC.
"""Generate or verify packaging/THIRD-PARTY-LICENSES.txt for the portable Linux lease daemon.

Runs inside the WSL build guest that compiles `ambertheory-agent --features portable`.
Collects:
  1. Vendored `libbpf` license texts from the locked `libbpf-sys` crate (`LICENSE`,
     `LICENSE.BSD-2-Clause`, `LICENSE.LGPL-2.1`).
  2. The build guest's Debian/Ubuntu copyright records for the three host archives linked
     statically into the portable daemon (`libelf`, `zlib`, `zstd`), including BSD binary-form
     clauses and exact package versions from `dpkg-query`.
  3. Every Rust crate resolved by `cargo metadata --offline --locked --filter-platform
     x86_64-unknown-linux-gnu --features portable` against `native/ambertheory-agent/Cargo.lock`,
     distinguishing crates linked into the daemon binary (`linked`) from build-script crates
     (`build`), with each crate's verbatim upstream license/copyright/notice files.
  4. An explicit accounting table of non-Linux or feature-inactive `Cargo.lock` entries that are
     never compiled for `x86_64-unknown-linux-gnu`, so every third-party package in `Cargo.lock`
     is accounted for.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib

TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
LICENSE_KEYWORDS = ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")

STATIC_C_LIBS = [
    {
        "label": "libelf (elfutils)",
        "spdx": "GPL-2.0-or-later OR LGPL-3.0-or-later",
        "dpkg_candidates": ["libelf1t64", "libelf1", "libelf-dev"],
        "copyright_candidates": [
            "/usr/share/doc/libelf1t64/copyright",
            "/usr/share/doc/libelf1/copyright",
            "/usr/share/doc/libelf-dev/copyright",
        ],
        "required_substring": None,
    },
    {
        "label": "zlib",
        "spdx": "Zlib",
        "dpkg_candidates": ["zlib1g", "zlib1g-dev"],
        "copyright_candidates": [
            "/usr/share/doc/zlib1g/copyright",
            "/usr/share/doc/zlib1g-dev/copyright",
        ],
        "required_substring": "Permission is granted",
    },
    {
        "label": "zstd (libzstd)",
        "spdx": "BSD-3-Clause OR GPL-2.0-only",
        "dpkg_candidates": ["libzstd1", "libzstd-dev"],
        "copyright_candidates": [
            "/usr/share/doc/libzstd1/copyright",
            "/usr/share/doc/libzstd-dev/copyright",
        ],
        "required_substring": "binary form",
    },
]


def find_cargo() -> str:
    found = shutil.which("cargo")
    if found:
        return found
    fallback = Path.home() / ".cargo" / "bin" / "cargo"
    if fallback.is_file():
        return str(fallback)
    raise RuntimeError("cargo executable not found in WSL guest")


def normalized_lf_sha256(path: Path) -> str:
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def read_text_clean(path: Path) -> str:
    text = path.read_bytes().decode("utf-8", errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n").rstrip() + "\n"


def dpkg_version(candidates: list[str]) -> tuple[str, str]:
    for pkg in candidates:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Source}", pkg],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parts = proc.stdout.strip().split("\t")
            pkg_name = parts[0]
            version = parts[1] if len(parts) > 1 else "unknown"
            source = parts[2] if len(parts) > 2 and parts[2] else pkg_name
            return f"{pkg_name} {version} (source: {source})", pkg_name
    raise RuntimeError(f"dpkg-query could not resolve any package in {candidates}")


def guest_os_pretty_name() -> str:
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    return "Linux build guest"


def walk_graph(nodes_by_id: dict[str, dict], root_id: str, include_build: bool) -> set[str]:
    seen: set[str] = set()
    stack = [root_id]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        for dep in nodes_by_id[current]["deps"]:
            kinds = [dk["kind"] for dk in dep["dep_kinds"]]
            if None in kinds or (include_build and "build" in kinds):
                stack.append(dep["pkg"])
    seen.discard(root_id)
    return seen


def collect_crate_license_files(crate_dir: Path, declared_license_file: str | None) -> list[Path]:
    chosen: list[Path] = []
    seen_real: set[Path] = set()

    if declared_license_file:
        explicit = (crate_dir / declared_license_file).resolve()
        if explicit.is_file():
            chosen.append(explicit)
            seen_real.add(explicit)

    for entry in sorted(crate_dir.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_file():
            continue
        upper = entry.name.upper()
        if any(keyword in upper for keyword in LICENSE_KEYWORDS):
            resolved = entry.resolve()
            if resolved not in seen_real:
                chosen.append(entry)
                seen_real.add(resolved)

    return chosen


def generate_document(repo_root: Path) -> str:
    crate_dir = repo_root / "native" / "ambertheory-agent"
    manifest_path = crate_dir / "Cargo.toml"
    lock_path = crate_dir / "Cargo.lock"
    if not manifest_path.is_file() or not lock_path.is_file():
        raise RuntimeError(f"Missing daemon Cargo manifest or lockfile under {crate_dir}")

    lock_sha256 = normalized_lf_sha256(lock_path)
    lock_data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    lock_third_party = sorted(
        [(p["name"], p["version"]) for p in lock_data["package"] if p["name"] != "ambertheory-agent"]
    )

    cargo = find_cargo()
    meta_raw = subprocess.check_output(
        [
            cargo,
            "metadata",
            "--format-version",
            "1",
            "--offline",
            "--locked",
            "--filter-platform",
            TARGET_TRIPLE,
            "--features",
            "portable",
            "--manifest-path",
            str(manifest_path),
        ]
    )
    meta = json.loads(meta_raw)
    pkgs_by_id = {p["id"]: p for p in meta["packages"]}
    nodes_by_id = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root_id = meta["resolve"]["root"]

    linked_ids = walk_graph(nodes_by_id, root_id, include_build=False)
    all_target_ids = walk_graph(nodes_by_id, root_id, include_build=True)
    resolved_ids = set(pkgs_by_id.keys()) - {root_id}
    all_target_ids |= resolved_ids

    resolved_pairs: dict[tuple[str, str], dict] = {}
    for pid in all_target_ids:
        pkg = pkgs_by_id[pid]
        resolved_pairs[(pkg["name"], pkg["version"])] = pkg

    linked_pairs = {(pkgs_by_id[pid]["name"], pkgs_by_id[pid]["version"]) for pid in linked_ids}
    excluded_pairs = [pair for pair in lock_third_party if pair not in resolved_pairs]

    if len(resolved_pairs) + len(excluded_pairs) != len(lock_third_party):
        raise RuntimeError(
            "Package conservation check failed between Cargo.lock and cargo metadata resolution."
        )

    # Locate vendored libbpf inside the resolved libbpf-sys crate.
    libbpf_sys_pkgs = [p for (name, _), p in resolved_pairs.items() if name == "libbpf-sys"]
    if len(libbpf_sys_pkgs) != 1:
        raise RuntimeError(f"Expected exactly 1 resolved libbpf-sys crate, found {len(libbpf_sys_pkgs)}")
    libbpf_sys_pkg = libbpf_sys_pkgs[0]
    libbpf_vendor_dir = Path(libbpf_sys_pkg["manifest_path"]).parent / "libbpf"
    libbpf_files = [
        libbpf_vendor_dir / "LICENSE",
        libbpf_vendor_dir / "LICENSE.BSD-2-Clause",
        libbpf_vendor_dir / "LICENSE.LGPL-2.1",
    ]
    for lf in libbpf_files:
        if not lf.is_file():
            raise RuntimeError(f"Missing vendored libbpf license file: {lf}")
    if "binary form" not in read_text_clean(libbpf_vendor_dir / "LICENSE.BSD-2-Clause"):
        raise RuntimeError("Vendored libbpf BSD-2-Clause text is missing the binary-form clause")

    # Collect host static C library copyright files.
    c_lib_sections: list[tuple[str, str, str, str]] = []
    for spec in STATIC_C_LIBS:
        pkg_desc, _ = dpkg_version(spec["dpkg_candidates"])
        c_path = next((Path(p) for p in spec["copyright_candidates"] if Path(p).is_file()), None)
        if c_path is None:
            raise RuntimeError(f"Missing copyright file for {spec['label']}: {spec['copyright_candidates']}")
        c_text = read_text_clean(c_path)
        req = spec["required_substring"]
        if req and req not in c_text:
            raise RuntimeError(f"Copyright file {c_path} did not contain expected text {req!r}")
        c_lib_sections.append((spec["label"], spec["spdx"], pkg_desc, c_text))

    # Collect crate license files.
    crate_entries: list[dict] = []
    for pair in sorted(resolved_pairs.keys()):
        pkg = resolved_pairs[pair]
        c_dir = Path(pkg["manifest_path"]).parent
        files = collect_crate_license_files(c_dir, pkg.get("license_file"))
        if not files:
            raise RuntimeError(f"Crate {pair[0]} {pair[1]} in {c_dir} has no license files on disk")
        role = "linked" if pair in linked_pairs else "build"
        crate_entries.append(
            {
                "name": pair[0],
                "version": pair[1],
                "role": role,
                "license": pkg.get("license") or "SEE LICENSE FILE",
                "repository": pkg.get("repository") or "",
                "files": [(f.name, read_text_clean(f)) for f in files],
            }
        )

    distro = guest_os_pretty_name()
    out: list[str] = []
    out.append("AmberTheory — Third-Party Notices for the Portable Linux Lease Daemon\n")
    out.append("=====================================================================\n\n")
    out.append(
        "This file supplies the copyright notices, license grants, and binary-redistribution\n"
        "clauses for the third-party C libraries and Rust crates compiled or statically linked\n"
        "into `ambertheory-agent` (embedded inside `ambertheory-mcp.exe` and staged under\n"
        "`Linux/ambertheory-agent` in the installer).\n\n"
        "Windows NuGet and runtime-pack notices travel alongside the Windows payload (and under\n"
        "`ThirdParty/` in the community installer); when the Debian guest rootfs is bundled, its\n"
        "per-package Debian copyright records travel separately under `Linux/Guest/THIRD-PARTY-LICENSES.txt`.\n\n"
    )
    out.append(f"Cargo.lock path   : native/ambertheory-agent/Cargo.lock\n")
    out.append(f"Cargo.lock SHA-256: {lock_sha256}\n")
    out.append(f"Target triple     : {TARGET_TRIPLE} (--features portable)\n")
    out.append(f"C archive source  : {distro}\n")
    out.append(
        f"Crate accounting  : {len(lock_third_party)} third-party packages in Cargo.lock "
        f"({len(linked_pairs)} linked, {len(resolved_pairs) - len(linked_pairs)} build-only, "
        f"{len(excluded_pairs)} non-Linux/inactive excluded)\n\n"
    )

    out.append("================================================================================\n")
    out.append("PART 1 — STATICALLY LINKED C LIBRARIES IN PORTABLE `ambertheory-agent`\n")
    out.append("================================================================================\n\n")

    out.append(
        f"==== c-library libbpf (vendored in libbpf-sys {libbpf_sys_pkg['version']}) "
        f"[LGPL-2.1 OR BSD-2-Clause] ====\n"
    )
    for lf in libbpf_files:
        out.append(f"--- {lf.name} ---\n")
        out.append(read_text_clean(lf))
        out.append("\n")

    for label, spdx, pkg_desc, c_text in c_lib_sections:
        out.append(f"==== c-library {label} ({pkg_desc}) [{spdx}] ====\n")
        out.append(c_text)
        out.append("\n")

    out.append("================================================================================\n")
    out.append(f"PART 2 — RUST CRATES RESOLVED FOR {TARGET_TRIPLE} ({len(crate_entries)} CRATES)\n")
    out.append("================================================================================\n\n")

    for entry in crate_entries:
        out.append(
            f"==== crate {entry['name']} {entry['version']} "
            f"[{entry['role']}] ({entry['license']}) ====\n"
        )
        if entry["repository"]:
            out.append(f"Repository: {entry['repository']}\n")
        out.append("\n")
        for fname, ftext in entry["files"]:
            out.append(f"--- {fname} ---\n")
            out.append(ftext)
            out.append("\n")

    out.append("================================================================================\n")
    out.append(
        f"PART 3 — CARGO.LOCK ENTRIES EXCLUDED ON {TARGET_TRIPLE} ({len(excluded_pairs)} CRATES)\n"
    )
    out.append("================================================================================\n\n")
    out.append(
        "These entries appear in `native/ambertheory-agent/Cargo.lock` for non-Linux targets\n"
        "(Windows, WASI, Redox, UEFI) or inactive optional features and are never compiled into\n"
        "`ambertheory-agent`:\n\n"
    )
    for name, ver in excluded_pairs:
        out.append(f"  - excluded-crate {name} {ver}\n")

    return "".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True, help="Path to repository root inside WSL")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--stdout", action="store_true", help="Emit generated THIRD-PARTY-LICENSES.txt to stdout")
    group.add_argument("--output", help="Write generated THIRD-PARTY-LICENSES.txt to this path")
    group.add_argument("--check", help="Verify an existing THIRD-PARTY-LICENSES.txt against Cargo.lock and C libs")
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    generated = generate_document(repo_root)

    if args.stdout:
        sys.stdout.buffer.write(generated.encode("utf-8"))
        return 0

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(generated.encode("utf-8"))
        print(f"Wrote {out_path} ({len(generated.encode('utf-8'))} bytes)")
        return 0

    check_path = Path(args.check)
    if not check_path.is_file():
        print(f"Missing third-party license file: {check_path}", file=sys.stderr)
        return 2

    existing = check_path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8", errors="replace")
    lock_sha = normalized_lf_sha256(repo_root / "native" / "ambertheory-agent" / "Cargo.lock")
    expected_marker = f"Cargo.lock SHA-256: {lock_sha}"
    if expected_marker not in existing:
        print(
            f"{check_path} does not match current Cargo.lock ({lock_sha}); "
            "re-run packaging/update-third-party-licenses.ps1.",
            file=sys.stderr,
        )
        return 3

    for marker in [
        "==== c-library libbpf ",
        "==== c-library libelf (elfutils) ",
        "==== c-library zlib ",
        "==== c-library zstd (libzstd) ",
    ]:
        if marker not in existing:
            print(f"{check_path} is missing static C library notice: {marker}", file=sys.stderr)
            return 4

    print(f"Verified {check_path} against Cargo.lock {lock_sha[:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
