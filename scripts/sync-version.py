#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Single source of truth for the JustDrop product version.

`Cargo.toml` `[workspace.package].version` is the canonical version. Every other
place that embeds a version must match it:

  * Cargo.lock                                   (workspace member entries)
  * ui/JustDrop.App/JustDrop.App.csproj          (<Version>, <AssemblyVersion>, <FileVersion>)
  * installer/justdrop-setup.iss                 (default `MyAppVersion`)
  * installer/setup/cmd/justdrop-setup/main.go   (default `buildVersion`)

Usage:
  python scripts/sync-version.py --check                  # all files agree (CI)
  python scripts/sync-version.py --check --expect 0.2.0   # ... and equal 0.2.0
  python scripts/sync-version.py --set 0.1.0-alpha.20     # rewrite every file (release / bump)
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# SemVer 2.0 core + optional pre-release (no build metadata: it is not ordered and
# would leak into file names, Inno Setup defines and update manifests).
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?$"
)

CARGO_TOML = ROOT / "Cargo.toml"
CARGO_LOCK = ROOT / "Cargo.lock"
CSPROJ = ROOT / "ui" / "JustDrop.App" / "JustDrop.App.csproj"
ISS = ROOT / "installer" / "justdrop-setup.iss"
SETUP_MAIN_GO = ROOT / "installer" / "setup" / "cmd" / "justdrop-setup" / "main.go"

WORKSPACE_PACKAGE_VERSION_RE = re.compile(
    r'(^\[workspace\.package\][^\[]*?^version\s*=\s*")([^"]*)(")', re.MULTILINE | re.DOTALL
)
CSPROJ_VERSION_RE = re.compile(r"(<Version>)([^<]*)(</Version>)")
CSPROJ_ASSEMBLY_RE = re.compile(r"(<AssemblyVersion>)([^<]*)(</AssemblyVersion>)")
CSPROJ_FILE_RE = re.compile(r"(<FileVersion>)([^<]*)(</FileVersion>)")
ISS_RE = re.compile(r'(#define\s+MyAppVersion\s+")([^"]*)(")')
GO_RE = re.compile(r'(var\s+buildVersion\s*=\s*")([^"]*)(")')


# Files are read/written as raw bytes so CRLF line endings and UTF-8 BOMs
# (installer/justdrop-setup.iss has both) survive a rewrite untouched.


def numeric_version(version: str) -> str:
    """`1.2.3-alpha.4` -> `1.2.3.0` (Win32 VERSIONINFO / AssemblyVersion form)."""
    core = version.split("-", 1)[0]
    return f"{core}.0"


def workspace_member_names() -> list[str]:
    """Package names of local workspace members (lockfile entries without `source`)."""
    text = CARGO_LOCK.read_bytes().decode("utf-8")
    names = []
    for block in text.split("[[package]]")[1:]:
        if "\nsource = " in block:
            continue
        m = re.search(r'^name = "([^"]+)"', block, re.MULTILINE)
        if m:
            names.append(m.group(1))
    return names


def lock_entries() -> list[tuple[str, str]]:
    text = CARGO_LOCK.read_bytes().decode("utf-8")
    out = []
    for block in text.split("[[package]]")[1:]:
        if "\nsource = " in block:
            continue
        name = re.search(r'^name = "([^"]+)"', block, re.MULTILINE)
        ver = re.search(r'^version = "([^"]+)"', block, re.MULTILINE)
        if name and ver:
            out.append((name.group(1), ver.group(1)))
    return out


def read_single(path: Path, pattern: re.Pattern[str], label: str) -> str:
    matches = pattern.findall(path.read_bytes().decode("utf-8"))
    if len(matches) != 1:
        raise SystemExit(f"error: expected exactly one {label} in {path.relative_to(ROOT)}, found {len(matches)}")
    return matches[0][1]


def replace_single(path: Path, pattern: re.Pattern[str], value: str, label: str) -> None:
    text = path.read_bytes().decode("utf-8")
    new_text, count = pattern.subn(lambda m: f"{m.group(1)}{value}{m.group(3)}", text)
    if count != 1:
        raise SystemExit(f"error: expected exactly one {label} in {path.relative_to(ROOT)}, found {count}")
    if new_text != text:
        path.write_bytes(new_text.encode("utf-8"))


def collect() -> dict[str, str]:
    found = {
        "Cargo.toml [workspace.package].version": read_single(
            CARGO_TOML, WORKSPACE_PACKAGE_VERSION_RE, "[workspace.package] version"
        ),
        "JustDrop.App.csproj <Version>": read_single(CSPROJ, CSPROJ_VERSION_RE, "<Version>"),
        "justdrop-setup.iss MyAppVersion": read_single(ISS, ISS_RE, "MyAppVersion define"),
        "justdrop-setup/main.go buildVersion": read_single(SETUP_MAIN_GO, GO_RE, "buildVersion"),
    }
    for name, ver in lock_entries():
        found[f"Cargo.lock {name}"] = ver
    return found


def check(expect: str | None) -> int:
    found = collect()
    canonical = expect or found["Cargo.toml [workspace.package].version"]
    if not SEMVER_RE.match(canonical):
        print(f"error: '{canonical}' is not a valid SemVer 2.0 version (without build metadata)", file=sys.stderr)
        return 1

    expected_numeric = numeric_version(canonical)
    found["JustDrop.App.csproj <AssemblyVersion>"] = read_single(CSPROJ, CSPROJ_ASSEMBLY_RE, "<AssemblyVersion>")
    found["JustDrop.App.csproj <FileVersion>"] = read_single(CSPROJ, CSPROJ_FILE_RE, "<FileVersion>")

    bad = []
    for label, value in found.items():
        want = expected_numeric if label.endswith(("<AssemblyVersion>", "<FileVersion>")) else canonical
        if value != want:
            bad.append((label, value, want))

    if bad:
        print(f"Version mismatch (expected {canonical}):", file=sys.stderr)
        for label, value, want in bad:
            print(f"  {label}: {value!r} != {want!r}", file=sys.stderr)
        print("Fix with: python scripts/sync-version.py --set <version>", file=sys.stderr)
        return 1

    print(f"Version consistency PASSED: {canonical} ({len(found)} locations)")
    return 0


def set_version(version: str) -> int:
    if not SEMVER_RE.match(version):
        print(f"error: '{version}' is not a valid SemVer 2.0 version (without build metadata)", file=sys.stderr)
        return 1

    numeric = numeric_version(version)
    replace_single(CARGO_TOML, WORKSPACE_PACKAGE_VERSION_RE, version, "[workspace.package] version")
    replace_single(CSPROJ, CSPROJ_VERSION_RE, version, "<Version>")
    replace_single(CSPROJ, CSPROJ_ASSEMBLY_RE, numeric, "<AssemblyVersion>")
    replace_single(CSPROJ, CSPROJ_FILE_RE, numeric, "<FileVersion>")
    replace_single(ISS, ISS_RE, version, "MyAppVersion define")
    replace_single(SETUP_MAIN_GO, GO_RE, version, "buildVersion")

    # Keep Cargo.lock in sync so `cargo build --locked` stays valid and release
    # builds do not leave a dirty lockfile behind.
    members = set(workspace_member_names())
    lock_text = CARGO_LOCK.read_bytes().decode("utf-8")
    blocks = lock_text.split("[[package]]")
    for i, block in enumerate(blocks[1:], start=1):
        name = re.search(r'^name = "([^"]+)"', block, re.MULTILINE)
        if name and name.group(1) in members and "\nsource = " not in block:
            blocks[i] = re.sub(r'^version = "[^"]*"', f'version = "{version}"', block, count=1, flags=re.MULTILINE)
    new_lock = "[[package]]".join(blocks)
    if new_lock != lock_text:
        CARGO_LOCK.write_bytes(new_lock.encode("utf-8"))

    print(f"Set version {version} (numeric {numeric}) in Cargo.toml, Cargo.lock, csproj, .iss, setup main.go")
    return check(version)


def strip_v(version: str) -> str:
    version = version.strip()
    return version[1:] if version.startswith("v") else version


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="verify every location matches Cargo.toml")
    group.add_argument("--set", metavar="VERSION", help="rewrite every location to VERSION")
    parser.add_argument("--expect", metavar="VERSION", help="with --check: also require this exact version")
    args = parser.parse_args()

    if args.set:
        return set_version(strip_v(args.set))
    return check(strip_v(args.expect) if args.expect else None)


if __name__ == "__main__":
    sys.exit(main())
