#!/usr/bin/env python3
"""Deterministic Third-Party License Audit & Notice Generator for JustDrop.

License: MIT License — Copyright (c) 2026 deepfry666 (JustDrop Contributors)

Collects license and attribution metadata from:
  1. Cargo dependency graph (`cargo metadata --format-version 1`, covering the root
     workspace plus any standalone Cargo manifests under `crates/` and `ui/`).
  2. WinUI 3 desktop client NuGet references (`ui/JustDrop.App/JustDrop.App.csproj`).
  3. Repository `NOTICE.md` files (`crates/*/NOTICE.md`, `ui/*/NOTICE.md`, `driver/*/NOTICE.md`).
  4. Runtime-verified third-party redistributables (WireGuard Wintun 0.14.1).

With `--check-compliance`, runs a recursive-descent SPDX expression parser to enforce
zero GPL/AGPL/LGPL-only dependencies (and zero copyleft tokens in workspace crates)
and zero Electron/WebView2/copyleft NuGet references.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# SPDX Recursive-Descent Parser & Permissive Compliance Evaluator
# ---------------------------------------------------------------------------

COPYLEFT_RE = re.compile(r"(?:^|[-_])(?:A|L)?GPL(?:$|[-_.+v]|\d)", re.IGNORECASE)
TOKEN_RE = re.compile(r"\(|\)|/|[^\s()/]+")

# Known MIT-licensed NuGet packages explicitly approved for JustDrop.App (WinUI 3).
# Any new NuGet PackageReference must be vetted for permissive licensing and added here.
APPROVED_NUGET_LICENSES: Dict[str, Tuple[str, str]] = {
    "Microsoft.WindowsAppSDK": (
        "MIT",
        "https://github.com/microsoft/WindowsAppSDK",
    ),
    "Microsoft.Windows.SDK.BuildTools": (
        "MIT",
        "https://www.nuget.org/packages/Microsoft.Windows.SDK.BuildTools",
    ),
    "CommunityToolkit.Mvvm": (
        "MIT",
        "https://github.com/CommunityToolkit/dotnet",
    ),
}

FORBIDDEN_NUGET_RE = re.compile(
    r"(?:electron|webview2|cefsharp|gpl|lgpl|agpl)",
    re.IGNORECASE,
)


def is_copyleft_atom(atom: str) -> bool:
    base = atom.split(" WITH ", 1)[0].strip()
    return bool(COPYLEFT_RE.search(base))


class SpdxParser:
    """Recursive-descent parser for SPDX license expressions (AND / OR / '/' / WITH / ())."""

    def __init__(self, expr: str) -> None:
        self.tokens = TOKEN_RE.findall(expr)
        self.pos = 0

    def peek(self) -> Optional[str]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> Tuple:
        if not self.tokens:
            raise ValueError("empty license expression")
        node = self.parse_or()
        if self.peek() is not None:
            raise ValueError(f"unexpected trailing token: {self.peek()!r}")
        return node

    def parse_or(self) -> Tuple:
        node = self.parse_and()
        while self.peek() is not None and (
            self.peek().upper() == "OR" or self.peek() == "/"
        ):
            self.consume()
            rhs = self.parse_and()
            node = ("OR", node, rhs)
        return node

    def parse_and(self) -> Tuple:
        node = self.parse_primary()
        while self.peek() is not None and self.peek().upper() == "AND":
            self.consume()
            rhs = self.parse_primary()
            node = ("AND", node, rhs)
        return node

    def parse_primary(self) -> Tuple:
        tok = self.peek()
        if tok is None:
            raise ValueError("unexpected end of license expression")
        if tok == "(":
            self.consume()
            node = self.parse_or()
            if self.peek() != ")":
                raise ValueError("missing closing ')'")
            self.consume()
            return node
        if tok in (")", "/") or tok.upper() in ("AND", "OR", "WITH"):
            raise ValueError(f"unexpected operator token: {tok!r}")
        ident = self.consume()
        if self.peek() is not None and self.peek().upper() == "WITH":
            self.consume()
            exc = self.peek()
            if (
                exc is None
                or exc in ("(", ")", "/")
                or exc.upper() in ("AND", "OR", "WITH")
            ):
                raise ValueError(f"invalid WITH exception after {ident!r}")
            ident = f"{ident} WITH {self.consume()}"
        return ("ATOM", ident)


def eval_permissive(node: Tuple) -> bool:
    kind = node[0]
    if kind == "ATOM":
        return not is_copyleft_atom(node[1])
    if kind == "OR":
        return eval_permissive(node[1]) or eval_permissive(node[2])
    if kind == "AND":
        return eval_permissive(node[1]) and eval_permissive(node[2])
    raise ValueError(f"unknown AST node: {kind}")


def contains_copyleft(node: Tuple) -> bool:
    kind = node[0]
    if kind == "ATOM":
        return is_copyleft_atom(node[1])
    return contains_copyleft(node[1]) or contains_copyleft(node[2])


def check_spdx_expr(expr: str) -> Tuple[bool, bool]:
    """Returns (is_permissively_satisfiable, contains_any_copyleft_token)."""
    ast = SpdxParser(expr).parse()
    return eval_permissive(ast), contains_copyleft(ast)


def run_spdx_self_tests() -> None:
    """Built-in regression checks for SPDX boolean semantics."""
    assert check_spdx_expr("MIT") == (True, False)
    assert check_spdx_expr("MIT OR BSD-3-Clause") == (True, False)
    assert check_spdx_expr("MIT OR Apache-2.0 OR LGPL-2.1-or-later") == (True, True)
    assert check_spdx_expr("MIT/Apache-2.0") == (True, False)
    assert check_spdx_expr("(MIT OR Apache-2.0) AND Unicode-3.0") == (True, False)
    assert check_spdx_expr("GPL-2.0-only")[0] is False
    assert check_spdx_expr("GPLv3")[0] is False
    assert check_spdx_expr("LGPL-2.1-or-later")[0] is False
    assert check_spdx_expr("LGPL-2.1+")[0] is False
    assert check_spdx_expr("AGPL-3.0-only")[0] is False
    assert check_spdx_expr("GPL-2.0-only OR LGPL-2.1-only")[0] is False
    assert check_spdx_expr("MIT AND LGPL-2.1-or-later")[0] is False
    assert check_spdx_expr("(MIT OR Apache-2.0) AND GPL-3.0-only")[0] is False


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CargoCrateRecord:
    name: str
    version: str
    license: str
    license_file: str
    repository: str
    authors: Tuple[str, ...]
    is_workspace: bool


@dataclass(frozen=True)
class NuGetPackageRecord:
    name: str
    version: str
    license: str
    url: str


@dataclass(frozen=True)
class NoticeDocument:
    rel_path: str
    content: str


# ---------------------------------------------------------------------------
# Collection Helpers
# ---------------------------------------------------------------------------


def _run_cargo_metadata(manifest_path: Path) -> dict:
    cmd = [
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--manifest-path",
        str(manifest_path),
    ]
    proc = subprocess.run(
        cmd,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return json.loads(proc.stdout)


def _discover_cargo_manifests(repo_root: Path) -> List[Path]:
    manifests: List[Path] = []
    root_manifest = repo_root / "Cargo.toml"
    if root_manifest.is_file():
        manifests.append(root_manifest)
    for parent in ("crates", "ui"):
        parent_dir = repo_root / parent
        if not parent_dir.is_dir():
            continue
        for child in sorted(parent_dir.iterdir()):
            cand = child / "Cargo.toml"
            if cand.is_file():
                manifests.append(cand)
    return manifests


def collect_cargo_crates(repo_root: Path) -> List[CargoCrateRecord]:
    root_manifest = repo_root / "Cargo.toml"
    if not root_manifest.is_file():
        raise FileNotFoundError(f"Root Cargo.toml not found at {root_manifest}")

    records: Dict[Tuple[str, str], CargoCrateRecord] = {}
    covered_manifest_paths: Set[Path] = set()

    def ingest_metadata(meta: dict) -> None:
        workspace_ids = set(meta.get("workspace_members", []))
        resolved_ids = {
            node["id"] for node in meta.get("resolve", {}).get("nodes", [])
        }
        target_ids = resolved_ids | workspace_ids

        for pkg in meta.get("packages", []):
            if target_ids and pkg["id"] not in target_ids:
                continue
            pkg_manifest = Path(pkg["manifest_path"]).resolve()
            is_ws = pkg["id"] in workspace_ids
            if is_ws:
                covered_manifest_paths.add(pkg_manifest)

            key = (pkg["name"], pkg["version"])
            repo = (pkg.get("repository") or pkg.get("homepage") or "").strip()
            rec = CargoCrateRecord(
                name=pkg["name"],
                version=pkg["version"],
                license=(pkg.get("license") or "").strip(),
                license_file=(pkg.get("license_file") or "").strip(),
                repository=repo,
                authors=tuple(pkg.get("authors") or ()),
                is_workspace=is_ws,
            )
            existing = records.get(key)
            if existing is None or (rec.is_workspace and not existing.is_workspace):
                records[key] = rec

    ingest_metadata(_run_cargo_metadata(root_manifest))

    # Also audit any standalone crates under crates/ or ui/ not yet listed in root workspace.
    for manifest in _discover_cargo_manifests(repo_root):
        resolved = manifest.resolve()
        if resolved == root_manifest.resolve() or resolved in covered_manifest_paths:
            continue
        ingest_metadata(_run_cargo_metadata(manifest))

    return sorted(records.values(), key=lambda r: (r.name.lower(), r.version))


def collect_nuget_packages(
    csproj_path: Path, *, require_csproj: bool
) -> Tuple[List[NuGetPackageRecord], bool]:
    if not csproj_path.is_file():
        if require_csproj:
            raise FileNotFoundError(f"Required .csproj not found: {csproj_path}")
        return [], False

    tree = ET.parse(csproj_path)
    root = tree.getroot()
    packages: Dict[Tuple[str, str], NuGetPackageRecord] = {}

    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1]
        if tag != "PackageReference":
            continue
        name = (elem.attrib.get("Include") or elem.attrib.get("Update") or "").strip()
        version = (elem.attrib.get("Version") or "").strip()
        if not version:
            for child in elem:
                if child.tag.split("}", 1)[-1] == "Version" and child.text:
                    version = child.text.strip()
                    break
        if not name:
            continue

        approved = APPROVED_NUGET_LICENSES.get(name)
        lic = approved[0] if approved else ""
        url = approved[1] if approved else f"https://www.nuget.org/packages/{name}"
        packages[(name, version)] = NuGetPackageRecord(
            name=name,
            version=version or "unspecified",
            license=lic,
            url=url,
        )

    return (
        sorted(packages.values(), key=lambda p: (p.name.lower(), p.version)),
        True,
    )


def collect_notice_documents(repo_root: Path) -> List[NoticeDocument]:
    docs: List[NoticeDocument] = []
    for base in ("crates", "ui", "driver"):
        base_dir = repo_root / base
        if not base_dir.is_dir():
            continue
        for notice_path in sorted(base_dir.glob("*/NOTICE.md")):
            rel = notice_path.relative_to(repo_root).as_posix()
            text = notice_path.read_text(encoding="utf-8").strip()
            docs.append(NoticeDocument(rel_path=rel, content=text))
    return sorted(docs, key=lambda d: d.rel_path)


# ---------------------------------------------------------------------------
# Compliance Audit
# ---------------------------------------------------------------------------


def audit_compliance(
    crates: Sequence[CargoCrateRecord],
    nugets: Sequence[NuGetPackageRecord],
) -> Tuple[List[str], List[str]]:
    """Returns (violations, disjunctive_notes)."""
    run_spdx_self_tests()
    violations: List[str] = []
    notes: List[str] = []

    for pkg in crates:
        label = f"cargo:{pkg.name} {pkg.version}"
        if not pkg.license:
            violations.append(
                f"{label}: missing SPDX 'license' field (license_file={pkg.license_file!r})"
            )
            continue
        try:
            ok, has_copyleft = check_spdx_expr(pkg.license)
        except ValueError as err:
            violations.append(
                f"{label}: unparseable license expression {pkg.license!r}: {err}"
            )
            continue

        if pkg.is_workspace and has_copyleft:
            violations.append(
                f"{label} (workspace crate): copyleft license token forbidden in MIT core repo ({pkg.license!r})"
            )
        elif not ok:
            violations.append(f"{label}: copyleft-required license {pkg.license!r}")
        elif has_copyleft:
            notes.append(
                f"{label}: {pkg.license} (permitted via selectable permissive branch)"
            )

    for ng in nugets:
        label = f"nuget:{ng.name} {ng.version}"
        if FORBIDDEN_NUGET_RE.search(ng.name):
            violations.append(
                f"{label}: forbidden package family (Electron / WebView2 / copyleft)"
            )
            continue
        if not ng.license:
            violations.append(
                f"{label}: unvetted NuGet package; verify permissive license and add to APPROVED_NUGET_LICENSES"
            )
            continue
        try:
            ok, _ = check_spdx_expr(ng.license)
        except ValueError as err:
            violations.append(f"{label}: invalid SPDX license {ng.license!r}: {err}")
            continue
        if not ok:
            violations.append(f"{label}: non-permissive NuGet license {ng.license!r}")

    return violations, notes


# ---------------------------------------------------------------------------
# Deterministic Markdown Renderer
# ---------------------------------------------------------------------------


def _escape_md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").strip()


def render_third_party_notices(
    crates: Sequence[CargoCrateRecord],
    nugets: Sequence[NuGetPackageRecord],
    csproj_found: bool,
    notices: Sequence[NoticeDocument],
) -> str:
    workspace_crates = [c for c in crates if c.is_workspace]
    third_party_crates = [c for c in crates if not c.is_workspace]

    lines: List[str] = [
        "# JustDrop Third-Party Software Notices",
        "",
        "This document is deterministically generated by `scripts/generate-third-party-notices.py`.",
        "JustDrop itself is licensed under the **MIT License** (see `LICENSE`).",
        "All directly linked Rust and .NET/WinUI 3 dependencies in this repository are strictly permissive",
        "(zero GPL/AGPL/LGPL-only dependencies).",
        "",
        "---",
        "",
        "## 1. JustDrop Workspace Components",
        "",
        "| Component | Version | License |",
        "|---|---|---|",
    ]

    for crate in workspace_crates:
        lines.append(
            f"| `{_escape_md_cell(crate.name)}` | `{_escape_md_cell(crate.version)}` | `{_escape_md_cell(crate.license)}` |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 2. Runtime-Verified Third-Party Redistributables",
            "",
            "| Component | Version | License | Source & Integrity |",
            "|---|---|---|---|",
            "| `wintun.dll` (amd64) | `0.14.1` | Wintun Prebuilt License (WireGuard LLC) | https://www.wintun.net/ (SHA-256: `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`; never committed to git, verified at build time) |",
            "",
            "---",
            "",
            "## 3. .NET / WinUI 3 NuGet Packages (`ui/JustDrop.App/JustDrop.App.csproj`)",
            "",
        ]
    )

    if csproj_found and nugets:
        lines.extend(
            [
                "| Package | Version | License | Source |",
                "|---|---|---|---|",
            ]
        )
        for ng in nugets:
            lines.append(
                f"| `{_escape_md_cell(ng.name)}` | `{_escape_md_cell(ng.version)}` | `{_escape_md_cell(ng.license or 'UNVERIFIED')}` | {_escape_md_cell(ng.url)} |"
            )
    elif csproj_found:
        lines.append("_No `<PackageReference>` entries declared in `ui/JustDrop.App/JustDrop.App.csproj`._")
    else:
        lines.append(
            "_`ui/JustDrop.App/JustDrop.App.csproj` was not present in this checkout; re-run with the full repository to populate NuGet notices._"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            f"## 4. Third-Party Rust Crates ({len(third_party_crates)} packages)",
            "",
            "| Crate | Version | License | Repository |",
            "|---|---|---|---|",
        ]
    )

    for crate in third_party_crates:
        repo_cell = _escape_md_cell(crate.repository) if crate.repository else "—"
        lines.append(
            f"| `{_escape_md_cell(crate.name)}` | `{_escape_md_cell(crate.version)}` | `{_escape_md_cell(crate.license)}` | {repo_cell} |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 5. Component-Specific Attribution & Upstream Notices",
            "",
        ]
    )

    if notices:
        for doc in notices:
            lines.append(f"### `{doc.rel_path}`")
            lines.append("")
            lines.append(doc.content)
            lines.append("")
    else:
        lines.append("_No component `NOTICE.md` files found._")
        lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## 6. Trademark & Non-Affiliation Disclaimer",
            "",
            "JustDrop is an independent open-source project and is not affiliated with, endorsed by,",
            "or authorized by Apple Inc., Microsoft Corporation, WireGuard LLC, Intel Corporation,",
            "MediaTek Inc., or Realtek Semiconductor Corp. `AirDrop`, `Apple ID`, `iPhone`, `iPad`,",
            "`Mac`, and `Windows` are trademarks of their respective owners.",
            "",
        ]
    )

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description=(
            "Audit JustDrop dependencies for zero copyleft compliance and "
            "deterministically generate THIRD_PARTY_NOTICES.md."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=default_root,
        help="Path to the JustDrop repository root (default: parent of scripts/).",
    )
    parser.add_argument(
        "--csproj",
        type=Path,
        default=None,
        help="Path to JustDrop.App.csproj (default: <repo-root>/ui/JustDrop.App/JustDrop.App.csproj).",
    )
    parser.add_argument(
        "--require-csproj",
        action="store_true",
        help="Fail if JustDrop.App.csproj does not exist.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output path for generated THIRD_PARTY_NOTICES.md (use '-' for stdout).",
    )
    parser.add_argument(
        "--check-compliance",
        action="store_true",
        help="Enforce zero GPL/AGPL/LGPL-only Rust crates and approved permissive NuGet packages.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    repo_root = args.repo_root.resolve()
    csproj_path = (
        args.csproj.resolve()
        if args.csproj is not None
        else repo_root / "ui" / "JustDrop.App" / "JustDrop.App.csproj"
    )

    crates = collect_cargo_crates(repo_root)
    nugets, csproj_found = collect_nuget_packages(
        csproj_path, require_csproj=args.require_csproj
    )
    notices = collect_notice_documents(repo_root)

    if args.check_compliance:
        violations, notes = audit_compliance(crates, nugets)
        print(
            f"Audited {len(crates)} Cargo packages, {len(nugets)} NuGet packages "
            f"(csproj_found={csproj_found}), and {len(notices)} NOTICE.md files.",
            file=sys.stderr if str(args.output) == "-" else sys.stdout,
        )
        for note in notes:
            print(
                f"  [note] {note}",
                file=sys.stderr if str(args.output) == "-" else sys.stdout,
            )
        if violations:
            print("\nLicense compliance check FAILED:", file=sys.stderr)
            for v in violations:
                print(f"  - {v}", file=sys.stderr)
            return 1
        print(
            "License compliance check PASSED: zero GPL/AGPL/LGPL-only dependencies.",
            file=sys.stderr if str(args.output) == "-" else sys.stdout,
        )

    if args.output is not None:
        rendered = render_third_party_notices(crates, nugets, csproj_found, notices)
        if str(args.output) == "-":
            sys.stdout.write(rendered)
        else:
            out_path = args.output
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with out_path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(rendered)
            print(f"Wrote deterministic notices to {out_path}")
    elif not args.check_compliance:
        # Default behavior when invoked without flags: write to stdout.
        sys.stdout.write(
            render_third_party_notices(crates, nugets, csproj_found, notices)
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
