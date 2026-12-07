#!/usr/bin/env python3
"""
Auto-generate docs/COMPATIBILITY_MATRIX.md directly from crates/justdrop-diag/src/database.rs
so the published hardware compatibility matrix never drifts from the Rust catalog.

Usage:
  python3 scripts/generate-compat-matrix.py            # write docs/COMPATIBILITY_MATRIX.md
  python3 scripts/generate-compat-matrix.py --check    # verify docs/COMPATIBILITY_MATRIX.md is up to date
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATABASE_RS = REPO_ROOT / "crates" / "justdrop-diag" / "src" / "database.rs"
DEFAULT_OUTPUT = REPO_ROOT / "docs" / "COMPATIBILITY_MATRIX.md"

ENTRY_RE = re.compile(r"CatalogEntry\s*\{(.*?)\}", re.DOTALL)


@dataclass(frozen=True)
class Entry:
    bus: str
    vendor: int
    device: int
    vendor_name: str
    chipset: str
    product_example: str
    wifi_generation: str
    tier: str
    recommended_mode: str
    milestone: str
    validation: str
    needs_modeswitch: bool

    @property
    def hwid(self) -> str:
        if self.bus == "Usb":
            return f"`USB\\VID_{self.vendor:04X}&PID_{self.device:04X}`"
        if self.bus == "Pci":
            return f"`PCI\\VEN_{self.vendor:04X}&DEV_{self.device:04X}`"
        return f"`{self.vendor:04X}:{self.device:04X}`"


def parse_field(block: str, name: str) -> str:
    m = re.search(rf"\b{re.escape(name)}\s*:\s*([^,\n]+)", block)
    if not m:
        raise ValueError(f"Missing field '{name}' in CatalogEntry:\n{block}")
    return m.group(1).strip()


def parse_str_field(block: str, name: str) -> str:
    m = re.search(rf'\b{re.escape(name)}\s*:\s*"((?:[^"\\]|\\.)*)"', block)
    if not m:
        raise ValueError(f"Missing string field '{name}' in CatalogEntry:\n{block}")
    return m.group(1).replace(r"\"", '"').replace(r"\\", "\\")


def load_entries(source: Path) -> list[Entry]:
    text = source.read_text(encoding="utf-8")
    entries: list[Entry] = []
    for match in ENTRY_RE.finditer(text):
        block = match.group(1)
        if "pub bus:" in block or "bus:" not in block or "vendor:" not in block:
            continue
        entries.append(
            Entry(
                bus=parse_field(block, "bus").split("::")[-1],
                vendor=int(parse_field(block, "vendor"), 16),
                device=int(parse_field(block, "device"), 16),
                vendor_name=parse_str_field(block, "vendor_name"),
                chipset=parse_str_field(block, "chipset"),
                product_example=parse_str_field(block, "product_example"),
                wifi_generation=parse_str_field(block, "wifi_generation"),
                tier=parse_field(block, "tier").split("::")[-1],
                recommended_mode=parse_field(block, "recommended_mode").split("::")[-1],
                milestone=parse_field(block, "milestone").split("::")[-1],
                validation=parse_field(block, "validation").split("::")[-1],
                needs_modeswitch=parse_field(block, "needs_modeswitch") == "true",
            )
        )
    if not entries:
        raise RuntimeError(f"No CatalogEntry definitions parsed from {source}")
    return entries


TIER_META = [
    (
        "Tier1",
        "Tier 1 — 推荐 · 独立 USB 无线电（零断网 / 微软签名 WinUSB）",
        "专卡运行 AWDL，完全不干扰主板内置 Wi-Fi；无需自定义驱动签名。",
    ),
    (
        "Tier2",
        "Tier 2 — 内置 PCIe / CNVi 支持（按需接管 · UMDF 2 `regproxy`）",
        "使用主板或笔记本内置无线网卡（有线网用户零断网；纯 Wi-Fi 用户支持空闲自动释放与传完自动还原原厂 Wi-Fi）。其中 **Realtek RTL8852CE (`10EC:C852`)** 已完成实机双向 AirDrop 验证（VHT80 2SS + A-MPDU），**Realtek RTL8852BE (`10EC:B852`)** 与 **RTL8922AE (`10EC:8922`)** 已内建 BSD-3-Clause `justdrop-radio-pcie` 后端（Bringup 就绪）。",
    ),
    (
        "Tier3",
        "Tier 3 — 实验性支持（Wi-Fi 7 变体 / 需手动开启实验开关）",
        "芯片家族可识别但尚未完成完整实机回归测试。",
    ),
    (
        "Tier4",
        "Tier 4 — 暂不支持（需加装 Tier 1 USB 无线网卡）",
        "高通（`17CB:*` / `168C:*`）、博通（`14E4:*`）及老旧 802.11n 网卡缺少开源用户态驱动路径。",
    ),
]


def render_markdown(entries: list[Entry]) -> str:
    lines: list[str] = [
        "<!-- AUTO-GENERATED FILE — DO NOT EDIT MANUALLY. -->",
        "<!-- Source of truth: crates/justdrop-diag/src/database.rs -->",
        "<!-- Regenerate with: python3 scripts/generate-compat-matrix.py -->",
        "",
        "# JustDrop 硬件兼容性矩阵（自动生成）",
        "",
        f"> 本矩阵由 [`scripts/generate-compat-matrix.py`](../scripts/generate-compat-matrix.py) 直接从 [`crates/justdrop-diag/src/database.rs`](../crates/justdrop-diag/src/database.rs) 解析生成，共收录 **{len(entries)}** 条精确硬件 ID 规则。安装前可在 Windows 上免管理员权限运行 `justdrop diag` 自动识别本机网卡与蓝牙 LE 能力。",
        "",
    ]

    for tier_key, title, desc in TIER_META:
        subset = [e for e in entries if e.tier == tier_key]
        lines.append(f"## {title}")
        lines.append("")
        lines.append(desc)
        lines.append("")
        if not subset:
            lines.append("_（按厂商通配符规则判定：Qualcomm `17CB:*` / `168C:*`、Broadcom `14E4:*` 及未知网卡均自动归入 Tier 4。）_")
            lines.append("")
            continue
        lines.append("| 硬件 ID | 芯片型号 | 厂商 / 代表设备 | 规格 | 里程碑 | 验证状态 / 备注 |")
        lines.append("|---|---|---|---|---|---|")
        for e in subset:
            if e.needs_modeswitch:
                note = "Bringup 就绪 · 需先切换 USB 模式（虚拟光驱）"
            elif e.validation == "HardwareVerified":
                note = "**已实机验证**（双向 AirDrop + VHT80 2SS / A-MPDU）"
            elif e.validation == "BringupReady":
                if e.bus == "Usb":
                    note = "Bringup 就绪（内置 BSD-3-Clause WinUSB 后端）"
                elif e.vendor == 0x10EC and e.device == 0x8821:
                    note = "Bringup 就绪（实验性 BSD-2-Clause `rtwn` PCIe 后端 · 需手动开启 Tier 3 实验模式）"
                else:
                    note = "Bringup 就绪（内置 BSD-3-Clause `rtw89` PCIe 后端）"
            elif e.tier == "Tier2":
                note = "已收录（待独立驱动插件）"
            else:
                note = "实验性收录"
            stage = "M3+" if e.milestone == "M3Plus" else ("—" if e.milestone == "None" else e.milestone)
            lines.append(
                f"| {e.hwid} | {e.chipset} | {e.vendor_name} — {e.product_example} | {e.wifi_generation} | {stage} | {note} |"
            )
        lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## VPN / 虚拟网卡共存说明",
            "",
            "JustDrop 的虚拟网卡 `awdl0` 严格仅绑定链路本地 IPv6（`fe80::/64`）且永不修改系统默认网关，可与以下常见 VPN Wintun 虚拟网卡直接共存，不会被 `justdrop diag` 误报为冲突：",
            "",
            "- **Tailscale Tunnel** / **WireGuard**",
            "- **Meta Tunnel** / **Clash** / **Mihomo** / **Sing-Box**",
            "- **ZeroTier**",
            "",
            "仅当检测到其他 AWDL 工具残留的 `awdl*` / `WinAWDL` / `NekoDrop` / `WirDrop` 虚拟网卡时，诊断器才会提示清理。",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate or check docs/COMPATIBILITY_MATRIX.md")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="Exit non-zero if output differs from generated content")
    args = parser.parse_args()

    entries = load_entries(DATABASE_RS)
    rendered = render_markdown(entries)

    if args.check:
        if not args.output.exists():
            print(f"ERROR: {args.output} does not exist. Run scripts/generate-compat-matrix.py.", file=sys.stderr)
            return 1
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            print(
                f"ERROR: {args.output} is out of date with {DATABASE_RS}. "
                "Run `python3 scripts/generate-compat-matrix.py` to update it.",
                file=sys.stderr,
            )
            return 1
        print(f"OK: {args.output} is up to date ({len(entries)} catalog entries).")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"Wrote {args.output} ({len(entries)} catalog entries).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
