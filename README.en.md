<p align="center">
  <img src="assets/brand/justdrop-banner.png" alt="JustDrop — Native Apple AirDrop for Windows 11" width="840"/>
</p>

<p align="center">
  <strong>Just drop it.</strong><br/>
  A lightweight, crafted native AirDrop utility for Windows — seamless two-way file sharing with iPhone, iPad, and Mac with zero companion apps on Apple devices.
</p>

<p align="center">
  <a href="README.md">简体中文</a> · English · <a href="docs/ARCHITECTURE.md">Architecture</a> · <a href="docs/COMPATIBILITY_MATRIX.md">Hardware Matrix</a> · <a href="docs/TROUBLESHOOTING.md">Troubleshooting</a> · <a href="docs/LICENSING.md">Licensing</a> · <a href="docs/ROADMAP.md">Roadmap</a>
</p>

---

## Vision

JustDrop brings **native Apple AirDrop** (AWDL + BLE + mDNS + HTTPS/TLS) to Windows 10/11 with an emphasis on craft, low background resource usage, network reliability, security, and sustainable solo-developer maintenance:

- **Focused**: Native Apple AirDrop ↔ Windows only—no multi-protocol bloat.
- **Native Windows 11 Experience**: .NET 8 WinUI 3 / Fluent 2 / Mica desktop client with automatic Light & Dark theme sync, instant Simplified Chinese / English localization, quiet tray residency, on-demand main window disposal, and first-class File Explorer top-level context menu (`IExplorerCommand` + Sparse MSIX)—zero Electron, zero WebView2.
- **Dual-Track Pluggable Radios**: Supports zero-disconnection **Tier 1 USB adapters** (Realtek RTL8812BU / RTL8912AU via Microsoft-signed WinUSB) AND built-in **Realtek RTL8852CE** (and RTL8922AE) PCIe Wi-Fi adapters via an MIT UMDF 2 `regproxy` driver + `justdrop-radio-pcie` daemon (no Secure Boot disablement, automatic hardware DMA kill-switch on process exit).
- **Apple ID "Contacts Only"**: Zero-plaintext-password identity store using Windows DPAPI (Current User Scope) for short-lived sessions/certificates and cryptographic own-device verification.
- **Transparent Diagnostics & One-Click Wi-Fi Recovery**: Upfront PCIe/USB/BLE scanner that never false-flags common VPN Wintun adapters (Tailscale, Clash, WireGuard), plus standalone `justdrop-restore-wifi.exe` with a dedicated Start Menu shortcut (**"JustDrop — Restore Windows Wi-Fi"**) and guaranteed OEM Wi-Fi rollback as the first step of uninstall.
- **Strict License & Binary Hygiene**: Automated recursive-descent SPDX audit enforcing **zero GPL/AGPL/LGPL-only dependencies** and **zero `.dll`/`.bin`/`.exe`/`.sys` blobs** committed to git.

---

## Current Status

> **Stage: M1–M4 Software Stack, UMDF 2 Driver, WinUI 3 App, Installer & CI/Release Ready (`v0.1.0-alpha.1`) · Physical Windows Hardware Validation & Code Signing Pending**
>
> All 9 Rust crates, the .NET 8 WinUI 3 desktop client (`JustDrop.App`), Windows 11 Explorer Shell Extension (`JustDrop.ShellExt`), MIT UMDF 2 PCIe proxy driver (`driver/regproxy`), Inno Setup 6 bilingual installer, deterministic third-party notice generator, SHA-256 auto-updater, and full GitHub Actions CI/Release pipelines are implemented. Hardware-free unit, security, SPSC ring, AWDL + AirDrop loopback, C++17 `regproxy` ABI, and license compliance suites pass. Remaining gates require physical Windows hardware: Tier 1 USB 1 GB real-device transfer tests, real `RTL8852CE` UMDF 2 hardware bringup, a 50-transfer soak test, and SignPath code signing (see [docs/ROADMAP.md](docs/ROADMAP.md)).

---

## Repository Modules

| Module | Tech / License | Responsibilities |
|---|---|---|
| [`crates/justdrop-radio-proto`](crates/justdrop-radio-proto) | Rust · `MIT` | Radio Abstraction Layer (RAL): Named Pipe control protocol, 4+4 MiB lock-free SPSC shared-memory rings, Mock Radio |
| [`crates/justdrop-diag`](crates/justdrop-diag) | Rust · `MIT` | PCIe/USB/BLE hardware tier scanner (VPN Wintun-safe) and consistent PII-redacted diagnostic bundles |
| [`crates/justdrop-core`](crates/justdrop-core) | Rust · `MIT` | `owly-awdl` + `owly-airdrop` engine, SHA-256-verified Wintun (`awdl0` `fe80::/64`), WinRT BLE, safe `cpio` sandbox & MotW (`ZoneId=3`) |
| [`crates/justdrop-radio-usb`](crates/justdrop-radio-usb) | Rust · `MIT OR BSD-3-Clause` | Tier 1 USB adapter backend (WinUSB, BSD-3-Clause `rtw88`/`rtw89` driver framework, SHA-256 firmware checks) |
| [`crates/justdrop-radio-pcie`](crates/justdrop-radio-pcie) | Rust · `MIT OR BSD-3-Clause` | Built-in PCIe adapter backend (BSD-3-Clause `rtw89` PCIe, first-class **Realtek RTL8852CE `10EC:C852`** & `RTL8922AE`) |
| [`crates/justdrop-identity`](crates/justdrop-identity) | Rust · `MIT` | Apple ID "Contacts Only" store: Windows DPAPI secrets, zero plaintext passwords, constant-time contact hashing & cert verification |
| [`crates/justdrop-service`](crates/justdrop-service) | Rust · `MIT` | `JustDropService` (`DelayedAutoStart`), SDDL-protected control pipe, 10-min visibility fallback, `awdl0` firewall, SHA-256 idle-only updater & `justdrop-restore-wifi.exe` |
| [`crates/justdrop-cli`](crates/justdrop-cli) | Rust · `MIT` | Headless CLI: `diag`, `radio-probe`, `receive`, `send`, `loopback-test`, `restore-wifi`, `identity-status`, `check-update` |
| [`ui/JustDrop.App`](ui/JustDrop.App) | C# / WinUI 3 · `MIT` | Native Windows 11 Fluent 2 / Mica client: tray host, on-demand window disposal, 320px flyout, edge transfer cards, 181 bilingual strings |
| [`ui/JustDrop.ShellExt`](ui/JustDrop.ShellExt) | Rust COM · `MIT` | Windows 11 top-level File Explorer context menu (`IExplorerCommand`, Sparse MSIX `AppxManifest.xml`, Win10 fallback) |
| [`driver/regproxy`](driver/regproxy) | C++ / UMDF 2 · `MIT` | User-mode PCIe register/DMA proxy (no Secure Boot disablement, `EvtFileClose` DMA kill-switch, ephemeral self-sign + key destruction, OEM rollback) |
| [`installer/`](installer/README.md) | Inno Setup 6 / PS · `MIT` | Bilingual x64 Windows installer (`justdrop-setup.iss`) and Wintun 0.14.1 SHA-256 verifier (`verify-wintun.ps1`) |
| [`scripts/generate-third-party-notices.py`](scripts/generate-third-party-notices.py) | Python 3 · `MIT` | Recursive-descent SPDX compliance checker and deterministic `THIRD_PARTY_NOTICES.md` generator |

---

## Quick Start

### 1. Cross-Platform Hardware-Free Verification (Windows / macOS / Linux)

Requires a Rust toolchain (Edition 2024), Python 3, and `clang++`:

```bash
# Run all unit, security, SPSC stress, and hardware-free AWDL + AirDrop loopback tests across all 9 crates
cargo test --workspace

# Run hardware compatibility diagnostics (--lang en-US|zh-CN, --json, --mock-tier 1..4, --export-redacted <dir>)
cargo run --package justdrop-cli --bin justdrop -- diag --lang en-US

# Probe Tier 1 USB (RTL8812BU/RTL8912AU) and Tier 2 PCIe (RTL8852CE/RTL8922AE) adapters
cargo run --package justdrop-cli --bin justdrop -- radio-probe

# Run hardware-free loopback self-test (two-node MockRadio AWDL + IPv6 AirDrop + MotW & SHA-256 verification)
cargo run --package justdrop-cli --bin justdrop -- loopback-test

# Check Apple ID identity status and update manifest compatibility
cargo run --package justdrop-cli --bin justdrop -- identity-status --json
cargo run --package justdrop-cli --bin justdrop -- check-update --channel preview --json

# Run portable UMDF 2 regproxy C++17 ABI & DMA kill-switch unit tests
clang++ -std=c++17 -Wall -Wextra -Werror driver/regproxy/tests/abi_test.cpp -Idriver/regproxy/include -o /tmp/regproxy_abi_test && /tmp/regproxy_abi_test

# Audit zero-copyleft compliance and generate deterministic THIRD_PARTY_NOTICES.md
python3 scripts/generate-third-party-notices.py --check-compliance --output dist/THIRD_PARTY_NOTICES.md
```

### 2. Windows 10/11 (x64) Full Build & Packaging

```powershell
# 1. Build all 6 Windows x64 Release Rust binaries & ShellExt COM DLL
cargo build --workspace --release

# 2. Build the WinUI 3 desktop client (Release | x64)
dotnet build ui\JustDrop.App\JustDrop.App.csproj -c Release -p:Platform=x64

# 3. Preview or run standalone emergency Windows Wi-Fi recovery
.\target\release\justdrop-restore-wifi.exe --dry-run --lang en-US

# 4. Download & SHA-256 verify official Wintun 0.14.1 (see installer/README.md for full Inno Setup 6 build)
.\installer\verify-wintun.ps1 -OutputDir dist\stage\bin -LicenseDir dist\stage\licenses
```

---

## Documentation

| Document | Scope |
|---|---|
| [docs/RESEARCH.md](docs/RESEARCH.md) | Deep analysis of NekoDrop, winawdl, WirDrop, and owly |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Layered architecture, IPC, data plane, security, and Wi-Fi recovery |
| [docs/LICENSING.md](docs/LICENSING.md) | Open-source component selection and MIT / BSD / GPL boundary compliance |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | Adapter compatibility tiers, detection rules, and diagnostics UX |
| [docs/UI_DESIGN.md](docs/UI_DESIGN.md) | Fluent 2 UI spec, tray/card interactions, theming, and i18n |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Solo-developer phased milestones (M0 → M4) and pending hardware gates |
| [installer/README.md](installer/README.md) | Windows x64 Inno Setup 6 installer staging and Wintun SHA-256 verification |
| [docs/adr/0001-tech-stack.md](docs/adr/0001-tech-stack.md) | ADR-0001: Tech stack selection |
| [docs/adr/0002-radio-abstraction.md](docs/adr/0002-radio-abstraction.md) | ADR-0002: Pluggable Radio Abstraction Layer (RAL) |

---

## License & Disclaimer

JustDrop's core repository is licensed under the [MIT License](LICENSE). `justdrop-radio-usb` and `justdrop-radio-pcie` are dual-licensed under `MIT OR BSD-3-Clause`. Bundled third-party components retain their respective licenses; see [docs/LICENSING.md](docs/LICENSING.md) and `scripts/generate-third-party-notices.py`.

JustDrop is an independent project not affiliated with or endorsed by Apple Inc., Microsoft Corporation, WireGuard LLC, or adapter vendors. AirDrop, Apple ID, iPhone, iPad, and Mac are trademarks of Apple Inc.
