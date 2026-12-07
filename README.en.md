<p align="center">
  <img src="assets/brand/justdrop-banner.png" alt="JustDrop — Native Apple AirDrop for Windows 11" width="840"/>
</p>

<p align="center">
  <strong>Just drop it.</strong><br/>
  A lightweight, crafted native AirDrop utility for Windows — seamless two-way file sharing with iPhone, iPad, and Mac with zero companion apps on Apple devices.
</p>

<p align="center">
  <a href="README.md">简体中文</a> · English · <a href="docs/ARCHITECTURE.md">Architecture</a> · <a href="docs/COMPATIBILITY_MATRIX.md">Hardware Matrix</a> · <a href="docs/TROUBLESHOOTING.md">Troubleshooting</a> · <a href="docs/CODE_SIGNING.md">Code Signing</a> · <a href="docs/LICENSING.md">Licensing</a> · <a href="docs/ROADMAP.md">Roadmap</a>
</p>

---

## Vision

JustDrop brings **native Apple AirDrop** (AWDL + BLE + mDNS + HTTPS/TLS) to Windows 10/11 with an emphasis on craft, low background resource usage, network reliability, security, and sustainable solo-developer maintenance:

- **Focused**: Native Apple AirDrop ↔ Windows only—supports multi-file transfers, **recursive folder sending**, Live Photos (`.HEIC` + `.MOV`), and **Safari / AirDrop URLs (`http://`/`https://`)** with zero multi-protocol bloat.
- **Native Windows 11 Experience**: .NET 8 WinUI 3 / Fluent 2 / Mica desktop client with DWM native window chrome, GPU Composition `FluentMotion` animations (honoring `UISettings.AnimationsEnabled`), custom Device Name, URL & folder sending, persistent transfer history, automatic Light & Dark theme sync, instant Simplified Chinese / English localization, quiet tray residency (`<= 35 MB` idle budget), and first-class File Explorer top-level context menu (`IExplorerCommand` + Sparse MSIX)—zero Electron, zero WebView2.
- **Dual-Track High-Speed Radios**:
  - **Built-in Tier 2 PCIe** (MIT UMDF 2 `driver/regproxy` + BSD-3-Clause `justdrop-radio-pcie`): **Realtek RTL8852CE (`10EC:C852`) hardware-verified** for bidirectional AirDrop with **VHT80 2SS adaptive rate ladder (up to 866.7 Mbps)**, **bidirectional ADDBA / A-MPDU aggregation**, TX batching + backpressure + stale WP slot auto-reclaim, and 5 GHz Bluetooth Coexistence (BTC/PTA); expanded **Realtek RTL8852BE (`10EC:B852`, Wi-Fi 6)** and **RTL8922AE (`10EC:8922`, Wi-Fi 7)** bringup-ready profiles. No Secure Boot disablement, instant DMA kill-switch on exit.
  - **Sleep/Resume & On-Demand Auto-Release**: Handles Windows `SERVICE_CONTROL_POWEREVENT` (Suspend/Resume) to halt PCIe DMA and hand back OEM Wi-Fi before sleep, plus configurable **On-Demand PCIe Auto-Release** (`60..=3600s` idle timeout, default `300s`) for single-card laptops with seamless re-acquire on send/enable.
  - **Dedicated Tier 1 USB** (Microsoft-signed WinUSB + BSD-3-Clause `rtw88`/`rtw89`): **RTL8812BU / RTL8822BU** and **RTL8912AU / RTL8922AU** bringup-ready for zero Wi-Fi interruption.
- **End-to-End Apple ID "Contacts Only"**: Zero-plaintext-password identity store using Windows DPAPI (Current User Scope), real `PeerIdentityClaim` verification, trusted contacts / own-device management, and Apple Continuity BLE 2-byte short contact hash advertising.
- **Transparent Diagnostics, Benchmarking & One-Click Recovery**: Upfront PCIe/USB/BLE scanner that never false-flags common VPN Wintun adapters (Tailscale, Clash, WireGuard), built-in `justdrop bench` loopback & live throughput benchmark with radio telemetry summarizer, standalone `justdrop-restore-wifi.exe` with Start Menu shortcut (**"JustDrop — Restore Windows Wi-Fi"**), and guaranteed OEM Wi-Fi rollback as the first step of uninstall.
- **Strict License Hygiene & SignPath-Ready Releases**: Automated recursive-descent SPDX audit enforcing **zero GPL/AGPL/LGPL-only dependencies**, **zero `.dll`/`.bin`/`.exe`/`.sys` blobs** committed to git, and optional secret-gated **SignPath OSS Authenticode** signing in `.github/workflows/release.yml` (see [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md)).

---

## Current Status

> **Stage: `v0.1.0-alpha.15+` · `Realtek RTL8852CE` Bidirectional AirDrop Verified · VHT80 2SS + A-MPDU Engine · Win11 Fluent 2 & Full Control Plane Ready**
>
> - ✅ **Physical Hardware Bidirectional AirDrop Verified**: End-to-end Windows 11 ↔ iPhone / Mac AirDrop discovery and bidirectional transfers verified on physical **Realtek RTL8852CE (`PCI\VEN_10EC&DEV_C852`)** via MIT UMDF 2 `driver/regproxy`, complete with WCPU firmware download, eFuse/RFK calibration, 5 GHz BTC/PTA coexistence, **VHT80 2SS (866.7 Mbps) adaptive rate ladder**, **bidirectional ADDBA / A-MPDU**, end-to-end TX backpressure, and stale WP slot reclamation.
> - ✅ **Desktop, Service & CLI Completeness**: Win11 Fluent 2 native animations, custom Device Name, URL & recursive Folder sharing, Windows S3/S0ix sleep/resume safety, On-Demand PCIe Auto-Release, end-to-end Contacts Only + BLE short hashes, persistent history, `justdrop bench` + telemetry log summarizer, Inno Setup 6 installer, China mirror sync, and optional SignPath OSS signing pipeline are all implemented.
> - 🚧 **Remaining Gates**: Sustained multi-size `RTL8852CE` live throughput & 50-transfer soak benchmarks, physical bringup validation for `RTL8852BE` / `RTL8922AE` and Tier 1 USB (`RTL8812BU` / `RTL8912AU`), and SignPath OSS production certificate onboarding (see [docs/ROADMAP.md](docs/ROADMAP.md)).

---

## Repository Modules

| Module | Tech / License | Responsibilities |
|---|---|---|
| [`crates/justdrop-radio-proto`](crates/justdrop-radio-proto) | Rust · `MIT` | Radio Abstraction Layer (RAL): Named Pipe control protocol, 4+4 MiB lock-free SPSC shared-memory rings, Mock Radio |
| [`crates/justdrop-diag`](crates/justdrop-diag) | Rust · `MIT` | PCIe/USB/BLE hardware tier scanner (VPN Wintun-safe) and consistent PII-redacted diagnostic bundles |
| [`crates/justdrop-core`](crates/justdrop-core) | Rust · `MIT` | `owly-awdl` + `owly-airdrop` engine, SHA-256-verified Wintun (`awdl0` `fe80::/64`), WinRT BLE, safe `cpio` sandbox & MotW (`ZoneId=3`) |
| [`crates/justdrop-radio-usb`](crates/justdrop-radio-usb) | Rust · `MIT OR BSD-3-Clause` | Tier 1 USB adapter backend (WinUSB, bringup-ready BSD-3-Clause `rtw88`/`rtw89` bringup/TX/RX/batching, SHA-256 firmware checks) |
| [`crates/justdrop-radio-pcie`](crates/justdrop-radio-pcie) | Rust · `MIT OR BSD-3-Clause` | Built-in PCIe adapter backend (BSD-3-Clause `rtw89`: **RTL8852CE `10EC:C852` hardware-verified** with VHT80 2SS + A-MPDU + 5G BTC; **RTL8852BE `10EC:B852`** & **RTL8922AE `10EC:8922`** bringup-ready) |
| [`crates/justdrop-identity`](crates/justdrop-identity) | Rust · `MIT` | Apple ID "Contacts Only" store: Windows DPAPI secrets, zero plaintext passwords, constant-time contact hashing, BLE 2-byte short hashes & cert verification |
| [`crates/justdrop-service`](crates/justdrop-service) | Rust · `MIT` | `JustDropService` (`DelayedAutoStart`), SDDL control pipe, sleep/resume power handling, On-Demand PCIe auto-release, URL/folder transfers, 10-min visibility fallback, `awdl0` firewall, SHA-256 updater & `justdrop-restore-wifi.exe` |
| [`crates/justdrop-cli`](crates/justdrop-cli) | Rust · `MIT` | Headless CLI: `diag`, `radio-probe`, `receive`, `send`, `loopback-test`, `bench`, `set-device-name`, `send-url`, `auto-release`, `contacts`, `restore-wifi`, `service-status`, `identity-status`, `check-update` |
| [`ui/JustDrop.App`](ui/JustDrop.App) | C# / WinUI 3 · `MIT` | Native Windows 11 Fluent 2 / Mica client: tray host, GPU Composition animations, URL/folder sharing, auto-release settings, contacts/own-device management, persistent history & bilingual resources |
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

# Run hardware-free multi-size loopback benchmark (default 64K,1M,4M; supports --json)
cargo run --package justdrop-cli --bin justdrop -- bench --mode loopback --sizes 64K,1M,4M --repeat 3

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

# 5. Live AirDrop throughput benchmark & radio/service telemetry summarizer (RTL8852CE / USB)
.\target\release\justdrop.exe bench --mode live --peer "[fe80::1234%12]:8771" --sizes 1M,10M,100M --repeat 3 --log-path "$env:ProgramData\JustDrop\logs\justdrop-service.log"

# 6. Control Plane v1 CLI management (device name, URLs, On-Demand auto-release, contacts)
.\target\release\justdrop.exe set-device-name "Studio Desktop" --lang en-US
.\target\release\justdrop.exe send-url --to "[fe80::1234%12]:8771" https://example.com --wait --lang en-US
.\target\release\justdrop.exe auto-release --enable --idle-secs 300 --lang en-US
.\target\release\justdrop.exe contacts list --lang en-US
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
| [docs/ROADMAP.md](docs/ROADMAP.md) | Solo-developer phased milestones (M0 → M4) and current progress |
| [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md) | SignPath OSS Authenticode signing pipeline, checklist, and verification steps |
| [installer/README.md](installer/README.md) | Windows x64 Inno Setup 6 installer staging and Wintun SHA-256 verification |
| [docs/adr/0001-tech-stack.md](docs/adr/0001-tech-stack.md) | ADR-0001: Tech stack selection |
| [docs/adr/0002-radio-abstraction.md](docs/adr/0002-radio-abstraction.md) | ADR-0002: Pluggable Radio Abstraction Layer (RAL) |

---

## License & Disclaimer

JustDrop's core repository is licensed under the [MIT License](LICENSE). `justdrop-radio-usb` and `justdrop-radio-pcie` are dual-licensed under `MIT OR BSD-3-Clause`. Bundled third-party components retain their respective licenses; see [docs/LICENSING.md](docs/LICENSING.md) and `scripts/generate-third-party-notices.py`.

JustDrop is an independent project not affiliated with or endorsed by Apple Inc., Microsoft Corporation, WireGuard LLC, or adapter vendors. AirDrop, Apple ID, iPhone, iPad, and Mac are trademarks of Apple Inc.
