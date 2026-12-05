# JustDrop

<p align="center">
  <strong>Just drop it.</strong><br/>
  A lightweight, crafted native AirDrop utility for Windows — seamless two-way file sharing with iPhone, iPad, and Mac with zero companion apps on Apple devices.
</p>

<p align="center">
  <a href="README.md">简体中文</a> · English · <a href="docs/ARCHITECTURE.md">Architecture</a> · <a href="docs/RESEARCH.md">Research</a> · <a href="docs/LICENSING.md">Licensing</a> · <a href="docs/ROADMAP.md">Roadmap</a>
</p>

---

## Vision

JustDrop brings **native Apple AirDrop** (AWDL + BLE + mDNS + HTTPS/TLS) to Windows 10/11 with an emphasis on craft, low background resource usage, network reliability, security, and sustainable solo-developer maintenance:

- **Focused**: Native Apple AirDrop ↔ Windows only—no multi-protocol bloat.
- **Native Windows 11 Experience**: Fluent 2 / Mica surfaces, automatic Light & Dark theme sync, instant English / Simplified Chinese localization, quiet tray residency, and first-class File Explorer context menu integration.
- **Low Resource Footprint**: Unified Rust core service (`justdrop-service`) without bundled Electron or Python runtimes.
- **Transparent Hardware Diagnostics**: Upfront wireless adapter & Bluetooth LE compatibility scanner with clear tiering and actionable guidance before touching any network driver.
- **Clean License Hygiene**: Built on MIT-licensed Rust AWDL/AirDrop foundations (`owly`) with a process-isolated Radio Abstraction Layer (RAL) to respect every upstream license cleanly.

## Current Status

> **Stage: M1 (`v0.1.0-alpha` — Core Engine, Diagnostics & CLI Ready; Hardware Soak Pending)**
>
> All six M1 Rust crates (`justdrop-radio-proto`, `justdrop-diag`, `justdrop-core`, `justdrop-service`, `justdrop-radio-usb`, `justdrop-cli`) and the GitHub Actions hardware-free CI workflow are implemented—covering adapter diagnostics & consistent PII redaction, lock-free SPSC RAL rings, hardware-free AWDL + AirDrop loopback E2E tests, safe `cpio` extraction with Mark-of-the-Web (`ZoneId=3`), SDDL-protected service IPC, and `awdl0`-scoped firewall & Wi-Fi recovery. Physical Windows + Tier 1 USB adapter soak testing with real iPhone/Mac devices is the remaining gate before M2 (WinUI 3 desktop app).

## Quick Start

Requires a Rust toolchain (Edition 2024). All unit, security, and hardware-free loopback checks run on Windows, macOS, and Linux:

```bash
# 1. Run all unit, security, SPSC stress, and hardware-free AWDL + AirDrop loopback tests
cargo test --workspace

# 2. Run hardware compatibility diagnostics (supports --lang en-US|zh-CN, --json, --mock-tier 1..4, --export-redacted <dir>)
cargo run --package justdrop-cli --bin justdrop -- diag --lang en-US

# 3. Run hardware-free M1 loopback self-test (two-node MockRadio AWDL + IPv6 AirDrop multi-file/Live Photo + MotW & SHA-256 check)
cargo run --package justdrop-cli --bin justdrop -- loopback-test

# 4. Probe Tier 1 USB radio adapters (RTL8812BU / RTL8912AU; add --mock without physical hardware)
cargo run --package justdrop-cli --bin justdrop -- radio-probe

# 5. Clean up radio processes, awdl0 firewall rules, and crash recovery markers (use --dry-run to preview)
cargo run --package justdrop-cli --bin justdrop -- restore-wifi --dry-run --lang en-US
```

## Documentation

| Document | Scope |
|---|---|
| [docs/RESEARCH.md](docs/RESEARCH.md) | Deep analysis of NekoDrop, winawdl, WirDrop, and owly |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Layered architecture, IPC, data plane, security, and Wi-Fi recovery |
| [docs/LICENSING.md](docs/LICENSING.md) | Open-source component selection and MIT / BSD / GPL boundary compliance |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | Adapter compatibility tiers, detection rules, and diagnostics UX |
| [docs/UI_DESIGN.md](docs/UI_DESIGN.md) | Fluent 2 UI spec, tray/card interactions, theming, and i18n |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Solo-developer phased milestones (M0 → M4) |
| [docs/adr/0001-tech-stack.md](docs/adr/0001-tech-stack.md) | ADR-0001: Tech stack selection |
| [docs/adr/0002-radio-abstraction.md](docs/adr/0002-radio-abstraction.md) | ADR-0002: Pluggable Radio Abstraction Layer (RAL) |

## License & Disclaimer

JustDrop's core repository is licensed under the [MIT License](LICENSE). Optional out-of-process radio backends and bundled third-party components retain their respective licenses; see [docs/LICENSING.md](docs/LICENSING.md).

JustDrop is an independent project not affiliated with or endorsed by Apple Inc. AirDrop, iPhone, iPad, and Mac are trademarks of Apple Inc.
