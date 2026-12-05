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
