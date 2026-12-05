# Security Policy

## Security Model

JustDrop handles untrusted wireless frames (802.11/AWDL), local network endpoints (mDNS/HTTPS), incoming files from nearby devices, and optional hardware device control. Our baseline security invariants are:

1. **Least-Privilege Split**: Privileged network/radio control is confined to `justdrop-service` behind an ACL-restricted Named Pipe; the UI runs unprivileged.
2. **Untrusted File Containment**: Incoming AirDrop archives are sanitized against path traversal, symlinks, alternate data streams, and reserved Windows device names, written to an isolated staging area, atomically moved, and tagged with Mark-of-the-Web (`Zone.Identifier`, `ZoneId=3`). Received files are never automatically executed.
3. **Firewall Isolation**: AirDrop inbound firewall rules are scoped strictly to the `awdl0` interface and IPv6 link-local addresses (`fe80::/64`).
4. **Credential Hygiene**: Optional Apple ID sign-in (planned in M3) never persists plaintext passwords and protects session tokens via Windows DPAPI (current user scope).
5. **Privacy-Safe Diagnostics**: Diagnostic exports redact MAC/IPv6 addresses, hostnames, usernames, peer names, and filenames by default.

## Reporting a Vulnerability

If you discover a security vulnerability in JustDrop, please **do not open a public issue**.

Report it privately via GitHub Security Advisories (once enabled) or directly to the repository maintainer (`@deepfry666`). Please include:
- Affected component and version/commit
- Reproduction steps or proof of concept
- Potential security impact

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
