# Third-Party Notices & Attribution (`justdrop-identity`)

This crate (`justdrop-identity`) is licensed under the **MIT License** and depends exclusively on
strictly permissive open-source crates (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`). Zero GPL/LGPL/AGPL
code is linked into this crate.

---

## 1. Architectural Attribution

- **WirDrop** (<https://github.com/JungyoKim/WirDrop>, MIT License):
  The zero-plaintext-password session architecture, Windows DPAPI (Current User Scope) secret
  persistence model, short-lived Apple ID identity certificate lifecycle, and AirDrop "Contacts
  Only" verification flow in this crate are modeled on the MIT-licensed `appleid` design pioneered
  by `JungyoKim/WirDrop`.
- **owly** (<https://github.com/t4t5/owly>, MIT License):
  The 2-byte truncated SHA-256 BLE short-hash representation (`BleShortHash`) is designed to feed
  directly into `owly-airdrop::proto::ble::Advert` (`hashes: [[u8; 2]; 4]`).

---

## 2. Security & Privacy Guarantees

- **Zero Plaintext Password Storage**: No struct, serialized format, log event, or disk file in
  `justdrop-identity` accepts or persists an Apple ID password. Only already-exchanged, short-lived
  opaque session tokens and identity certificates/keys are persisted, and only through the
  DPAPI-backed `SecretStore` abstraction on Windows.
- **Cryptographic Own-Device Verification**: Automatic acceptance of a user's own devices requires
  cryptographic certificate/record proof matched in constant time — never unauthenticated device
  display names.

---

## 3. Trademark Disclaimer

JustDrop is an independent open-source project and is not affiliated with, endorsed by, or
authorized by Apple Inc. or Microsoft Corporation. `AirDrop`, `Apple ID`, `iPhone`, `iPad`,
`Mac`, and `Windows` are trademarks of their respective owners.
