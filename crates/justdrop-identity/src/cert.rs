//! Lightweight pure-Rust PEM/DER helpers and X.509 certificate SHA-256 fingerprinting.
//!
//! Keeps `justdrop-identity` free of C/native crypto build dependencies while strictly
//! validating ASN.1 DER `SEQUENCE` framing and PEM armoring for identity certificates
//! and private keys.

use crate::contacts::CertFingerprint;
use crate::error::{IdentityError, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Maximum accepted certificate or key size (64 KiB) to guard against malformed huge inputs.
const MAX_CERT_OR_KEY_BYTES: usize = 64 * 1024;

/// Computes the SHA-256 fingerprint of a raw DER-encoded X.509 certificate.
pub fn cert_sha256_fingerprint(der: &[u8]) -> CertFingerprint {
    let digest: [u8; 32] = Sha256::digest(der).into();
    CertFingerprint::from_bytes(digest)
}

/// Validates and normalizes an X.509 certificate supplied as either raw DER or
/// `-----BEGIN CERTIFICATE-----` PEM, returning raw DER bytes.
pub fn parse_pem_or_der_certificate(input: &[u8]) -> Result<Vec<u8>> {
    if input.is_empty() {
        return Err(IdentityError::InvalidCertificate {
            reason: "certificate input is empty".to_string(),
        });
    }
    if input.len() > MAX_CERT_OR_KEY_BYTES {
        return Err(IdentityError::InvalidCertificate {
            reason: format!(
                "certificate exceeds maximum allowed size ({} bytes)",
                MAX_CERT_OR_KEY_BYTES
            ),
        });
    }

    let der = if looks_like_pem(input) {
        decode_pem_block(input, &["CERTIFICATE"])?
    } else {
        input.to_vec()
    };

    validate_asn1_der_sequence(&der, "X.509 certificate")?;
    Ok(der)
}

/// Validates and normalizes a private key supplied as either raw DER (PKCS#8 / SEC1 / PKCS#1)
/// or PEM (`PRIVATE KEY`, `EC PRIVATE KEY`, `RSA PRIVATE KEY`), returning `Zeroizing<Vec<u8>>`
/// DER bytes.
pub fn parse_pem_or_der_private_key(input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if input.is_empty() {
        return Err(IdentityError::InvalidCertificate {
            reason: "private key input is empty".to_string(),
        });
    }
    if input.len() > MAX_CERT_OR_KEY_BYTES {
        return Err(IdentityError::InvalidCertificate {
            reason: format!(
                "private key exceeds maximum allowed size ({} bytes)",
                MAX_CERT_OR_KEY_BYTES
            ),
        });
    }

    let der = if looks_like_pem(input) {
        Zeroizing::new(decode_pem_block(
            input,
            &["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"],
        )?)
    } else {
        Zeroizing::new(input.to_vec())
    };

    validate_asn1_der_sequence(&der, "private key")?;
    Ok(der)
}

/// Validates that `bytes` is a complete, exact-length ASN.1 DER `SEQUENCE` (`0x30`).
///
/// Rejects truncated buffers, trailing garbage, indefinite lengths, and non-minimal
/// DER length encodings.
pub fn validate_asn1_der_sequence(bytes: &[u8], label: &str) -> Result<()> {
    if bytes.len() < 4 {
        return Err(IdentityError::InvalidCertificate {
            reason: format!("{label} DER is too short ({} bytes)", bytes.len()),
        });
    }
    if bytes[0] != 0x30 {
        return Err(IdentityError::InvalidCertificate {
            reason: format!(
                "{label} DER must start with ASN.1 SEQUENCE tag 0x30, found 0x{:02x}",
                bytes[0]
            ),
        });
    }

    let len_byte = bytes[1];
    let (header_len, content_len) = if len_byte < 0x80 {
        (2usize, usize::from(len_byte))
    } else if len_byte == 0x80 {
        return Err(IdentityError::InvalidCertificate {
            reason: format!("{label} uses BER indefinite length, which is invalid in DER"),
        });
    } else {
        let num_len_bytes = usize::from(len_byte & 0x7f);
        if num_len_bytes > 4 || bytes.len() < 2 + num_len_bytes {
            return Err(IdentityError::InvalidCertificate {
                reason: format!("{label} DER length header is malformed or truncated"),
            });
        }
        // DER requires minimal length encoding: leading length byte cannot be 0x00.
        if bytes[2] == 0x00 {
            return Err(IdentityError::InvalidCertificate {
                reason: format!("{label} DER length encoding is not minimal"),
            });
        }
        let mut length = 0usize;
        for &b in &bytes[2..2 + num_len_bytes] {
            length = (length << 8) | usize::from(b);
        }
        if length < 0x80 {
            return Err(IdentityError::InvalidCertificate {
                reason: format!("{label} DER long-form length used for value < 128"),
            });
        }
        (2 + num_len_bytes, length)
    };

    if content_len == 0 {
        return Err(IdentityError::InvalidCertificate {
            reason: format!("{label} DER SEQUENCE payload is empty"),
        });
    }

    let expected_total =
        header_len
            .checked_add(content_len)
            .ok_or_else(|| IdentityError::InvalidCertificate {
                reason: format!("{label} DER length overflow"),
            })?;

    if bytes.len() != expected_total {
        return Err(IdentityError::InvalidCertificate {
            reason: format!(
                "{label} DER length mismatch: header declares {expected_total} bytes, got {}",
                bytes.len()
            ),
        });
    }

    Ok(())
}

/// Encodes raw DER bytes into standard 64-column PEM with the supplied label.
pub fn encode_pem_block(label: &str, der: &[u8]) -> String {
    let b64 = encode_base64(der);
    let mut out = String::with_capacity(b64.len() + 64 + label.len() * 2);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn looks_like_pem(input: &[u8]) -> bool {
    let trimmed = input
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |idx| &input[idx..]);
    trimmed.starts_with(b"-----BEGIN ")
}

fn decode_pem_block(input: &[u8], allowed_labels: &[&str]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(input).map_err(|_| IdentityError::InvalidCertificate {
        reason: "PEM input is not valid UTF-8".to_string(),
    })?;

    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let begin = lines
        .next()
        .ok_or_else(|| IdentityError::InvalidCertificate {
            reason: "PEM input is empty".to_string(),
        })?;

    let label = begin
        .strip_prefix("-----BEGIN ")
        .and_then(|s| s.strip_suffix("-----"))
        .ok_or_else(|| IdentityError::InvalidCertificate {
            reason: "malformed PEM BEGIN header".to_string(),
        })?;

    if !allowed_labels.contains(&label) {
        return Err(IdentityError::InvalidCertificate {
            reason: format!("unexpected PEM label '{label}'"),
        });
    }

    let expected_end = format!("-----END {label}-----");
    let mut b64_payload = String::new();
    let mut found_end = false;

    for line in lines {
        if line == expected_end {
            found_end = true;
            break;
        }
        if line.starts_with("-----") {
            return Err(IdentityError::InvalidCertificate {
                reason: "unexpected PEM boundary before matching END marker".to_string(),
            });
        }
        b64_payload.push_str(line);
    }

    if !found_end {
        return Err(IdentityError::InvalidCertificate {
            reason: format!("missing PEM footer '{expected_end}'"),
        });
    }

    decode_base64(&b64_payload)
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard RFC 4648 base64 encoder.
pub(crate) fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Strict RFC 4648 base64 decoder.
pub(crate) fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(IdentityError::InvalidCertificate {
            reason: "invalid base64 length in PEM body".to_string(),
        });
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;

    for (chunk_idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = chunk_idx + 1 == total_chunks;
        let v0 = decode_b64_digit(chunk[0])?;
        let v1 = decode_b64_digit(chunk[1])?;

        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if !is_last {
                    return Err(IdentityError::InvalidCertificate {
                        reason: "base64 padding found before final quantum".to_string(),
                    });
                }
                if (v1 & 0x0f) != 0 {
                    return Err(IdentityError::InvalidCertificate {
                        reason: "non-zero trailing bits in padded base64".to_string(),
                    });
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            (_, b'=') => {
                if !is_last {
                    return Err(IdentityError::InvalidCertificate {
                        reason: "base64 padding found before final quantum".to_string(),
                    });
                }
                let v2 = decode_b64_digit(chunk[2])?;
                if (v2 & 0x03) != 0 {
                    return Err(IdentityError::InvalidCertificate {
                        reason: "non-zero trailing bits in padded base64".to_string(),
                    });
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            (b'=', _) => {
                return Err(IdentityError::InvalidCertificate {
                    reason: "invalid base64 padding position".to_string(),
                });
            }
            (c2, c3) => {
                let v2 = decode_b64_digit(c2)?;
                let v3 = decode_b64_digit(c3)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
        }
    }

    Ok(out)
}

fn decode_b64_digit(byte: u8) -> Result<u8> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(IdentityError::InvalidCertificate {
            reason: "invalid character in PEM base64 body".to_string(),
        }),
    }
}

/// Builds a structurally valid synthetic ASN.1 DER `SEQUENCE` for tests.
#[cfg(test)]
pub(crate) fn synthetic_der_sequence(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(0x30);
    if payload.len() < 0x80 {
        out.push(payload.len() as u8);
    } else if payload.len() <= 0xff {
        out.push(0x81);
        out.push(payload.len() as u8);
    } else {
        out.push(0x82);
        out.push((payload.len() >> 8) as u8);
        out.push((payload.len() & 0xff) as u8);
    }
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_and_der_certificate_roundtrip() {
        let der = synthetic_der_sequence(&[0x02, 0x01, 0x01, 0x05, 0x00]);
        let pem = encode_pem_block("CERTIFICATE", &der);

        let parsed_der = parse_pem_or_der_certificate(&der).expect("valid DER");
        let parsed_pem = parse_pem_or_der_certificate(pem.as_bytes()).expect("valid PEM");
        assert_eq!(parsed_der, der);
        assert_eq!(parsed_pem, der);
        assert_eq!(
            cert_sha256_fingerprint(&parsed_der),
            cert_sha256_fingerprint(&parsed_pem)
        );
    }

    #[test]
    fn rejects_malformed_der_and_wrong_pem_label() {
        assert!(parse_pem_or_der_certificate(b"").is_err());
        assert!(parse_pem_or_der_certificate(&[0x31, 0x02, 0x01, 0x02]).is_err());
        assert!(parse_pem_or_der_certificate(&[0x30, 0x80, 0x00, 0x00]).is_err());
        // Trailing garbage after DER sequence
        assert!(parse_pem_or_der_certificate(&[0x30, 0x02, 0x01, 0x02, 0xff]).is_err());

        let der = synthetic_der_sequence(&[0x02, 0x01, 0x01, 0x05, 0x00]);
        let key_pem = encode_pem_block("PRIVATE KEY", &der);
        assert!(parse_pem_or_der_certificate(key_pem.as_bytes()).is_err());
        assert!(parse_pem_or_der_private_key(key_pem.as_bytes()).is_ok());
    }
}
