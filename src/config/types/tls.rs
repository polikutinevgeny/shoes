use serde::{Deserialize, Serialize};

/// Optional browser TLS `ClientHello` fingerprint profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsClientFingerprint {
    /// Standard rustls `ClientHello` (default, unchanged behavior).
    #[default]
    None,
    /// Chromium/Chrome-like `ClientHello` (RFC 8701 GREASE, GREASE ECH,
    /// randomized extension order, SCT, ALPS, renegotiation_info, brotli
    /// certificate compression, Chrome cipher/signature order).
    #[serde(alias = "edge", alias = "android")]
    Chrome,
    /// Firefox-like `ClientHello` (no GREASE, GREASE ECH, deterministic
    /// Firefox extension order, renegotiation_info, record_size_limit,
    /// brotli certificate compression, Firefox cipher/signature order).
    Firefox,
}

const CHROME_CIPHER_SUITES: [u16; 15] = [
    0x1301, // TLS_AES_128_GCM_SHA256
    0x1302, // TLS_AES_256_GCM_SHA384
    0x1303, // TLS_CHACHA20_POLY1305_SHA256
    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
];

const CHROME_QUIC_CIPHER_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];

const CHROME_SIGNATURE_SCHEMES: [rustls::SignatureScheme; 8] = [
    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
    rustls::SignatureScheme::RSA_PSS_SHA256,
    rustls::SignatureScheme::RSA_PKCS1_SHA256,
    rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
    rustls::SignatureScheme::RSA_PSS_SHA384,
    rustls::SignatureScheme::RSA_PKCS1_SHA384,
    rustls::SignatureScheme::RSA_PSS_SHA512,
    rustls::SignatureScheme::RSA_PKCS1_SHA512,
];

const FIREFOX_CIPHER_SUITES: [u16; 17] = [
    0x1301, // TLS_AES_128_GCM_SHA256
    0x1303, // TLS_CHACHA20_POLY1305_SHA256
    0x1302, // TLS_AES_256_GCM_SHA384
    0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
    0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
    0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
    0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
    0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
];

const FIREFOX_QUIC_CIPHER_SUITES: [u16; 3] = [0x1301, 0x1303, 0x1302];

const FIREFOX_SIGNATURE_SCHEMES: [rustls::SignatureScheme; 11] = [
    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
    rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
    rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
    rustls::SignatureScheme::RSA_PSS_SHA256,
    rustls::SignatureScheme::RSA_PSS_SHA384,
    rustls::SignatureScheme::RSA_PSS_SHA512,
    rustls::SignatureScheme::RSA_PKCS1_SHA256,
    rustls::SignatureScheme::RSA_PKCS1_SHA384,
    rustls::SignatureScheme::RSA_PKCS1_SHA512,
    rustls::SignatureScheme::ECDSA_SHA1_Legacy,
    rustls::SignatureScheme::RSA_PKCS1_SHA1,
];

const FIREFOX_EXTENSION_ORDER: [u16; 16] = [
    0x0000, // server_name
    0x0017, // extended_master_secret
    0xff01, // renegotiation_info
    0x000a, // supported_groups
    0x000b, // ec_point_formats
    0x0023, // session_ticket
    0x0010, // application_layer_protocol_negotiation
    0x0005, // status_request
    0x0012, // signed_certificate_timestamp
    0x0033, // key_share
    0x002b, // supported_versions
    0x000d, // signature_algorithms
    0x002d, // psk_key_exchange_modes
    0x001c, // record_size_limit
    0x001b, // compress_certificate
    0xfe0d, // encrypted_client_hello
];

impl TlsClientFingerprint {
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    pub fn apply_to_rustls(self, config: &mut rustls::ClientConfig, is_quic: bool) {
        let profile = match self {
            Self::None => return,
            Self::Chrome => {
                let mut extensions = vec![rustls::RawExtension::empty(0x0012)];
                if !is_quic {
                    if config.alpn_protocols.iter().any(|p| p.as_slice() == b"h2") {
                        extensions.push(rustls::RawExtension {
                            typ: 0x44cd,
                            payload: b"\x00\x03\x02h2".to_vec(),
                        });
                    }
                    extensions.push(rustls::RawExtension {
                        typ: 0xff01,
                        payload: vec![0],
                    });
                } else if config.alpn_protocols.iter().any(|p| p.as_slice() == b"h3") {
                    extensions.push(rustls::RawExtension {
                        typ: 0x44cd,
                        payload: b"\x00\x03\x02h3".to_vec(),
                    });
                }
                rustls::client::ClientHelloProfile {
                    grease: true,
                    grease_ech: true,
                    advertise_tls12: !is_quic,
                    extensions,
                    extension_order: None,
                    cipher_suites: Some(if is_quic {
                        CHROME_QUIC_CIPHER_SUITES.to_vec()
                    } else {
                        CHROME_CIPHER_SUITES.to_vec()
                    }),
                    signature_schemes: Some(CHROME_SIGNATURE_SCHEMES.to_vec()),
                }
            }
            Self::Firefox => {
                let mut extensions = vec![rustls::RawExtension::empty(0x0012)];
                if !is_quic {
                    extensions.push(rustls::RawExtension {
                        typ: 0xff01,
                        payload: vec![0],
                    });
                    extensions.push(rustls::RawExtension {
                        typ: 0x001c,
                        payload: vec![0x40, 0x01],
                    });
                }
                rustls::client::ClientHelloProfile {
                    grease: false,
                    grease_ech: true,
                    advertise_tls12: !is_quic,
                    extensions,
                    extension_order: Some(FIREFOX_EXTENSION_ORDER.to_vec()),
                    cipher_suites: Some(if is_quic {
                        FIREFOX_QUIC_CIPHER_SUITES.to_vec()
                    } else {
                        FIREFOX_CIPHER_SUITES.to_vec()
                    }),
                    signature_schemes: Some(FIREFOX_SIGNATURE_SCHEMES.to_vec()),
                }
            }
        };
        config.client_hello_profile = std::sync::Arc::new(profile);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum TlsKeyExchangeGroup {
    X25519MLKEM768,
    SecP256r1MLKEM768,
    X25519,
    SecP256r1,
    SecP384r1,
}

impl TlsKeyExchangeGroup {
    pub fn is_hybrid(self) -> bool {
        matches!(self, Self::X25519MLKEM768 | Self::SecP256r1MLKEM768)
    }

    pub fn rustls_group(self) -> &'static dyn rustls::crypto::SupportedKxGroup {
        use rustls::crypto::aws_lc_rs::kx_group;
        match self {
            Self::X25519MLKEM768 => kx_group::X25519MLKEM768,
            Self::SecP256r1MLKEM768 => kx_group::SECP256R1MLKEM768,
            Self::X25519 => kx_group::X25519,
            Self::SecP256r1 => kx_group::SECP256R1,
            Self::SecP384r1 => kx_group::SECP384R1,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct TlsKeyExchangeGroups(Option<Vec<TlsKeyExchangeGroup>>);

impl<'de> Deserialize<'de> for TlsKeyExchangeGroups {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let groups = Vec::<TlsKeyExchangeGroup>::deserialize(deserializer)?;
        if groups.is_empty() {
            return Err(serde::de::Error::custom(
                "key_exchange_groups must not be empty",
            ));
        }
        for (index, group) in groups.iter().enumerate() {
            if groups[..index].contains(group) {
                return Err(serde::de::Error::custom(
                    "duplicate key_exchange_groups entry",
                ));
            }
        }
        Ok(Self(Some(groups)))
    }
}

impl TlsKeyExchangeGroups {
    pub fn is_default(&self) -> bool {
        self.0.is_none()
    }

    pub fn groups(&self) -> Option<&[TlsKeyExchangeGroup]> {
        self.0.as_deref()
    }

    pub fn requires_hybrid(&self) -> bool {
        self.groups()
            .is_some_and(|groups| groups.iter().all(|g| g.is_hybrid()))
    }

    pub fn validate_vision(&self, vision: bool) -> std::io::Result<()> {
        if vision && self.requires_hybrid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "hybrid-only key_exchange_groups cannot be combined with Vision: direct copy bypasses TLS encryption",
            ));
        }
        Ok(())
    }

    pub fn validate_zero_rtt(&self, zero_rtt_handshake: bool) -> std::io::Result<()> {
        if zero_rtt_handshake && self.requires_hybrid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "hybrid-only key_exchange_groups cannot be combined with zero_rtt_handshake",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClientProxyConfig, ClientQuicConfig, ServerQuicConfig, TlsServerConfig};

    #[test]
    fn allowlists_are_nonempty_unique_and_native_only() {
        for yaml in [
            "[]",
            "null",
            "[X25519, X25519]",
            "[SecP384r1MLKEM1024]",
            "[MLKEM768]",
            "[typo]",
        ] {
            assert!(
                serde_yaml::from_str::<TlsKeyExchangeGroups>(yaml).is_err(),
                "{yaml}"
            );
        }
        for (yaml, strict) in [
            ("[X25519MLKEM768]", true),
            ("[SecP256r1MLKEM768, X25519MLKEM768]", true),
            ("[X25519MLKEM768, X25519]", false),
            ("[SecP256r1, SecP384r1]", false),
        ] {
            let groups: TlsKeyExchangeGroups = serde_yaml::from_str(yaml).unwrap();
            assert_eq!(groups.requires_hybrid(), strict);
            assert_eq!(
                groups,
                serde_yaml::from_str(&serde_yaml::to_string(&groups).unwrap()).unwrap()
            );
            assert_eq!(groups.validate_vision(true).is_err(), strict);
            assert_eq!(groups.validate_zero_rtt(true).is_err(), strict);
            assert!(groups.validate_vision(false).is_ok());
        }
    }

    #[test]
    fn ordinary_tls_and_quic_share_the_allowlist() {
        for field in ["", "key_exchange_groups: [SecP256r1MLKEM768]\n"] {
            let strict = !field.is_empty();
            let client: ClientProxyConfig =
                serde_yaml::from_str(&format!("type: tls\n{field}protocol: {{type: socks}}\n"))
                    .unwrap();
            let ClientProxyConfig::Tls(tls) = &client else {
                panic!()
            };
            assert_eq!(tls.key_exchange_groups.requires_hybrid(), strict);
            let serialized = serde_yaml::to_string(&client).unwrap();
            assert_eq!(serialized.contains("key_exchange_groups"), strict);
            assert!(serde_yaml::from_str::<ClientProxyConfig>(&serialized).is_ok());
            let server: TlsServerConfig = serde_yaml::from_str(&format!(
                "{field}cert: cert\nkey: key\nprotocol: {{type: socks}}\n"
            ))
            .unwrap();
            assert_eq!(server.key_exchange_groups.requires_hybrid(), strict);
            let client: ClientQuicConfig =
                serde_yaml::from_str(&format!("verify: true\n{field}")).unwrap();
            assert_eq!(client.key_exchange_groups.requires_hybrid(), strict);
            let server: ServerQuicConfig =
                serde_yaml::from_str(&format!("cert: cert\nkey: key\n{field}")).unwrap();
            assert_eq!(server.key_exchange_groups.requires_hybrid(), strict);
        }
    }

    #[test]
    fn shadowtls_cannot_silently_ignore_allowlists() {
        for yaml in [
            "type: shadowtls\npassword: password\nkey_exchange_groups: [X25519MLKEM768]\nprotocol: {type: socks}",
            "type: tls\nshadowtls_password: password\nkey_exchange_groups: [X25519MLKEM768]\nprotocol: {type: socks}",
        ] {
            assert!(serde_yaml::from_str::<ClientProxyConfig>(yaml).is_err());
        }
        let yaml = "password: password\nkey_exchange_groups: [X25519MLKEM768]\nhandshake: {cert: cert, key: key}\nprotocol: {type: socks}";
        assert!(serde_yaml::from_str::<crate::config::ShadowTlsServerConfig>(yaml).is_err());
    }

    fn capture_client_hello(config: rustls::ClientConfig) -> (Vec<u16>, Vec<(u16, Vec<u8>)>) {
        let mut conn = rustls::ClientConnection::new(
            std::sync::Arc::new(config),
            rustls::pki_types::ServerName::try_from("example.com").unwrap(),
        )
        .unwrap();
        let mut record = Vec::new();
        conn.write_tls(&mut record).unwrap();
        let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        let hs = &record[5..5 + record_len];
        assert_eq!(hs[0], 0x01);
        let hs_len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
        let body = &hs[4..4 + hs_len];

        let mut at = 2 + 32;
        at += 1 + body[at] as usize;
        let suites_len = u16::from_be_bytes([body[at], body[at + 1]]) as usize;
        at += 2;
        let suites: Vec<u16> = body[at..at + suites_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&p| u16::from_be_bytes(p))
            .collect();
        at += suites_len;
        at += 1 + body[at] as usize;
        let exts_len = u16::from_be_bytes([body[at], body[at + 1]]) as usize;
        at += 2;
        let exts_end = at + exts_len;
        let mut exts = Vec::new();
        while at < exts_end {
            let typ = u16::from_be_bytes([body[at], body[at + 1]]);
            let len = u16::from_be_bytes([body[at + 2], body[at + 3]]) as usize;
            at += 4;
            exts.push((typ, body[at..at + len].to_vec()));
            at += len;
        }
        assert_eq!(at, body.len());
        (suites, exts)
    }

    fn is_grease(v: u16) -> bool {
        let [hi, lo] = v.to_be_bytes();
        hi == lo && lo & 0x0f == 0x0a
    }

    #[test]
    fn client_fingerprint_yaml_roundtrip_and_wire_profiles() {
        for (yaml, expected) in [
            ("none", TlsClientFingerprint::None),
            ("chrome", TlsClientFingerprint::Chrome),
            ("edge", TlsClientFingerprint::Chrome),
            ("android", TlsClientFingerprint::Chrome),
            ("firefox", TlsClientFingerprint::Firefox),
        ] {
            let parsed: TlsClientFingerprint = serde_yaml::from_str(yaml).unwrap();
            assert_eq!(parsed, expected);
        }

        let tls_cfg: ClientProxyConfig = serde_yaml::from_str(
            "type: tls\nclient_fingerprint: chrome\nprotocol: {type: socks}\n",
        )
        .unwrap();
        let serialized = serde_yaml::to_string(&tls_cfg).unwrap();
        assert!(serialized.contains("client_fingerprint: chrome"));

        let quic_cfg: ClientQuicConfig =
            serde_yaml::from_str("verify: true\nclient_fingerprint: firefox\n").unwrap();
        assert_eq!(quic_cfg.client_fingerprint, TlsClientFingerprint::Firefox);

        // Chrome H2 profile: GREASE, ECH GREASE, SCT, ALPS(h2), renegotiation_info, brotli
        let chrome_h2 = crate::rustls_config_util::try_create_client_config_with_fingerprint(
            false,
            vec![],
            vec!["h2".into(), "http/1.1".into()],
            true,
            None,
            false,
            &Default::default(),
            TlsClientFingerprint::Chrome,
            false,
        )
        .unwrap();
        let (suites, exts) = capture_client_hello(chrome_h2);
        assert!(is_grease(suites[0]));
        assert_eq!(&suites[1..], &CHROME_CIPHER_SUITES);
        let types: Vec<u16> = exts.iter().map(|(t, _)| *t).collect();
        assert!(is_grease(types[0]));
        assert!(is_grease(*types.last().unwrap()));
        assert!(types.contains(&0x0012)); // SCT
        assert!(types.contains(&0x44cd)); // ALPS
        assert!(types.contains(&0xff01)); // renegotiation_info
        assert!(types.contains(&0xfe0d)); // GREASE ECH
        assert!(types.contains(&0x001b)); // compress_certificate (brotli)

        // Chrome HTTP/1.1 (e.g. Trojan+WS): omits h2 ALPS
        let chrome_h1 = crate::rustls_config_util::try_create_client_config_with_fingerprint(
            false,
            vec![],
            vec!["http/1.1".into()],
            true,
            None,
            false,
            &Default::default(),
            TlsClientFingerprint::Chrome,
            false,
        )
        .unwrap();
        let (_, h1_exts) = capture_client_hello(chrome_h1);
        assert!(!h1_exts.iter().any(|(t, _)| *t == 0x44cd));

        // Firefox profile: no GREASE, deterministic extension order, ECH GREASE, record_size_limit
        let firefox = crate::rustls_config_util::try_create_client_config_with_fingerprint(
            false,
            vec![],
            vec!["h2".into(), "http/1.1".into()],
            true,
            None,
            false,
            &Default::default(),
            TlsClientFingerprint::Firefox,
            false,
        )
        .unwrap();
        let (ff_suites, ff_exts) = capture_client_hello(firefox);
        assert_eq!(ff_suites, FIREFOX_CIPHER_SUITES);
        let ff_types: Vec<u16> = ff_exts.iter().map(|(t, _)| *t).collect();
        assert!(!ff_types.iter().copied().any(is_grease));
        assert!(ff_types.contains(&0x0012)); // SCT
        assert!(ff_types.contains(&0x001c)); // record_size_limit
        assert!(ff_types.contains(&0xfe0d)); // GREASE ECH
        let expected_present: Vec<u16> = FIREFOX_EXTENSION_ORDER
            .iter()
            .copied()
            .filter(|t| ff_types.contains(t))
            .collect();
        assert_eq!(&ff_types[..expected_present.len()], &expected_present[..]);

        // Browser profiles prefer X25519MLKEM768 + X25519 key shares (not SECP384R1).
        for (_, exts) in [(&suites, &exts), (&ff_suites, &ff_exts)] {
            let ks = exts
                .iter()
                .find(|(t, _)| *t == 0x0033)
                .map(|(_, p)| p.as_slice())
                .expect("key_share extension");
            let mut pos = 2usize;
            let mut groups = Vec::new();
            while pos + 4 <= ks.len() {
                let g = u16::from_be_bytes([ks[pos], ks[pos + 1]]);
                let len = u16::from_be_bytes([ks[pos + 2], ks[pos + 3]]) as usize;
                pos += 4 + len;
                if !is_grease(g) {
                    groups.push(g);
                }
            }
            assert_eq!(groups, vec![0x11ec, 0x001d]);
        }
    }
}
