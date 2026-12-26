use crate::config::resolved::{ResolvedClientChain, ResolvedDnsConfig, ResolvedRuleConfig};
#[cfg(unix)]
use crate::config::resolved::{
    ResolvedServerConfig, ResolvedWireguardClientConfig, ResolvedWireguardServerConfig,
};
#[cfg(unix)]
use std::collections::HashSet;
use std::{fmt, io, net::SocketAddr};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use super::{ClientChain, tun::TunResourceLimits};
use crate::option_util::NoneOrSome;

/// Maximum AmneziaWG junk packet count (`Jc`).
pub const AMNEZIAWG_MAX_JC: u16 = 128;
/// Maximum AmneziaWG junk or CPS packet payload size in bytes (`Jmax`, `I1..I5`).
pub const AMNEZIAWG_MAX_JUNK_LEN: u16 = 1400;
/// Maximum AmneziaWG handshake initiation prefix padding (`S1`, `1132 + 148 = 1280`).
pub const AMNEZIAWG_MAX_S1: u16 = 1132;
/// Maximum AmneziaWG handshake response prefix padding (`S2`, `1188 + 92 = 1280`).
pub const AMNEZIAWG_MAX_S2: u16 = 1188;
/// Maximum AmneziaWG cookie reply prefix padding (`S3`, `1216 + 64 = 1280`).
pub const AMNEZIAWG_MAX_S3: u16 = 1216;
/// Maximum AmneziaWG transport data prefix padding (`S4`, up to `1024` in AmneziaWG 3.1).
pub const AMNEZIAWG_MAX_S4: u16 = 1024;
/// Minimum prefix padding (`S1`..`S4`) required when AmneziaWG 3.1 `header_protection_key` is set
/// (IETF ChaCha20 12-byte nonce taken from bytes `0..12` of the random prefix).
pub const AMNEZIAWG_HEADER_CIPHER_NONCE_SIZE: u16 = 12;
/// Maximum AmneziaWG 3.1 `content_padding_addition` upper bound in bytes.
pub const AMNEZIAWG_MAX_CONTENT_PADDING: u16 = 1024;

/// Inclusive 32-bit little-endian wire message-type header range (`H1`..`H4`).
///
/// Deserializes from a single integer (`1148951668`) or a `"min-max"` string
/// (`"1148951668-1148951700"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmneziaHeaderRange {
    pub min: u32,
    pub max: u32,
}

impl AmneziaHeaderRange {
    pub const fn single(value: u32) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    pub const fn new(min: u32, max: u32) -> Option<Self> {
        if min <= max {
            Some(Self { min, max })
        } else {
            None
        }
    }

    pub const fn overlaps(self, other: Self) -> bool {
        self.min <= other.max && other.min <= self.max
    }
}

impl Serialize for AmneziaHeaderRange {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.min == self.max {
            serializer.serialize_u32(self.min)
        } else {
            serializer.serialize_str(&format!("{}-{}", self.min, self.max))
        }
    }
}

impl<'de> Deserialize<'de> for AmneziaHeaderRange {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = AmneziaHeaderRange;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a u32 header value or a \"min-max\" range string")
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                let value = u32::try_from(v)
                    .map_err(|_| E::custom("AmneziaWG header value exceeds u32::MAX"))?;
                Ok(AmneziaHeaderRange::single(value))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                let value = u32::try_from(v)
                    .map_err(|_| E::custom("AmneziaWG header value must be within 0..=u32::MAX"))?;
                Ok(AmneziaHeaderRange::single(value))
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                let s = s.trim();
                if let Some((left, right)) = s.split_once('-') {
                    let min: u32 = left
                        .trim()
                        .parse()
                        .map_err(|_| E::custom("invalid AmneziaWG header range start"))?;
                    let max: u32 = right
                        .trim()
                        .parse()
                        .map_err(|_| E::custom("invalid AmneziaWG header range end"))?;
                    AmneziaHeaderRange::new(min, max).ok_or_else(|| {
                        E::custom("AmneziaWG header range start must not exceed end")
                    })
                } else {
                    let value: u32 = s
                        .parse()
                        .map_err(|_| E::custom("invalid AmneziaWG header value"))?;
                    Ok(AmneziaHeaderRange::single(value))
                }
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// Parsed AmneziaWG 2.0 Custom Protocol Signature (`I1`..`I5`) tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CpsToken {
    /// `<b 0xHEX>`: literal hex-encoded bytes.
    Bytes(Vec<u8>),
    /// `<r N>`: `N` random bytes.
    RandomBytes(usize),
    /// `<rc N>`: `N` random ASCII alphanumeric characters (`0-9`, `A-Z`, `a-z`).
    RandomAlphaNum(usize),
    /// `<rd N>`: `N` random ASCII digits (`0-9`).
    RandomDigits(usize),
    /// `<t>`: 4-byte big-endian Unix timestamp (seconds).
    Timestamp,
    /// `<c>`: 4-byte big-endian monotonic packet counter.
    Counter,
}

impl CpsToken {
    pub(crate) fn output_len(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::RandomBytes(n) | Self::RandomAlphaNum(n) | Self::RandomDigits(n) => *n,
            Self::Timestamp | Self::Counter => 4,
        }
    }
}

fn decode_hex_bytes(hex: &str) -> io::Result<Vec<u8>> {
    let hex = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .ok_or_else(|| invalid("AmneziaWG CPS <b> tag requires a 0x-prefixed hex string"))?;
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return Err(invalid(
            "AmneziaWG CPS <b> tag requires a nonempty even-length hex string",
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for &[hi_b, lo_b] in hex.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> io::Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(invalid("AmneziaWG CPS <b> tag contains non-hex characters")),
    }
}

/// Parse and validate an AmneziaWG 2.0 CPS template (`I1`..`I5`).
pub(crate) fn parse_cps_template(input: &str) -> io::Result<Vec<CpsToken>> {
    let mut rest = input.trim();
    if rest.is_empty() {
        return Err(invalid("AmneziaWG CPS template must not be empty"));
    }
    let mut tokens = Vec::new();
    let mut total_len: usize = 0;
    while !rest.is_empty() {
        let Some(after_open) = rest.strip_prefix('<') else {
            return Err(invalid("AmneziaWG CPS template must consist of <...> tags"));
        };
        let Some(close_idx) = after_open.find('>') else {
            return Err(invalid("AmneziaWG CPS tag is missing closing '>'"));
        };
        let body = after_open[..close_idx].trim();
        rest = after_open[close_idx + 1..].trim_start();
        let mut parts = body.split_whitespace();
        let Some(kind) = parts.next() else {
            return Err(invalid("AmneziaWG CPS tag must not be empty"));
        };
        let arg = parts.next();
        if parts.next().is_some() {
            return Err(invalid("AmneziaWG CPS tag has unexpected extra arguments"));
        }
        let token = match (kind, arg) {
            ("b", Some(hex)) => CpsToken::Bytes(decode_hex_bytes(hex)?),
            ("r", Some(n)) => CpsToken::RandomBytes(parse_cps_len(n)?),
            ("rc", Some(n)) => CpsToken::RandomAlphaNum(parse_cps_len(n)?),
            ("rd", Some(n)) => CpsToken::RandomDigits(parse_cps_len(n)?),
            ("t", None) => CpsToken::Timestamp,
            ("c", None) => CpsToken::Counter,
            _ => {
                return Err(invalid(format!(
                    "unsupported or malformed AmneziaWG CPS tag <{body}>"
                )));
            }
        };
        total_len = total_len.saturating_add(token.output_len());
        if total_len > usize::from(AMNEZIAWG_MAX_JUNK_LEN) {
            return Err(invalid(format!(
                "AmneziaWG CPS template exceeds maximum {AMNEZIAWG_MAX_JUNK_LEN}-byte datagram size"
            )));
        }
        tokens.push(token);
    }
    if total_len == 0 {
        return Err(invalid(
            "AmneziaWG CPS template must produce at least 1 byte",
        ));
    }
    Ok(tokens)
}

fn parse_cps_len(value: &str) -> io::Result<usize> {
    let n: usize = value
        .parse()
        .map_err(|_| invalid("AmneziaWG CPS length must be a positive integer"))?;
    if n == 0 || n > usize::from(AMNEZIAWG_MAX_JUNK_LEN) {
        return Err(invalid(format!(
            "AmneziaWG CPS length must be between 1 and {AMNEZIAWG_MAX_JUNK_LEN}"
        )));
    }
    Ok(n)
}

fn default_h1() -> AmneziaHeaderRange {
    AmneziaHeaderRange::single(1)
}
fn default_h2() -> AmneziaHeaderRange {
    AmneziaHeaderRange::single(2)
}
fn default_h3() -> AmneziaHeaderRange {
    AmneziaHeaderRange::single(3)
}
fn default_h4() -> AmneziaHeaderRange {
    AmneziaHeaderRange::single(4)
}

/// Inclusive 16-bit unsigned integer range for AmneziaWG 3.1 padding and timer parameters.
///
/// Deserializes from a single integer (`64`) or a `"min-max"` string (`"0-64"`, `"100-120"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmneziaU16Range {
    pub min: u16,
    pub max: u16,
}

impl AmneziaU16Range {
    pub const fn single(value: u16) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    pub const fn new(min: u16, max: u16) -> Option<Self> {
        if min <= max {
            Some(Self { min, max })
        } else {
            None
        }
    }
}

impl Serialize for AmneziaU16Range {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.min == self.max {
            serializer.serialize_u16(self.min)
        } else {
            serializer.serialize_str(&format!("{}-{}", self.min, self.max))
        }
    }
}

impl<'de> Deserialize<'de> for AmneziaU16Range {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = AmneziaU16Range;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a u16 value or a \"min-max\" range string")
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                let value = u16::try_from(v)
                    .map_err(|_| E::custom("AmneziaWG range value exceeds u16::MAX"))?;
                Ok(AmneziaU16Range::single(value))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                let value = u16::try_from(v)
                    .map_err(|_| E::custom("AmneziaWG range value must be within 0..=u16::MAX"))?;
                Ok(AmneziaU16Range::single(value))
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                let s = s.trim();
                if let Some((left, right)) = s.split_once('-') {
                    let min: u16 = left
                        .trim()
                        .parse()
                        .map_err(|_| E::custom("invalid AmneziaWG range start"))?;
                    let max: u16 = right
                        .trim()
                        .parse()
                        .map_err(|_| E::custom("invalid AmneziaWG range end"))?;
                    AmneziaU16Range::new(min, max)
                        .ok_or_else(|| E::custom("AmneziaWG range start must not exceed end"))
                } else {
                    let value: u16 = s
                        .parse()
                        .map_err(|_| E::custom("invalid AmneziaWG range value"))?;
                    Ok(AmneziaU16Range::single(value))
                }
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// AmneziaWG 1.5 / 2.0 / 3.1 packet obfuscation parameters for WireGuard clients and servers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AmneziaWgConfig {
    /// Number of random junk datagrams sent before each handshake initiation (`0..=128`).
    #[serde(default)]
    pub jc: u16,
    /// Minimum size in bytes of each junk datagram (`1..=jmax` when `jc > 0`).
    #[serde(default)]
    pub jmin: u16,
    /// Maximum size in bytes of each junk datagram (`<= 1400`).
    #[serde(default)]
    pub jmax: u16,
    /// Random prefix padding prepended to handshake initiation packets (`0..=1132`, `>= 12` with `header_protection_key`).
    #[serde(default)]
    pub s1: u16,
    /// Random prefix padding prepended to handshake response packets (`0..=1188`, `>= 12` with `header_protection_key`).
    #[serde(default)]
    pub s2: u16,
    /// Random prefix padding prepended to cookie reply packets (`0..=1216`, `>= 12` with `header_protection_key`).
    #[serde(default)]
    pub s3: u16,
    /// Random prefix padding prepended to transport data packets (`0..=1024`, `>= 12` with `header_protection_key`).
    #[serde(default)]
    pub s4: u16,
    /// Handshake initiation 32-bit wire header value or `"min-max"` range (default `1`).
    #[serde(default = "default_h1")]
    pub h1: AmneziaHeaderRange,
    /// Handshake response 32-bit wire header value or `"min-max"` range (default `2`).
    #[serde(default = "default_h2")]
    pub h2: AmneziaHeaderRange,
    /// Cookie reply 32-bit wire header value or `"min-max"` range (default `3`).
    #[serde(default = "default_h3")]
    pub h3: AmneziaHeaderRange,
    /// Transport data 32-bit wire header value or `"min-max"` range (default `4`).
    #[serde(default = "default_h4")]
    pub h4: AmneziaHeaderRange,
    /// Optional CPS signature packet 1 sent before handshake initiation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i1: Option<String>,
    /// Optional CPS signature packet 2 sent before handshake initiation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i2: Option<String>,
    /// Optional CPS signature packet 3 sent before handshake initiation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i3: Option<String>,
    /// Optional CPS signature packet 4 sent before handshake initiation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i4: Option<String>,
    /// Optional CPS signature packet 5 sent before handshake initiation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i5: Option<String>,
    /// Optional AmneziaWG 3.1 32-byte ChaCha20 header-protection key (base64, non-zero).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_protection_key: Option<WireguardKey>,
    /// Optional AmneziaWG 3.1 inner transport zero-padding range (`0..=1024` or `"lo-hi"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_padding_addition: Option<AmneziaU16Range>,
    /// AmneziaWG 3.1 random trailers appended after handshake/cookie messages (and transport fallback).
    #[serde(default, skip_serializing_if = "super::common::is_false")]
    pub random_trailers: bool,
    /// AmneziaWG 3.1 disable under-load cookie replies (`MAC2`) while retaining `MAC1` checks.
    #[serde(default, skip_serializing_if = "super::common::is_false")]
    pub disable_cookies: bool,
    /// Optional AmneziaWG 3.1 `rekey_after_time` seconds (single integer or `"lo-hi"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekey_after_time: Option<AmneziaU16Range>,
    /// Optional AmneziaWG 3.1 `rekey_timeout` seconds (single integer or `"lo-hi"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekey_timeout: Option<AmneziaU16Range>,
    /// Optional AmneziaWG 3.1 `reject_after_time` seconds (single integer or `"lo-hi"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_after_time: Option<AmneziaU16Range>,
    /// Optional AmneziaWG 3.1 `keepalive_timeout` seconds (single integer or `"lo-hi"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_timeout: Option<AmneziaU16Range>,
    /// Optional AmneziaWG 3.1 `max_handshake_attempts` count (single integer or `"lo-hi"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_handshake_attempts: Option<AmneziaU16Range>,
    /// Optional AmneziaWG 3.1 randomized `persistent_keepalive_interval` seconds (`"lo-hi"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive_interval: Option<AmneziaU16Range>,
}

impl Default for AmneziaWgConfig {
    fn default() -> Self {
        Self {
            jc: 0,
            jmin: 0,
            jmax: 0,
            s1: 0,
            s2: 0,
            s3: 0,
            s4: 0,
            h1: default_h1(),
            h2: default_h2(),
            h3: default_h3(),
            h4: default_h4(),
            i1: None,
            i2: None,
            i3: None,
            i4: None,
            i5: None,
            header_protection_key: None,
            content_padding_addition: None,
            random_trailers: false,
            disable_cookies: false,
            rekey_after_time: None,
            rekey_timeout: None,
            reject_after_time: None,
            keepalive_timeout: None,
            max_handshake_attempts: None,
            persistent_keepalive_interval: None,
        }
    }
}

impl AmneziaWgConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.jc > AMNEZIAWG_MAX_JC {
            return Err(invalid(format!(
                "AmneziaWG jc must be <= {AMNEZIAWG_MAX_JC}"
            )));
        }
        if self.jmax > AMNEZIAWG_MAX_JUNK_LEN {
            return Err(invalid(format!(
                "AmneziaWG jmax must be <= {AMNEZIAWG_MAX_JUNK_LEN}"
            )));
        }
        if self.jmin > self.jmax {
            return Err(invalid("AmneziaWG jmin must not exceed jmax"));
        }
        if self.jc > 0 && self.jmin == 0 {
            return Err(invalid("AmneziaWG jmin must be > 0 when jc > 0"));
        }
        if self.s1 > AMNEZIAWG_MAX_S1 {
            return Err(invalid(format!(
                "AmneziaWG s1 must be <= {AMNEZIAWG_MAX_S1}"
            )));
        }
        if self.s2 > AMNEZIAWG_MAX_S2 {
            return Err(invalid(format!(
                "AmneziaWG s2 must be <= {AMNEZIAWG_MAX_S2}"
            )));
        }
        if self.s3 > AMNEZIAWG_MAX_S3 {
            return Err(invalid(format!(
                "AmneziaWG s3 must be <= {AMNEZIAWG_MAX_S3}"
            )));
        }
        if self.s4 > AMNEZIAWG_MAX_S4 {
            return Err(invalid(format!(
                "AmneziaWG s4 must be <= {AMNEZIAWG_MAX_S4}"
            )));
        }
        if let Some(key) = &self.header_protection_key {
            if key.0.iter().all(|&b| b == 0) {
                return Err(invalid(
                    "AmneziaWG header_protection_key must not be all-zero",
                ));
            }
            for (name, val) in [
                ("s1", self.s1),
                ("s2", self.s2),
                ("s3", self.s3),
                ("s4", self.s4),
            ] {
                if val < AMNEZIAWG_HEADER_CIPHER_NONCE_SIZE {
                    return Err(invalid(format!(
                        "AmneziaWG {name} must be >= {AMNEZIAWG_HEADER_CIPHER_NONCE_SIZE} when header_protection_key is set"
                    )));
                }
            }
        } else if u32::from(self.s1) + 56 == u32::from(self.s2) {
            return Err(invalid("AmneziaWG s1 + 56 must not equal s2"));
        }
        if let Some(pad) = self.content_padding_addition {
            if pad.min > pad.max {
                return Err(invalid(
                    "AmneziaWG content_padding_addition min must not exceed max",
                ));
            }
            if pad.max > AMNEZIAWG_MAX_CONTENT_PADDING {
                return Err(invalid(format!(
                    "AmneziaWG content_padding_addition must be <= {AMNEZIAWG_MAX_CONTENT_PADDING}"
                )));
            }
        }
        for (name, range) in [
            ("rekey_after_time", self.rekey_after_time),
            ("rekey_timeout", self.rekey_timeout),
            ("reject_after_time", self.reject_after_time),
            ("keepalive_timeout", self.keepalive_timeout),
            ("max_handshake_attempts", self.max_handshake_attempts),
            (
                "persistent_keepalive_interval",
                self.persistent_keepalive_interval,
            ),
        ] {
            if let Some(r) = range {
                if r.min > r.max {
                    return Err(invalid(format!("AmneziaWG {name} min must not exceed max")));
                }
                if name != "persistent_keepalive_interval" && r.min == 0 {
                    return Err(invalid(format!("AmneziaWG {name} must be >= 1")));
                }
                if name == "persistent_keepalive_interval" && r.max > 0 && r.min == 0 {
                    return Err(invalid(
                        "AmneziaWG persistent_keepalive_interval min must be >= 1 when enabled",
                    ));
                }
            }
        }
        if let (Some(rekey), Some(reject)) = (self.rekey_after_time, self.reject_after_time)
            && rekey.max >= reject.min
        {
            return Err(invalid(
                "AmneziaWG rekey_after_time max must be less than reject_after_time min",
            ));
        }
        let ranges = [self.h1, self.h2, self.h3, self.h4];
        for range in ranges {
            if range.min > range.max {
                return Err(invalid("AmneziaWG header range min must not exceed max"));
            }
        }
        for i in 0..ranges.len() {
            for j in (i + 1)..ranges.len() {
                if ranges[i].overlaps(ranges[j]) {
                    return Err(invalid(
                        "AmneziaWG h1, h2, h3, and h4 ranges must be pairwise disjoint",
                    ));
                }
            }
        }
        for template in [&self.i1, &self.i2, &self.i3, &self.i4, &self.i5]
            .into_iter()
            .flatten()
        {
            parse_cps_template(template)?;
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn to_wg_headers(&self) -> gotatun::packet::WgHeaders {
        use gotatun::packet::{WgHeaderRange, WgHeaders};
        WgHeaders {
            init: WgHeaderRange {
                min: self.h1.min,
                max: self.h1.max,
            },
            resp: WgHeaderRange {
                min: self.h2.min,
                max: self.h2.max,
            },
            cookie: WgHeaderRange {
                min: self.h3.min,
                max: self.h3.max,
            },
            data: WgHeaderRange {
                min: self.h4.min,
                max: self.h4.max,
            },
        }
    }

    #[cfg(unix)]
    pub(crate) fn to_timer_params(&self) -> Option<gotatun::noise::TimerParams> {
        use std::time::Duration;
        if self.rekey_after_time.is_none()
            && self.rekey_timeout.is_none()
            && self.reject_after_time.is_none()
            && self.keepalive_timeout.is_none()
            && self.max_handshake_attempts.is_none()
            && self.persistent_keepalive_interval.is_none()
        {
            return None;
        }
        const MAX_JITTER: Duration = Duration::from_millis(333);
        let mut params = gotatun::noise::TimerParams::default();
        if let Some(r) = self.keepalive_timeout {
            params.keepalive_timeout =
                Duration::from_secs(u64::from(r.min))..=Duration::from_secs(u64::from(r.max));
        }
        if let Some(r) = self.rekey_timeout {
            params.rekey_timeout = Duration::from_secs(u64::from(r.min))
                ..=(Duration::from_secs(u64::from(r.max)) + MAX_JITTER);
        }
        if self.keepalive_timeout.is_some() || self.rekey_timeout.is_some() {
            let ka_hi = *params.keepalive_timeout.end();
            let rekey_lo = *params.rekey_timeout.start();
            let rekey_hi_with_jitter = *params.rekey_timeout.end();
            params.new_handshake_timeout = (ka_hi + rekey_lo)..=(ka_hi + rekey_hi_with_jitter);
        }
        if let Some(r) = self.rekey_after_time {
            params.rekey_after_time =
                Duration::from_secs(u64::from(r.min))..=Duration::from_secs(u64::from(r.max));
        }
        if let Some(r) = self.reject_after_time {
            params.reject_after_time =
                Duration::from_secs(u64::from(r.min))..=Duration::from_secs(u64::from(r.max));
        }
        if let Some(r) = self.max_handshake_attempts {
            params.max_handshake_attempts = Some(u32::from(r.min)..=u32::from(r.max));
        }
        if let Some(r) = self.persistent_keepalive_interval {
            params.persistent_keepalive =
                Some(Duration::from_secs(u64::from(r.min))..=Duration::from_secs(u64::from(r.max)));
        }
        Some(params)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct WireguardKey(pub [u8; 32]);

impl fmt::Debug for WireguardKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Serialize for WireguardKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(self.0))
    }
}

impl<'de> Deserialize<'de> for WireguardKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Parses through Value to keep rejected key material out of deserialization errors.
        let value = serde_yaml::Value::deserialize(deserializer)?;
        let bytes = value.as_str().and_then(|text| STANDARD.decode(text).ok());
        bytes
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self)
            .ok_or_else(|| {
                serde::de::Error::custom("WireGuard key must be a base64-encoded 32-byte value")
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardPeer {
    pub public_key: WireguardKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<WireguardKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub persistent_keepalive: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireguardInbound {
    #[serde(skip)]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "super::common::is_false")]
    pub sniff: bool,
    pub rules: NoneOrSome<ResolvedRuleConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<ResolvedDnsConfig>,
}

/// A validated device, private to one configuration generation.
#[derive(Debug, Clone, Serialize)]
pub struct WireguardDeviceConfig {
    pub id: String,
    pub private_key: WireguardKey,
    pub addresses: Vec<String>,
    pub peers: Vec<WireguardPeer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_client_chain: Option<ResolvedClientChain>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound: Option<WireguardInbound>,
    #[serde(default)]
    pub resource_limits: TunResourceLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amneziawg: Option<AmneziaWgConfig>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WireguardClientRecord<C> {
    pub private_key: WireguardKey,
    pub public_key: WireguardKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_shared_key: Option<WireguardKey>,
    pub addresses: Vec<String>,
    #[serde(default = "default_allowed_ips")]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub persistent_keepalive: u16,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(
        default = "default_resource_limits",
        deserialize_with = "deserialize_resource_limits"
    )]
    pub resource_limits: TunResourceLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_client_chain: Option<C>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amneziawg: Option<AmneziaWgConfig>,
}

pub type WireguardClientConfig = WireguardClientRecord<ClientChain>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardServerRecord<C> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard_name: Option<String>,
    pub private_key: WireguardKey,
    pub addresses: Vec<String>,
    pub peers: Vec<WireguardPeer>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(
        default = "default_resource_limits",
        deserialize_with = "deserialize_resource_limits"
    )]
    pub resource_limits: TunResourceLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_client_chain: Option<C>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amneziawg: Option<AmneziaWgConfig>,
}

pub type WireguardServerConfig = WireguardServerRecord<ClientChain>;

fn default_allowed_ips() -> Vec<String> {
    vec!["0.0.0.0/0".into(), "::/0".into()]
}

#[cfg(target_os = "ios")]
const DEFAULT_TCP_BUFFER_SIZE: usize = 32 * 1024;
#[cfg(not(target_os = "ios"))]
const DEFAULT_TCP_BUFFER_SIZE: usize = 128 * 1024;

#[cfg(target_os = "ios")]
const DEFAULT_TCP_MEMORY_BYTES: usize = 32 * 1024 * 1024;
#[cfg(not(target_os = "ios"))]
const DEFAULT_TCP_MEMORY_BYTES: usize = 128 * 1024 * 1024;

fn default_resource_limits() -> TunResourceLimits {
    TunResourceLimits {
        tcp_buffer_size: DEFAULT_TCP_BUFFER_SIZE,
        ..Default::default()
    }
}

fn deserialize_resource_limits<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<TunResourceLimits, D::Error> {
    // Preserves WireGuard's buffer default when only other limits are specified.
    let mut limits = serde_yaml::Mapping::deserialize(deserializer)?;
    limits
        .entry("tcp_buffer_size".into())
        .or_insert_with(|| default_resource_limits().tcp_buffer_size.into());
    TunResourceLimits::deserialize(serde_yaml::Value::Mapping(limits))
        .map_err(serde::de::Error::custom)
}

#[cfg(unix)]
impl ResolvedWireguardClientConfig {
    pub(crate) fn device(
        &self,
        address: &crate::address::NetLocation,
        bind_interface: Option<String>,
    ) -> WireguardDeviceConfig {
        WireguardDeviceConfig {
            id: self.endpoint_id.clone(),
            private_key: self.private_key.clone(),
            addresses: self.addresses.clone(),
            peers: vec![WireguardPeer {
                public_key: self.public_key.clone(),
                pre_shared_key: self.pre_shared_key.clone(),
                endpoint: Some(address.to_string()),
                allowed_ips: self.allowed_ips.clone(),
                persistent_keepalive: self.persistent_keepalive,
            }],
            listen: None,
            bind_interface,
            peer_client_chain: self.peer_client_chain.clone(),
            mtu: self.mtu,
            inbound: None,
            resource_limits: self.resource_limits.clone(),
            amneziawg: self.amneziawg.clone(),
        }
    }
}

impl<C> WireguardServerRecord<C> {
    #[cfg(unix)]
    pub(crate) fn server_id(&self) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        if let Some(name) = self
            .wireguard_name
            .as_deref()
            .filter(|name| !name.is_empty())
        {
            format!("server:name:{}", URL_SAFE_NO_PAD.encode(name))
        } else {
            use gotatun::x25519::{PublicKey, StaticSecret};

            let public_key = PublicKey::from(&StaticSecret::from(self.private_key.0));
            format!(
                "server:key:{}",
                URL_SAFE_NO_PAD.encode(public_key.as_bytes())
            )
        }
    }

    fn listen(&self, bind: &super::BindLocation) -> io::Result<Option<SocketAddr>> {
        let listen = match bind {
            super::BindLocation::Unspecified {} if self.peer_client_chain.is_some() => None,
            super::BindLocation::Address(addresses) if addresses.iter().count() == 1 => {
                let address = addresses.iter().next().unwrap();
                let listen = address
                    .literal_socket_addr()
                    .filter(|address| address.port() != 0)
                    .ok_or_else(|| {
                        invalid("WireGuard server requires one nonzero literal UDP listen address")
                    })?;
                Some(listen)
            }
            _ => {
                return Err(invalid(
                    "WireGuard server requires one literal UDP listen address, or peer_client_chain without an address",
                ));
            }
        };
        if self.peer_client_chain.is_some()
            && self.peers.iter().any(|peer| peer.persistent_keepalive == 0)
        {
            return Err(invalid(
                "WireGuard server peer_client_chain requires persistent_keepalive for every peer",
            ));
        }
        Ok(listen)
    }

    pub(crate) fn validate_device(
        &self,
        bind: &super::BindLocation,
        rules_empty: bool,
    ) -> io::Result<()> {
        DeviceValidation {
            #[cfg(unix)]
            private_key: &self.private_key,
            addresses: &self.addresses,
            peers: &self.peers,
            listen: self.listen(bind)?,
            bind_interface: self.bind_interface.as_deref(),
            has_carrier: self.peer_client_chain.is_some(),
            mtu: self.mtu,
            resource_limits: &self.resource_limits,
            empty_rules: rules_empty,
            amneziawg: self.amneziawg.as_ref(),
        }
        .validate()
    }
}

#[cfg(unix)]
impl ResolvedWireguardServerConfig {
    pub(crate) fn device(
        &self,
        server: &ResolvedServerConfig,
    ) -> io::Result<WireguardDeviceConfig> {
        let listen = self.listen(&server.bind_location)?;
        Ok(WireguardDeviceConfig {
            id: String::new(),
            private_key: self.private_key.clone(),
            addresses: self.addresses.clone(),
            peers: self.peers.clone(),
            listen,
            bind_interface: self.bind_interface.clone(),
            peer_client_chain: self.peer_client_chain.clone(),
            mtu: self.mtu,
            inbound: Some(WireguardInbound {
                name: server.name.clone(),
                sniff: server.sniff,
                rules: server.rules.clone(),
                dns: server.dns.clone(),
            }),
            resource_limits: self.resource_limits.clone(),
            amneziawg: self.amneziawg.clone(),
        })
    }
}

fn default_mtu() -> u16 {
    1408
}

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

impl WireguardDeviceConfig {
    #[cfg(unix)]
    pub(crate) fn can_reach_endpoint(&self, endpoint: SocketAddr) -> bool {
        can_reach_endpoint(self.listen, endpoint)
    }

    pub fn limits(&self) -> TunResourceLimits {
        device_limits(&self.resource_limits)
    }

    pub fn validate(&self) -> io::Result<()> {
        DeviceValidation {
            #[cfg(unix)]
            private_key: &self.private_key,
            addresses: &self.addresses,
            peers: &self.peers,
            listen: self.listen,
            bind_interface: self.bind_interface.as_deref(),
            has_carrier: self.peer_client_chain.is_some(),
            mtu: self.mtu,
            resource_limits: &self.resource_limits,
            empty_rules: self
                .inbound
                .as_ref()
                .is_some_and(|inbound| inbound.rules.is_empty()),
            amneziawg: self.amneziawg.as_ref(),
        }
        .validate()
    }
}

struct DeviceValidation<'a> {
    #[cfg(unix)]
    private_key: &'a WireguardKey,
    addresses: &'a [String],
    peers: &'a [WireguardPeer],
    listen: Option<SocketAddr>,
    bind_interface: Option<&'a str>,
    has_carrier: bool,
    mtu: u16,
    resource_limits: &'a TunResourceLimits,
    empty_rules: bool,
    amneziawg: Option<&'a AmneziaWgConfig>,
}

impl DeviceValidation<'_> {
    fn validate(&self) -> io::Result<()> {
        if !cfg!(unix) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "WireGuard requires Unix",
            ));
        }
        if let Some(awg) = self.amneziawg {
            awg.validate()?;
        }
        if self.peers.is_empty() || self.addresses.is_empty() {
            return Err(invalid("WireGuard requires local addresses and peers"));
        }
        if !(1280..=1420).contains(&self.mtu) {
            return Err(invalid("WireGuard MTU must be between 1280 and 1420"));
        }
        device_limits(self.resource_limits).validate()?;
        if self.has_carrier {
            if self.listen.is_some() || self.bind_interface.is_some() {
                return Err(invalid(
                    "WireGuard peer_client_chain conflicts with listen and bind_interface",
                ));
            }
            if self.peers.iter().any(|peer| peer.endpoint.is_none()) {
                return Err(invalid(
                    "WireGuard peer_client_chain requires an endpoint for every peer",
                ));
            }
        }
        if self.empty_rules {
            return Err(invalid("WireGuard server requires nonempty explicit rules"));
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "fuchsia")))]
        if self.bind_interface.is_some() {
            return Err(invalid(
                "WireGuard bind_interface is unsupported on this platform",
            ));
        }
        #[cfg(unix)]
        {
            use gotatun::x25519::{PublicKey, StaticSecret};
            use ipnetwork::IpNetwork;
            let mut families = HashSet::new();
            for address in self.addresses {
                let network: IpNetwork = address
                    .parse()
                    .map_err(|_| invalid("invalid WireGuard local CIDR"))?;
                if network.ip().to_canonical() != network.ip() {
                    return Err(invalid(
                        "WireGuard local addresses must not be IPv4-mapped IPv6",
                    ));
                }
                if !families.insert(network.is_ipv4())
                    || !smoltcp::wire::IpAddress::from(network.ip()).is_unicast()
                {
                    return Err(invalid(
                        "WireGuard requires at most one unicast local address per family",
                    ));
                }
            }
            let secret = StaticSecret::from(self.private_key.0);
            let own_key = PublicKey::from(&secret);
            let mut keys = HashSet::new();
            let mut ranges: Vec<(usize, IpNetwork)> = Vec::new();
            for (index, peer) in self.peers.iter().enumerate() {
                if !secret
                    .diffie_hellman(&PublicKey::from(peer.public_key.0))
                    .was_contributory()
                {
                    return Err(invalid("WireGuard peer key is non-contributory"));
                }
                if peer.public_key.0 == *own_key.as_bytes() || !keys.insert(peer.public_key.0) {
                    return Err(invalid(
                        "WireGuard peer key is duplicated or equals the local public key",
                    ));
                }
                if peer.allowed_ips.is_empty() {
                    return Err(invalid("WireGuard peer requires allowed_ips"));
                }
                if let Some(endpoint) = &peer.endpoint {
                    let location = crate::address::NetLocation::from_str(endpoint, None)
                        .map_err(|_| invalid("invalid WireGuard peer endpoint"))?;
                    if location.port() == 0 {
                        return Err(invalid("WireGuard peer endpoint requires a nonzero port"));
                    }
                    if location
                        .to_socket_addr_nonblocking()
                        .is_some_and(|address| !can_reach_endpoint(self.listen, address))
                    {
                        return Err(invalid(
                            "WireGuard peer endpoint is incompatible with the listen address",
                        ));
                    }
                }
                for prefix in &peer.allowed_ips {
                    let network: IpNetwork = prefix
                        .parse()
                        .map_err(|_| invalid("invalid WireGuard allowed_ips CIDR"))?;
                    if ranges.iter().any(|(other, range)| {
                        *other != index
                            && (range.contains(network.network())
                                || network.contains(range.network()))
                    }) {
                        return Err(invalid("WireGuard allowed_ips overlap between peers"));
                    }
                    ranges.push((index, network));
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
pub(crate) fn can_reach_endpoint(listen: Option<SocketAddr>, endpoint: SocketAddr) -> bool {
    listen.is_none_or(|listen| {
        let listen_ip = listen.ip().to_canonical();
        let endpoint_ip = endpoint.ip().to_canonical();
        listen_ip.is_ipv4() == endpoint_ip.is_ipv4()
            || listen_ip.is_ipv6() && listen_ip.is_unspecified()
    })
}

pub(crate) fn device_limits(resource_limits: &TunResourceLimits) -> TunResourceLimits {
    let mut limits = resource_limits.clone();
    limits
        .tcp_memory_bytes
        .get_or_insert(DEFAULT_TCP_MEMORY_BYTES);
    limits.max_tcp_connections.get_or_insert(256);
    limits.max_udp_sessions.get_or_insert(1024);
    limits.max_udp_destinations.get_or_insert(4096);
    limits.max_udp_destinations_per_session.get_or_insert(64);
    limits.max_udp_queued_bytes.get_or_insert(8 * 1024 * 1024);
    limits
}

impl<C> WireguardClientRecord<C> {
    pub(crate) fn validate_device(
        &self,
        address: &crate::address::NetLocation,
        bind_interface: Option<&str>,
    ) -> io::Result<()> {
        let peer = WireguardPeer {
            public_key: self.public_key.clone(),
            pre_shared_key: self.pre_shared_key.clone(),
            endpoint: Some(address.to_string()),
            allowed_ips: self.allowed_ips.clone(),
            persistent_keepalive: self.persistent_keepalive,
        };
        DeviceValidation {
            #[cfg(unix)]
            private_key: &self.private_key,
            addresses: &self.addresses,
            peers: &[peer],
            listen: None,
            bind_interface,
            has_carrier: self.peer_client_chain.is_some(),
            mtu: self.mtu,
            resource_limits: &self.resource_limits,
            empty_rules: false,
            amneziawg: self.amneziawg.as_ref(),
        }
        .validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_buffer_defaults_preserve_admission_and_explicit_overrides() {
        use serde_json::json;

        #[cfg(target_os = "ios")]
        let (expected_buf, larger_buf, larger_conns, mem_32m_conns) = (32768, 131072, 64, 256);
        #[cfg(not(target_os = "ios"))]
        let (expected_buf, larger_buf, larger_conns, mem_32m_conns) = (131072, 262144, 128, 64);

        for server in [false, true] {
            for (limits, buffer, connections) in [
                (None, expected_buf, 256),
                (Some(json!({})), expected_buf, 256),
                (Some(json!({"max_tcp_connections": 17})), expected_buf, 17),
                (
                    Some(json!({"tcp_memory_bytes": 33554432})),
                    expected_buf,
                    mem_32m_conns,
                ),
                (Some(json!({"tcp_buffer_size": 32768})), 32768, 256),
                (
                    Some(json!({"tcp_buffer_size": larger_buf})),
                    larger_buf,
                    larger_conns,
                ),
                (
                    Some(json!({"tcp_buffer_size": 262144, "tcp_memory_bytes": 268435456})),
                    262144,
                    256,
                ),
            ] {
                let mut value = json!({
                    "private_key": STANDARD.encode([7; 32]),
                    "addresses": ["10.77.0.1/32"],
                });
                if server {
                    value["peers"] = json!([]);
                } else {
                    value["public_key"] = json!(STANDARD.encode([8; 32]));
                }
                if let Some(limits) = limits {
                    value["resource_limits"] = limits;
                }
                let yaml = serde_yaml::to_string(&value).unwrap();
                let (from_yaml, from_json) = if server {
                    (
                        serde_yaml::from_str::<WireguardServerRecord<()>>(&yaml)
                            .unwrap()
                            .resource_limits,
                        serde_json::from_value::<WireguardServerRecord<()>>(value)
                            .unwrap()
                            .resource_limits,
                    )
                } else {
                    (
                        serde_yaml::from_str::<WireguardClientRecord<()>>(&yaml)
                            .unwrap()
                            .resource_limits,
                        serde_json::from_value::<WireguardClientRecord<()>>(value)
                            .unwrap()
                            .resource_limits,
                    )
                };
                for limits in [from_yaml, from_json] {
                    assert_eq!(limits.tcp_buffer_size, buffer);
                    let limits = device_limits(&limits);
                    limits.validate().unwrap();
                    assert_eq!(limits.tcp_connection_limit(), Some(connections));
                }
            }
        }
    }

    #[test]
    fn wireguard_resource_limits_reject_unknown_fields_and_preserve_invalid_buffers() {
        for yaml in [
            "{unknown: 1}",
            "{tcp_buffer_size: null}",
            "{tcp_buffer_size: -1}",
        ] {
            let deserializer = serde_yaml::Deserializer::from_str(yaml);
            assert!(deserialize_resource_limits(deserializer).is_err());
        }
        let deserializer = serde_yaml::Deserializer::from_str("{tcp_buffer_size: 0}");
        let limits = deserialize_resource_limits(deserializer).unwrap();
        assert_eq!(limits.tcp_buffer_size, 0);
        assert!(device_limits(&limits).validate().is_err());
    }

    #[test]
    fn keys_roundtrip_without_debug_or_error_disclosure() {
        let secret = STANDARD.encode([7; 32]);
        let key: WireguardKey = serde_yaml::from_str(&secret).unwrap();
        assert!(!format!("{key:?}").contains(&secret));
        let restored: WireguardKey =
            serde_yaml::from_str(&serde_yaml::to_string(&key).unwrap()).unwrap();
        assert_eq!(key.0, restored.0);
        for value in ["secret-value", "12345", "[secret-value]", "''"] {
            let error = serde_yaml::from_str::<WireguardKey>(value)
                .unwrap_err()
                .to_string();
            assert!(!error.contains("secret-value"));
        }
    }

    #[test]
    fn amneziawg_config_yaml_roundtrip_and_validation() {
        let yaml = r#"
jc: 5
jmin: 50
jmax: 1000
s1: 86
s2: 574
s3: 18
s4: 0
h1: "1148951668-1148951700"
h2: 1900000001
h3: "2100000000"
h4: "3200000000-3200000010"
i1: "<b 0xc70000000108><r 16><t><c><rc 4><rd 3>"
i2: "<b 0xdeadbeef>"
"#;
        let cfg: AmneziaWgConfig = serde_yaml::from_str(yaml).unwrap();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.h1,
            AmneziaHeaderRange::new(1_148_951_668, 1_148_951_700).unwrap()
        );
        assert_eq!(cfg.h2, AmneziaHeaderRange::single(1_900_000_001));
        assert_eq!(cfg.h3, AmneziaHeaderRange::single(2_100_000_000));
        assert_eq!(
            cfg.h4,
            AmneziaHeaderRange::new(3_200_000_000, 3_200_000_010).unwrap()
        );

        let serialized = serde_yaml::to_string(&cfg).unwrap();
        let reparsed: AmneziaWgConfig = serde_yaml::from_str(&serialized).unwrap();
        assert_eq!(cfg, reparsed);

        // Invalid cases must be rejected.
        for bad_yaml in [
            "jc: 129\njmin: 10\njmax: 20",
            "jc: 3\njmin: 0\njmax: 50",
            "jc: 3\njmin: 60\njmax: 50",
            "jc: 1\njmin: 10\njmax: 1401",
            "s1: 1133",
            "s2: 1189",
            "s3: 1217",
            "s4: 1025",
            "s1: 10\ns2: 66",
            "h1: \"100-200\"\nh2: \"200-300\"",
            "h1: 50\nh4: \"40-60\"",
            "i1: \"\"",
            "i1: \"<b 0x123>\"",
            "i1: \"<b deadbeef>\"",
            "i1: \"<r 0>\"",
            "i1: \"<r 1401>\"",
            "i1: \"<unknown 4>\"",
            "i1: \"plain text\"",
            // AWG 3.1 invalid cases: all-zero HPK, S1..S4 < 12 with HPK, rekey >= reject, zero timer.
            "s1: 32\ns2: 32\ns3: 32\ns4: 32\nheader_protection_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "s1: 11\ns2: 32\ns3: 32\ns4: 32\nheader_protection_key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "s1: 32\ns2: 32\ns3: 32\ns4: 8\nheader_protection_key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "content_padding_addition: \"0-1025\"",
            "rekey_after_time: \"120-180\"\nreject_after_time: \"170-190\"",
            "rekey_timeout: 0",
            "persistent_keepalive_interval: \"0-25\"",
        ] {
            let parsed: AmneziaWgConfig = serde_yaml::from_str(bad_yaml).unwrap();
            assert!(
                parsed.validate().is_err(),
                "expected validation error for:\n{bad_yaml}"
            );
        }

        // Valid AWG 3.1 profile round-trips cleanly (including equal S1..S4 >= 12 and s1 + 56 == s2).
        let awg31_yaml = r#"
jc: 5
jmin: 50
jmax: 1400
s1: 32
s2: 88
s3: 32
s4: 32
h1: "1148951668-1148951700"
h2: "1900000000-1900000050"
h3: "2100000001-2100000010"
h4: "3200000000-3200000010"
i1: "<b 0xc70000000108><r 16><t>"
header_protection_key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
content_padding_addition: "0-64"
random_trailers: true
disable_cookies: true
rekey_after_time: "100-120"
rekey_timeout: "4-6"
reject_after_time: "160-180"
keepalive_timeout: "10-15"
max_handshake_attempts: "15-20"
persistent_keepalive_interval: "20-25"
"#;
        let cfg31: AmneziaWgConfig = serde_yaml::from_str(awg31_yaml).unwrap();
        cfg31.validate().unwrap();
        let serialized31 = serde_yaml::to_string(&cfg31).unwrap();
        let reparsed31: AmneziaWgConfig = serde_yaml::from_str(&serialized31).unwrap();
        assert_eq!(cfg31, reparsed31);
        assert!(cfg31.to_timer_params().is_some());

        // Inverted header/u16 ranges fail at deserialize time.
        assert!(serde_yaml::from_str::<AmneziaWgConfig>("h1: \"200-100\"").is_err());
        assert!(
            serde_yaml::from_str::<AmneziaWgConfig>("content_padding_addition: \"64-10\"").is_err()
        );
    }
}
