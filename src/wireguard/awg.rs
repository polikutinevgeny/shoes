use std::{
    io,
    sync::atomic::{AtomicU32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use bytes::{Buf, BytesMut};
use gotatun::packet::{Packet, WgCookieReply, WgData, WgHandshakeInit, WgHandshakeResp, WgHeaders};
use rand::{Rng, RngExt};

use crate::config::wireguard::{AmneziaWgConfig, CpsToken, parse_cps_template};

const ALPHANUM: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Runtime AmneziaWG 1.5 / 2.0 UDP packet obfuscator and deobfuscator.
///
/// Works in tandem with `gotatun`'s `WgHeaders` (`H1`..`H4`):
/// - `gotatun` writes `H1`..`H4` into bytes `[0..4]` before computing BLAKE2s `MAC1`/`MAC2`
///   and verifies incoming `H1`..`H4` after `AwgObfuscator` strips `S1`..`S4`.
/// - `AwgObfuscator` handles UDP-boundary framing: `I1`..`I5` CPS signatures and `Jc` junk
///   datagrams before every `H1` handshake initiation, `S1`..`S4` random prefix padding on
///   outgoing packets, and prefix stripping / junk dropping on incoming packets.
pub(super) struct AwgObfuscator {
    headers: WgHeaders,
    jc: u16,
    jmin: u16,
    jmax: u16,
    s1: usize,
    s2: usize,
    s3: usize,
    s4: usize,
    i_packets: Vec<Vec<CpsToken>>,
    counter: AtomicU32,
}

impl AwgObfuscator {
    pub fn new(config: &AmneziaWgConfig) -> io::Result<Self> {
        config.validate()?;
        let mut i_packets = Vec::new();
        for template in [&config.i1, &config.i2, &config.i3, &config.i4, &config.i5]
            .into_iter()
            .flatten()
        {
            i_packets.push(parse_cps_template(template)?);
        }
        Ok(Self {
            headers: config.to_wg_headers(),
            jc: config.jc,
            jmin: config.jmin,
            jmax: config.jmax,
            s1: usize::from(config.s1),
            s2: usize::from(config.s2),
            s3: usize::from(config.s3),
            s4: usize::from(config.s4),
            i_packets,
            counter: AtomicU32::new(0),
        })
    }

    pub const fn headers(&self) -> WgHeaders {
        self.headers
    }

    /// Returns `true` when `packet` is a transport data packet and `S4 == 0`, allowing
    /// zero-copy pass-through in batched UDP sends.
    #[inline]
    pub fn is_passthrough_data(&self, packet: &Packet) -> bool {
        self.s4 == 0
            && packet.len() >= WgData::OVERHEAD
            && read_le_u32(packet, 0).is_some_and(|h| self.headers.data.contains(h))
    }

    /// Obfuscate an outgoing WireGuard packet from `gotatun`.
    ///
    /// Returns `(prefix_datagrams, obfuscated_packet)`, where `prefix_datagrams` must be
    /// transmitted to the same peer before `obfuscated_packet` (nonempty only for `H1`
    /// handshake initiations when `I1`..`I5` or `Jc > 0` are configured).
    pub fn obfuscate_outgoing(&self, packet: Packet) -> (Vec<Packet>, Packet) {
        let len = packet.len();
        let Some(header) = read_le_u32(&packet, 0) else {
            return (Vec::new(), packet);
        };
        let mut rng = rand::rng();
        if len == WgHandshakeInit::LEN && self.headers.init.contains(header) {
            let mut prefix = Vec::with_capacity(self.i_packets.len() + usize::from(self.jc));
            for tokens in &self.i_packets {
                prefix.push(self.render_cps(tokens, &mut rng));
            }
            for _ in 0..self.jc {
                let junk_len = if self.jmin == self.jmax {
                    usize::from(self.jmin)
                } else {
                    usize::from(rng.random_range(self.jmin..=self.jmax))
                };
                let mut buf = BytesMut::zeroed(junk_len);
                rng.fill_bytes(&mut buf);
                prefix.push(Packet::from_bytes(buf));
            }
            (prefix, prepend_random_bytes(packet, self.s1, &mut rng))
        } else if len == WgHandshakeResp::LEN && self.headers.resp.contains(header) {
            (Vec::new(), prepend_random_bytes(packet, self.s2, &mut rng))
        } else if len == WgCookieReply::LEN && self.headers.cookie.contains(header) {
            (Vec::new(), prepend_random_bytes(packet, self.s3, &mut rng))
        } else if len >= WgData::OVERHEAD && self.headers.data.contains(header) {
            (Vec::new(), prepend_random_bytes(packet, self.s4, &mut rng))
        } else {
            (Vec::new(), packet)
        }
    }

    /// Strip AmneziaWG `S1`..`S4` prefix padding from an incoming UDP datagram in place.
    ///
    /// Returns `false` for junk, CPS signature packets, or datagrams whose length and wire
    /// header do not match any configured `H1`..`H4` packet class.
    pub fn deobfuscate_in_place(&self, packet: &mut Packet) -> bool {
        let len = packet.len();
        if len == self.s1 + WgHandshakeInit::LEN
            && read_le_u32(packet, self.s1).is_some_and(|h| self.headers.init.contains(h))
        {
            strip_prefix(packet, self.s1);
            return true;
        }
        if len == self.s2 + WgHandshakeResp::LEN
            && read_le_u32(packet, self.s2).is_some_and(|h| self.headers.resp.contains(h))
        {
            strip_prefix(packet, self.s2);
            return true;
        }
        if len == self.s3 + WgCookieReply::LEN
            && read_le_u32(packet, self.s3).is_some_and(|h| self.headers.cookie.contains(h))
        {
            strip_prefix(packet, self.s3);
            return true;
        }
        if len >= self.s4 + WgData::OVERHEAD
            && read_le_u32(packet, self.s4).is_some_and(|h| self.headers.data.contains(h))
        {
            strip_prefix(packet, self.s4);
            return true;
        }
        false
    }

    #[cfg(test)]
    pub fn deobfuscate_incoming(&self, mut packet: Packet) -> Option<Packet> {
        self.deobfuscate_in_place(&mut packet).then_some(packet)
    }

    fn render_cps(&self, tokens: &[CpsToken], rng: &mut impl Rng) -> Packet {
        let total_len: usize = tokens.iter().map(CpsToken::output_len).sum();
        let mut buf = BytesMut::with_capacity(total_len);
        for token in tokens {
            match token {
                CpsToken::Bytes(bytes) => buf.extend_from_slice(bytes),
                CpsToken::RandomBytes(n) => {
                    let start = buf.len();
                    buf.resize(start + *n, 0);
                    rng.fill_bytes(&mut buf[start..]);
                }
                CpsToken::RandomAlphaNum(n) => {
                    for _ in 0..*n {
                        let idx = rng.random_range(0..ALPHANUM.len());
                        buf.extend_from_slice(&[ALPHANUM[idx]]);
                    }
                }
                CpsToken::RandomDigits(n) => {
                    for _ in 0..*n {
                        let digit = b'0' + rng.random_range(0u8..10u8);
                        buf.extend_from_slice(&[digit]);
                    }
                }
                CpsToken::Timestamp => {
                    let secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as u32;
                    buf.extend_from_slice(&secs.to_be_bytes());
                }
                CpsToken::Counter => {
                    let count = self.counter.fetch_add(1, Ordering::Relaxed);
                    buf.extend_from_slice(&count.to_be_bytes());
                }
            }
        }
        Packet::from_bytes(buf)
    }
}

#[inline]
fn read_le_u32(packet: &[u8], offset: usize) -> Option<u32> {
    let slice = packet.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

#[inline]
fn strip_prefix(packet: &mut Packet, prefix_len: usize) {
    if prefix_len > 0 {
        packet.buf_mut().advance(prefix_len);
    }
}

fn prepend_random_bytes(mut packet: Packet, prefix_len: usize, rng: &mut impl Rng) -> Packet {
    if prefix_len == 0 {
        return packet;
    }
    let old_len = packet.len();
    let buf = packet.buf_mut();
    buf.resize(old_len + prefix_len, 0);
    buf.copy_within(0..old_len, prefix_len);
    rng.fill_bytes(&mut buf[..prefix_len]);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::wireguard::AmneziaHeaderRange;

    fn sample_config(s4: u16) -> AmneziaWgConfig {
        AmneziaWgConfig {
            jc: 5,
            jmin: 50,
            jmax: 120,
            s1: 86,
            s2: 574,
            s3: 24,
            s4,
            h1: AmneziaHeaderRange::new(1_148_951_668, 1_148_951_700).unwrap(),
            h2: AmneziaHeaderRange::new(1_900_000_000, 1_900_000_050).unwrap(),
            h3: AmneziaHeaderRange::single(2_100_000_001),
            h4: AmneziaHeaderRange::new(3_200_000_000, 3_200_000_010).unwrap(),
            i1: Some("<b 0xc70000000108><r 16><t><c><rc 4><rd 3>".into()),
            i2: Some("<b 0xdeadbeef>".into()),
            i3: None,
            i4: None,
            i5: None,
        }
    }

    fn make_packet(header: u32, len: usize, fill: u8) -> Packet {
        let mut buf = BytesMut::from(&vec![fill; len][..]);
        buf[..4].copy_from_slice(&header.to_le_bytes());
        Packet::from_bytes(buf)
    }

    #[test]
    fn obfuscate_and_deobfuscate_all_packet_classes() {
        for s4 in [0u16, 16u16] {
            let cfg = sample_config(s4);
            let awg = AwgObfuscator::new(&cfg).unwrap();

            // 1. HandshakeInit: emits I1 + I2 + 5 junk + S1-padded H1.
            let init = make_packet(1_148_951_680, WgHandshakeInit::LEN, 0x11);
            let init_raw = init.to_vec();
            let (junk, wire) = awg.obfuscate_outgoing(init);
            assert_eq!(junk.len(), 2 + 5);
            // I1: 6 literal + 16 random + 4 timestamp + 4 counter + 4 alnum + 3 digits = 37 bytes
            assert_eq!(junk[0].len(), 37);
            assert_eq!(&junk[0][..6], &[0xc7, 0x00, 0x00, 0x00, 0x01, 0x08]);
            assert_eq!(u32::from_be_bytes(junk[0][26..30].try_into().unwrap()), 0);
            assert!(junk[0][30..34].iter().all(u8::is_ascii_alphanumeric));
            assert!(junk[0][34..37].iter().all(u8::is_ascii_digit));
            // I2: exact 4-byte literal
            assert_eq!(&junk[1][..], &[0xde, 0xad, 0xbe, 0xef]);
            // Jc junk packets within [jmin, jmax] and silently dropped by receiver.
            for j in &junk[2..] {
                assert!((50..=120).contains(&j.len()));
            }
            for j in junk {
                assert!(awg.deobfuscate_incoming(j).is_none());
            }
            assert_eq!(wire.len(), usize::from(cfg.s1) + WgHandshakeInit::LEN);
            let restored = awg.deobfuscate_incoming(wire).unwrap();
            assert_eq!(&restored[..], &init_raw[..]);

            // Counter increments on second H1.
            let (junk2, _) =
                awg.obfuscate_outgoing(make_packet(1_148_951_668, WgHandshakeInit::LEN, 0x12));
            assert_eq!(u32::from_be_bytes(junk2[0][26..30].try_into().unwrap()), 1);

            // 2. HandshakeResp: no junk, S2-padded H2.
            let resp = make_packet(1_900_000_025, WgHandshakeResp::LEN, 0x22);
            let resp_raw = resp.to_vec();
            let (junk, wire) = awg.obfuscate_outgoing(resp);
            assert!(junk.is_empty());
            assert_eq!(wire.len(), usize::from(cfg.s2) + WgHandshakeResp::LEN);
            let restored = awg.deobfuscate_incoming(wire).unwrap();
            assert_eq!(&restored[..], &resp_raw[..]);

            // 3. CookieReply: no junk, S3-padded H3.
            let cookie = make_packet(2_100_000_001, WgCookieReply::LEN, 0x33);
            let cookie_raw = cookie.to_vec();
            let (junk, wire) = awg.obfuscate_outgoing(cookie);
            assert!(junk.is_empty());
            assert_eq!(wire.len(), usize::from(cfg.s3) + WgCookieReply::LEN);
            let restored = awg.deobfuscate_incoming(wire).unwrap();
            assert_eq!(&restored[..], &cookie_raw[..]);

            // 4. TransportData: no junk, S4-padded H4 (zero-copy when s4 == 0).
            let data = make_packet(3_200_000_005, 128, 0x44);
            assert_eq!(awg.is_passthrough_data(&data), s4 == 0);
            let data_raw = data.to_vec();
            let (junk, wire) = awg.obfuscate_outgoing(data);
            assert!(junk.is_empty());
            assert_eq!(wire.len(), usize::from(s4) + 128);
            let restored = awg.deobfuscate_incoming(wire).unwrap();
            assert_eq!(&restored[..], &data_raw[..]);

            // 5. Standard WireGuard packets (headers 1..4) are dropped.
            assert!(
                awg.deobfuscate_incoming(make_packet(1, WgHandshakeInit::LEN, 0))
                    .is_none()
            );
            assert!(awg.deobfuscate_incoming(make_packet(4, 64, 0)).is_none());
        }
    }
}
