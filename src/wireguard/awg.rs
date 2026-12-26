use std::{
    io,
    ops::RangeInclusive,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use bytes::{Buf, BytesMut};
use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use gotatun::{
    noise::{DEFAULT_AWG_UDP_WINDOW, TransportPaddingConfig},
    packet::{
        Packet, WgCookieReply, WgData, WgDataHeader, WgHandshakeInit, WgHandshakeResp, WgHeaders,
    },
};
use rand::{Rng, RngExt};

use crate::config::wireguard::{
    AMNEZIAWG_HEADER_CIPHER_NONCE_SIZE, AmneziaWgConfig, CpsToken, parse_cps_template,
};

const ALPHANUM: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const NONCE_LEN: usize = AMNEZIAWG_HEADER_CIPHER_NONCE_SIZE as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PacketClass {
    Init,
    Resp,
    Cookie,
    Transport,
}

/// Runtime AmneziaWG 1.5 / 2.0 / 3.1 UDP packet obfuscator and deobfuscator.
///
/// Works in tandem with `gotatun`'s `WgHeaders` (`H1`..`H4`), `TransportPaddingConfig`,
/// `disable_cookies`, and `TimerParams`:
/// - `gotatun` writes `H1`..`H4` into bytes `[0..4]` before computing BLAKE2s `MAC1`/`MAC2`,
///   applies AmneziaWG 3.1 inner `content_padding_addition` / `random_trailers` zero padding
///   inside AEAD plaintext, and verifies incoming `H1`..`H4` after `AwgObfuscator` unmasks
///   headers and strips `S1`..`S4` and handshake/cookie `random_trailers`.
/// - `AwgObfuscator` handles UDP-boundary framing: `I1`..`I5` CPS signatures and `Jc` junk
///   datagrams before every `H1` handshake initiation, `S1`..`S4` random prefix padding,
///   AmneziaWG 3.1 ChaCha20 header protection (`header_protection_key`), `random_trailers` on
///   handshake/cookie packets, and incoming unmasking / prefix stripping / junk dropping.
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
    header_protection_key: Option<[u8; 32]>,
    content_padding_addition: Option<RangeInclusive<u16>>,
    random_trailers: bool,
    disable_cookies: bool,
    udp_window: Arc<AtomicU32>,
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
            header_protection_key: config.header_protection_key.as_ref().map(|k| k.0),
            content_padding_addition: config.content_padding_addition.map(|r| r.min..=r.max),
            random_trailers: config.random_trailers,
            disable_cookies: config.disable_cookies,
            udp_window: Arc::new(AtomicU32::new(DEFAULT_AWG_UDP_WINDOW)),
            counter: AtomicU32::new(0),
        })
    }

    pub const fn headers(&self) -> WgHeaders {
        self.headers
    }

    pub const fn disable_cookies(&self) -> bool {
        self.disable_cookies
    }

    /// Returns the `gotatun` inner transport-padding config sharing `udp_window` with this
    /// outer UDP obfuscator when AmneziaWG 3.1 padding or trailers are enabled.
    pub fn transport_padding_config(&self) -> Option<TransportPaddingConfig> {
        let has_addition = self
            .content_padding_addition
            .as_ref()
            .is_some_and(|r| *r.end() > 0);
        if !has_addition && !self.random_trailers {
            return None;
        }
        Some(TransportPaddingConfig {
            s4_padding: self.s4 as u16,
            content_padding_addition: self.content_padding_addition.clone(),
            random_trailers: self.random_trailers,
            udp_window: Arc::clone(&self.udp_window),
        })
    }

    /// Returns `true` when `packet` is a transport data packet and neither `S4` nor
    /// `header_protection_key` is active, allowing zero-copy pass-through in batched UDP sends.
    #[inline]
    pub fn is_passthrough_data(&self, packet: &Packet) -> bool {
        self.s4 == 0
            && self.header_protection_key.is_none()
            && packet.len() >= WgData::OVERHEAD
            && read_le_u32(packet, 0).is_some_and(|h| self.headers.data.contains(h))
    }

    fn random_trailer_len(
        &self,
        packet_size: usize,
        use_peer_window: bool,
        rng: &mut impl Rng,
    ) -> usize {
        if !self.random_trailers {
            return 0;
        }
        let window = if use_peer_window {
            self.udp_window.load(Ordering::Relaxed) as usize
        } else {
            DEFAULT_AWG_UDP_WINDOW as usize
        };
        if window <= packet_size {
            return 0;
        }
        rng.random_range(0..(window - packet_size))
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
            let trailer_len = self.random_trailer_len(self.s1 + len, true, &mut rng);
            let wire = self.frame_outgoing(packet, self.s1, len, trailer_len, &mut rng);
            (prefix, wire)
        } else if len == WgHandshakeResp::LEN && self.headers.resp.contains(header) {
            let trailer_len = self.random_trailer_len(self.s2 + len, true, &mut rng);
            let wire = self.frame_outgoing(packet, self.s2, len, trailer_len, &mut rng);
            (Vec::new(), wire)
        } else if len == WgCookieReply::LEN && self.headers.cookie.contains(header) {
            let trailer_len = self.random_trailer_len(self.s3 + len, false, &mut rng);
            let wire = self.frame_outgoing(packet, self.s3, len, trailer_len, &mut rng);
            (Vec::new(), wire)
        } else if len >= WgData::OVERHEAD && self.headers.data.contains(header) {
            // Transport packets protect only the 16-byte WireGuard header; inner padding is
            // already applied inside the ChaCha20-Poly1305 plaintext by `gotatun`.
            let wire = self.frame_outgoing(packet, self.s4, WgDataHeader::LEN, 0, &mut rng);
            (Vec::new(), wire)
        } else {
            (Vec::new(), packet)
        }
    }

    /// Wrap an outgoing packet with `prefix_len` random prefix bytes, optional ChaCha20 header
    /// protection over `protect_len` bytes starting at `prefix_len`, and `trailer_len` random
    /// trailing bytes.
    fn frame_outgoing(
        &self,
        mut packet: Packet,
        prefix_len: usize,
        protect_len: usize,
        trailer_len: usize,
        rng: &mut impl Rng,
    ) -> Packet {
        let msg_len = packet.len();
        let buf = packet.buf_mut();
        if prefix_len > 0 || trailer_len > 0 {
            buf.resize(prefix_len + msg_len + trailer_len, 0);
            if prefix_len > 0 {
                buf.copy_within(0..msg_len, prefix_len);
                rng.fill_bytes(&mut buf[..prefix_len]);
            }
            if trailer_len > 0 {
                rng.fill_bytes(&mut buf[prefix_len + msg_len..]);
            }
        }
        if let Some(key) = &self.header_protection_key {
            debug_assert!(prefix_len >= NONCE_LEN);
            let nonce: [u8; NONCE_LEN] =
                buf[..NONCE_LEN].try_into().expect("validated s1..s4 >= 12");
            let mut cipher = ChaCha20::new(key.into(), (&nonce).into());
            cipher.apply_keystream(&mut buf[prefix_len..prefix_len + protect_len]);
        }
        packet
    }

    fn determine_packet_class(
        &self,
        packet: &[u8],
        type_hash: [u8; 4],
    ) -> Option<(PacketClass, usize, usize)> {
        let size = packet.len();
        let check = |padding: usize,
                     msg_len: usize,
                     exact_unless_trailers: bool,
                     range: gotatun::packet::WgHeaderRange|
         -> bool {
            let expected = padding + msg_len;
            let len_ok = if exact_unless_trailers {
                size == expected || (self.random_trailers && size > expected)
            } else {
                size >= expected
            };
            if !len_ok {
                return false;
            }
            let Some(raw) = packet.get(padding..padding + 4) else {
                return false;
            };
            let unmasked = [
                raw[0] ^ type_hash[0],
                raw[1] ^ type_hash[1],
                raw[2] ^ type_hash[2],
                raw[3] ^ type_hash[3],
            ];
            range.contains(u32::from_le_bytes(unmasked))
        };

        if check(self.s1, WgHandshakeInit::LEN, true, self.headers.init) {
            return Some((PacketClass::Init, self.s1, WgHandshakeInit::LEN));
        }
        if check(self.s2, WgHandshakeResp::LEN, true, self.headers.resp) {
            return Some((PacketClass::Resp, self.s2, WgHandshakeResp::LEN));
        }
        if check(self.s3, WgCookieReply::LEN, true, self.headers.cookie) {
            return Some((PacketClass::Cookie, self.s3, WgCookieReply::LEN));
        }
        if check(self.s4, WgData::OVERHEAD, false, self.headers.data) {
            return Some((PacketClass::Transport, self.s4, size - self.s4));
        }
        None
    }

    /// Unmask AmneziaWG 3.1 ChaCha20 header protection, strip `S1`..`S4` prefix padding, and
    /// trim handshake/cookie `random_trailers` from an incoming UDP datagram in place.
    ///
    /// Returns `false` for junk, CPS signature packets, wrong `header_protection_key`, or
    /// datagrams whose length and wire header do not match any configured `H1`..`H4` packet class.
    pub fn deobfuscate_in_place(&self, packet: &mut Packet) -> bool {
        if packet.len() < WgData::OVERHEAD {
            return false;
        }
        let mut type_hash = [0u8; 4];
        let mut cipher = self.header_protection_key.as_ref().map(|key| {
            let nonce: [u8; NONCE_LEN] = packet[..NONCE_LEN]
                .try_into()
                .expect("packet len >= WgData::OVERHEAD (32) >= 12");
            let mut cipher = ChaCha20::new(key.into(), (&nonce).into());
            cipher.apply_keystream(&mut type_hash);
            cipher
        });

        let Some((class, padding, msg_len)) = self.determine_packet_class(packet, type_hash) else {
            return false;
        };

        let buf = packet.buf_mut();
        if padding > 0 {
            buf.advance(padding);
        }
        if class != PacketClass::Transport {
            buf.truncate(msg_len);
        }

        if let Some(ref mut cipher) = cipher {
            for i in 0..4 {
                buf[i] ^= type_hash[i];
            }
            let unmask_end = match class {
                PacketClass::Transport => WgDataHeader::LEN,
                PacketClass::Init | PacketClass::Resp | PacketClass::Cookie => msg_len,
            };
            cipher.apply_keystream(&mut buf[4..unmask_end]);
        }

        true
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::wireguard::{AmneziaHeaderRange, AmneziaU16Range, WireguardKey};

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
            ..Default::default()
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

    #[test]
    fn awg31_header_protection_and_random_trailers_roundtrip_and_wrong_key_reject() {
        let mut cfg = AmneziaWgConfig {
            jc: 3,
            jmin: 40,
            jmax: 200,
            s1: 32,
            s2: 32,
            s3: 32,
            s4: 32,
            h1: AmneziaHeaderRange::new(1_148_951_668, 1_148_951_700).unwrap(),
            h2: AmneziaHeaderRange::new(1_900_000_000, 1_900_000_050).unwrap(),
            h3: AmneziaHeaderRange::new(2_100_000_001, 2_100_000_010).unwrap(),
            h4: AmneziaHeaderRange::new(3_200_000_000, 3_200_000_010).unwrap(),
            i1: Some("<b 0x16030100><r 16>".into()),
            header_protection_key: Some(WireguardKey([0x42; 32])),
            content_padding_addition: Some(AmneziaU16Range::new(0, 64).unwrap()),
            random_trailers: true,
            disable_cookies: true,
            ..Default::default()
        };
        let awg = AwgObfuscator::new(&cfg).unwrap();
        assert!(awg.disable_cookies());
        assert!(awg.transport_padding_config().is_some());

        cfg.header_protection_key = Some(WireguardKey([0x99; 32]));
        let wrong_key = AwgObfuscator::new(&cfg).unwrap();

        // Handshake init/resp/cookie: full message encrypted, random trailer stripped on receive,
        // plaintext header must NOT appear unmasked on the wire, and wrong key must reject.
        let mut saw_variable_init_len = false;
        let mut first_len = None;
        for _ in 0..16 {
            let init = make_packet(1_148_951_680, WgHandshakeInit::LEN, 0x11);
            let init_raw = init.to_vec();
            let (junk, wire) = awg.obfuscate_outgoing(init);
            assert_eq!(junk.len(), 1 + 3);
            assert!(wire.len() >= 32 + WgHandshakeInit::LEN);
            assert!(wire.len() < DEFAULT_AWG_UDP_WINDOW as usize);
            if let Some(prev) = first_len {
                if wire.len() != prev {
                    saw_variable_init_len = true;
                }
            } else {
                first_len = Some(wire.len());
            }
            assert_ne!(&wire[32..36], &init_raw[..4]);
            assert_ne!(&wire[36..48], &init_raw[4..16]);
            assert!(wrong_key.deobfuscate_incoming(wire.clone()).is_none());
            let restored = awg.deobfuscate_incoming(wire).unwrap();
            assert_eq!(&restored[..], &init_raw[..]);
        }
        assert!(
            saw_variable_init_len,
            "random_trailers must vary initiation wire length"
        );

        for (hdr, len, fill) in [
            (1_900_000_010u32, WgHandshakeResp::LEN, 0x22u8),
            (2_100_000_005u32, WgCookieReply::LEN, 0x33u8),
        ] {
            let pkt = make_packet(hdr, len, fill);
            let raw = pkt.to_vec();
            let (junk, wire) = awg.obfuscate_outgoing(pkt);
            assert!(junk.is_empty());
            assert!(wire.len() >= 32 + len);
            assert_ne!(&wire[32..36], &raw[..4]);
            assert!(wrong_key.deobfuscate_incoming(wire.clone()).is_none());
            let restored = awg.deobfuscate_incoming(wire).unwrap();
            assert_eq!(&restored[..], &raw[..]);
        }

        // Transport packet: ONLY 16-byte header encrypted; ciphertext+tag bytes [16..] untouched.
        let data = make_packet(3_200_000_007, 128, 0x44);
        assert!(!awg.is_passthrough_data(&data));
        let data_raw = data.to_vec();
        let (junk, wire) = awg.obfuscate_outgoing(data);
        assert!(junk.is_empty());
        assert_eq!(wire.len(), 32 + 128);
        assert_ne!(&wire[32..36], &data_raw[..4]);
        assert_ne!(&wire[36..48], &data_raw[4..16]);
        assert_eq!(&wire[48..], &data_raw[16..]);
        assert!(wrong_key.deobfuscate_incoming(wire.clone()).is_none());
        let restored = awg.deobfuscate_incoming(wire).unwrap();
        assert_eq!(&restored[..], &data_raw[..]);
    }
}
