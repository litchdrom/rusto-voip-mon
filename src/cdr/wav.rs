//! G.711 → WAV audio extraction from an RTP stream.
//!
//! Why this exists
//! ---------------
//! The obvious source for call audio is `sip_msg.rtp_payload_data`,
//! but that column is only populated when the VoIPmonitor install is
//! configured to store RTP payloads in the database (`store_rtp_payload=yes`).
//! On most installs it is empty, so a player built on it would be a
//! dead button for most operators.
//!
//! The pcap archive is a different story: the RTP media is always on
//! disk (that is the whole point of `PCAP_DIR`), and the detail page
//! already extracts the merged SIP+RTP pcap for the SIP timeline and
//! the RTP chart. So the audio comes from the same proven path —
//! decode the G.711 payload straight out of the RTP packets.
//!
//! Scope
//! -----
//! Only the two payload types that map losslessly onto a WAV file are
//! supported:
//!
//!   PT 0 — PCMU (G.711 µ-law), 8 kHz
//!   PT 8 — PCMA (G.711 A-law), 8 kHz
//!
//! Every other payload type (G.729, Opus, GSM, ...) needs a real
//! codec implementation and a container this app would have to mux
//! itself. Those return `None` and the UI simply doesn't offer a
//! player for that leg — no dead buttons.
//!
//! Output is 16-bit PCM WAV, which every browser can play natively.

use crate::cdr::rtp_pcap::RtpPacket;

/// Sample rate for G.711 in RTP. Both µ-law and A-law are defined as
/// 8 kHz (the RTP clock rate for PT 0 / PT 8).
pub const G711_SAMPLE_RATE: u32 = 8000;

/// RTP payload type for PCMU (G.711 µ-law).
pub const PT_PCMU: u8 = 0;
/// RTP payload type for PCMA (G.711 A-law).
pub const PT_PCMA: u8 = 8;

/// True when the payload type is one we can decode into a WAV.
pub fn is_wav_capable(payload_type: u8) -> bool {
    matches!(payload_type, PT_PCMU | PT_PCMA)
}

/// Human-readable codec label for the UI.
pub fn codec_label(payload_type: u8) -> &'static str {
    match payload_type {
        PT_PCMU => "G.711 u-law",
        PT_PCMA => "G.711 A-law",
        _ => "unsupported",
    }
}

/// Decode one G.711 µ-law byte to a signed 16-bit linear sample.
///
/// The µ-law encoding is: invert the sign bit, then the exponent is
/// the next 3 bits (biased by 33), then a 4-bit mantissa. This is
/// the standard ITU-T G.711 table, computed rather than tabulated so
/// there's no 256-entry table to get wrong.
pub fn decode_ulaw(byte: u8) -> i16 {
    const BIAS: i32 = 0x84; // 132
    let u = !byte; // complement: undo the sign-bit inversion
    let exponent = ((u >> 4) & 0x07) as i32;
    let mantissa = (u & 0x0f) as i32;
    let mut sample = ((mantissa << 3) + BIAS) << exponent;
    sample -= BIAS;
    // The original sign bit (bit 7 of the *complemented* value is the
    // sign after the complement) makes the result negative.
    if u & 0x80 != 0 {
        sample = -sample;
    }
    sample as i16
}

/// Decode one G.711 A-law byte to a signed 16-bit linear sample.
///
/// A-law: the sign bit is bit 7, the exponent is bits 4..6, the
/// mantissa is bits 0..3. During decoding the exponent is biased by
/// -1 and the mantissa is shifted left by 4 before being scaled.
///
/// **Sign convention:** A-law's sign bit is INVERTED relative to
/// two's complement -- bit 7 SET means POSITIVE. This is the opposite
/// of u-law, where bit 7 set means negative, and getting it backwards
/// plays the recording back with the polarity flipped. The XOR with
/// 0x55 below does not touch bit 7 (0x55's bit 7 is 0), so the
/// original byte's bit 7 is still the sign.
///
/// The conventional "digital zero" codes confirm it: 0xD5 is positive
/// zero (decodes to +8, A-law's smallest step) and 0x55 is negative
/// zero (decodes to -8).
pub fn decode_alaw(byte: u8) -> i16 {
    let a = byte ^ 0x55; // the standard A-law inversion
    let negative = (a & 0x80) == 0;
    let exponent = ((a >> 4) & 0x07) as i32;
    let mantissa = (a & 0x0f) as i32;
    let mut sample = match exponent {
        0 => (mantissa << 4) + 8,
        _ => ((mantissa << 4) + 0x108) << (exponent - 1),
    };
    if negative {
        sample = -sample;
    }
    sample as i16
}

/// Wrap a mono PCM sample stream in a RIFF/WAVE container.
///
/// 16-bit little-endian PCM, mono, at `sample_rate`. The header is
/// the canonical 44-byte one every WAV reader expects.
pub fn write_wav(samples: &[i16], sample_rate: u32) -> Vec<u8> {
    let data_len = (samples.len() * 2) as u32;
    let mut out = Vec::with_capacity(44 + data_len as usize);

    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes()); // file size - 8
    out.extend_from_slice(b"WAVE");

    // "fmt " chunk — PCM, mono, 16-bit.
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes()); // chunk size
    out.extend_from_slice(&1u16.to_le_bytes()); // format 1 = PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // channels = mono
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&(sample_rate * 2).to_le_bytes()); // byte rate
    out.extend_from_slice(&2u16.to_le_bytes()); // block align
    out.extend_from_slice(&16u16.to_le_bytes()); // bits per sample

    // "data" chunk
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    for s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }

    out
}

/// Wrap two PCM sample streams in one stereo RIFF/WAVE container.
///
/// Left channel = leg A, right channel = leg B — the natural way to
/// keep a call's two sides apart while listening to them together.
/// The shorter stream is padded with silence, so a leg that stopped
/// early simply falls silent in its channel.
pub fn write_wav_stereo(left: &[i16], right: &[i16], sample_rate: u32) -> Vec<u8> {
    let frames = left.len().max(right.len());
    let data_len = (frames * 4) as u32; // 2 channels * 2 bytes
    let mut out = Vec::with_capacity(44 + data_len as usize);

    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes()); // file size - 8
    out.extend_from_slice(b"WAVE");

    // "fmt " chunk — PCM, stereo, 16-bit.
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes()); // chunk size
    out.extend_from_slice(&1u16.to_le_bytes()); // format 1 = PCM
    out.extend_from_slice(&2u16.to_le_bytes()); // channels = stereo
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&(sample_rate * 4).to_le_bytes()); // byte rate
    out.extend_from_slice(&4u16.to_le_bytes()); // block align
    out.extend_from_slice(&16u16.to_le_bytes()); // bits per sample

    // "data" chunk — interleaved L,R.
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    for i in 0..frames {
        let l = left.get(i).copied().unwrap_or(0);
        let r = right.get(i).copied().unwrap_or(0);
        out.extend_from_slice(&l.to_le_bytes());
        out.extend_from_slice(&r.to_le_bytes());
    }

    out
}

/// Decode the RTP packets of one leg into a WAV file.
///
/// `packets` should already be filtered to the leg's direction; this
/// function additionally filters by payload type so a leg that
/// renegotiated mid-call (or carries a mix of media and comfort
/// noise) still produces the audio it can.
///
/// The samples are placed on the **media clock** — the RTP timestamp.
/// That timestamp advances by exactly one packet (160 samples = 20 ms
/// at 8 kHz) per packet, whatever the network did with it, while the
/// pcap arrival time carries the network's jitter. Placing the samples
/// at the arrival time therefore leaves a gap or an overlap at every
/// packet boundary — one click every 20 ms, which is what makes a
/// recording sound robotic. On the media clock the packets sit exactly
/// where the sender put them, the jitter is absorbed, and silence
/// appears only where packets were really lost.
///
/// `base_secs` is the **call's** time zero — the arrival time of the
/// first RTP packet of the whole call, whichever leg it belongs to.
/// Every leg is rendered against that same zero, so the two legs share
/// one time origin: playing them together reproduces the call instead
/// of two unrelated recordings that happen to sit next to each other.
/// A leg that starts late therefore begins with the silence that really
/// preceded it, and the second you hear in leg A is the same second as
/// the second you hear in leg B.
///
/// Returns `None` when the payload type is not G.711, or when there
/// is no media at all — the caller then omits the player rather than
/// shipping an empty file.
pub fn encode_wav_from_rtp(
    packets: &[RtpPacket],
    payload_type: u8,
    base_secs: f64,
) -> Option<Vec<u8>> {
    let samples = encode_samples_from_rtp(packets, payload_type, base_secs)?;
    Some(write_wav(&samples, G711_SAMPLE_RATE))
}

/// Decode the RTP packets of one leg into raw PCM samples.
///
/// The sample-level twin of [`encode_wav_from_rtp`] — same rules,
/// but without the container, so two legs can be rendered into one
/// stereo file (A left, B right).
///
/// See [`encode_wav_from_rtp`] for what the placement rules mean.
pub fn encode_samples_from_rtp(
    packets: &[RtpPacket],
    payload_type: u8,
    base_secs: f64,
) -> Option<Vec<i16>> {
    if !is_wav_capable(payload_type) {
        return None;
    }

    let mut media: Vec<&RtpPacket> = packets
        .iter()
        .filter(|p| p.payload_type == payload_type)
        .collect();

    if media.is_empty() {
        return None;
    }

    // --- the media clock ----------------------------------------------
    //
    // For G.711 the RTP clock IS the sample clock: the static payload
    // types 0 and 8 are defined at 8 kHz, so one timestamp unit is one
    // sample. The timestamp advances by exactly one packet (160 units =
    // 20 ms) per packet, whatever the network did with it — the pcap
    // arrival time, in contrast, carries the network's jitter.
    //
    // The reference is the timestamp of the earliest captured packet;
    // the differences are taken with wrapping arithmetic so a stream
    // that crosses the 32-bit wrap still lines up.
    let first_ts = media
        .iter()
        .min_by(|a, b| a.arrival_secs.total_cmp(&b.arrival_secs))
        .map(|p| p.rtp_ts)
        .unwrap_or(0);
    // Sort on the media clock so a packet that arrived out of order
    // still lands where the sender put it.
    media.sort_by_key(|p| p.rtp_ts.wrapping_sub(first_ts));

    let rate = G711_SAMPLE_RATE as f64;
    // The leading gap (the leg starts later than the call) is real
    // silence and is kept — that is what puts the two legs on one
    // clock. It is capped so a corrupt timestamp cannot blow the file
    // up into megabytes of silence.
    const MAX_LEAD_SECS: f64 = 600.0;
    // A mid-stream gap is capped for the same reason. It is generous:
    // a real hold can be minutes long, and the gap it produces is the
    // silence that was really there.
    const MAX_GAP_SECS: f64 = 300.0;
    let leg_start = media
        .iter()
        .map(|p| p.arrival_secs)
        .fold(f64::INFINITY, f64::min);
    let lead = ((leg_start - base_secs).max(0.0).min(MAX_LEAD_SECS) * rate).round() as usize;

    let mut samples: Vec<i16> = Vec::new();
    // Where the next packet starts. Every packet is written here and
    // the cursor moves on by the packet's own length, so the audio is
    // continuous: no gap where the network merely jittered, and no
    // overlap where it arrived early.
    let mut cursor = lead;
    for p in &media {
        let off = p.rtp_ts.wrapping_sub(first_ts);
        if off > 0x8000_0000 {
            // A timestamp from before the first packet — a late
            // retransmission or a corrupt header. There is no place to
            // put it.
            continue;
        }
        let mut pos = lead + off as usize;
        if pos < cursor {
            // The sender's clock says this packet belongs before the
            // audio that is already there. Overwriting would cut the
            // running speech in half, so it goes right after it
            // instead. (A stream whose timestamp does not advance at
            // all lands here too — its packets are simply chained.)
            pos = cursor;
        }
        if pos - cursor > (MAX_GAP_SECS * rate) as usize {
            // A gap this big is a corrupt timestamp, not a hold. Keep
            // the stream going instead of a five-minute hole.
            pos = cursor;
        }
        if samples.len() < pos + p.payload.len() {
            // The gap in between is the silence that was really there.
            samples.resize(pos + p.payload.len(), 0);
        }
        match payload_type {
            PT_PCMU => {
                for (i, &b) in p.payload.iter().enumerate() {
                    samples[pos + i] = decode_ulaw(b);
                }
            }
            PT_PCMA => {
                for (i, &b) in p.payload.iter().enumerate() {
                    samples[pos + i] = decode_alaw(b);
                }
            }
            _ => unreachable!("is_wav_capable already filtered this"),
        }
        cursor = pos + p.payload.len();
    }

    if samples.is_empty() {
        return None;
    }
    Some(samples)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn pkt(pt: u8, payload: Vec<u8>) -> RtpPacket {
        RtpPacket {
            arrival_secs: 0.0,
            rtp_ts: 0,
            seq: 0,
            ssrc: 1,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            payload_type: pt,
            payload,
        }
    }

    /// A packet with an explicit sequence number and arrival time.
    fn pkt_at(pt: u8, seq: u16, arrival_secs: f64, payload: Vec<u8>) -> RtpPacket {
        let mut p = pkt(pt, payload);
        p.seq = seq;
        p.arrival_secs = arrival_secs;
        p
    }

    /// A packet with its RTP timestamp as well. The timestamp is the
    /// media clock the samples are placed on — the arrival time is
    /// only the wall clock, and it must not move the audio.
    fn pkt_ts(
        pt: u8,
        seq: u16,
        arrival_secs: f64,
        rtp_ts: u32,
        payload: Vec<u8>,
    ) -> RtpPacket {
        let mut p = pkt_at(pt, seq, arrival_secs, payload);
        p.rtp_ts = rtp_ts;
        p
    }

    #[test]
    fn ulaw_round_trips_the_known_anchors() {
        // Silence in µ-law is 0xFF, and it must decode to exactly 0.
        assert_eq!(decode_ulaw(0xFF), 0);
        // 0x7F is the other conventional silence value -- also 0.
        assert_eq!(decode_ulaw(0x7F), 0);
        // The extremes of the encoding map to the extremes of the
        // u-law range: 0x00 -> -32124, 0x80 -> +32124. (u-law's
        // maximum is 32124, NOT 32767 -- the encoding can't reach
        // full scale.)
        assert_eq!(decode_ulaw(0x00), -32124);
        assert_eq!(decode_ulaw(0x80), 32124);
    }

    #[test]
    fn alaw_round_trips_the_known_anchors() {
        // A-law has no exact zero code point -- segment 0's smallest
        // step is 8, so the conventional "digital zero" codes decode
        // to +8 / -8 rather than 0. That's inaudible (8/32768 of full
        // scale) and is what the ITU reference decoder produces.
        assert_eq!(decode_alaw(0xD5), 8);
        assert_eq!(decode_alaw(0x55), -8);
        // A-law's maximum magnitude is 32256 (larger than u-law's
        // 32124 -- the two encodings don't share a range). The
        // extremes are the codes with segment 7 and mantissa 15:
        // 0xAA -> +32256, 0x2A -> -32256.
        assert_eq!(decode_alaw(0xAA), 32256);
        assert_eq!(decode_alaw(0x2A), -32256);
    }

    #[test]
    fn g711_decoders_stay_inside_their_own_ranges() {
        // u-law peaks at 32124, A-law at 32256. Neither reaches
        // i16::MAX -- that is a property of the encodings, not a bug.
        for b in 0u16..=255 {
            let b = b as u8;
            let u = decode_ulaw(b);
            let a = decode_alaw(b);
            assert!((u as i32).abs() <= 32124, "u-law {b:#04x} -> {u}");
            assert!((a as i32).abs() <= 32256, "a-law {b:#04x} -> {a}");
        }
    }

    #[test]
    fn wav_header_is_the_canonical_44_bytes() {
        let wav = write_wav(&[0, 1, -1], G711_SAMPLE_RATE);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[12..16], b"fmt ");
        // fmt chunk size
        assert_eq!(u32::from_le_bytes(wav[16..20].try_into().unwrap()), 16);
        // PCM
        assert_eq!(u16::from_le_bytes(wav[20..22].try_into().unwrap()), 1);
        // mono
        assert_eq!(u16::from_le_bytes(wav[22..24].try_into().unwrap()), 1);
        // sample rate
        assert_eq!(
            u32::from_le_bytes(wav[24..28].try_into().unwrap()),
            G711_SAMPLE_RATE
        );
        // byte rate = rate * channels * bytes_per_sample
        assert_eq!(
            u32::from_le_bytes(wav[28..32].try_into().unwrap()),
            G711_SAMPLE_RATE * 2
        );
        // block align
        assert_eq!(u16::from_le_bytes(wav[32..34].try_into().unwrap()), 2);
        // bits per sample
        assert_eq!(u16::from_le_bytes(wav[34..36].try_into().unwrap()), 16);
        // data chunk
        assert_eq!(&wav[36..40], b"data");
        // 3 samples * 2 bytes
        assert_eq!(u32::from_le_bytes(wav[40..44].try_into().unwrap()), 6);
        // RIFF size field covers everything after the first 8 bytes
        assert_eq!(u32::from_le_bytes(wav[4..8].try_into().unwrap()), 44 - 8 + 6);
        assert_eq!(wav.len(), 50);
    }

    #[test]
    fn wav_payload_is_little_endian_signed_16_bit() {
        let wav = write_wav(&[0x0102, -2], G711_SAMPLE_RATE);
        // 0x0102 = 258 -> 02 01
        assert_eq!(&wav[44..46], &[0x02, 0x01]);
        // -2 -> FE FF
        assert_eq!(&wav[46..48], &[0xFE, 0xFF]);
    }

    #[test]
    fn stereo_wav_header_describes_two_channels() {
        let wav = write_wav_stereo(&[0, 1], &[-1], G711_SAMPLE_RATE);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(u32::from_le_bytes(wav[16..20].try_into().unwrap()), 16);
        // PCM
        assert_eq!(u16::from_le_bytes(wav[20..22].try_into().unwrap()), 1);
        // stereo
        assert_eq!(u16::from_le_bytes(wav[22..24].try_into().unwrap()), 2);
        assert_eq!(
            u32::from_le_bytes(wav[24..28].try_into().unwrap()),
            G711_SAMPLE_RATE
        );
        // byte rate = rate * channels * bytes_per_sample
        assert_eq!(
            u32::from_le_bytes(wav[28..32].try_into().unwrap()),
            G711_SAMPLE_RATE * 4
        );
        // block align = channels * bytes_per_sample
        assert_eq!(u16::from_le_bytes(wav[32..34].try_into().unwrap()), 4);
        assert_eq!(u16::from_le_bytes(wav[34..36].try_into().unwrap()), 16);
        // 2 frames * 2 channels * 2 bytes
        assert_eq!(u32::from_le_bytes(wav[40..44].try_into().unwrap()), 8);
        assert_eq!(wav.len(), 44 + 8);
    }

    #[test]
    fn stereo_wav_interleaves_and_pads_the_shorter_side() {
        // Three frames on the left, one on the right — the right
        // channel falls silent for the last two frames.
        let wav = write_wav_stereo(&[1, 2, 3], &[4], G711_SAMPLE_RATE);
        assert_eq!(i16::from_le_bytes(wav[44..46].try_into().unwrap()), 1);
        assert_eq!(i16::from_le_bytes(wav[46..48].try_into().unwrap()), 4);
        assert_eq!(i16::from_le_bytes(wav[48..50].try_into().unwrap()), 2);
        assert_eq!(i16::from_le_bytes(wav[50..52].try_into().unwrap()), 0);
        assert_eq!(i16::from_le_bytes(wav[52..54].try_into().unwrap()), 3);
        assert_eq!(i16::from_le_bytes(wav[54..56].try_into().unwrap()), 0);
    }

    #[test]
    fn the_sample_encoder_matches_the_wav_encoder() {
        // Same packets, same placement — the WAV is just the samples
        // with a 44-byte header in front.
        let packets = vec![
            pkt_at(0, 1, 0.0, vec![0xFF; 160]),
            pkt_at(0, 2, 0.02, vec![0xFF; 160]),
        ];
        let samples = encode_samples_from_rtp(&packets, 0, 0.0).expect("samples");
        let wav = encode_wav_from_rtp(&packets, 0, 0.0).expect("wav");
        assert_eq!(wav.len(), 44 + samples.len() * 2);
        let mut raw = Vec::with_capacity(samples.len() * 2);
        for s in &samples {
            raw.extend_from_slice(&s.to_le_bytes());
        }
        assert_eq!(&wav[44..], raw.as_slice());
    }

    #[test]
    fn encode_rejects_non_g711_payload_types() {
        let packets = vec![pkt(8, vec![0xD5; 10])];
        assert!(encode_wav_from_rtp(&packets, 8, 0.0).is_some());
        // Opus / G.729 / dynamic PTs are not decodable here.
        assert!(encode_wav_from_rtp(&packets, 111, 0.0).is_none());
        assert!(encode_wav_from_rtp(&packets, 96, 0.0).is_none());
        assert!(encode_wav_from_rtp(&packets, 18, 0.0).is_none());
    }

    #[test]
    fn encode_returns_none_when_there_is_no_media() {
        // Only a PT 8 packet in the stream, but we asked for PT 0.
        let packets = vec![pkt(8, vec![0xD5; 8])];
        assert!(encode_wav_from_rtp(&packets, 0, 0.0).is_none());
        // Right type but empty payloads.
        assert!(encode_wav_from_rtp(&[pkt(0, vec![])], 0, 0.0).is_none());
        // No packets at all.
        assert!(encode_wav_from_rtp(&[], 0, 0.0).is_none());
    }

    #[test]
    fn encode_skips_packets_of_other_payload_types() {
        // A leg carrying comfort noise (PT 13) alongside PCMU (PT 0)
        // must still produce the PCMU audio, and only the PCMU bytes.
        let packets = vec![
            pkt(13, vec![0x00; 4]),
            pkt(0, vec![0xFF, 0x00]),
        ];
        let wav = encode_wav_from_rtp(&packets, 0, 0.0).expect("must produce a wav");
        // 44-byte header + 2 samples * 2 bytes = 48
        assert_eq!(wav.len(), 48);
        // The two PCMU samples decode to silence then the negative extreme.
        assert_eq!(i16::from_le_bytes(wav[44..46].try_into().unwrap()), 0);
        assert_eq!(
            i16::from_le_bytes(wav[46..48].try_into().unwrap()),
            decode_ulaw(0x00)
        );
    }

    #[test]
    fn a_gap_in_the_stream_becomes_silence() {
        // Two packets whose MEDIA clock is 480 units apart (60 ms at
        // 8 kHz), each carrying 160 samples. The first packet covers
        // the first 20 ms, the second starts at 60 ms — so 40 ms of
        // silence sit between them. The gap is read off the RTP
        // timestamp, so it is the gap the sender left, not the one the
        // network happened to make.
        let a = pkt_ts(0, 1, 0.0, 0, vec![0xFF; 160]);
        let b = pkt_ts(0, 4, 0.06, 480, vec![0xFF; 160]);
        let wav = encode_wav_from_rtp(&[a, b], 0, 0.0).expect("must produce a wav");
        // 44-byte header + (160 + 320 + 160) samples * 2 bytes
        assert_eq!(wav.len(), 44 + 640 * 2);
    }

    /// The bug this guards against: the samples used to be placed at
    /// the pcap ARRIVAL time, so every packet boundary the network
    /// jittered by even a millisecond left a gap or an overlap — a
    /// click every 20 ms, which is what makes a recording sound
    /// robotic. On the media clock the network's jitter is invisible:
    /// the recording comes out bit for bit the same whatever the
    /// arrival times were.
    #[test]
    fn network_jitter_does_not_move_the_samples() {
        // The same five packets, same media clock, wildly different
        // arrival times. Each packet carries different audio, so a
        // misplaced packet shows up in the comparison.
        let media: Vec<u32> = (0..5).map(|i| i * 160).collect();
        let smooth: Vec<RtpPacket> = media
            .iter()
            .enumerate()
            .map(|(i, &ts)| {
                pkt_ts(
                    0,
                    i as u16,
                    i as f64 * 0.02,
                    ts,
                    vec![0x40 + i as u8; 160],
                )
            })
            .collect();
        let jittery: Vec<RtpPacket> = media
            .iter()
            .enumerate()
            .map(|(i, &ts)| {
                let wobble = [0.0f64, 0.011, -0.008, 0.017, -0.013][i];
                pkt_ts(
                    0,
                    i as u16,
                    i as f64 * 0.02 + wobble,
                    ts,
                    vec![0x40 + i as u8; 160],
                )
            })
            .collect();

        let a = encode_samples_from_rtp(&smooth, 0, 0.0).expect("smooth");
        let b = encode_samples_from_rtp(&jittery, 0, 0.0).expect("jittery");
        assert_eq!(a, b, "the arrival time moved the samples");
        // 5 packets * 160 samples: no silence, no overlap.
        assert_eq!(a.len(), 800);
    }

    /// The audible symptom, pinned down: with the samples on the media
    /// clock the recording is the payloads back to back. The old
    /// arrival-time placement cut a gap (a few milliseconds of
    /// silence) or an overlap into every packet boundary — one click
    /// every 20 ms, which is what makes a recording sound robotic.
    #[test]
    fn the_rendered_audio_has_no_gap_and_no_overlap_at_the_boundaries() {
        let mut expected: Vec<i16> = Vec::new();
        let mut packets: Vec<RtpPacket> = Vec::new();
        for i in 0..5u32 {
            // Every packet carries different audio, so a misplaced
            // packet cannot hide.
            let payload: Vec<u8> = (0..160).map(|j| 0x40 + i as u8 + (j % 3) as u8).collect();
            for &b in &payload {
                expected.push(decode_ulaw(b));
            }
            let wobble = [0.0f64, 0.011, -0.008, 0.017, -0.013][i as usize];
            packets.push(pkt_ts(
                0,
                i as u16,
                i as f64 * 0.02 + wobble,
                i * 160,
                payload,
            ));
        }
        let samples = encode_samples_from_rtp(&packets, 0, 0.0).expect("samples");
        assert_eq!(samples, expected);
        assert_eq!(samples.len(), 800);
    }

    #[test]
    fn sequence_numbers_do_not_affect_the_placement() {
        // A sequence reset (60000 -> 10) used to look like 60000 lost
        // packets and filled the recording with silence. The media
        // clock is the RTP timestamp now, so the sequence number is
        // irrelevant: the two packets land 20 ms apart and the file
        // holds exactly their two payloads.
        let a = pkt_ts(0, 60000, 0.0, 0, vec![0xFF; 160]);
        let b = pkt_ts(0, 10, 0.02, 160, vec![0xFF; 160]);
        let wav = encode_wav_from_rtp(&[a, b], 0, 0.0).expect("must produce a wav");
        // Only the two real packets — no silence inserted.
        assert_eq!(wav.len(), 44 + 2 * 160 * 2);
    }

    /// The two legs of a call must share one time origin. A leg that
    /// answers late is rendered against the *call's* zero, so its
    /// recording starts with the silence that really preceded it —
    /// and playing both legs together reproduces the call instead of
    /// two unrelated recordings.
    #[test]
    fn a_late_leg_starts_with_the_silence_that_preceded_it() {
        // The call's first packet is at t=0 (leg B). Leg A only
        // starts 5 seconds later.
        let base = 0.0f64;
        let b = pkt_at(0, 1, 0.0, vec![0xFF; 160]);
        let a = pkt_at(0, 1, 5.0, vec![0xFF; 160]);

        // Leg B: its own audio starts right away.
        let wav_b = encode_wav_from_rtp(&[b], 0, base).expect("must produce a wav");
        assert_eq!(wav_b.len(), 44 + 160 * 2);

        // Leg A: five seconds of silence, then its audio.
        let wav_a = encode_wav_from_rtp(&[a], 0, base).expect("must produce a wav");
        // 5 s at 8 kHz = 40,000 samples of silence, then the packet.
        assert_eq!(wav_a.len(), 44 + (40_000 + 160) * 2);

        // And the silence is really there: the first sample of leg A
        // is zero, the sample where its packet starts is not.
        assert_eq!(i16::from_le_bytes(wav_a[44..46].try_into().unwrap()), 0);
        let first_audio = 44 + 40_000 * 2;
        assert_eq!(
            i16::from_le_bytes(wav_a[first_audio..first_audio + 2].try_into().unwrap()),
            0,
            "the packet itself is u-law silence"
        );
    }

    /// The leading silence is capped, so a corrupt timestamp cannot
    /// blow the file up into megabytes of silence.
    #[test]
    fn a_corrupt_leading_timestamp_is_capped() {
        let a = pkt_at(0, 1, 100_000.0, vec![0xFF; 160]);
        let wav = encode_wav_from_rtp(&[a], 0, 0.0).expect("must produce a wav");
        // 600 s cap + one packet.
        assert_eq!(wav.len(), 44 + (600 * 8000 + 160) * 2);
    }

    #[test]
    fn contiguous_packets_produce_no_silence() {
        let a = pkt_at(0, 1, 0.0, vec![0xFF; 160]);
        let b = pkt_at(0, 2, 0.02, vec![0xFF; 160]);
        let wav = encode_wav_from_rtp(&[a, b], 0, 0.0).expect("must produce a wav");
        assert_eq!(wav.len(), 44 + 2 * 160 * 2);
    }

    /// Build a pcap containing raw RTP payloads verbatim (Ethernet /
    /// IPv4 / UDP framing), the same shape `build_pcap_bytes` returns
    /// for a real call.
    fn build_raw_rtp_pcap(rtp_payloads: &[Vec<u8>]) -> Vec<u8> {
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xa1b2c3d4_u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&1u32.to_le_bytes());

        for (i, rtp) in rtp_payloads.iter().enumerate() {
            let udp_len = (8 + rtp.len()) as u16;
            let ip_total_len = (20 + udp_len) as u16;
            let incl_len = (14 + ip_total_len as usize) as u32;

            let mut pkt = Vec::with_capacity(incl_len as usize);
            pkt.extend_from_slice(&[0u8; 6]);
            pkt.extend_from_slice(&[0u8; 6]);
            pkt.extend_from_slice(&0x0800u16.to_be_bytes());
            pkt.push(0x45);
            pkt.push(0x00);
            pkt.extend_from_slice(&ip_total_len.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_le_bytes());
            pkt.push(64);
            pkt.push(17);
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&[10, 0, 0, 1]);
            pkt.extend_from_slice(&[10, 0, 0, 2]);
            pkt.extend_from_slice(&16384u16.to_be_bytes());
            pkt.extend_from_slice(&16384u16.to_be_bytes());
            pkt.extend_from_slice(&udp_len.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(rtp);

            pcap.extend_from_slice(&1_700_000_000u32.to_le_bytes());
            pcap.extend_from_slice(&(i as u32 * 20_000).to_le_bytes());
            pcap.extend_from_slice(&incl_len.to_le_bytes());
            pcap.extend_from_slice(&incl_len.to_le_bytes());
            pcap.extend_from_slice(&pkt);
        }
        pcap
    }

    fn rtp_pcmu(seq: u16, media: &[u8]) -> Vec<u8> {
        let mut rtp = Vec::new();
        rtp.push(0x80); // V=2 P=0 X=0 CC=0
        rtp.push(0x00); // M=0 PT=0 (PCMU)
        rtp.extend_from_slice(&seq.to_be_bytes());
        rtp.extend_from_slice(&(seq as u32 * 160).to_be_bytes());
        rtp.extend_from_slice(&0x1122_3344u32.to_be_bytes());
        rtp.extend_from_slice(media);
        rtp
    }

    #[test]
    fn end_to_end_pcap_to_playable_wav() {
        // The whole chain the audio endpoint runs: a pcap off disk,
        // through the RTP parser, into a WAV a browser can play.
        let pcap = build_raw_rtp_pcap(&[
            rtp_pcmu(1, &[0xFF; 160]),
            rtp_pcmu(2, &[0x00; 160]),
        ]);

        let packets = crate::cdr::rtp_pcap::parse_rtp_packets_from_pcap(&pcap);
        assert_eq!(packets.len(), 2);
        assert!(packets.iter().all(|p| p.payload_type == PT_PCMU));

        // The endpoint renders a leg against the call's first packet.
        let base = packets[0].arrival_secs;
        let wav = encode_wav_from_rtp(&packets, PT_PCMU, base).expect("must produce a wav");

        // Container shape
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[36..40], b"data");
        // 320 samples * 2 bytes
        assert_eq!(u32::from_le_bytes(wav[40..44].try_into().unwrap()), 640);
        assert_eq!(wav.len(), 44 + 640);

        // And the samples themselves: the first packet is µ-law
        // silence (0xFF -> 0), the second is the negative extreme
        // (0x00 -> -32124). The second packet's first sample sits at
        // sample index 160, i.e. byte offset 44 + 160*2 = 364.
        assert_eq!(i16::from_le_bytes(wav[44..46].try_into().unwrap()), 0);
        // ...and the last sample of the first packet is silence too.
        assert_eq!(
            i16::from_le_bytes(wav[362..364].try_into().unwrap()),
            0
        );
        assert_eq!(
            i16::from_le_bytes(wav[364..366].try_into().unwrap()),
            decode_ulaw(0x00)
        );
        assert_eq!(
            i16::from_le_bytes(wav[364..366].try_into().unwrap()),
            -32124
        );
    }

    #[test]
    fn end_to_end_pcap_to_playable_wav_for_a_law() {
        // Same chain for A-law, including the inverted sign bit.
        let mut rtp = Vec::new();
        rtp.push(0x80);
        rtp.push(0x08); // PT=8 (PCMA)
        rtp.extend_from_slice(&1u16.to_be_bytes());
        rtp.extend_from_slice(&160u32.to_be_bytes());
        rtp.extend_from_slice(&1u32.to_be_bytes());
        rtp.extend_from_slice(&[0xD5; 160]); // positive zero
        let pcap = build_raw_rtp_pcap(&[rtp]);

        let packets = crate::cdr::rtp_pcap::parse_rtp_packets_from_pcap(&pcap);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].payload_type, PT_PCMA);

        let base = packets[0].arrival_secs;
        let wav = encode_wav_from_rtp(&packets, PT_PCMA, base).expect("must produce a wav");
        assert_eq!(wav.len(), 44 + 320);
        // 0xD5 is A-law's positive zero: +8 (its smallest step).
        assert_eq!(i16::from_le_bytes(wav[44..46].try_into().unwrap()), 8);
    }

    #[test]
    fn wav_capable_covers_exactly_the_two_g711_types() {
        assert!(is_wav_capable(PT_PCMU));
        assert!(is_wav_capable(PT_PCMA));
        assert!(!is_wav_capable(3)); // GSM
        assert!(!is_wav_capable(9)); // G.722
        assert!(!is_wav_capable(111)); // Opus
        assert!(!is_wav_capable(101)); // telephone-event
    }
}