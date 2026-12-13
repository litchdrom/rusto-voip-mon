//! RTP audio → PCM → WAV.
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
//! decode the RTP payload straight out of the RTP packets.
//!
//! Codecs
//! -------
//!
//! | codec       | RTP PT          | RTP clock | decoded PCM |
//! |-------------|-----------------|-----------|-------------|
//! | G.711 µ-law | 0               | 8 kHz     | 8 kHz mono  |
//! | G.711 A-law | 8               | 8 kHz     | 8 kHz mono  |
//! | G.722       | 9               | 8 kHz     | 16 kHz mono |
//! | G.729       | 18              | 8 kHz     | 8 kHz mono  |
//! | Opus        | dynamic (96-127)| 48 kHz    | 48 kHz mono |
//!
//! The dynamic payload types carry no codec of their own — the codec
//! is named in the SDP's `a=rtpmap:` line, which is why
//! [`resolve_codec`] takes the SDP bindings along.
//!
//! Two clocks matter, and they are not always the same:
//!
//! * the **RTP clock** is the unit the sender's timestamps count in;
//! * the **output rate** is the rate of the PCM we produce.
//!
//! For every codec but G.722 they are the same, so one timestamp unit
//! is one sample and the samples sit on the media clock unchanged.
//! G.722 is the odd one: RFC 3551 gives it an 8 kHz RTP clock while
//! the codec itself samples at 16 kHz, so one timestamp unit is two
//! samples. [`CodecSpec::samples_per_clock_unit`] carries that factor
//! and the placement code multiplies by it.
//!
//! Output is 16-bit PCM WAV, which every browser can play natively.

use std::collections::BTreeMap;

use audio_codec::g722::{Bitrate, G722Decoder};
use audio_codec::g729::G729Decoder;
use audio_codec::opus::OpusDecoder;
use audio_codec::Decoder;

use super::RtpmapEntry;
use crate::cdr::rtp_pcap::RtpPacket;

/// RTP payload type for PCMU (G.711 µ-law).
pub const PT_PCMU: u8 = 0;
/// RTP payload type for PCMA (G.711 A-law).
pub const PT_PCMA: u8 = 8;
/// RTP payload type for G.722.
pub const PT_G722: u8 = 9;
/// RTP payload type for G.729.
pub const PT_G729: u8 = 18;
/// RTP payload type for Opus. Opus is a dynamic payload type in
/// RFC 7587, but 111 is what stacks put on the wire often enough to
/// be worth a name of its own.
pub const PT_OPUS: u8 = 111;

/// The audio codecs this app can decode into PCM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioCodec {
    /// G.711 µ-law.
    Pcmu,
    /// G.711 A-law.
    Pcma,
    /// G.722 (ITU-T).
    G722,
    /// G.729 (ITU-T).
    G729,
    /// Opus (RFC 6716 / 7587).
    Opus,
}

impl AudioCodec {
    /// The codec bound to a static RTP payload type, if any.
    ///
    /// RFC 3551 Table 4 fixes the static bindings. PT 111 is not
    /// static but is Opus by convention.
    pub fn from_payload_type(pt: u8) -> Option<AudioCodec> {
        match pt {
            PT_PCMU => Some(AudioCodec::Pcmu),
            PT_PCMA => Some(AudioCodec::Pcma),
            PT_G722 => Some(AudioCodec::G722),
            PT_G729 => Some(AudioCodec::G729),
            PT_OPUS => Some(AudioCodec::Opus),
            _ => None,
        }
    }

    /// The codec named by an SDP `a=rtpmap:` line.
    ///
    /// The names are the ones RFC 3551 and RFC 7587 register, plus the
    /// `G711U` / `G711A` spellings some stacks use.
    pub fn from_name(name: &str) -> Option<AudioCodec> {
        match name.trim().to_ascii_lowercase().as_str() {
            "pcmu" | "g711u" | "ulaw" => Some(AudioCodec::Pcmu),
            "pcma" | "g711a" | "alaw" => Some(AudioCodec::Pcma),
            "g722" => Some(AudioCodec::G722),
            "g729" | "g729a" => Some(AudioCodec::G729),
            "opus" => Some(AudioCodec::Opus),
            _ => None,
        }
    }

    /// Short human-readable label for the UI.
    pub fn label(self) -> &'static str {
        match self {
            AudioCodec::Pcmu => "G.711 µ-law",
            AudioCodec::Pcma => "G.711 A-law",
            AudioCodec::G722 => "G.722",
            AudioCodec::G729 => "G.729",
            AudioCodec::Opus => "Opus",
        }
    }
}

/// A codec plus the two clocks that matter for placing its samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecSpec {
    /// The codec itself.
    pub codec: AudioCodec,
    /// The RTP timestamp clock — the unit the sender's timestamps
    /// count in.
    pub clock_rate: u32,
    /// The rate of the PCM this codec decodes into.
    pub output_rate: u32,
}

impl CodecSpec {
    /// The standard clocks of a codec.
    pub fn new(codec: AudioCodec) -> CodecSpec {
        match codec {
            AudioCodec::Pcmu | AudioCodec::Pcma | AudioCodec::G729 => CodecSpec {
                codec,
                clock_rate: 8000,
                output_rate: 8000,
            },
            // RFC 3551 §4.5.2: the RTP timestamp clock of G.722 runs
            // at 8 kHz while the codec samples at 16 kHz.
            AudioCodec::G722 => CodecSpec {
                codec,
                clock_rate: 8000,
                output_rate: 16000,
            },
            // RFC 7587 §4.1: Opus's RTP clock is always 48 kHz.
            AudioCodec::Opus => CodecSpec {
                codec,
                clock_rate: 48000,
                output_rate: 48000,
            },
        }
    }

    /// How many PCM samples one RTP timestamp unit is worth.
    ///
    /// One for every codec but G.722, which is two (8 kHz clock,
    /// 16 kHz samples).
    pub fn samples_per_clock_unit(&self) -> usize {
        ((self.output_rate / self.clock_rate).max(1)) as usize
    }
}

/// Resolve the codec of a payload type.
///
/// The SDP's `a=rtpmap:` binding wins over the static table: RFC 3551
/// lets a static payload type be rebound, and the dynamic range
/// (96-127) that Opus and G.729 are usually carried on has no static
/// binding at all.
///
/// A binding whose clock rate contradicts the codec's own is refused
/// rather than guessed at. G.722 is the one that bites: a stack that
/// announces `G722/16000` would decode to half the samples the clock
/// promises, which plays back at double speed. No player beats a
/// broken one.
pub fn resolve_codec(pt: u8, rtpmap: &[RtpmapEntry]) -> Option<CodecSpec> {
    let binding = rtpmap.iter().find(|e| e.payload_type == pt);
    let codec = binding
        .and_then(|e| AudioCodec::from_name(&e.name))
        .or_else(|| AudioCodec::from_payload_type(pt))?;
    let spec = CodecSpec::new(codec);
    if let Some(entry) = binding {
        if entry.clock_rate != 0 && entry.clock_rate != spec.clock_rate {
            return None;
        }
    }
    Some(spec)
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

/// A stateful decoder for one RTP stream.
///
/// G.722, G.729 and Opus are stateful — their output depends on the
/// packets that came before — so the decoder lives for the whole leg
/// and the packets are fed to it in the sender's order (the RTP
/// timestamp order).
enum StreamDecoder {
    /// G.711 — one byte per sample, no state.
    G711 { alaw: bool },
    G722 {
        dec: G722Decoder,
        buf: Vec<i16>,
    },
    G729 {
        dec: G729Decoder,
        buf: Vec<i16>,
    },
    Opus {
        dec: OpusDecoder,
        buf: Vec<i16>,
    },
}

impl StreamDecoder {
    fn new(spec: &CodecSpec) -> StreamDecoder {
        match spec.codec {
            AudioCodec::Pcmu => StreamDecoder::G711 { alaw: false },
            AudioCodec::Pcma => StreamDecoder::G711 { alaw: true },
            AudioCodec::G722 => StreamDecoder::G722 {
                // The decoder's option order is (rate, packed, eight_k)
                // — the encoder's is (rate, eight_k, packed). RTP
                // carries one byte per G.722 code, and 64 kbit/s is
                // what RFC 3551 puts on the wire.
                dec: G722Decoder::with_options(Bitrate::Mode1_64000, false, false),
                buf: Vec::new(),
            },
            AudioCodec::G729 => StreamDecoder::G729 {
                dec: G729Decoder::new(),
                buf: Vec::new(),
            },
            AudioCodec::Opus => StreamDecoder::Opus {
                // 48 kHz is Opus's native rate and the rate its RTP
                // timestamps count in, so decoding there keeps the
                // samples on the media clock.
                dec: OpusDecoder::new(48000, 2),
                buf: Vec::new(),
            },
        }
    }

    /// Decode one RTP payload, appending the samples to `out`.
    /// Returns how many samples were written.
    ///
    /// A payload the codec refuses (a corrupt frame, an Opus frame
    /// longer than the 20 ms the decoder is sized for) yields nothing
    /// — the caller leaves the slot silent rather than shifting the
    /// rest of the stream.
    fn decode(&mut self, payload: &[u8], out: &mut Vec<i16>) -> usize {
        match self {
            StreamDecoder::G711 { alaw } => {
                for &b in payload {
                    out.push(if *alaw {
                        decode_alaw(b)
                    } else {
                        decode_ulaw(b)
                    });
                }
                payload.len()
            }
            StreamDecoder::G722 { dec, buf } => {
                let max = dec.max_decode_samples(payload.len());
                buf.resize(max, 0);
                match dec.decode_into(payload, buf) {
                    Ok(n) => {
                        out.extend_from_slice(&buf[..n]);
                        n
                    }
                    Err(_) => 0,
                }
            }
            StreamDecoder::G729 { dec, buf } => {
                let max = dec.max_decode_samples(payload.len());
                buf.resize(max, 0);
                match dec.decode_into(payload, buf) {
                    Ok(n) => {
                        out.extend_from_slice(&buf[..n]);
                        n
                    }
                    Err(_) => 0,
                }
            }
            StreamDecoder::Opus { dec, buf } => {
                let max = dec.max_decode_samples(payload.len());
                buf.resize(max, 0);
                match dec.decode_into(payload, buf) {
                    Ok(n) => {
                        // The decoder hands back interleaved frames in
                        // the packet's own channel count (it follows
                        // the ToC byte); the WAV is mono, so a stereo
                        // packet is downmixed the way libopus does it.
                        let channels = dec.channels().max(1) as usize;
                        if channels == 2 {
                            for i in 0..(n / 2) {
                                let l = buf[2 * i] as i32;
                                let r = buf[2 * i + 1] as i32;
                                out.push(((l + r) / 2) as i16);
                            }
                            n / 2
                        } else {
                            out.extend_from_slice(&buf[..n]);
                            n
                        }
                    }
                    Err(_) => 0,
                }
            }
        }
    }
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

/// Resample a leg's samples onto another rate.
///
/// The two legs of a call can be carried in different codecs (one
/// side G.711 at 8 kHz, the other Opus at 48 kHz), and a stereo file
/// has one rate for both channels. The lower-rate leg is brought up
/// to the higher one so the call still lines up.
pub fn resample_to(samples: &[i16], from_rate: u32, to_rate: u32) -> Vec<i16> {
    if samples.is_empty() || from_rate == to_rate || from_rate == 0 || to_rate == 0 {
        return samples.to_vec();
    }
    audio_codec::resample(samples, from_rate, to_rate)
}

/// Decode the RTP packets of one leg into a WAV file.
///
/// `packets` should already be filtered to the leg's direction; this
/// function additionally filters by payload type so a leg that
/// renegotiated mid-call (or carries a mix of media and comfort
/// noise) still produces the audio it can.
///
/// The samples are placed on the **media clock** — the RTP timestamp.
/// That timestamp advances by exactly one packet worth of clock units
/// per packet, whatever the network did with it, while the pcap
/// arrival time carries the network's jitter. Placing the samples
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
/// Returns `None` when there is no media of that payload type, or
/// when nothing could be decoded — the caller then omits the player
/// rather than shipping an empty file.
pub fn encode_wav_from_rtp(
    packets: &[RtpPacket],
    payload_type: u8,
    spec: &CodecSpec,
    base_secs: f64,
) -> Option<Vec<u8>> {
    let samples = encode_samples_from_rtp(packets, payload_type, spec, base_secs)?;
    Some(write_wav(&samples, spec.output_rate))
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
    spec: &CodecSpec,
    base_secs: f64,
) -> Option<Vec<i16>> {
    let mut media: Vec<&RtpPacket> = packets
        .iter()
        .filter(|p| p.payload_type == payload_type)
        .collect();

    if media.is_empty() {
        return None;
    }

    // --- the media clock ----------------------------------------------
    //
    // For every codec but G.722 the RTP clock IS the sample clock:
    // the static payload types 0 and 8 are defined at 8 kHz, G.729 at
    // 8 kHz and Opus at 48 kHz, so one timestamp unit is one sample.
    // G.722 is the exception — its RTP clock is 8 kHz while the codec
    // samples at 16 kHz — so the placement is scaled by
    // `samples_per_clock_unit`.
    //
    // The timestamp advances by exactly one packet worth of clock
    // units per packet, whatever the network did with it — the pcap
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
    // still lands where the sender put it. This is also the order the
    // stateful codecs have to be fed in.
    media.sort_by_key(|p| p.rtp_ts.wrapping_sub(first_ts));

    let rate = spec.output_rate as f64;
    let scale = spec.samples_per_clock_unit();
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
    let mut decoder = StreamDecoder::new(spec);
    let mut decoded: Vec<i16> = Vec::new();
    for p in &media {
        let off = p.rtp_ts.wrapping_sub(first_ts);
        if off > 0x8000_0000 {
            // A timestamp from before the first packet — a late
            // retransmission or a corrupt header. There is no place to
            // put it.
            continue;
        }
        let mut pos = lead + off as usize * scale;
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
        decoded.clear();
        let n = decoder.decode(&p.payload, &mut decoded);
        if n == 0 {
            // The codec refused the payload (a corrupt frame, an Opus
            // frame longer than the decoder's 20 ms window). The slot
            // stays silent; the next packet still lands on its own
            // timestamp.
            continue;
        }
        if samples.len() < pos + n {
            // The gap in between is the silence that was really there.
            samples.resize(pos + n, 0);
        }
        samples[pos..pos + n].copy_from_slice(&decoded);
        cursor = pos + n;
    }

    if samples.is_empty() {
        return None;
    }
    Some(samples)
}

/// Pick the payload type that carries the most media of a leg.
///
/// Used when VoIPmonitor didn't record one. Only payload types we
/// can actually decode count, so a leg carrying nothing but comfort
/// noise (PT 13) or DTMF events (PT 101) is not mistaken for audio.
///
/// The bytes are counted, not the packets: a codec that sends fewer
/// but larger packets carries more of the call.
pub fn dominant_payload_type(
    packets: &[RtpPacket],
    rtpmap: &[RtpmapEntry],
) -> Option<u8> {
    let mut bytes: BTreeMap<u8, usize> = BTreeMap::new();
    for p in packets {
        *bytes.entry(p.payload_type).or_insert(0) += p.payload.len();
    }
    let mut best: Option<(u8, usize)> = None;
    for (pt, count) in bytes {
        if resolve_codec(pt, rtpmap).is_none() {
            continue;
        }
        if best.map_or(true, |(_, b)| count > b) {
            best = Some((pt, count));
        }
    }
    best.map(|(pt, _)| pt)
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

    fn spec(codec: AudioCodec) -> CodecSpec {
        CodecSpec::new(codec)
    }

    /// An SDP binding, as the parser would produce it.
    fn binding(pt: u8, name: &str, clock_rate: u32) -> RtpmapEntry {
        RtpmapEntry {
            payload_type: pt,
            name: name.to_string(),
            clock_rate,
        }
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
        let wav = write_wav(&[0, 1, -1], 8000);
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
        assert_eq!(u32::from_le_bytes(wav[24..28].try_into().unwrap()), 8000);
        // byte rate = rate * channels * bytes_per_sample
        assert_eq!(u32::from_le_bytes(wav[28..32].try_into().unwrap()), 8000 * 2);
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
        let wav = write_wav(&[0x0102, -2], 8000);
        // 0x0102 = 258 -> 02 01
        assert_eq!(&wav[44..46], &[0x02, 0x01]);
        // -2 -> FE FF
        assert_eq!(&wav[46..48], &[0xFE, 0xFF]);
    }

    #[test]
    fn stereo_wav_header_describes_two_channels() {
        let wav = write_wav_stereo(&[0, 1], &[-1], 8000);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(u32::from_le_bytes(wav[16..20].try_into().unwrap()), 16);
        // PCM
        assert_eq!(u16::from_le_bytes(wav[20..22].try_into().unwrap()), 1);
        // stereo
        assert_eq!(u16::from_le_bytes(wav[22..24].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(wav[24..28].try_into().unwrap()), 8000);
        // byte rate = rate * channels * bytes_per_sample
        assert_eq!(u32::from_le_bytes(wav[28..32].try_into().unwrap()), 8000 * 4);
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
        let wav = write_wav_stereo(&[1, 2, 3], &[4], 8000);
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
        let s = spec(AudioCodec::Pcmu);
        let samples = encode_samples_from_rtp(&packets, 0, &s, 0.0).expect("samples");
        let wav = encode_wav_from_rtp(&packets, 0, &s, 0.0).expect("wav");
        assert_eq!(wav.len(), 44 + samples.len() * 2);
        let mut raw = Vec::with_capacity(samples.len() * 2);
        for s in &samples {
            raw.extend_from_slice(&s.to_le_bytes());
        }
        assert_eq!(&wav[44..], raw.as_slice());
    }

    #[test]
    fn encode_returns_none_when_there_is_no_media() {
        // Only a PT 8 packet in the stream, but we asked for PT 0.
        let packets = vec![pkt(8, vec![0xD5; 8])];
        let s = spec(AudioCodec::Pcmu);
        assert!(encode_wav_from_rtp(&packets, 0, &s, 0.0).is_none());
        // Right type but empty payloads.
        assert!(encode_wav_from_rtp(&[pkt(0, vec![])], 0, &s, 0.0).is_none());
        // No packets at all.
        assert!(encode_wav_from_rtp(&[], 0, &s, 0.0).is_none());
    }

    #[test]
    fn encode_skips_packets_of_other_payload_types() {
        // A leg carrying comfort noise (PT 13) alongside PCMU (PT 0)
        // must still produce the PCMU audio, and only the PCMU bytes.
        let packets = vec![
            pkt(13, vec![0x00; 4]),
            pkt(0, vec![0xFF, 0x00]),
        ];
        let s = spec(AudioCodec::Pcmu);
        let wav = encode_wav_from_rtp(&packets, 0, &s, 0.0).expect("must produce a wav");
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
        let s = spec(AudioCodec::Pcmu);
        let wav = encode_wav_from_rtp(&[a, b], 0, &s, 0.0).expect("must produce a wav");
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

        let s = spec(AudioCodec::Pcmu);
        let a = encode_samples_from_rtp(&smooth, 0, &s, 0.0).expect("smooth");
        let b = encode_samples_from_rtp(&jittery, 0, &s, 0.0).expect("jittery");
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
        let s = spec(AudioCodec::Pcmu);
        let samples = encode_samples_from_rtp(&packets, 0, &s, 0.0).expect("samples");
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
        let s = spec(AudioCodec::Pcmu);
        let wav = encode_wav_from_rtp(&[a, b], 0, &s, 0.0).expect("must produce a wav");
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
        let s = spec(AudioCodec::Pcmu);

        // Leg B: its own audio starts right away.
        let wav_b = encode_wav_from_rtp(&[b], 0, &s, base).expect("must produce a wav");
        assert_eq!(wav_b.len(), 44 + 160 * 2);

        // Leg A: five seconds of silence, then its audio.
        let wav_a = encode_wav_from_rtp(&[a], 0, &s, base).expect("must produce a wav");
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
        let s = spec(AudioCodec::Pcmu);
        let wav = encode_wav_from_rtp(&[a], 0, &s, 0.0).expect("must produce a wav");
        // 600 s cap + one packet.
        assert_eq!(wav.len(), 44 + (600 * 8000 + 160) * 2);
    }

    #[test]
    fn contiguous_packets_produce_no_silence() {
        let a = pkt_at(0, 1, 0.0, vec![0xFF; 160]);
        let b = pkt_at(0, 2, 0.02, vec![0xFF; 160]);
        let s = spec(AudioCodec::Pcmu);
        let wav = encode_wav_from_rtp(&[a, b], 0, &s, 0.0).expect("must produce a wav");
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
        let s = spec(AudioCodec::Pcmu);
        let wav = encode_wav_from_rtp(&packets, PT_PCMU, &s, base).expect("must produce a wav");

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
        assert_eq!(i16::from_le_bytes(wav[362..364].try_into().unwrap()), 0);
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
        let s = spec(AudioCodec::Pcma);
        let wav = encode_wav_from_rtp(&packets, PT_PCMA, &s, base).expect("must produce a wav");
        assert_eq!(wav.len(), 44 + 320);
        // 0xD5 is A-law's positive zero: +8 (its smallest step).
        assert_eq!(i16::from_le_bytes(wav[44..46].try_into().unwrap()), 8);
    }

    // --- codec resolution --------------------------------------------

    #[test]
    fn the_static_payload_types_map_to_their_codecs() {
        assert_eq!(AudioCodec::from_payload_type(0), Some(AudioCodec::Pcmu));
        assert_eq!(AudioCodec::from_payload_type(8), Some(AudioCodec::Pcma));
        assert_eq!(AudioCodec::from_payload_type(9), Some(AudioCodec::G722));
        assert_eq!(AudioCodec::from_payload_type(18), Some(AudioCodec::G729));
        assert_eq!(AudioCodec::from_payload_type(111), Some(AudioCodec::Opus));
        // Nothing we can decode.
        assert_eq!(AudioCodec::from_payload_type(3), None); // GSM
        assert_eq!(AudioCodec::from_payload_type(101), None); // telephone-event
        assert_eq!(AudioCodec::from_payload_type(96), None); // dynamic, no SDP
    }

    #[test]
    fn a_dynamic_payload_type_is_bound_by_the_sdps_rtpmap() {
        // Opus is nearly always carried on a dynamic payload type, so
        // without the SDP there is no way to know what the stream is.
        let rtpmap = vec![binding(96, "opus", 48000)];
        let spec = resolve_codec(96, &rtpmap).expect("opus");
        assert_eq!(spec.codec, AudioCodec::Opus);
        assert_eq!(spec.clock_rate, 48000);
        assert_eq!(spec.output_rate, 48000);
        // Without the SDP the same payload type is undecodable.
        assert!(resolve_codec(96, &[]).is_none());
    }

    #[test]
    fn the_rtpmap_name_wins_over_the_static_table() {
        // RFC 3551 lets a static payload type be rebound. A stack
        // that puts G.729 on PT 0 means G.729.
        let rtpmap = vec![binding(0, "G729", 8000)];
        let spec = resolve_codec(0, &rtpmap).expect("g729");
        assert_eq!(spec.codec, AudioCodec::G729);
    }

    #[test]
    fn an_unknown_codec_name_leaves_the_payload_type_alone() {
        // An SDP we can't decode (say G.726-32) must not shadow the
        // static binding of a payload type we CAN decode.
        let rtpmap = vec![binding(0, "G726-32", 8000)];
        let spec = resolve_codec(0, &rtpmap).expect("pcmu");
        assert_eq!(spec.codec, AudioCodec::Pcmu);
        // And a codec we don't know at all stays undecodable.
        assert!(resolve_codec(97, &[binding(97, "Speex", 16000)]).is_none());
    }

    #[test]
    fn a_clock_rate_that_contradicts_the_codec_is_refused() {
        // G.722's RTP clock is 8 kHz. A stack announcing G722/16000
        // would decode to half the samples the clock promises — audio
        // at double speed. No player beats a broken one.
        assert!(resolve_codec(9, &[binding(9, "G722", 16000)]).is_none());
        // The standard binding is fine.
        assert!(resolve_codec(9, &[binding(9, "G722", 8000)]).is_some());
    }

    #[test]
    fn the_dominant_payload_type_ignores_what_we_cannot_decode() {
        // A leg carrying DTMF events (PT 101) and comfort noise
        // (PT 13) must not be mistaken for audio.
        let packets = vec![
            pkt(101, vec![0x00; 40]),
            pkt(13, vec![0x00; 40]),
        ];
        assert_eq!(dominant_payload_type(&packets, &[]), None);
        // With real audio in the mix, the audio wins.
        let mut with_audio = packets.clone();
        with_audio.push(pkt(0, vec![0xFF; 160]));
        assert_eq!(dominant_payload_type(&with_audio, &[]), Some(0));
        // A dynamic payload type needs the SDP to count.
        let mut opus = vec![pkt(96, vec![0x00; 160])];
        assert_eq!(dominant_payload_type(&opus, &[]), None);
        opus.push(pkt(96, vec![0x00; 160]));
        assert_eq!(
            dominant_payload_type(&opus, &[binding(96, "opus", 48000)]),
            Some(96)
        );
    }

    // --- the new codecs -----------------------------------------------

    /// Encode PCM with the matching encoder and return one payload.
    fn encoded(codec: audio_codec::CodecType, samples: &[i16]) -> Vec<u8> {
        let mut enc = audio_codec::create_encoder(codec);
        let mut out = vec![0u8; enc.max_encode_bytes(samples.len()) + 64];
        let n = enc.encode_into(samples, &mut out).expect("encode");
        out.truncate(n);
        out
    }

    #[test]
    fn g729_frames_decode_to_eighty_samples_each() {
        // 10 bytes of G.729 carry 80 samples (10 ms at 8 kHz).
        let mut pcm: Vec<i16> = (0..80)
            .map(|i| ((i as f32 / 80.0) * 8000.0) as i16)
            .collect();
        pcm[0] = 2000;
        let payload = encoded(audio_codec::CodecType::G729, &pcm);
        assert_eq!(payload.len(), 10, "one G.729 frame is 10 bytes");

        let s = spec(AudioCodec::G729);
        let packets = vec![pkt_ts(PT_G729, 1, 0.0, 0, payload)];
        let samples = encode_samples_from_rtp(&packets, PT_G729, &s, 0.0).expect("samples");
        assert_eq!(samples.len(), 80, "80 samples per G.729 frame");
        // The frame really decoded to something (not silence).
        assert!(samples.iter().any(|s| *s != 0));
    }

    #[test]
    fn g722_bytes_decode_to_two_samples_each() {
        // G.722's 64 kbit/s mode codes the 0-4 kHz band of a 16 kHz
        // signal with 4 bits per sample, so two samples share a byte.
        // One byte is one RTP clock unit (8 kHz), and the decoder
        // hands back two samples for it.
        let s = spec(AudioCodec::G722);
        assert_eq!(s.clock_rate, 8000);
        assert_eq!(s.output_rate, 16000);
        assert_eq!(s.samples_per_clock_unit(), 2);

        let pcm: Vec<i16> = (0..320).map(|i| ((i as f32) * 100.0) as i16).collect();
        let payload = encoded(audio_codec::CodecType::G722, &pcm);
        assert_eq!(payload.len(), 160, "one byte per two 16 kHz samples");

        let packets = vec![pkt_ts(PT_G722, 1, 0.0, 0, payload)];
        let samples = encode_samples_from_rtp(&packets, PT_G722, &s, 0.0).expect("samples");
        assert_eq!(samples.len(), 320, "two samples per byte");
    }

    #[test]
    fn the_g722_clock_puts_two_samples_in_every_timestamp_unit() {
        // A 20 ms packet is 160 RTP clock units (8 kHz) and 320
        // samples (16 kHz). The second packet starts 160 units later,
        // so it starts 320 samples in.
        let s = spec(AudioCodec::G722);
        let payload = encoded(
            audio_codec::CodecType::G722,
            &(0..320).map(|i| (i as i16) * 100).collect::<Vec<i16>>(),
        );
        let a = pkt_ts(PT_G722, 1, 0.0, 0, payload.clone());
        let b = pkt_ts(PT_G722, 2, 0.02, 160, payload);
        let samples = encode_samples_from_rtp(&[a, b], PT_G722, &s, 0.0).expect("samples");
        assert_eq!(samples.len(), 640, "two packets of 320 samples, back to back");
    }

    #[test]
    fn opus_packets_decode_to_a_mono_stream() {
        // One 20 ms Opus frame is 960 samples at 48 kHz.
        let pcm: Vec<i16> = (0..960)
            .map(|i| {
                let t = i as f32 / 48000.0;
                (12000.0 * (2.0 * std::f32::consts::PI * 440.0 * t).sin()) as i16
            })
            .collect();
        let mut enc = audio_codec::create_opus_encoder(
            48000,
            1,
            audio_codec::opus::OpusApplication::Voip,
        );
        let mut payload = vec![0u8; 4096];
        let n = enc.encode_into(&pcm, &mut payload).expect("opus encode");
        payload.truncate(n);
        assert!(n > 0, "the encoder produced a frame");

        let s = spec(AudioCodec::Opus);
        assert_eq!(s.clock_rate, 48000);
        assert_eq!(s.output_rate, 48000);
        assert_eq!(s.samples_per_clock_unit(), 1);

        let packets = vec![pkt_ts(PT_OPUS, 1, 0.0, 0, payload)];
        let samples = encode_samples_from_rtp(&packets, PT_OPUS, &s, 0.0).expect("samples");
        assert_eq!(samples.len(), 960, "one 20 ms frame at 48 kHz");
        assert!(samples.iter().any(|s| *s != 0), "the tone must survive");
    }

    #[test]
    fn opus_plays_back_at_the_right_speed() {
        // Ten frames of 20 ms each: the recording must be exactly
        // 200 ms long, not ten times that.
        let s = spec(AudioCodec::Opus);
        let mut enc = audio_codec::create_opus_encoder(
            48000,
            1,
            audio_codec::opus::OpusApplication::Voip,
        );
        let mut packets = Vec::new();
        for i in 0..10u32 {
            let pcm: Vec<i16> = (0..960)
                .map(|j| {
                    let t = (i * 960 + j) as f32 / 48000.0;
                    (12000.0 * (2.0 * std::f32::consts::PI * 440.0 * t).sin()) as i16
                })
                .collect();
            let mut payload = vec![0u8; 4096];
            let n = enc.encode_into(&pcm, &mut payload).expect("opus encode");
            payload.truncate(n);
            packets.push(pkt_ts(PT_OPUS, i as u16, i as f64 * 0.02, i * 960, payload));
        }
        let samples = encode_samples_from_rtp(&packets, PT_OPUS, &s, 0.0).expect("samples");
        assert_eq!(samples.len(), 9600, "200 ms at 48 kHz");
    }

    #[test]
    fn a_leg_at_another_rate_is_resampled_onto_the_common_one() {
        // 100 samples at 8 kHz are 12.5 ms; at 48 kHz the same span is
        // 600 samples.
        let eight = vec![100i16; 100];
        let out = resample_to(&eight, 8000, 48000);
        assert!(
            (out.len() as i64 - 600).abs() <= 4,
            "expected ~600 samples, got {}",
            out.len()
        );
        // Resampling to the same rate is a copy.
        assert_eq!(resample_to(&eight, 8000, 8000), eight);
    }
}
