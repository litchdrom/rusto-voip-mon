//! RTP packet extraction + jitter / MOS computation from the
//! on-disk pcap archive.
//!
//! Used by the CDR detail page to drive the MOS / jitter timeline
//! chart that sits below the call-flow diagram. The merged pcap
//! the caller already decompressed for SIP parsing contains the
//! full-duplex RTP stream as UDP packets on the negotiated media
//! ports — same `etherparse`-based pcap walker as
//! `sip_pcap.rs`, but we look for *every* UDP packet whose
//! payload looks like RTP (version field == 2, CSRC/extension
//! header length accounted for) instead of restricting to SIP
//! ports.
//!
//! Two metrics are computed per second of media:
//!
//! * **Jitter** — RFC 3550 §6.4.1 smoothed interarrival jitter,
//!   `J(i) = J(i-1) + (|D(i-1,i)| - J(i-1)) / 16`, where
//!   `D(i,j) = |(Rj - Ri) - (Sj - Si)|`. The RTP-clock rate
//!   for converting sample-deltas to milliseconds is **estimated
//!   from the data** (median samples-per-ms over the first
//!   ~30 packets of the dominant SSRC) instead of being
//!   hardcoded — the stream is almost always 8 kHz (PCMA/PCMU/
//!   G.729) or 48 kHz (Opus), but 16 kHz (G.722) and 32 kHz
//!   (G.722.1) exist and a hardcoded 8 kHz produces 2×–4×
//!   off-scale jitter values for them.
//! * **MOS** — Simplified E-model. `R = 93.2 - 2.5*loss_pct -
//!   jitter_ms/10`. Clamped to [1, 5]. This isn't a full
//!   ITU-T G.107 implementation (no latency, no codec-specific
//!   equipment impairment factor) but it tracks the same
//!   intuition: loss and jitter degrade the listening
//!   experience, and the relationship is roughly linear at the
//!   scales that matter for an operator eyeballing a chart.
//!
//! Both directions are filtered to their **dominant SSRC**
//! before jitter is computed — a SIP call typically carries
//! audio + DTMF `telephone-event` + comfort noise as separate
//! streams from the same sender, each with its own clock and
//! timestamps. Mixing streams into a single jitter calculation
//! produces garbage `D(i,j)` values that the 1/16 smoother
//! absorbs slowly and corrupts the running jitter for many
//! seconds after the offending packet.
//!
//! Out-of-order packets (RTP timestamp went backwards relative
//! to the previous accepted packet on the same stream) are
//! **skipped from jitter calculation** rather than being
//! absorbed. `wrapping_sub` produces a huge negative `D` value
//! for these; without the skip, RFC 3550's 1/16 smoother
//! multiplies that into the running jitter for ~16 subsequent
//! packets before settling back down.
//!
//! Output is bucketed by 1-second windows by default. For a
//! typical 60-second call that's 60 buckets × 2 directions
//! ≈ 240 floats — comfortably within JS chart data size limits.

use etherparse::SlicedPacket;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::IpAddr;

/// One RTP packet as decoded from the wire. Holds just enough
/// state to compute jitter / loss / MOS — no payload decode.
#[derive(Debug, Clone)]
pub struct RtpPacket {
    /// Wall-clock arrival time in seconds since the pcap's
    /// own epoch (1970-01-01 UTC). Subtracting the first
    /// packet's value per direction gives the bucket
    /// offsets we render on the chart.
    pub arrival_secs: f64,
    /// RTP timestamp from the packet header (32-bit, in the
    /// sender's clock units). Used for RFC 3550 jitter.
    pub rtp_ts: u32,
    /// RTP sequence number — captured for future loss
    /// analysis but not currently used by the jitter path.
    pub seq: u16,
    /// SSRC so we can split multiplexed streams.
    pub ssrc: u32,
    /// Source IP — used to figure out which leg the packet
    /// belongs to (caller→callee vs callee→caller).
    pub src_ip: IpAddr,
    /// RTP payload type (the low 7 bits of the second header byte).
    /// 0 = PCMU (G.711 µ-law), 8 = PCMA (G.711 A-law). These two are
    /// the only payload types we can turn back into playable audio
    /// without a codec library — see `cdr::wav`.
    pub payload_type: u8,
    /// Media payload bytes, i.e. everything after the RTP header
    /// (fixed header + CSRC list + extension). For G.711 this is
    /// one byte per audio sample.
    pub payload: Vec<u8>,
}

/// One second of aggregate statistics for one direction.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RtpStatsBucket {
    /// Seconds since the first packet of this direction.
    pub time_offset_secs: f64,
    /// RFC 3550 smoothed jitter, in milliseconds, averaged
    /// across packets in this bucket.
    pub jitter_ms: f64,
    /// Loss percentage for packets *expected* in this bucket
    /// (based on the previous bucket's packet rate) but
    /// missing. 0.0..=100.0.
    pub loss_pct: f64,
    /// MOS LQO estimate (1.0..=5.0). Simplified E-model.
    pub mos: f32,
    /// Number of packets received in this bucket.
    pub packet_count: u32,
}

/// Per-direction RTP stats for one call. Both vectors share the
/// same length — the i-th element of each is the same time
/// offset on the A→B and B→A legs.
#[derive(Debug, Clone)]
pub struct RtpStatsByDirection {
    pub a_to_b: Vec<RtpStatsBucket>,
    pub b_to_a: Vec<RtpStatsBucket>,
    /// Offset (seconds) of the first A→B packet from the call's
    /// common time zero. The media timeline, the spectrogram and the
    /// playback marker all measure from that same zero, so this is
    /// where the A leg's audio starts on the timeline.
    pub a_start_secs: f64,
    /// Offset (seconds) of the first B→A packet from the common time
    /// zero — where the B leg's audio starts.
    pub b_start_secs: f64,
    /// Where the A leg's media ends on the shared timeline — the
    /// arrival time of its last packet, from the common time zero.
    pub a_end_secs: f64,
    /// Where the B leg's media ends on the shared timeline.
    pub b_end_secs: f64,
    /// Span (seconds) of the media: last packet minus the common time
    /// zero.
    pub duration_secs: f64,
}

/// Walk a pcap byte buffer (Ethernet-framed, same format the
/// SIP parser reads) and pull out every RTP-shaped UDP packet.
/// Non-UDP / non-RTP packets are skipped silently — the SIP
/// traffic in the same archive doesn't match the RTP shape and
/// falls through cleanly.
pub fn parse_rtp_packets_from_pcap(pcap_bytes: &[u8]) -> Vec<RtpPacket> {
    const PCAP_MAGIC_LE: u32 = 0xa1b2_c3d4;
    const PCAP_MAGIC_BE: u32 = 0xd4c3_b2a1;
    const LINKTYPE_ETHERNET: u32 = 1;

    if pcap_bytes.len() < 24 {
        return Vec::new();
    }
    let magic = u32::from_ne_bytes(pcap_bytes[0..4].try_into().unwrap());
    let little_endian = match magic {
        PCAP_MAGIC_LE => true,
        PCAP_MAGIC_BE => false,
        _ => return Vec::new(),
    };
    let read_u32 = |b: &[u8]| -> u32 {
        if little_endian {
            u32::from_le_bytes(b.try_into().unwrap())
        } else {
            u32::from_be_bytes(b.try_into().unwrap())
        }
    };
    if read_u32(&pcap_bytes[20..24]) != LINKTYPE_ETHERNET {
        return Vec::new();
    }

    let mut out: Vec<RtpPacket> = Vec::new();
    let mut cursor: usize = 24;
    while cursor + 16 <= pcap_bytes.len() {
        let ts_sec = read_u32(&pcap_bytes[cursor..cursor + 4]);
        let ts_usec = read_u32(&pcap_bytes[cursor + 4..cursor + 8]);
        let incl_len = read_u32(&pcap_bytes[cursor + 8..cursor + 12]) as usize;
        cursor += 16;
        if cursor + incl_len > pcap_bytes.len() {
            break;
        }
        let packet = &pcap_bytes[cursor..cursor + incl_len];
        cursor += incl_len;

        let parsed = match SlicedPacket::from_ethernet(packet) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let net = match parsed.net {
            Some(n) => n,
            None => continue,
        };
        let transport = match parsed.transport {
            Some(t) => t,
            None => continue,
        };
        let payload = match transport {
            etherparse::TransportSlice::Udp(u) => u.payload(),
            _ => continue,
        };
        let src_ip = match &net {
            etherparse::NetSlice::Ipv4(ip) => IpAddr::V4(ip.header().source_addr()),
            etherparse::NetSlice::Ipv6(ip) => IpAddr::V6(ip.header().source_addr()),
            _ => continue,
        };

        // RTP packet shape: byte 0 high two bits == 2 (version),
        // payload length >= 12 bytes (fixed header).
        if payload.len() < 12 {
            continue;
        }
        if (payload[0] >> 6) != 2 {
            continue;
        }
        // CSRC count + extension header can extend the fixed
        // header; we don't care about either here but we need
        // the right rtp_ts offset.
        let csrc_count = (payload[0] & 0x0f) as usize;
        let extension_bit = (payload[0] & 0x10) != 0;
        let mut header_len = 12 + csrc_count * 4;
        if extension_bit {
            // Extension header length is in 32-bit words at offset
            // header_len + 2 (after the profile-specific 16-bit
            // id). Add 4 bytes (id+length) + length*4 more.
            if payload.len() < header_len + 4 {
                continue;
            }
            let ext_len_words = u16::from_be_bytes(
                payload[header_len + 2..header_len + 4].try_into().unwrap(),
            ) as usize;
            header_len += 4 + ext_len_words * 4;
        }
        if payload.len() < header_len {
            continue;
        }
        let seq = u16::from_be_bytes(payload[2..4].try_into().unwrap());
        let rtp_ts = u32::from_be_bytes(payload[4..8].try_into().unwrap());
        let ssrc = u32::from_be_bytes(payload[8..12].try_into().unwrap());
        // Payload type is the low 7 bits of byte 1; the top bit is
        // the marker flag. Bit 7 of byte 0 (the padding bit) means
        // the last payload byte is padding and must not be treated
        // as audio.
        let payload_type = payload[1] & 0x7f;
        let mut media = &payload[header_len..];
        // Strip RTP padding: the padding bit in byte 0 says the last
        // byte of the payload counts the padding length, and that many
        // trailing bytes are padding, not media.
        if payload[0] & 0x20 != 0 {
            if let Some(&pad_len) = media.last() {
                let pad = pad_len as usize;
                if pad > 0 && pad <= media.len() {
                    media = &media[..media.len() - pad];
                }
            }
        }

        out.push(RtpPacket {
            arrival_secs: ts_sec as f64 + ts_usec as f64 / 1_000_000.0,
            rtp_ts,
            seq,
            ssrc,
            src_ip,
            payload_type,
            payload: media.to_vec(),
        });
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtpDirection {
    AtoB,
    BtoA,
}

/// Parse RTP packets, then bucket by direction and time.
///
/// `split_fn(src_ip)` returns `AtoB` if the packet belongs to
/// the caller→callee leg, `BtoA` for the reverse. VoIPmonitor's
/// `a_saddr` / `b_saddr` are the typical anchors — pass a
/// closure that compares the src_ip to the call's signalling
/// IPs.
///
/// Returns empty vectors when the input is empty or the
/// direction split produces no packets on one side.
pub fn compute_rtp_stats(
    packets: Vec<RtpPacket>,
    split_fn: impl Fn(IpAddr) -> RtpDirection,
    bucket_secs: u32,
) -> RtpStatsByDirection {
    if packets.is_empty() {
        return RtpStatsByDirection {
            a_to_b: Vec::new(),
            b_to_a: Vec::new(),
            a_start_secs: 0.0,
            b_start_secs: 0.0,
            a_end_secs: 0.0,
            b_end_secs: 0.0,
            duration_secs: 0.0,
        };
    }
    let bucket_secs = bucket_secs.max(1) as f64;

    // Common time zero: the first RTP packet of the whole call. Both
    // directions are measured from it, so the two curves, the
    // spectrogram and the playback marker all share one clock. The
    // older per-direction zero made the B→A curve drift against the
    // A→B one whenever the two legs started a few hundred
    // milliseconds apart — which is the normal case, since the
    // answerer's first packet always trails the caller's.
    let base_secs = packets
        .iter()
        .map(|p| p.arrival_secs)
        .fold(f64::INFINITY, f64::min);
    let last_secs = packets
        .iter()
        .map(|p| p.arrival_secs)
        .fold(f64::NEG_INFINITY, f64::max);
    let duration_secs = (last_secs - base_secs).max(0.0);

    // Split first so the per-direction start offset is the first
    // packet of that direction, measured from the common zero.
    let mut a_to_b: Vec<RtpPacket> = Vec::new();
    let mut b_to_a: Vec<RtpPacket> = Vec::new();
    for p in packets {
        match split_fn(p.src_ip) {
            RtpDirection::AtoB => a_to_b.push(p),
            RtpDirection::BtoA => b_to_a.push(p),
        }
    }

    let (a, a_start_secs, a_end_secs) = bucket_one_direction(a_to_b, bucket_secs, base_secs);
    let (b, b_start_secs, b_end_secs) = bucket_one_direction(b_to_a, bucket_secs, base_secs);
    RtpStatsByDirection {
        a_to_b: a,
        b_to_a: b,
        a_start_secs,
        b_start_secs,
        a_end_secs,
        b_end_secs,
        duration_secs,
    }
}

/// Estimate the RTP clock rate (Hz) from a sorted-by-arrival
/// packet sequence. Computes `d_rtp_samples / d_arrival_ms`
/// for each consecutive pair over the first ~30 packets and
/// returns the median in Hz. Falls back to 8000 Hz (safe
/// narrowband default) if no usable deltas are found.
///
/// The median is what makes this robust against a noisy start
/// of stream — the first packet of a sender often has no
/// established pacing, and a single reorder event would skew
/// a mean badly.
fn estimate_clock_rate_hz(packets: &[RtpPacket]) -> f64 {
    // Sample up to the first 30 packets. `min(30)` first so a
    // single-packet stream (n=1) gives sample_window=1 — the
    // earlier `.max(2)` would happily return 2 here and then
    // `packets[..2]` panic with "range end index 2 out of range
    // for slice of length 1" the moment a call has only one
    // RTP packet recorded (e.g. a one-way audio failure path or
    // a caller that hung up before media flowed).
    let sample_window = packets.len().min(30);
    if sample_window < 2 {
        // Need a pair to compute a delta. Fall back to the safe
        // narrowband default — the chart code path already treats
        // this estimate as a hint, not a contract.
        return 8_000.0;
    }
    let mut rates: Vec<f64> = Vec::new();
    for w in packets[..sample_window].windows(2) {
        let d_arr_ms = (w[1].arrival_secs - w[0].arrival_secs) * 1000.0;
        let d_rtp = (w[1].rtp_ts as i64).wrapping_sub(w[0].rtp_ts as i64) as f64;
        // Reject obviously bogus deltas: zero/negative arrival
        // gaps (out-of-order pair), backwards RTP timestamps
        // (reorder), or implausibly large samples-per-ms
        // (> 50 samples/ms = > 50 kHz clock — catches us
        // accidentally capturing two unrelated streams).
        if d_arr_ms > 0.0 && d_rtp > 0.0 && d_rtp < 50_000.0 {
            rates.push(d_rtp / d_arr_ms);
        }
    }
    if rates.is_empty() {
        return 8000.0;
    }
    rates.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    // rates is in samples-per-ms; convert to Hz.
    rates[rates.len() / 2] * 1000.0
}

/// Compute per-second jitter / loss / MOS for one direction's
/// packets. Filters to the dominant SSRC, estimates the clock
/// rate from the data, and skips reorder events before
/// computing RFC 3550 jitter.
///
/// `base_secs` is the call's **common** time zero — the arrival time
/// of the first RTP packet of the whole call. Every bucket is
/// measured from it, so both directions land on one shared clock:
/// the media timeline, the spectrogram and the playback marker all
/// use that same axis.
///
/// Returns the buckets plus this direction's own start and end
/// offsets from the common zero (0.0 when the direction has no
/// packets). The span between the two is the leg's RTP duration —
/// the two legs of a call routinely differ (one side answers late,
/// one side hangs up first) and the panel shows both.
fn bucket_one_direction(
    mut packets: Vec<RtpPacket>,
    bucket_secs: f64,
    base_secs: f64,
) -> (Vec<RtpStatsBucket>, f64, f64) {
    if packets.is_empty() {
        return (Vec::new(), 0.0, 0.0);
    }
    // Sort by wall-clock arrival — pcap record headers are
    // mostly monotonic but not guaranteed across SSRCs.
    packets.sort_by(|a, b| a.arrival_secs.partial_cmp(&b.arrival_secs).unwrap_or(Ordering::Equal));

    // Dominant SSRC selection. Jitter must be computed on a
    // single clock stream — a SIP call typically carries audio
    // + DTMF `telephone-event` + comfort noise as separate
    // streams from the same sender, each with its own clock
    // and timestamps. Mixing them produces garbage `D(i,j)`
    // values (one packet from stream A followed by one from
    // stream B has no meaningful |Δr - Δs|) that RFC 3550's
    // 1/16 smoother absorbs slowly and corrupts the running
    // jitter for many seconds.
    let mut ssrc_counts: HashMap<u32, u32> = HashMap::new();
    for p in &packets {
        *ssrc_counts.entry(p.ssrc).or_insert(0) += 1;
    }
    let dominant_ssrc = ssrc_counts
        .into_iter()
        .max_by_key(|&(_, n)| n)
        .map(|(s, _)| s)
        .unwrap_or(0);
    packets.retain(|p| p.ssrc == dominant_ssrc);
    if packets.is_empty() {
        return (Vec::new(), 0.0, 0.0);
    }

    let clock_hz = estimate_clock_rate_hz(&packets);
    let t0 = packets[0].arrival_secs;
    // Where this direction's media starts on the shared timeline.
    let start_offset_secs = (t0 - base_secs).max(0.0);
    // ... and where it ends.
    let end_offset_secs = (packets[packets.len() - 1].arrival_secs - base_secs).max(0.0);

    // Group packets by bucket index.
    let mut buckets: Vec<Vec<&RtpPacket>> = Vec::new();
    for p in &packets {
        let offset = p.arrival_secs - base_secs;
        let idx = (offset / bucket_secs).floor() as usize;
        while buckets.len() <= idx {
            buckets.push(Vec::new());
        }
        buckets[idx].push(p);
    }

    // RFC 3550 jitter state.
    let mut prev_arrival: Option<f64> = None;
    let mut prev_rtp_ts: Option<i64> = None;
    let mut jitter_ms: f64 = 0.0;

    // Per-bucket aggregation.
    let mut out = Vec::with_capacity(buckets.len());
    for (idx, group) in buckets.iter().enumerate() {
        if group.is_empty() {
            continue;
        }
        // Walk packets in arrival order so the running jitter
        // is the *live* jitter at the end of the bucket (not a
        // per-bucket recompute that loses continuity).
        let mut bucket_jitter_sum = 0.0;
        let mut bucket_jitter_n = 0u32;
        for p in group {
            // Reorder / wrap guard: skip packets whose RTP
            // timestamp went backwards relative to the previous
            // *accepted* packet on the same stream. RFC 3550's
            // `wrapping_sub` produces a huge negative `D` for
            // these; after |·| that's a huge positive diff that
            // the 1/16 smoother multiplies into the running
            // jitter for ~16 subsequent packets. By skipping
            // the offending packet entirely (and not advancing
            // `prev_rtp_ts`), the next in-order packet picks up
            // exactly where the last accepted one left off.
            let accepted = if let (Some(r0), Some(s0)) = (prev_arrival, prev_rtp_ts) {
                let d_arrival_ms = (p.arrival_secs - r0) * 1000.0;
                let d_rtp = (p.rtp_ts as i64).wrapping_sub(s0) as f64;
                if d_rtp < 0.0 {
                    false
                } else {
                    let d_rtp_ms = d_rtp * (1000.0 / clock_hz);
                    let diff = (d_arrival_ms - d_rtp_ms).abs();
                    jitter_ms += (diff - jitter_ms) / 16.0;
                    true
                }
            } else {
                true
            };
            if accepted {
                prev_arrival = Some(p.arrival_secs);
                prev_rtp_ts = Some(p.rtp_ts as i64);
                bucket_jitter_sum += jitter_ms;
                bucket_jitter_n += 1;
            }
        }

        let avg_jitter_ms = if bucket_jitter_n > 0 {
            bucket_jitter_sum / bucket_jitter_n as f64
        } else {
            0.0
        };

        // Loss: how many packets did we expect in this bucket
        // based on the previous bucket's rate? For a fresh
        // direction with no prior bucket, report 0.
        let loss_pct = if idx > 0 && !buckets[idx - 1].is_empty() {
            let prev_count = buckets[idx - 1].len();
            if prev_count == 0 {
                0.0
            } else {
                let expected = prev_count as f64;
                let got = group.len() as f64;
                ((expected - got) / expected * 100.0).max(0.0)
            }
        } else {
            0.0
        };

        // MOS estimate. `R = 93.2 - 2.5*loss_pct - jitter_ms/10`.
        // R is clamped to [0, 100] before the cubic — the
        // 1 + 0.035R + R(R-60)(100-R)·7e-6 conversion is only
        // valid inside that range; outside it produces values
        // > 5 that the final clamp would push up to 5,
        // defeating the purpose. R<0 → MOS=1, R>100 → MOS≈4.5.
        let r_raw = 93.2_f32 - 2.5 * loss_pct as f32 - (avg_jitter_ms / 10.0) as f32;
        let mos = if r_raw <= 0.0 {
            1.0
        } else if r_raw >= 100.0 {
            4.5
        } else {
            (1.0 + 0.035 * r_raw
                + r_raw * (r_raw - 60.0) * (100.0 - r_raw) * 7e-6)
                .clamp(1.0, 5.0)
        };

        out.push(RtpStatsBucket {
            time_offset_secs: idx as f64 * bucket_secs,
            jitter_ms: avg_jitter_ms,
            loss_pct,
            mos,
            packet_count: group.len() as u32,
        });
    }
    (out, start_offset_secs, end_offset_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// Minimal Ethernet/IPv4/UDP/RTP packet builder for tests.
    /// Mirrors the structure of the SIP pcap test helper but
    /// stamps the payload as RTP (version=2, no padding, no
    /// extensions, no CSRCs).
    fn build_rtp_pcap(packets: &[RtpPacket]) -> Vec<u8> {
        let mut pcap = Vec::new();
        // pcap global header
        pcap.extend_from_slice(&0xa1b2c3d4_u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&1u32.to_le_bytes());

        for p in packets {
            // RTP payload (12 bytes minimum): V=2 P=0 X=0 CC=0
            // M=0 PT=0, seq, ts, ssrc.
            let mut rtp = Vec::with_capacity(12);
            rtp.push(0x80); // version=2, P=0, X=0, CC=0
            rtp.push(0x00); // M=0, PT=0
            rtp.extend_from_slice(&p.seq.to_be_bytes());
            rtp.extend_from_slice(&p.rtp_ts.to_be_bytes());
            rtp.extend_from_slice(&p.ssrc.to_be_bytes());
            // 160 bytes of fake payload — enough that we can
            // tell the parser isn't short-circuiting on the
            // length check.
            rtp.extend_from_slice(&[0u8; 160]);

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
            let src_bytes = match p.src_ip {
                IpAddr::V4(v4) => v4.octets(),
                _ => [0; 4],
            };
            pkt.extend_from_slice(&src_bytes);
            pkt.extend_from_slice(&[10, 0, 0, 2]); // dst
            pkt.extend_from_slice(&16384u16.to_be_bytes()); // src port
            pkt.extend_from_slice(&16384u16.to_be_bytes()); // dst port
            pkt.extend_from_slice(&udp_len.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&rtp);

            // pcap record header
            let ts_sec = p.arrival_secs as u32;
            let ts_usec = ((p.arrival_secs - ts_sec as f64) * 1_000_000.0) as u32;
            pcap.extend_from_slice(&ts_sec.to_le_bytes());
            pcap.extend_from_slice(&ts_usec.to_le_bytes());
            pcap.extend_from_slice(&incl_len.to_le_bytes());
            pcap.extend_from_slice(&incl_len.to_le_bytes());
            pcap.extend_from_slice(&pkt);
        }
        pcap
    }

    fn mk_pkt(arrival: f64, rtp_ts: u32, ssrc: u32, src: [u8; 4]) -> RtpPacket {
        RtpPacket {
            arrival_secs: arrival,
            rtp_ts,
            seq: ((rtp_ts / 160) & 0xffff) as u16,
            ssrc,
            src_ip: IpAddr::V4(Ipv4Addr::from(src)),
            // The stats path doesn't care about the media; the audio
            // endpoint does and reads these off the parsed packets.
            payload_type: 0,
            payload: Vec::new(),
        }
    }

    #[test]
    fn parse_rtp_extracts_packets_and_skips_non_rtp() {
        let packets = vec![
            mk_pkt(0.0, 0, 0xdeadbeef, [10, 0, 0, 1]),
            mk_pkt(0.02, 160, 0xdeadbeef, [10, 0, 0, 1]),
            mk_pkt(0.04, 320, 0xdeadbeef, [10, 0, 0, 1]),
        ];
        let mut pcap = build_rtp_pcap(&packets);
        // Mutate the last packet's RTP byte 0 to version=0 so it
        // gets skipped by the RTP-shape check.
        let last_record_start = pcap.len() - (14 + 20 + 8 + 172);
        let rtp_payload_offset = last_record_start + 16 + 14 + 20 + 8;
        pcap[rtp_payload_offset] = 0x00;
        let parsed = parse_rtp_packets_from_pcap(&pcap);
        assert_eq!(parsed.len(), 3, "non-RTP packet must be skipped");
        assert_eq!(parsed[0].ssrc, 0xdeadbeef);
        assert_eq!(parsed[0].rtp_ts, 0);
    }

    #[test]
    fn rfc3550_jitter_is_zero_for_perfectly_regular_arrivals() {
        let packets: Vec<RtpPacket> = (0..50)
            .map(|i| {
                mk_pkt(
                    i as f64 * 0.020,
                    i as u32 * 160,
                    0x1234,
                    [10, 0, 0, 1],
                )
            })
            .collect();
        let pcap = build_rtp_pcap(&packets);
        let parsed = parse_rtp_packets_from_pcap(&pcap);
        let stats = compute_rtp_stats(parsed, |_| RtpDirection::AtoB, 1);
        assert_eq!(stats.a_to_b.len(), 1, "all 50 packets in 1s bucket");
        assert!(
            stats.a_to_b[0].jitter_ms.abs() < 1e-6,
            "perfectly regular stream should have ~0 jitter, got {}",
            stats.a_to_b[0].jitter_ms
        );
        assert_eq!(stats.a_to_b[0].packet_count, 50);
    }

    #[test]
    fn rfc3550_jitter_grows_with_irregular_arrivals() {
        let mut packets: Vec<RtpPacket> = Vec::new();
        let mut arrival = 0.0_f64;
        for i in 0..60u32 {
            if i % 5 == 4 {
                arrival += 0.070;
            } else {
                arrival += 0.020;
            }
            packets.push(mk_pkt(arrival, i * 160, 0x42, [10, 0, 0, 1]));
        }
        let pcap = build_rtp_pcap(&packets);
        let parsed = parse_rtp_packets_from_pcap(&pcap);
        let stats = compute_rtp_stats(parsed, |_| RtpDirection::AtoB, 1);
        assert!(!stats.a_to_b.is_empty());
        assert!(
            stats.a_to_b[0].jitter_ms > 1.0,
            "jittery stream should have non-trivial jitter, got {}",
            stats.a_to_b[0].jitter_ms
        );
        assert!(stats.a_to_b[0].mos < 4.5);
    }

    #[test]
    fn mos_clamped_to_valid_range() {
        let mut packets: Vec<RtpPacket> = Vec::new();
        // Bucket 0: 50 packets in 1 second.
        for i in 0..50u32 {
            packets.push(mk_pkt(i as f64 * 0.02, i * 160, 0x1, [10, 0, 0, 1]));
        }
        // Bucket 1: only 10 packets (lost 40).
        for i in 0..10u32 {
            packets.push(mk_pkt(
                1.0 + i as f64 * 0.02,
                (50 + i) * 160,
                0x1,
                [10, 0, 0, 1],
            ));
        }
        let pcap = build_rtp_pcap(&packets);
        let parsed = parse_rtp_packets_from_pcap(&pcap);
        let stats = compute_rtp_stats(parsed, |_| RtpDirection::AtoB, 1);
        assert!(stats.a_to_b.len() >= 2);
        let mos_b1 = stats.a_to_b[1].mos;
        assert!(
            (1.0..=5.0).contains(&mos_b1),
            "MOS must be clamped to [1, 5], got {mos_b1}"
        );
        assert!(mos_b1 < 3.5, "80% loss should tank MOS, got {mos_b1}");
    }

    #[test]
    fn direction_split_separates_legs() {
        let packets = vec![
            mk_pkt(0.0, 0, 0x1, [10, 0, 0, 1]),
            mk_pkt(0.02, 160, 0x2, [10, 0, 0, 2]),
            mk_pkt(0.04, 320, 0x1, [10, 0, 0, 1]),
            mk_pkt(0.06, 480, 0x2, [10, 0, 0, 2]),
        ];
        let pcap = build_rtp_pcap(&packets);
        let parsed = parse_rtp_packets_from_pcap(&pcap);
        let stats = compute_rtp_stats(parsed, |ip| match ip {
            IpAddr::V4(v4) if v4.octets()[3] == 1 => RtpDirection::AtoB,
            _ => RtpDirection::BtoA,
        }, 1);
        assert_eq!(stats.a_to_b.iter().map(|b| b.packet_count).sum::<u32>(), 2);
        assert_eq!(stats.b_to_a.iter().map(|b| b.packet_count).sum::<u32>(), 2);
    }

    #[test]
    fn empty_input_yields_empty_stats() {
        let stats = compute_rtp_stats(Vec::new(), |_| RtpDirection::AtoB, 1);
        assert!(stats.a_to_b.is_empty());
        assert!(stats.b_to_a.is_empty());
    }

    /// Regression: a SIP call's dominant SSRC (audio) gets mixed
    /// with sparse DTMF (`telephone-event`) packets on a
    /// different SSRC. Jitter must be computed on the dominant
    /// stream only — the DTMF packets have wildly different
    /// timestamps and sparse pacing that would otherwise corrupt
    /// the running jitter for many seconds.
    #[test]
    fn ssrc_filter_keeps_only_dominant_stream() {
        let mut packets = Vec::new();
        // 50 audio packets on SSRC 0x1, regular 20ms cadence.
        for i in 0..50u32 {
            packets.push(mk_pkt(
                i as f64 * 0.020,
                i * 160,
                0x1,
                [10, 0, 0, 1],
            ));
        }
        // 5 DTMF packets on SSRC 0x2, sparse + weird timestamps.
        for i in 0..5u32 {
            packets.push(mk_pkt(
                0.5 + i as f64 * 0.1,
                100_000 + i * 8000,
                0x2,
                [10, 0, 0, 1],
            ));
        }
        let pcap = build_rtp_pcap(&packets);
        let parsed = parse_rtp_packets_from_pcap(&pcap);
        let stats = compute_rtp_stats(parsed, |_| RtpDirection::AtoB, 1);
        assert_eq!(stats.a_to_b.len(), 1);
        assert_eq!(
            stats.a_to_b[0].packet_count, 50,
            "DTMF packets must be filtered out"
        );
        assert!(
            stats.a_to_b[0].jitter_ms.abs() < 1.0,
            "regular audio stream should have ~0 jitter even with DTMF mixed in, got {}",
            stats.a_to_b[0].jitter_ms
        );
    }

    /// Regression: Opus / G.722 / G.722.1 use non-8 kHz clocks.
    /// Hardcoding 8 kHz produces 2×–6× off jitter values.
    /// Verifies the clock-rate estimator picks up the correct
    /// rate from the data.
    #[test]
    fn wideband_clock_rate_estimated_correctly() {
        // Opus at 48 kHz, 20ms ptime: 960 samples per packet.
        let packets: Vec<RtpPacket> = (0..50)
            .map(|i| {
                mk_pkt(
                    i as f64 * 0.020,
                    i * 960,
                    0xABCD,
                    [10, 0, 0, 1],
                )
            })
            .collect();
        let pcap = build_rtp_pcap(&packets);
        let parsed = parse_rtp_packets_from_pcap(&pcap);
        let stats = compute_rtp_stats(parsed, |_| RtpDirection::AtoB, 1);
        assert!(
            stats.a_to_b[0].jitter_ms.abs() < 1.0,
            "Opus at 48 kHz should be jitter-free with correct clock rate estimate, got {}",
            stats.a_to_b[0].jitter_ms
        );
    }

    /// Regression: out-of-order packets must not corrupt jitter.
    /// Without the skip, `wrapping_sub` produces a huge negative
    /// `D`, which after |·| becomes a huge positive diff that
    /// RFC 3550's 1/16 smoother multiplies into the running
    /// jitter for ~16 subsequent packets.
    #[test]
    fn reorder_packets_do_not_corrupt_jitter() {
        let mut packets: Vec<RtpPacket> = (0..30u32)
            .map(|i| {
                mk_pkt(
                    i as f64 * 0.020,
                    i * 160,
                    0x1,
                    [10, 0, 0, 1],
                )
            })
            .collect();
        // A late packet that belongs at arrival 0.02 (rtp_ts 160)
        // shows up at arrival 0.6 instead.
        packets.push(mk_pkt(0.6, 160, 0x1, [10, 0, 0, 1]));
        let pcap = build_rtp_pcap(&packets);
        let parsed = parse_rtp_packets_from_pcap(&pcap);
        let stats = compute_rtp_stats(parsed, |_| RtpDirection::AtoB, 1);
        assert!(
            stats.a_to_b[0].jitter_ms < 5.0,
            "reorder should not corrupt jitter, got {}",
            stats.a_to_b[0].jitter_ms
        );
    }

    /// Regression: a one-packet stream must not panic the
    /// clock-rate estimator. The earlier shape used
    /// `sample_window = packets.len().min(30).max(2)` — for
    /// n=1 that returned 2, and `packets[..2]` then panicked
    /// with "range end index 2 out of range for slice of length
    /// 1" when the call had only a single RTP packet recorded
    /// (one-way audio failure / hung up before media flowed).
    /// Estimator must now bail with the safe narrowband default.
    /// Build a pcap containing raw RTP payloads verbatim. The shared
    /// `build_rtp_pcap` helper stamps a fixed header (PT=0, no
    /// padding), so tests that need to exercise the payload type or
    /// the padding bit need to place the bytes themselves.
    fn build_raw_rtp_pcap(rtp_payloads: &[Vec<u8>]) -> Vec<u8> {
        let mut pcap = Vec::new();
        // pcap global header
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
            pkt.extend_from_slice(&[0u8; 6]); // dst mac
            pkt.extend_from_slice(&[0u8; 6]); // src mac
            pkt.extend_from_slice(&0x0800u16.to_be_bytes()); // ethertype
            pkt.push(0x45); // ipv4, 5 words of header
            pkt.push(0x00); // dscp/ecn
            pkt.extend_from_slice(&ip_total_len.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes()); // id
            pkt.extend_from_slice(&0u16.to_le_bytes()); // flags/frag
            pkt.push(64); // ttl
            pkt.push(17); // proto = UDP
            pkt.extend_from_slice(&0u16.to_be_bytes()); // checksum
            pkt.extend_from_slice(&[10, 0, 0, 1]); // src
            pkt.extend_from_slice(&[10, 0, 0, 2]); // dst
            pkt.extend_from_slice(&16384u16.to_be_bytes()); // src port
            pkt.extend_from_slice(&16384u16.to_be_bytes()); // dst port
            pkt.extend_from_slice(&udp_len.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes()); // udp checksum
            pkt.extend_from_slice(rtp);

            // pcap record header
            pcap.extend_from_slice(&(1_700_000_000u32 + i as u32).to_le_bytes());
            pcap.extend_from_slice(&0u32.to_le_bytes());
            pcap.extend_from_slice(&incl_len.to_le_bytes());
            pcap.extend_from_slice(&incl_len.to_le_bytes());
            pcap.extend_from_slice(&pkt);
        }
        pcap
    }

    /// A well-formed RTP header with the given first byte (version /
    /// padding / extension bits) and payload type.
    fn rtp_header(first_byte: u8, payload_type: u8, seq: u16) -> Vec<u8> {
        let mut rtp = Vec::with_capacity(12);
        rtp.push(first_byte);
        rtp.push(payload_type & 0x7f);
        rtp.extend_from_slice(&seq.to_be_bytes());
        rtp.extend_from_slice(&160u32.to_be_bytes()); // ts
        rtp.extend_from_slice(&0x1122_3344u32.to_be_bytes()); // ssrc
        rtp
    }

    #[test]
    fn parse_captures_payload_type_and_media_bytes() {
        // The audio endpoint needs the payload type (to pick the G.711
        // decoder) and the media bytes themselves (to decode into PCM).
        // The parser must expose both, and must strip the RTP header
        // so the payload is pure media.
        let mut rtp = rtp_header(0x80, 0, 1);
        // 4 media bytes: 0xFF is µ-law silence.
        rtp.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        let pcap = build_raw_rtp_pcap(&[rtp]);

        let packets = parse_rtp_packets_from_pcap(&pcap);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].payload_type, 0, "PT must be PCMU");
        assert_eq!(packets[0].payload, vec![0xFF, 0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn parse_reads_the_a_law_payload_type() {
        let mut rtp = rtp_header(0x80, 8, 1);
        rtp.extend_from_slice(&[0xD5, 0xD5]);
        let pcap = build_raw_rtp_pcap(&[rtp]);

        let packets = parse_rtp_packets_from_pcap(&pcap);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].payload_type, 8, "PT must be PCMA");
    }

    #[test]
    fn parse_masks_the_marker_bit_out_of_the_payload_type() {
        // Byte 1's high bit is the marker (talkstart) flag, not part
        // of the payload type. PT 0 with the marker set is still 0.
        let mut rtp = rtp_header(0x80, 0x80, 1);
        rtp.extend_from_slice(&[0xFF]);
        let pcap = build_raw_rtp_pcap(&[rtp]);

        let packets = parse_rtp_packets_from_pcap(&pcap);
        assert_eq!(packets[0].payload_type, 0);
    }

    #[test]
    fn parse_strips_rtp_padding() {
        // The padding bit (0x20 in byte 0) says the last payload byte
        // counts how many trailing bytes are padding. Those bytes are
        // NOT audio and must not be decoded as samples.
        let mut rtp = rtp_header(0xA0, 0, 1);
        // 3 media bytes + a padding count of 2 (the count byte plus
        // one more).
        rtp.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0x02]);
        let pcap = build_raw_rtp_pcap(&[rtp]);

        let packets = parse_rtp_packets_from_pcap(&pcap);
        assert_eq!(packets.len(), 1);
        assert_eq!(
            packets[0].payload.len(),
            2,
            "the 2 padding bytes must be stripped, leaving 2 media bytes"
        );
        assert_eq!(packets[0].payload, vec![0xFF, 0xFF]);
    }

    #[test]
    fn parse_strips_the_rtp_extension_header() {
        // X=1 (extension bit) with a 1-word extension. The extension
        // header is 4 bytes (profile + length) + 1 word of data.
        let mut rtp = rtp_header(0x90, 0, 1);
        rtp.extend_from_slice(&0xBEDEu16.to_be_bytes()); // profile
        rtp.extend_from_slice(&1u16.to_be_bytes()); // length in words
        rtp.extend_from_slice(&[0u8; 4]); // extension data
        rtp.extend_from_slice(&[0xFF, 0xFF]); // media
        let pcap = build_raw_rtp_pcap(&[rtp]);

        let packets = parse_rtp_packets_from_pcap(&pcap);
        assert_eq!(packets.len(), 1);
        assert_eq!(
            packets[0].payload,
            vec![0xFF, 0xFF],
            "the extension header must not be treated as media"
        );
    }

    #[test]
    fn estimate_clock_rate_single_packet_does_not_panic() {
        // The clock-rate estimator used to read `packets[..2]`
        // with sample_window = min(30).max(2) which evaluates to
        // 2 for a single-packet stream, and then panicked with
        // "range end index 2 out of range for slice of length 1"
        // when a call had only one RTP packet recorded (one-way
        // audio failure / hung up before media flowed). The
        // estimator now bails early with the safe narrowband
        // default. If we reach the assertions below, the panic
        // was avoided.
        let packets = vec![mk_pkt(0.0, 0, 0x1, [10, 0, 0, 1])];
        let pcap = build_rtp_pcap(&packets);
        let parsed = parse_rtp_packets_from_pcap(&pcap);
        let stats = compute_rtp_stats(parsed, |_| RtpDirection::AtoB, 1);
        // Just one bucket, one packet; jitter is 0 because no
        // delta exists to compute.
        assert_eq!(stats.a_to_b.len(), 1);
        assert_eq!(stats.a_to_b[0].packet_count, 1);
        assert_eq!(stats.a_to_b[0].jitter_ms, 0.0);
    }
}
