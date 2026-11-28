//! ÆTHER Voice™ push-to-talk: half-duplex voice bursts over an existing ÆTHER Talk™ session
//! (`MessageKind::Voice`), like a radio net. Nothing is recorded or stored: frames are played as
//! they arrive and dropped.
//!
//! Audio is 16-bit mono PCM at 8 or 16 kHz, carried as G.711 μ-law (half the size of PCM, speech
//! quality) in frames of at most 200 ms. A burst is a run of frames with the same id and rising
//! sequence numbers; the last frame sets `last`. A burst lasts at most [`VOICE_MAX_BURST_FRAMES`]
//! frames (a stuck key cannot hold the net). For a group or unit channel, `group_id` names it and
//! the frame is fanned out pairwise, like every other group event.
//!
//! Wire: `AETHER-PTT/1\n` + `burst id|seq|last(0/1)|sample rate|group id|μ-law (base64)`.

use crate::AetherError;

const MAGIC: &str = "AETHER-PTT/1";
/// Most frames in one burst: 3000 × 100 ms = 5 minutes.
pub const VOICE_MAX_BURST_FRAMES: u32 = 3000;
/// Longest frame: 200 ms.
pub const VOICE_MAX_FRAME_MS: u32 = 200;
const MAX_ID_CHARS: usize = 64;

/// One frame of a push-to-talk burst. `pcm` is 16-bit little-endian mono samples.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VoiceFrame {
    pub burst_id: String,
    pub seq: u32,
    pub last: bool,
    pub sample_rate: u32,
    pub group_id: String,
    pub pcm: Vec<u8>,
}

fn valid_id(s: &str, allow_empty: bool) -> bool {
    (allow_empty || !s.is_empty())
        && s.len() <= MAX_ID_CHARS
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn validate(f: &VoiceFrame) -> Result<(), AetherError> {
    if !valid_id(&f.burst_id, false) {
        return Err(AetherError::malformed("burst id"));
    }
    if !valid_id(&f.group_id, true) {
        return Err(AetherError::malformed("group id"));
    }
    if f.sample_rate != 8000 && f.sample_rate != 16000 {
        return Err(AetherError::malformed("sample rate must be 8000 or 16000"));
    }
    if f.seq >= VOICE_MAX_BURST_FRAMES {
        return Err(AetherError::malformed("burst too long"));
    }
    let max_samples = (f.sample_rate * VOICE_MAX_FRAME_MS / 1000) as usize;
    if f.pcm.len() % 2 != 0 || f.pcm.len() / 2 > max_samples {
        return Err(AetherError::malformed("frame too long"));
    }
    if f.pcm.is_empty() && !f.last {
        return Err(AetherError::malformed("empty frame"));
    }
    Ok(())
}

/// Encodes a push-to-talk frame (compressing its PCM to μ-law).
#[uniffi::export]
pub fn encode_voice(frame: VoiceFrame) -> Result<String, AetherError> {
    validate(&frame)?;
    let law: Vec<u8> = frame.pcm.chunks_exact(2).map(|c| mulaw_encode(i16::from_le_bytes([c[0], c[1]]))).collect();
    Ok(format!(
        "{MAGIC}\n{}|{}|{}|{}|{}|{}",
        frame.burst_id,
        frame.seq,
        if frame.last { 1 } else { 0 },
        frame.sample_rate,
        frame.group_id,
        b64_encode(&law)
    ))
}

/// Decodes and checks a push-to-talk frame; `pcm` comes back as 16-bit little-endian samples.
#[uniffi::export]
pub fn decode_voice(body: String) -> Result<VoiceFrame, AetherError> {
    let rest = body.strip_prefix(MAGIC).and_then(|r| r.strip_prefix('\n')).ok_or_else(|| AetherError::malformed("not a voice frame"))?;
    let p: Vec<&str> = rest.split('|').collect();
    if p.len() != 6 {
        return Err(AetherError::malformed("voice frame fields"));
    }
    let num = |s: &str| s.parse::<u32>().map_err(|_| AetherError::malformed("voice frame number"));
    let last = match p[2] {
        "0" => false,
        "1" => true,
        _ => return Err(AetherError::malformed("voice frame flag")),
    };
    let law = b64_decode(p[5]).ok_or_else(|| AetherError::malformed("voice frame audio"))?;
    let mut pcm = Vec::with_capacity(law.len() * 2);
    for b in law {
        pcm.extend_from_slice(&mulaw_decode(b).to_le_bytes());
    }
    let f = VoiceFrame { burst_id: p[0].to_string(), seq: num(p[1])?, last, sample_rate: num(p[3])?, group_id: p[4].to_string(), pcm };
    validate(&f)?;
    Ok(f)
}

// ---- G.711 μ-law -------------------------------------------------------------------------------

const BIAS: i32 = 0x84;
const CLIP: i32 = 32635;

fn mulaw_encode(sample: i16) -> u8 {
    let mut s = sample as i32;
    let sign = if s < 0 { s = -s; 0x80 } else { 0 };
    s = s.min(CLIP) + BIAS;
    // Exponent: position of the highest set bit among bits 7..14.
    let mut exponent = 7;
    let mut mask = 0x4000;
    while exponent > 0 && s & mask == 0 {
        exponent -= 1;
        mask >>= 1;
    }
    let mantissa = (s >> (exponent + 3)) & 0x0F;
    !((sign | (exponent << 4) | mantissa) as u8)
}

fn mulaw_decode(b: u8) -> i16 {
    let u = !b as i32;
    let sign = u & 0x80;
    let exponent = (u >> 4) & 0x07;
    let mantissa = u & 0x0F;
    let s = (((mantissa << 3) + BIAS) << exponent) - BIAS;
    (if sign != 0 { -s } else { s }) as i16
}

// ---- base64 (standard alphabet, padded) ----------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if s.len() % 4 != 0 {
        return None;
    }
    let val = |c: u8| B64.iter().position(|&x| x == c).map(|v| v as u32);
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for (i, q) in s.chunks(4).enumerate() {
        let last = i == s.len() / 4 - 1;
        let pad = q.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for (j, &c) in q.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { val(c)? };
            n = n << 6 | v;
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(seq: u32, last: bool, samples: &[i16]) -> VoiceFrame {
        VoiceFrame {
            burst_id: "b-1".into(),
            seq,
            last,
            sample_rate: 16000,
            group_id: String::new(),
            pcm: samples.iter().flat_map(|s| s.to_le_bytes()).collect(),
        }
    }

    #[test]
    fn round_trip_keeps_speech_close() {
        let samples: Vec<i16> = (0..1600).map(|i| ((i as f32 * 0.07).sin() * 12000.0) as i16).collect();
        let f = frame(3, false, &samples);
        let body = encode_voice(f.clone()).unwrap();
        assert!(body.len() < samples.len() * 2, "μ-law plus base64 is smaller than raw PCM");
        let back = decode_voice(body).unwrap();
        assert_eq!((back.burst_id.as_str(), back.seq, back.last, back.sample_rate), ("b-1", 3, false, 16000));
        let got: Vec<i16> = back.pcm.chunks_exact(2).map(|c| i16::from_le_bytes([c[0], c[1]])).collect();
        assert_eq!(got.len(), samples.len());
        for (a, b) in samples.iter().zip(&got) {
            let err = (*a as i32 - *b as i32).abs();
            assert!(err <= (a.unsigned_abs() as i32 / 16).max(8), "{a} vs {b}");
        }
    }

    #[test]
    fn mulaw_extremes() {
        for s in [0i16, 1, -1, 100, -100, 8159, -8159, 32767, -32768] {
            let d = mulaw_decode(mulaw_encode(s)) as i32;
            assert!((d - s as i32).abs() <= (s as i32).abs() / 16 + 8, "{s} -> {d}");
        }
    }

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(b64_encode("ÆTHER".as_bytes()), "w4ZUSEVS");
        assert_eq!(b64_encode(b"ab"), "YWI=");
        assert_eq!(b64_decode("YWI=").unwrap(), b"ab");
        assert_eq!(b64_decode("w4ZUSEVS").unwrap(), "ÆTHER".as_bytes());
        assert!(b64_decode("YW=I").is_none());
        assert!(b64_decode("YWI").is_none());
    }

    #[test]
    fn end_of_burst_may_be_empty() {
        let body = encode_voice(frame(9, true, &[])).unwrap();
        let f = decode_voice(body).unwrap();
        assert!(f.last && f.pcm.is_empty());
    }

    #[test]
    fn rejects_bad_frames() {
        assert!(encode_voice(frame(0, false, &[])).is_err(), "empty frame that is not the last");
        assert!(encode_voice(frame(VOICE_MAX_BURST_FRAMES, false, &[1])).is_err(), "stuck key");
        assert!(encode_voice(frame(0, false, &vec![0; 3201])).is_err(), "over 200 ms");
        let mut f = frame(0, false, &[1]);
        f.sample_rate = 44100;
        assert!(encode_voice(f).is_err());
        let mut f = frame(0, false, &[1]);
        f.burst_id = "a|b".into();
        assert!(encode_voice(f).is_err());
        let mut f = frame(0, false, &[1]);
        f.group_id = "g\n1".into();
        assert!(encode_voice(f).is_err());
        assert!(decode_voice("AETHER-PTT/1\nb|0|2|16000||AAAA".into()).is_err());
        assert!(decode_voice("AETHER-PTT/2\nb|0|0|16000||AAAA".into()).is_err());
        assert!(decode_voice("AETHER-PTT/1\nb|0|0|16000||A$AA".into()).is_err());
    }
}
