//! Plaintext record framing inside encrypted VioletOS Agent sessions.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const KIND_JSON: u8 = 0x10;
pub const KIND_MIC_PCM16: u8 = 0x20;
pub const KIND_SPEECH_PCM16: u8 = 0x21;
pub const KIND_MIC_MULAW: u8 = 0x22;
pub const KIND_MIC_SILENCE: u8 = 0x23;
pub const KIND_SPEECH_MULAW: u8 = 0x24;
pub const KIND_DICTATION_AUDIO: u8 = 0x25;
pub const KIND_APP_INSTALL_DATA: u8 = 0x30;
pub const KIND_SHIELD_TELEMETRY: u8 = 0x31;
pub const KIND_LOCOMO_MP3: u8 = 0x33;
pub const KIND_OS_INSTALL_DATA: u8 = 0x34;
pub const KIND_APP_LLM_IMAGE: u8 = 0x40;
pub const KIND_TWIN_CHUNK: u8 = 0x41;

/// Decoded inbound record from the phone.
#[derive(Debug, Clone)]
pub enum InboundRecord {
    Json(Value),
    /// 16 kHz mono signed 16-bit PCM (little-endian), normalized from `0x20`, `0x22`, or `0x23`.
    MicPcm16(Vec<i16>),
    DictationAudio {
        id: u32,
        pcm16: Vec<u8>,
    },
    ShieldTelemetry(Vec<u8>),
    AppLlmImage(Vec<u8>),
    TwinChunk {
        request_id: u32,
        offset: u32,
        bytes: Vec<u8>,
    },
    Unknown {
        kind: u8,
        body: Vec<u8>,
    },
}

/// Encode a record (`kind || body`) ready for `Session::seal`.
pub fn encode_record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(kind);
    out.extend_from_slice(body);
    out
}

pub fn encode_json(value: &Value) -> Result<Vec<u8>, serde_json::Error> {
    let mut out = vec![KIND_JSON];
    serde_json::to_writer(&mut out, value)?;
    Ok(out)
}

/// Decode a single G.711 µ-law sample to signed 16-bit PCM.
#[inline]
pub fn decode_mulaw_sample(u: u8) -> i16 {
    let x = !u;
    let sign = x & 0x80;
    let exp = ((x >> 4) & 0x07) as i32;
    let mant = (x & 0x0f) as i32;
    let v = (((mant << 3) + 0x84) << exp) - 0x84;
    if sign != 0 {
        -(v as i16)
    } else {
        v as i16
    }
}

/// Encode a signed 16-bit PCM sample to G.711 µ-law.
#[inline]
pub fn encode_mulaw_sample(sample: i16) -> u8 {
    const BIAS: i32 = 0x84;
    const CLIP: i32 = 32635;
    let (sign, mut mag) = if sample < 0 {
        (0x80u8, (-(sample as i32)).min(CLIP))
    } else {
        (0x00u8, (sample as i32).min(CLIP))
    };
    mag += BIAS;
    let mut exp: u8 = 7;
    let mut mask = 0x4000;
    while exp > 0 && (mag & mask) == 0 {
        exp -= 1;
        mask >>= 1;
    }
    let mant = ((mag >> (exp + 3)) & 0x0f) as u8;
    !(sign | (exp << 4) | mant)
}

pub fn decode_inbound(plaintext: &[u8]) -> Option<InboundRecord> {
    let (&kind, body) = plaintext.split_first()?;
    match kind {
        KIND_JSON => {
            let val: Value = serde_json::from_slice(body).ok()?;
            Some(InboundRecord::Json(val))
        }
        KIND_MIC_PCM16 => {
            let samples = body
                .chunks_exact(2)
                .map(|c| i16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some(InboundRecord::MicPcm16(samples))
        }
        KIND_MIC_MULAW => {
            let samples = body.iter().copied().map(decode_mulaw_sample).collect();
            Some(InboundRecord::MicPcm16(samples))
        }
        KIND_MIC_SILENCE if body.len() >= 4 => {
            let count = u32::from_le_bytes(body[0..4].try_into().ok()?) as usize;
            if count > 160_000 {
                return None;
            }
            Some(InboundRecord::MicPcm16(vec![0i16; count]))
        }
        KIND_DICTATION_AUDIO if body.len() > 4 && body.len() <= 4100 && body.len() % 2 == 0 => {
            let id = u32::from_le_bytes(body[0..4].try_into().ok()?);
            Some(InboundRecord::DictationAudio {
                id,
                pcm16: body[4..].to_vec(),
            })
        }
        KIND_SHIELD_TELEMETRY if body.len() <= 1900 => {
            Some(InboundRecord::ShieldTelemetry(body.to_vec()))
        }
        KIND_APP_LLM_IMAGE if body.len() <= 16 * 1024 => {
            Some(InboundRecord::AppLlmImage(body.to_vec()))
        }
        KIND_TWIN_CHUNK if body.len() >= 8 && body.len() <= 16 * 1024 => {
            let request_id = u32::from_le_bytes(body[0..4].try_into().ok()?);
            let offset = u32::from_le_bytes(body[4..8].try_into().ok()?);
            Some(InboundRecord::TwinChunk {
                request_id,
                offset,
                bytes: body[8..].to_vec(),
            })
        }
        _ => Some(InboundRecord::Unknown {
            kind,
            body: body.to_vec(),
        }),
    }
}

/// Subset of fields from the phone's `hello` JSON message.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PhoneHello {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub listening: Option<bool>,
    #[serde(default)]
    pub python: Option<bool>,
    #[serde(default)]
    pub speech_mulaw: Option<bool>,
    #[serde(default)]
    pub typed_status: Option<bool>,
    #[serde(default)]
    pub build_snapshot: Option<u32>,
    #[serde(default)]
    pub shield: Option<bool>,
    #[serde(default)]
    pub conversation_id: Option<String>,
}

/// App entry returned by the phone's `apps` message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub name: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub bytes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mulaw_roundtrip_stays_close() {
        for &sample in &[0i16, 256, -256, 2000, -2000, 16000, -16000] {
            let enc = encode_mulaw_sample(sample);
            let dec = decode_mulaw_sample(enc);
            let diff = (sample as i32 - dec as i32).abs();
            assert!(diff < 700, "sample {sample} decoded as {dec} (diff {diff})");
        }
    }

    #[test]
    fn json_record_roundtrip() {
        let encoded = encode_json(&serde_json::json!({"t": "apps"})).unwrap();
        match decode_inbound(&encoded).unwrap() {
            InboundRecord::Json(v) => assert_eq!(v["t"], "apps"),
            other => panic!("unexpected record: {other:?}"),
        }
    }
}
