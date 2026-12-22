//! Packaging VioletOS Open Apps (Python scripts or Linux ARM ELF binaries) for
//! installation over the encrypted companion link (`0x10 install` + `0x30` data
//! chunks + `0x10 install_end`).

use std::io::Write;

use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::crypto::hex_encode;
use crate::record::{encode_json, encode_record, KIND_APP_INSTALL_DATA};

/// Chunk size matching the Mac companion's ~14 KiB install slices.
pub const INSTALL_CHUNK_SIZE: usize = 14 * 1024;

/// A prepared app package ready to stream over [`crate::session::PhoneLink`].
#[derive(Debug, Clone)]
pub struct AppPackage {
    pub name: String,
    pub title: String,
    pub raw_len: usize,
    pub sha256_hex: String,
    pub wire_bytes: Vec<u8>,
    pub deflated: bool,
}

impl AppPackage {
    /// Package raw app bytes (an ELF binary or `#!/bin/python3` script) with an
    /// optional VioletOS `manifest.txt` (`caps: ...` lines).
    ///
    /// Per `docs/agent-protocol.md`, if `manifest` is present it is appended as:
    /// `manifest_bytes || (manifest_bytes.len() as u16 LE) || b"VMF1"`.
    pub fn build(
        name: impl Into<String>,
        title: impl Into<String>,
        program_bytes: &[u8],
        manifest: Option<&str>,
    ) -> Self {
        let mut payload = program_bytes.to_vec();
        if let Some(m) = manifest {
            let m_bytes = m.as_bytes();
            let len = u16::try_from(m_bytes.len()).expect("manifest exceeds 64 KiB");
            payload.extend_from_slice(m_bytes);
            payload.extend_from_slice(&len.to_le_bytes());
            payload.extend_from_slice(b"VMF1");
        }

        let raw_len = payload.len();
        let sha256_hex = hex_encode(&Sha256::digest(&payload));

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&payload)
            .expect("in-memory deflate write");
        let compressed = encoder.finish().expect("in-memory deflate finish");

        let (wire_bytes, deflated) = if compressed.len() < payload.len() {
            (compressed, true)
        } else {
            (payload, false)
        };

        Self {
            name: name.into(),
            title: title.into(),
            raw_len,
            sha256_hex,
            wire_bytes,
            deflated,
        }
    }

    /// Generate the ordered plaintext records (`install`, `0x30` chunks, `install_end`)
    /// to send as bulk records over the session.
    pub fn to_records(&self, request_id: Option<&str>) -> Vec<Vec<u8>> {
        let mut records = Vec::new();

        let mut header: Value = json!({
            "t": "install",
            "name": self.name,
            "title": self.title,
            "size": self.wire_bytes.len(),
            "bytes": self.raw_len,
            "sha256": self.sha256_hex,
            "encoding": if self.deflated { "deflate" } else { "none" },
        });
        if let Some(req) = request_id {
            header["request"] = Value::String(req.to_string());
        }
        records.push(encode_json(&header).expect("json serialize"));

        for (i, chunk) in self.wire_bytes.chunks(INSTALL_CHUNK_SIZE).enumerate() {
            let offset = (i * INSTALL_CHUNK_SIZE) as u32;
            let mut body = Vec::with_capacity(4 + chunk.len());
            body.extend_from_slice(&offset.to_le_bytes());
            body.extend_from_slice(chunk);
            records.push(encode_record(KIND_APP_INSTALL_DATA, &body));
        }

        let mut end = json!({ "t": "install_end", "name": self.name });
        if let Some(req) = request_id {
            end["request"] = Value::String(req.to_string());
        }
        records.push(encode_json(&end).expect("json serialize"));

        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_vmf1_manifest_and_chunks() {
        let script = b"#!/bin/python3\nprint('hello violet')\n".repeat(1000);
        let pkg = AppPackage::build("hello", "Hello", &script, Some("caps: net\n"));
        assert!(pkg.deflated);
        assert_eq!(pkg.raw_len, script.len() + "caps: net\n".len() + 2 + 4);
        let recs = pkg.to_records(Some("req-1"));
        assert!(recs.len() >= 3);
        assert_eq!(recs[0][0], crate::record::KIND_JSON);
        assert_eq!(recs[1][0], KIND_APP_INSTALL_DATA);
        assert_eq!(recs.last().unwrap()[0], crate::record::KIND_JSON);
    }
}
