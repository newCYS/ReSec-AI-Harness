//! Private git-object-format loose object store.
//!
//! Objects are zlib-compressed `<type> <length>\0<payload>` blobs stored at
//! `objects/<first-two-hex>/<remaining-hex>`, with SHA-1 ids. This is a
//! storage format only: no git repository state is read or written.

use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use sha1::{Digest as Sha1Digest, Sha1};

use super::{RevertError, SnapshotId};

const OBJECTS_DIR: &str = "objects";
const MAX_OBJECT_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ObjectKind {
    Blob,
    Tree,
}

impl ObjectKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TreeEntry {
    pub(super) mode: String,
    pub(super) name: String,
    pub(super) object: SnapshotId,
}

/// Compute the git blob id of `bytes` without writing an object.
#[cfg(test)]
pub(super) fn blob_id(bytes: &[u8]) -> SnapshotId {
    id_of(ObjectKind::Blob, bytes)
}

/// Serialize flat tree entries into git tree-object payload bytes.
pub(super) fn tree_payload(entries: &[TreeEntry]) -> Result<Vec<u8>, RevertError> {
    let mut ordered: Vec<&TreeEntry> = entries.iter().collect();
    ordered.sort_by(|left, right| left.name.as_bytes().cmp(right.name.as_bytes()));
    let mut payload = Vec::new();
    for entry in ordered {
        if entry.name.is_empty() || entry.name.contains('/') || entry.name.as_bytes().contains(&0) {
            return Err(RevertError::InvalidPath {
                detail: format!("invalid tree entry name: {}", entry.name),
            });
        }
        payload.extend_from_slice(entry.mode.as_bytes());
        payload.push(b' ');
        payload.extend_from_slice(entry.name.as_bytes());
        payload.push(0);
        payload.extend_from_slice(&decode_hex(entry.object.as_str())?);
    }
    Ok(payload)
}

/// Compute the git tree id of `entries` without writing an object.
#[cfg(test)]
pub(super) fn tree_id(entries: &[TreeEntry]) -> Result<SnapshotId, RevertError> {
    let payload = tree_payload(entries)?;
    Ok(id_of(ObjectKind::Tree, &payload))
}

/// A filesystem-backed loose object store.
#[derive(Clone, Debug)]
pub(super) struct ObjectStore {
    root: PathBuf,
}

impl ObjectStore {
    pub(super) fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub(super) fn write_blob(&self, bytes: &[u8]) -> Result<SnapshotId, RevertError> {
        self.write_object(ObjectKind::Blob, bytes)
    }

    pub(super) fn write_tree(&self, entries: &[TreeEntry]) -> Result<SnapshotId, RevertError> {
        self.write_object(ObjectKind::Tree, &tree_payload(entries)?)
    }

    pub(super) fn read_blob(&self, id: &SnapshotId) -> Result<Vec<u8>, RevertError> {
        self.read_object(id, ObjectKind::Blob)
    }

    pub(super) fn read_tree(&self, id: &SnapshotId) -> Result<Vec<TreeEntry>, RevertError> {
        let payload = self.read_object(id, ObjectKind::Tree)?;
        let mut entries = Vec::new();
        let mut cursor = 0usize;
        while cursor < payload.len() {
            let nul = payload[cursor..]
                .iter()
                .position(|byte| *byte == 0)
                .map(|offset| cursor + offset)
                .ok_or_else(|| invalid_snapshot(id, "unterminated tree entry"))?;
            let header = std::str::from_utf8(&payload[cursor..nul])
                .map_err(|_| invalid_snapshot(id, "non-UTF-8 tree entry"))?;
            let (mode, name) = header
                .split_once(' ')
                .ok_or_else(|| invalid_snapshot(id, "tree entry lacks a mode"))?;
            if name.is_empty() || mode.is_empty() {
                return Err(invalid_snapshot(id, "empty tree entry field"));
            }
            let oid_start = nul.saturating_add(1);
            let oid_end = oid_start.saturating_add(20);
            let raw_id = payload
                .get(oid_start..oid_end)
                .ok_or_else(|| invalid_snapshot(id, "truncated tree entry object id"))?;
            entries.push(TreeEntry {
                mode: mode.to_string(),
                name: name.to_string(),
                object: encode_hex(raw_id)?,
            });
            cursor = oid_end;
        }
        Ok(entries)
    }

    fn write_object(&self, kind: ObjectKind, payload: &[u8]) -> Result<SnapshotId, RevertError> {
        let mut raw = format!("{} {}\0", kind.label(), payload.len()).into_bytes();
        raw.extend_from_slice(payload);
        let id = id_of(kind, payload);
        let path = self.object_path(&id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| RevertError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        if !path.exists() {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(&raw).map_err(|source| RevertError::Io {
                path: path.clone(),
                source,
            })?;
            let compressed = encoder.finish().map_err(|source| RevertError::Io {
                path: path.clone(),
                source,
            })?;
            fs::write(&path, compressed).map_err(|source| RevertError::Io { path, source })?;
        }
        Ok(id)
    }

    fn read_object(&self, id: &SnapshotId, kind: ObjectKind) -> Result<Vec<u8>, RevertError> {
        let path = self.object_path(id);
        let compressed = fs::read(&path).map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                RevertError::NotFound { id: id.to_string() }
            } else {
                RevertError::Io {
                    path: path.clone(),
                    source,
                }
            }
        })?;
        let decoder = ZlibDecoder::new(compressed.as_slice());
        let mut raw = Vec::new();
        decoder
            .take(MAX_OBJECT_BYTES.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|source| RevertError::Io {
                path: path.clone(),
                source,
            })?;
        if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_OBJECT_BYTES {
            return Err(invalid_snapshot(id, "object exceeds the size limit"));
        }
        let actual = id_of_raw(&raw);
        if &actual != id {
            return Err(invalid_snapshot(id, "object content does not match its id"));
        }
        let nul = raw
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| invalid_snapshot(id, "object header lacks a terminator"))?;
        let header = std::str::from_utf8(&raw[..nul])
            .map_err(|_| invalid_snapshot(id, "non-UTF-8 object header"))?;
        let (label, length) = header
            .split_once(' ')
            .ok_or_else(|| invalid_snapshot(id, "malformed object header"))?;
        if label != kind.label() {
            return Err(invalid_snapshot(id, "unexpected object type"));
        }
        let declared = length
            .parse::<usize>()
            .map_err(|_| invalid_snapshot(id, "invalid object length"))?;
        let payload = raw
            .get(nul.saturating_add(1)..)
            .ok_or_else(|| invalid_snapshot(id, "object payload missing"))?;
        if declared != payload.len() {
            return Err(invalid_snapshot(id, "object length mismatch"));
        }
        Ok(payload.to_vec())
    }

    fn object_path(&self, id: &SnapshotId) -> PathBuf {
        let hex = id.as_str();
        self.root.join(OBJECTS_DIR).join(&hex[..2]).join(&hex[2..])
    }
}

fn id_of(kind: ObjectKind, payload: &[u8]) -> SnapshotId {
    let mut raw = format!("{} {}\0", kind.label(), payload.len()).into_bytes();
    raw.extend_from_slice(payload);
    id_of_raw(&raw)
}

fn id_of_raw(raw: &[u8]) -> SnapshotId {
    let digest = Sha1::digest(raw);
    SnapshotId::from_trusted_hex(format!("{digest:x}"))
}

fn invalid_snapshot(id: &SnapshotId, detail: &str) -> RevertError {
    RevertError::InvalidSnapshot {
        id: id.to_string(),
        detail: detail.to_string(),
    }
}

fn decode_hex(value: &str) -> Result<[u8; 20], RevertError> {
    let mut bytes = [0u8; 20];
    for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let text = std::str::from_utf8(chunk).map_err(|_| RevertError::InvalidId {
            detail: value.to_string(),
        })?;
        bytes[index] = u8::from_str_radix(text, 16).map_err(|_| RevertError::InvalidId {
            detail: value.to_string(),
        })?;
    }
    Ok(bytes)
}

fn encode_hex(bytes: &[u8]) -> Result<SnapshotId, RevertError> {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        write!(&mut text, "{byte:02x}").map_err(|_| RevertError::InvalidId {
            detail: text.clone(),
        })?;
    }
    Ok(SnapshotId::from_trusted_hex(text))
}
