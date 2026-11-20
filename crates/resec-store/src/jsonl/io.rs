//! Low-level `JSONL` I/O, crash-damage tolerance, repair, migration, and timestamps.

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use resec_types::ai::{Usage, UsageCost};
use resec_types::session::{EntryBase, FileEntry, SessionHeader};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

/// Current on-disk session `JSONL` format version.
pub const CURRENT_SESSION_VERSION: u32 = 3;

/// Controls when `JSONL` writes issue OS-level flush calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FsyncPolicy {
    /// Issue `sync_data()` on every append and `sync_all()` on atomic rewrites.
    #[default]
    Always,
    /// Skip `sync_data()` on routine appends; still `sync_all()` before atomic rename.
    OnRewriteOnly,
    /// Never call `sync_data()` or `sync_all()` (fastest; suitable for ephemeral/test runs).
    Never,
}

/// Errors returned by `JSONL` session storage operations.
#[derive(Debug, Error)]
pub enum JsonlStoreError {
    /// Filesystem I/O failure.
    #[error("session I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization error.
    #[error("session JSON serialization error: {0}")]
    Serialize(#[from] serde_json::Error),
    /// Referenced entry id does not exist in the session tree.
    #[error("session entry not found: {id}")]
    EntryNotFound {
        /// Missing entry id.
        id: String,
    },
    /// First line is missing or is not a valid session header.
    #[error("invalid session header: {reason}")]
    InvalidHeader {
        /// Human-readable cause.
        reason: String,
    },
    /// Session id contains path separators or unsafe segments.
    #[error("invalid session id `{id}`: must be a single safe filename")]
    InvalidSessionId {
        /// Rejected session id.
        id: String,
    },
    /// Parent pointers formed a cycle in the session tree.
    #[error("cycle detected in session tree at entry `{entry_id}`")]
    CycleDetected {
        /// Entry id where the cycle was observed.
        entry_id: String,
    },
}

/// Compact bitmask describing non-fatal crash/format anomalies observed while loading a `JSONL` file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DamageFlags(u8);

impl DamageFlags {
    /// Input was non-empty and did not end with `\n`.
    pub const UNTERMINATED_TAIL: u8 = 1 << 0;
    /// At least one line started with leading NUL (`\0`) bytes.
    pub const ZERO_PREFIX: u8 = 1 << 1;
    /// At least one line contained invalid UTF-8 bytes.
    pub const INVALID_UTF8: u8 = 1 << 2;
    /// At least one line failed JSON parsing.
    pub const MALFORMED_JSON: u8 = 1 << 3;
    /// A duplicate header line appeared after the initial header.
    pub const DUPLICATE_HEADER: u8 = 1 << 4;

    /// Sets the specified bit flag.
    pub fn insert(&mut self, flag: u8) {
        self.0 |= flag;
    }

    /// Returns `true` when `flag` is set.
    #[must_use]
    pub const fn contains(self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }

    /// Returns `true` when any damage flag was recorded.
    #[must_use]
    pub const fn any(self) -> bool {
        self.0 != 0
    }
}

/// Result of a corruption-tolerant `JSONL` read.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadReport {
    /// Parsed (and migrated, if older) session header.
    pub header: SessionHeader,
    /// Non-header entries loaded from valid lines, with migrations and child usage folded in.
    pub entries: Vec<FileEntry>,
    /// Number of damaged/invalid/duplicate-header lines skipped during load.
    pub skipped_lines: usize,
    /// Recorded structural damage anomalies.
    pub damage: DamageFlags,
    /// `true` when the header/entries were upgraded from an older format version (`v1`/`v2` -> `v3`).
    pub migrated: bool,
    /// Diagnostic warnings emitted while parsing or migrating.
    pub warnings: Vec<String>,
}

/// Summary returned by [`repair_jsonl_file`] and [`super::JsonlSession::open_and_repair`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairReport {
    /// `true` when the file was atomically rewritten to heal damage or persist migration.
    pub rewritten: bool,
    /// Number of corrupted lines dropped.
    pub skipped_lines: usize,
    /// Recorded damage flags prior to repair.
    pub damage: DamageFlags,
    /// `true` when a version migration occurred.
    pub migrated: bool,
    /// Warnings gathered during load/repair.
    pub warnings: Vec<String>,
}

/// Validates that `id` is a safe single filename component.
///
/// # Errors
///
/// Returns [`JsonlStoreError::InvalidSessionId`] when empty, `.`, `..`, or containing `/`, `\`,
/// `:`, or ASCII control characters (including NUL).
pub fn validate_session_id(id: &str) -> Result<(), JsonlStoreError> {
    if matches!(id, "" | "." | "..")
        || id.contains(['/', '\\', ':'])
        || id.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(JsonlStoreError::InvalidSessionId { id: id.to_string() });
    }
    Ok(())
}

/// Mints a time-ordered `UUIDv7` session identifier.
#[must_use]
pub fn mint_session_id() -> String {
    Uuid::now_v7().to_string()
}

/// Mints a short 8-hex-character entry id unique against `existing`.
pub(crate) fn mint_entry_id(existing: &HashSet<String>) -> String {
    for _ in 0..100 {
        let short = Uuid::new_v4().simple().to_string()[..8].to_string();
        if !existing.contains(&short) {
            return short;
        }
    }
    Uuid::new_v4().to_string()
}

/// Formats the current UTC wall-clock time as ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
#[must_use]
pub fn format_iso_now() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let clamped = i64::try_from(millis).unwrap_or(i64::MAX);
    format_iso(clamped)
}

/// Formats Unix milliseconds (UTC) as ISO-8601 `YYYY-MM-DDTHH:MM:SS.mmmZ`.
#[must_use]
pub fn format_iso(millis: i64) -> String {
    let days = millis.div_euclid(86_400_000);
    let time_ms = millis.rem_euclid(86_400_000);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let hour = time_ms / 3_600_000;
    let minute = (time_ms / 60_000) % 60;
    let second = (time_ms / 1_000) % 60;
    let ms = time_ms % 1_000;
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

/// Best-effort ISO-8601 UTC/offset parser returning Unix milliseconds.
#[must_use]
pub fn parse_iso_to_millis(timestamp: &str) -> Option<u64> {
    let bytes = timestamp.as_bytes();
    if bytes.len() < 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let sep = bytes[10];
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    let parse_part = |from: usize, to: usize| -> Option<i64> {
        let slice = bytes.get(from..to)?;
        if !slice.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(slice).ok()?.parse().ok()
    };
    let year = parse_part(0, 4)?;
    let month = parse_part(5, 7)?;
    let day = parse_part(8, 10)?;
    let hour = parse_part(11, 13)?;
    let minute = parse_part(14, 16)?;
    let second = parse_part(17, 19)?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=60).contains(&second) {
        return None;
    }
    let days = civil_days(year, month, day)?;
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?;
    let mut millis = total_secs.checked_mul(1_000)?;

    let mut rest = timestamp.get(19..)?;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        let frac = &after_dot[..digits_len];
        let mut ms_val: i64 = 0;
        let mut weight = 100;
        for b in frac.bytes().take(3) {
            ms_val += i64::from(b - b'0') * weight;
            weight /= 10;
        }
        millis = millis.checked_add(ms_val)?;
        rest = &after_dot[digits_len..];
    }

    if let Some(offset) = rest.strip_prefix('+') {
        let (h, m) = parse_tz_offset(offset)?;
        let delta = h * 3_600_000 + m * 60_000;
        millis = millis.checked_sub(delta)?;
    } else if let Some(offset) = rest.strip_prefix('-') {
        let (h, m) = parse_tz_offset(offset)?;
        let delta = h * 3_600_000 + m * 60_000;
        millis = millis.checked_add(delta)?;
    } else if !rest.is_empty() && !rest.eq_ignore_ascii_case("z") {
        return None;
    }

    u64::try_from(millis.max(0)).ok()
}

fn parse_tz_offset(offset: &str) -> Option<(i64, i64)> {
    let trimmed = offset.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (h, m): (i64, i64) = if let Some((h_str, m_str)) = trimmed.split_once(':') {
        if h_str.is_empty()
            || m_str.is_empty()
            || !h_str.bytes().all(|b| b.is_ascii_digit())
            || !m_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        (h_str.parse().ok()?, m_str.parse().ok()?)
    } else if trimmed.len() == 4 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        (trimmed[..2].parse().ok()?, trimmed[2..].parse().ok()?)
    } else if (1..=2).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        (trimmed.parse().ok()?, 0)
    } else {
        return None;
    };
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    Some((h, m))
}

fn civil_days(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Parses raw `JSONL` session bytes, skipping corrupt/torn lines while requiring a valid header.
///
/// Automatically migrates legacy `v1`/`v2` entries up to [`CURRENT_SESSION_VERSION`] in memory and
/// folds `child_usage_attributed` entries onto their target assistant messages.
///
/// # Errors
///
/// Returns [`JsonlStoreError::InvalidHeader`] when the stream is empty or contains no valid
/// `session` header as its first parsed entry.
pub fn parse_jsonl_bytes_tolerant(bytes: &[u8]) -> Result<ReadReport, JsonlStoreError> {
    if bytes.is_empty() {
        return Err(JsonlStoreError::InvalidHeader {
            reason: "empty session stream".to_string(),
        });
    }

    let mut damage = DamageFlags::default();
    if !bytes.ends_with(b"\n") {
        damage.insert(DamageFlags::UNTERMINATED_TAIL);
    }

    let mut header: Option<SessionHeader> = None;
    let mut entries = Vec::new();
    let mut skipped_lines = 0usize;
    let mut warnings = Vec::new();

    for (idx, raw_line) in bytes.split(|&b| b == b'\n').enumerate() {
        let line_no = idx + 1;
        let no_cr = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let zero_prefix_len = no_cr.iter().take_while(|&&b| b == 0).count();
        if zero_prefix_len > 0 {
            damage.insert(DamageFlags::ZERO_PREFIX);
        }
        let content_bytes = &no_cr[zero_prefix_len..];
        if content_bytes.iter().all(u8::is_ascii_whitespace) {
            continue;
        }

        let Ok(text) = std::str::from_utf8(content_bytes) else {
            damage.insert(DamageFlags::INVALID_UTF8);
            skipped_lines += 1;
            warnings.push(format!("line {line_no}: invalid UTF-8 bytes; skipped"));
            continue;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }

        let entry = match serde_json::from_str::<FileEntry>(trimmed) {
            Ok(parsed) => parsed,
            Err(err) => {
                damage.insert(DamageFlags::MALFORMED_JSON);
                skipped_lines += 1;
                warnings.push(format!("line {line_no}: malformed JSON ({err}); skipped"));
                continue;
            }
        };

        if header.is_none() {
            let FileEntry::Header { header: parsed_hdr } = entry else {
                return Err(JsonlStoreError::InvalidHeader {
                    reason: format!("line {line_no}: expected session header first"),
                });
            };
            validate_session_id(&parsed_hdr.id)?;
            header = Some(parsed_hdr);
        } else if matches!(entry, FileEntry::Header { .. }) {
            damage.insert(DamageFlags::DUPLICATE_HEADER);
            skipped_lines += 1;
            warnings.push(format!("line {line_no}: duplicate session header; skipped"));
        } else {
            entries.push(entry);
        }
    }

    let Some(mut hdr) = header else {
        return Err(JsonlStoreError::InvalidHeader {
            reason: "missing session header".to_string(),
        });
    };

    let migrated = migrate_to_current_version(&mut hdr, &mut entries);
    apply_child_usage_attributions(&mut entries);

    Ok(ReadReport {
        header: hdr,
        entries,
        skipped_lines,
        damage,
        migrated,
        warnings,
    })
}

/// Reads a `JSONL` session file from disk using [`parse_jsonl_bytes_tolerant`].
///
/// # Errors
///
/// Returns [`JsonlStoreError::Io`] if the file cannot be read, or [`JsonlStoreError::InvalidHeader`]
/// when the header is missing or malformed.
pub fn read_jsonl_tolerant(path: &Path) -> Result<ReadReport, JsonlStoreError> {
    let bytes = fs::read(path)?;
    parse_jsonl_bytes_tolerant(&bytes)
}

/// Appends one serialized [`FileEntry`] line to `path` using a single buffer write.
///
/// # Errors
///
/// Returns [`JsonlStoreError::Serialize`] on JSON encoding failure or [`JsonlStoreError::Io`]
/// if opening, writing, or syncing fails.
pub fn append_entry_line(
    path: &Path,
    entry: &FileEntry,
    fsync: FsyncPolicy,
) -> Result<(), JsonlStoreError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut line = serde_json::to_vec(entry)?;
    line.push(b'\n');

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(&line)?;
    if fsync == FsyncPolicy::Always {
        file.sync_data()?;
    }
    Ok(())
}

/// Atomically writes `header` and `entries` to `path` via a unique sibling temp file and rename.
///
/// # Errors
///
/// Returns [`JsonlStoreError::Serialize`] or [`JsonlStoreError::Io`] on write, sync, or rename failure;
/// cleans up any temporary file before returning.
pub fn atomic_write_entries(
    path: &Path,
    header: &SessionHeader,
    entries: &[FileEntry],
    fsync: FsyncPolicy,
) -> Result<(), JsonlStoreError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let temp_path = unique_temp_path(path);
    let write_res = (|| -> Result<(), JsonlStoreError> {
        let mut buf = Vec::new();
        let hdr_entry = FileEntry::Header {
            header: header.clone(),
        };
        serde_json::to_writer(&mut buf, &hdr_entry)?;
        buf.push(b'\n');
        for entry in entries {
            serde_json::to_writer(&mut buf, entry)?;
            buf.push(b'\n');
        }

        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp_path)?;
        file.write_all(&buf)?;
        if fsync != FsyncPolicy::Never {
            file.sync_all()?;
        }
        drop(file);
        resec_telemetry::rename_onto(&temp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_res
}

/// Scans a `JSONL` file for crash damage or pending version migration and rewrites it atomically if needed.
///
/// Clean, up-to-date files are left untouched (`rewritten: false`).
///
/// # Errors
///
/// Returns any read or write [`JsonlStoreError`].
pub fn repair_jsonl_file(path: &Path) -> Result<RepairReport, JsonlStoreError> {
    let report = read_jsonl_tolerant(path)?;
    let needs_rewrite = report.skipped_lines > 0 || report.damage.any() || report.migrated;
    if needs_rewrite {
        atomic_write_entries(path, &report.header, &report.entries, FsyncPolicy::Always)?;
    }
    Ok(RepairReport {
        rewritten: needs_rewrite,
        skipped_lines: report.skipped_lines,
        damage: report.damage,
        migrated: report.migrated,
        warnings: report.warnings,
    })
}

fn unique_temp_path(target: &Path) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let stem = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("session");
    let pid = std::process::id();
    let nonce = &Uuid::new_v4().simple().to_string()[..8];
    parent.join(format!(".{stem}.{pid}.{nonce}.tmp"))
}

pub(crate) fn entry_base_mut(entry: &mut FileEntry) -> Option<&mut EntryBase> {
    match entry {
        FileEntry::Header { .. } | FileEntry::Unknown { .. } => None,
        FileEntry::Message { base, .. }
        | FileEntry::ThinkingLevelChange { base, .. }
        | FileEntry::ServiceTierChange { base, .. }
        | FileEntry::ModelChange { base, .. }
        | FileEntry::Compaction { base, .. }
        | FileEntry::BranchSummary { base, .. }
        | FileEntry::Custom { base, .. }
        | FileEntry::ChildUsageAttributed { base, .. }
        | FileEntry::Label { base, .. }
        | FileEntry::SessionInfo { base, .. }
        | FileEntry::SessionState { base, .. }
        | FileEntry::GitState { base, .. }
        | FileEntry::CustomMessage { base, .. } => Some(base),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParentLinkMode {
    Overwrite,
    FillIfMissing,
}

pub(crate) fn rewrite_entry_tree_links(
    entry: &mut FileEntry,
    new_id: &str,
    new_parent: Option<String>,
    mode: ParentLinkMode,
) {
    let preserve_existing = mode == ParentLinkMode::FillIfMissing;
    if let Some(base) = entry_base_mut(entry) {
        base.id = Some(new_id.to_string());
        if !preserve_existing || base.parent_id.is_none() {
            base.parent_id = new_parent;
        }
    } else if let FileEntry::Unknown { rest } = entry {
        rest.insert("id".to_string(), Value::String(new_id.to_string()));
        let has_existing_parent = rest.get("parentId").and_then(Value::as_str).is_some();
        if !preserve_existing || !has_existing_parent {
            match new_parent {
                Some(pid) => {
                    rest.insert("parentId".to_string(), Value::String(pid));
                }
                None => {
                    rest.insert("parentId".to_string(), Value::Null);
                }
            }
        }
    }
}

fn migrate_to_current_version(header: &mut SessionHeader, entries: &mut [FileEntry]) -> bool {
    let version = header.version.unwrap_or(1);
    if version >= CURRENT_SESSION_VERSION {
        return false;
    }
    if version < 2 {
        migrate_v1_to_v2(header, entries);
    }
    if version < 3 {
        migrate_v2_to_v3(header, entries);
    }
    true
}

fn migrate_v1_to_v2(header: &mut SessionHeader, entries: &mut [FileEntry]) {
    header.version = Some(2);
    let mut existing: HashSet<String> = entries
        .iter()
        .filter_map(|e| e.id().map(str::to_string))
        .collect();
    let mut prev_id: Option<String> = None;
    let mut compaction_fixes: Vec<(usize, usize)> = Vec::new();

    for (pos, entry) in entries.iter_mut().enumerate() {
        let current_id = if let Some(existing_id) = entry.id().map(str::to_string) {
            existing_id
        } else {
            let fresh = mint_entry_id(&existing);
            existing.insert(fresh.clone());
            rewrite_entry_tree_links(
                entry,
                &fresh,
                prev_id.clone(),
                ParentLinkMode::FillIfMissing,
            );
            fresh
        };
        prev_id = Some(current_id);

        if let FileEntry::Compaction { payload, .. } = entry {
            if let Some(idx) = payload
                .details
                .as_ref()
                .and_then(|d| d.get("firstKeptEntryIndex"))
                .and_then(Value::as_u64)
            {
                if let Ok(idx_usize) = usize::try_from(idx) {
                    compaction_fixes.push((pos, idx_usize));
                }
            }
        }
    }

    for (compaction_pos, file_line_idx) in compaction_fixes {
        // v1 files count line 0 as the session header; post-header entries start at index 1.
        let Some(entry_idx) = file_line_idx.checked_sub(1) else {
            continue;
        };
        let Some(target_id) = entries
            .get(entry_idx)
            .and_then(FileEntry::id)
            .map(str::to_string)
        else {
            continue;
        };
        if let FileEntry::Compaction { payload, .. } = &mut entries[compaction_pos] {
            payload.first_kept_entry_id = target_id;
        }
    }
}

fn migrate_v2_to_v3(header: &mut SessionHeader, entries: &mut [FileEntry]) {
    header.version = Some(CURRENT_SESSION_VERSION);
    for entry in entries.iter_mut() {
        let FileEntry::Unknown { rest } = entry else {
            continue;
        };
        let is_hook_message = rest.get("type").and_then(Value::as_str) == Some("message")
            && rest
                .get("message")
                .and_then(|m| m.get("role"))
                .and_then(Value::as_str)
                == Some("hookMessage");
        if !is_hook_message {
            continue;
        }
        let mut rewritten = rest.clone();
        if let Some(Value::Object(msg)) = rewritten.get_mut("message") {
            msg.insert("role".to_string(), Value::String("custom".to_string()));
        }
        if let Ok(upgraded) = serde_json::from_value::<FileEntry>(Value::Object(rewritten)) {
            if !matches!(upgraded, FileEntry::Unknown { .. }) {
                *entry = upgraded;
            }
        }
    }
}

/// Folds `child_usage_attributed` entries onto their target assistant messages in place.
pub(crate) fn apply_child_usage_attributions(entries: &mut [FileEntry]) {
    let mut assistant_index: HashMap<String, usize> = HashMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        if let FileEntry::Message {
            message: resec_types::session::AgentMessage::Assistant(_),
            ..
        } = entry
        {
            if let Some(id) = entry.id() {
                assistant_index.insert(id.to_string(), idx);
            }
        }
    }

    let mut updates: Vec<(usize, Usage)> = Vec::new();
    for entry in entries.iter() {
        if let FileEntry::ChildUsageAttributed { payload, .. } = entry {
            if let Some(&target_idx) = assistant_index.get(payload.target_id.as_str()) {
                updates.push((target_idx, payload.aggregate_usage));
            }
        }
    }

    for (idx, aggregate) in updates {
        if let FileEntry::Message {
            message: resec_types::session::AgentMessage::Assistant(assistant),
            ..
        } = &mut entries[idx]
        {
            assistant.usage = aggregate;
        }
    }
}

/// Adds two [`Usage`] values using saturating token arithmetic and exact floating cost sum.
pub(crate) fn accumulate_usage(dst: &mut Usage, src: &Usage) {
    dst.input = dst.input.saturating_add(src.input);
    dst.output = dst.output.saturating_add(src.output);
    dst.cache_read = dst.cache_read.saturating_add(src.cache_read);
    dst.cache_write = dst.cache_write.saturating_add(src.cache_write);
    dst.total_tokens = dst.total_tokens.saturating_add(src.total_tokens);
    dst.cost = UsageCost {
        input: (dst.cost.input.as_f64() + src.cost.input.as_f64()).into(),
        output: (dst.cost.output.as_f64() + src.cost.output.as_f64()).into(),
        cache_read: (dst.cost.cache_read.as_f64() + src.cost.cache_read.as_f64()).into(),
        cache_write: (dst.cost.cache_write.as_f64() + src.cost.cache_write.as_f64()).into(),
        total: (dst.cost.total.as_f64() + src.cost.total.as_f64()).into(),
    };
}
