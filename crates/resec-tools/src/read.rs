//! OpenCode-parity `read` tool: file and directory inspection.
//!
//! Adapted from `OpenCode` (`packages/core/src/tool/plugin/read.ts` and
//! `packages/core/src/tool/read-filesystem.ts`), MIT.

use std::path::{Path, PathBuf};

use base64::prelude::{Engine as _, BASE64_STANDARD};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::ToolError;
use crate::tool_def::{schema_of, Tool, ToolContent, ToolContext, ToolFuture, ToolOutput};

pub const MAX_READ_LINES: usize = 2000;
pub const MAX_READ_BYTES: usize = 50 * 1024;
pub const MAX_MEDIA_INGEST_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_LINE_LENGTH: usize = 2000;
pub const MAX_LINE_SUFFIX: &str = "... (line truncated to 2000 chars)";
pub const TAIL_LINES: usize = 100;

/// Input parameters for the `read` tool.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ReadParams {
    /// File or directory to read (relative to workspace or absolute).
    pub path: String,
    /// The line or directory entry to start reading from (1-based, or negative for tail).
    #[serde(default)]
    pub offset: Option<i64>,
    /// The maximum number of lines or directory entries to read (defaults to and capped at 2000).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// The `read` tool implementation.
pub struct ReadTool;

impl Tool for ReadTool {
    fn id(&self) -> &'static str {
        "read"
    }

    fn description(&self) -> &'static str {
        "Read the contents of a file or directory. Supports text files, images, and PDFs. Images and PDFs are presented directly to the model. Each text line is prefixed by its 1-based line number as <line>: <content>. The prefix is for reference and is not part of the file content. Directory entries are returned one per line. Use offset and limit to read large files or directories in sections. Prefer one larger read over many small slices, and use grep to find specific content in large files."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<ReadParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;
            let params: ReadParams = serde_json::from_value(args).map_err(|e| {
                ToolError::invalid(format!("Invalid parameters for tool 'read': {e}"))
            })?;

            if params.limit == Some(0) {
                return Err(ToolError::invalid("Limit must be a positive integer"));
            }

            let target = resolve_path(&ctx.cwd, &params.path);
            if !target.exists() {
                return Err(ToolError::not_found(format!(
                    "File not found: {}",
                    params.path
                )));
            }

            if target.is_dir() {
                read_directory(&target, &params.path, params.offset, params.limit)
            } else if target.is_file() {
                read_file(&target, &params.path, params.offset, params.limit)
            } else {
                Err(ToolError::unsupported(format!(
                    "Path is not a file or directory: {}",
                    params.path
                )))
            }
        })
    }
}

fn resolve_path(cwd: &Path, requested: &str) -> PathBuf {
    let p = Path::new(requested);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

fn read_directory(
    dir_path: &Path,
    display_path: &str,
    offset: Option<i64>,
    limit: Option<usize>,
) -> Result<ToolOutput, ToolError> {
    if let Some(off) = offset {
        if off < 0 {
            return Err(ToolError::invalid(format!(
                "A negative offset only works for files, and {display_path} is a directory"
            )));
        }
    }

    // Walk direct children using `ignore` to respect .gitignore
    let mut entries = Vec::new();
    let walker = ignore::WalkBuilder::new(dir_path)
        .max_depth(Some(1))
        .hidden(false)
        .git_ignore(true)
        .build();

    for res in walker {
        let entry = match res {
            Ok(e) => e,
            Err(e) => {
                return Err(ToolError::new(
                    crate::error::ErrorCode::FileError,
                    format!("Error reading directory: {e}"),
                ))
            }
        };

        if entry.depth() == 0 {
            continue;
        }

        let file_type = entry.file_type();
        let is_dir = file_type.is_some_and(|ft| ft.is_dir());
        let file_name = entry.file_name().to_string_lossy();

        if file_name == ".git" {
            continue;
        }

        let formatted = if is_dir {
            format!("{file_name}/")
        } else {
            file_name.into_owned()
        };

        entries.push((is_dir, formatted));
    }

    // Sort: directories first (alphabetical), then files (alphabetical)
    entries.sort_by(|a, b| match (a.0, b.0) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.1.cmp(&b.1),
    });

    let start_offset = offset.map_or(1, |o| {
        if o > 0 {
            usize::try_from(o).unwrap_or(1)
        } else {
            1
        }
    });
    let max_limit = limit.unwrap_or(MAX_READ_LINES).min(MAX_READ_LINES);

    let start_idx = start_offset.saturating_sub(1);
    let total_count = entries.len();
    let slice = if start_idx < total_count {
        let end_idx = (start_idx + max_limit).min(total_count);
        &entries[start_idx..end_idx]
    } else {
        &[]
    };

    let truncated = start_idx + slice.len() < total_count;
    let next_offset = if truncated {
        Some(start_offset + slice.len())
    } else {
        None
    };

    let mut lines = Vec::new();
    if slice.is_empty() {
        lines.push(format!("Read directory {display_path}, 0 entries"));
    } else {
        let end_item = start_offset + slice.len() - 1;
        lines.push(format!(
            "Read directory {display_path}, entries {start_offset}-{end_item}"
        ));
    }

    for (_, name) in slice {
        lines.push(name.clone());
    }

    if let Some(next) = next_offset {
        lines.push(format!(
            "[Output truncated. Continue reading with offset: {next}]"
        ));
    }

    Ok(ToolOutput::text(lines.join("\n")))
}

#[allow(clippy::too_many_lines)]
fn read_file(
    file_path: &Path,
    display_path: &str,
    offset: Option<i64>,
    limit: Option<usize>,
) -> Result<ToolOutput, ToolError> {
    let bytes = std::fs::read(file_path).map_err(|e| ToolError::io("Failed to read file", &e))?;

    // Check media file types (PNG, JPEG, GIF, WEBP, PDF)
    if let Some(mime) = detect_media(&bytes, file_path) {
        if bytes.len() > MAX_MEDIA_INGEST_BYTES {
            return Err(ToolError::invalid(format!(
                "Media exceeds {MAX_MEDIA_INGEST_BYTES} byte ingestion limit: {display_path}"
            )));
        }

        let encoded = BASE64_STANDARD.encode(&bytes);
        let header_text = if mime == "application/pdf" {
            "PDF read successfully"
        } else {
            "Image read successfully"
        };

        return Ok(ToolOutput {
            content: vec![
                ToolContent::text(header_text),
                ToolContent::image(encoded, mime),
            ],
            details: None,
            is_error: false,
        });
    }

    // Binary check: NUL byte indicates an unreadable binary
    if bytes.contains(&0) {
        return Err(ToolError::invalid(format!(
            "Cannot read binary file: {display_path}"
        )));
    }

    let text_lossy = String::from_utf8_lossy(&bytes);
    let text = text_lossy.strip_prefix('\u{FEFF}').unwrap_or(&text_lossy);

    let all_lines: Vec<&str> = if text.is_empty() {
        Vec::new()
    } else {
        text.lines().collect()
    };
    let total_lines = all_lines.len();

    let max_limit = limit.unwrap_or(MAX_READ_LINES).min(MAX_READ_LINES);

    let (from_line, is_past_end) = match offset {
        Some(o) if o < 0 => {
            // Negative offset: tail from end
            let count = usize::try_from(-o).unwrap_or(TAIL_LINES);
            let from = total_lines.saturating_sub(count) + 1;
            (from.max(1), false)
        }
        None | Some(0) => (1usize, false),
        Some(o) => {
            let uo = usize::try_from(o).unwrap_or(1);
            if uo > total_lines && total_lines > 0 {
                let tail_count = max_limit.min(TAIL_LINES);
                let from = total_lines.saturating_sub(tail_count) + 1;
                (from.max(1), true)
            } else {
                (uo, false)
            }
        }
    };

    let start_idx = from_line.saturating_sub(1);
    let mut selected_lines = Vec::new();
    let mut byte_budget = 0;
    let mut next_line_num = None;

    if start_idx < total_lines {
        for (idx, line_str) in all_lines.iter().enumerate().skip(start_idx) {
            if selected_lines.len() >= max_limit || byte_budget >= MAX_READ_BYTES {
                next_line_num = Some(idx + 1);
                break;
            }

            let clamped = clamp_line(line_str);
            let line_bytes = clamped.len() + 1;
            if !selected_lines.is_empty() && byte_budget + line_bytes > MAX_READ_BYTES {
                next_line_num = Some(idx + 1);
                break;
            }

            byte_budget += line_bytes;
            selected_lines.push((idx + 1, clamped));
        }
    }

    let mut out = Vec::new();
    if total_lines == 0 {
        out.push(format!("Read file {display_path}, 0 lines"));
    } else if selected_lines.is_empty() {
        out.push(format!(
            "Read file {display_path}, lines {from_line}-{from_line}"
        ));
    } else {
        let first = selected_lines.first().map_or(1, |(n, _)| *n);
        let last = selected_lines.last().map_or(first, |(n, _)| *n);
        if is_past_end {
            let requested_off = offset.unwrap_or(1);
            out.push(format!(
                "Read file {display_path}, lines {first}-{last} (offset {requested_off} is past the end; the file has {total_lines} lines)"
            ));
        } else {
            out.push(format!("Read file {display_path}, lines {first}-{last}"));
        }
    }

    for (line_num, line_str) in selected_lines {
        out.push(format!("{line_num}: {line_str}"));
    }

    if let Some(next) = next_line_num {
        out.push(format!(
            "[Output truncated. Continue reading with offset: {next}]"
        ));
    }

    Ok(ToolOutput::text(out.join("\n")))
}

fn clamp_line(s: &str) -> String {
    if s.chars().count() <= MAX_LINE_LENGTH {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(MAX_LINE_LENGTH).collect();
        format!("{prefix}{MAX_LINE_SUFFIX}")
    }
}

fn detect_media(bytes: &[u8], path: &Path) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.starts_with(b"\xFF\xD8\xFF") {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.starts_with(b"%PDF-") {
        return Some("application/pdf");
    }

    // Fall back to file extension
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "pdf" => Some("application/pdf"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    #[tokio::test]
    async fn reads_text_file_with_line_numbers() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("test.txt");
        std::fs::write(&file, "first line\nsecond line\nthird line").expect("write");

        let tool = ReadTool;
        let ctx = ToolContext::new(dir.path());
        let res = tool
            .run(
                &ctx,
                json!({
                    "path": "test.txt"
                }),
            )
            .await
            .expect("read");

        let text = res.first_text().unwrap_or("");
        assert!(text.contains("Read file test.txt, lines 1-3"));
        assert!(text.contains("1: first line"));
        assert!(text.contains("2: second line"));
        assert!(text.contains("3: third line"));
    }

    #[tokio::test]
    async fn reads_file_with_offset_and_limit() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("numbers.txt");
        let content = (1..=10)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&file, content).expect("write");

        let tool = ReadTool;
        let ctx = ToolContext::new(dir.path());
        let res = tool
            .run(
                &ctx,
                json!({
                    "path": "numbers.txt",
                    "offset": 3,
                    "limit": 3
                }),
            )
            .await
            .expect("read");

        let text = res.first_text().unwrap_or("");
        assert!(text.contains("Read file numbers.txt, lines 3-5"));
        assert!(text.contains("3: line 3"));
        assert!(text.contains("4: line 4"));
        assert!(text.contains("5: line 5"));
        assert!(text.contains("[Output truncated. Continue reading with offset: 6]"));
    }

    #[tokio::test]
    async fn reads_file_tail_with_negative_offset() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("log.txt");
        let content = (1..=20)
            .map(|i| format!("log {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&file, content).expect("write");

        let tool = ReadTool;
        let ctx = ToolContext::new(dir.path());
        let res = tool
            .run(
                &ctx,
                json!({
                    "path": "log.txt",
                    "offset": -3
                }),
            )
            .await
            .expect("read");

        let text = res.first_text().unwrap_or("");
        assert!(text.contains("18: log 18"));
        assert!(text.contains("19: log 19"));
        assert!(text.contains("20: log 20"));
    }

    #[tokio::test]
    async fn reads_directory_with_directories_first() {
        let dir = tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("b_dir")).expect("mkdir");
        std::fs::create_dir(dir.path().join("a_dir")).expect("mkdir");
        std::fs::write(dir.path().join("z_file.txt"), "hello").expect("write");
        std::fs::write(dir.path().join("a_file.txt"), "world").expect("write");

        let tool = ReadTool;
        let ctx = ToolContext::new(dir.path());
        let res = tool
            .run(
                &ctx,
                json!({
                    "path": "."
                }),
            )
            .await
            .expect("read");

        let text = res.first_text().unwrap_or("");
        assert!(text.contains("Read directory ., entries 1-4"));
        let a_dir_idx = text.find("a_dir/").expect("a_dir/");
        let b_dir_idx = text.find("b_dir/").expect("b_dir/");
        let a_file_idx = text.find("a_file.txt").expect("a_file.txt");
        let z_file_idx = text.find("z_file.txt").expect("z_file.txt");

        assert!(a_dir_idx < b_dir_idx);
        assert!(b_dir_idx < a_file_idx);
        assert!(a_file_idx < z_file_idx);
    }

    #[tokio::test]
    async fn returns_error_on_binary_file() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("binary.bin");
        std::fs::write(&file, [1, 2, 0, 4, 5]).expect("write");

        let tool = ReadTool;
        let ctx = ToolContext::new(dir.path());
        let err = tool
            .run(
                &ctx,
                json!({
                    "path": "binary.bin"
                }),
            )
            .await
            .expect_err("binary error");

        assert!(err.message.contains("Cannot read binary file"));
    }

    #[tokio::test]
    async fn returns_error_on_negative_offset_for_directory() {
        let dir = tempdir().expect("tempdir");

        let tool = ReadTool;
        let ctx = ToolContext::new(dir.path());
        let err = tool
            .run(
                &ctx,
                json!({
                    "path": ".",
                    "offset": -5
                }),
            )
            .await
            .expect_err("directory offset error");

        assert!(err
            .message
            .contains("A negative offset only works for files"));
    }

    #[tokio::test]
    async fn reads_png_image_as_media() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("icon.png");
        let mut png_bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png_bytes.extend_from_slice(&[0; 100]);
        std::fs::write(&file, png_bytes).expect("write");

        let tool = ReadTool;
        let ctx = ToolContext::new(dir.path());
        let res = tool
            .run(
                &ctx,
                json!({
                    "path": "icon.png"
                }),
            )
            .await
            .expect("read png");

        assert_eq!(res.content.len(), 2);
        assert_eq!(res.content[0].as_text(), Some("Image read successfully"));
        match &res.content[1] {
            ToolContent::Image { mime_type, .. } => assert_eq!(mime_type, "image/png"),
            ToolContent::Text { .. } => panic!("Expected image content block"),
        }
    }
}
