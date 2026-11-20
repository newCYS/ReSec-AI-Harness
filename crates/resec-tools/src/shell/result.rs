//! Shell output capture, tail truncation, file spill, and exit/interruption formatting.
//!
//! Behaviour spec: `OpenCode` (`packages/core/src/shell.ts`, `packages/core/src/shell/result.ts`).

use std::path::{Path, PathBuf};

/// Default maximum lines shown inline before spilling to a file and tail-truncating.
pub const DEFAULT_MAX_LINES: usize = 2_000;
/// Default maximum bytes shown inline (50 KiB).
pub const DEFAULT_MAX_BYTES: usize = 50 * 1024;
/// Default foreground timeout in milliseconds (120 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;

/// Instruction appended when a command starts in, or moves to, the background.
pub const BACKGROUND_INSTRUCTION: &str = "You will be notified automatically when the command finishes. The notification will include the command's output. Unless the user explicitly asks otherwise, DO NOT poll for completion, even if you need the final result to continue. Repeatedly sleeping and reading or searching the output file is polling, not useful work. You may read the current output if it lets you do useful work now, but do not repeatedly check it while waiting for the command to finish. Keep working on anything that does not depend on the result. If you have nothing else to do, end your response; you will be resumed automatically when the command finishes.";

/// Captured and potentially tail-truncated command output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellCapture {
    pub output: String,
    pub truncated: bool,
    pub output_path: Option<PathBuf>,
    pub killed_reason: Option<String>,
}

/// Split representation of an interrupted command result (`output` + `notice` + joined `message`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterruptedNotice {
    pub output: String,
    pub notice: String,
    pub message: String,
}

/// Format a byte count like `OpenCode` `formatSize`: `N KB` or `N.N MB`.
#[must_use]
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
pub fn format_size_kb(bytes: usize) -> String {
    let kb = bytes as f64 / 1024.0;
    if kb > 1024.0 {
        format!("{:.1} MB", kb / 1024.0)
    } else {
        // Match JS `Math.round(kb)` (half towards +infinity for non-negative numbers).
        let rounded = (kb + 0.5).floor() as usize;
        format!("{rounded} KB")
    }
}

/// Move `offset` past up to 3 UTF-8 continuation bytes so slicing never splits a codepoint.
fn char_boundary(bytes: &[u8], offset: usize) -> usize {
    let limit = bytes.len().min(offset.saturating_add(3));
    for (idx, &b) in bytes.iter().enumerate().take(limit).skip(offset) {
        if (b & 0xC0) != 0x80 {
            return idx;
        }
    }
    limit
}

/// Truncate `raw` output from the tail when it exceeds `max_lines` or `max_bytes`.
///
/// Always keeps `raw` intact at `output_path` when truncated (writing it if `write_spill` is true).
#[must_use]
pub fn truncate_shell_output(
    raw: &[u8],
    output_path: &Path,
    max_lines: usize,
    max_bytes: usize,
    write_spill: bool,
) -> ShellCapture {
    if raw.is_empty() {
        return empty_capture();
    }

    let mut total_newlines = 0usize;
    for &b in raw {
        if b == b'\n' {
            total_newlines += 1;
        }
    }
    let raw_ends_nl = raw.last() == Some(&b'\n');
    let total_lines = total_newlines + usize::from(!raw_ends_nl);

    if raw.len() <= max_bytes && total_lines <= max_lines {
        return ShellCapture {
            output: String::from_utf8_lossy(raw).into_owned(),
            truncated: false,
            output_path: None,
            killed_reason: None,
        };
    }

    let save_err = if write_spill {
        spill_to_file(output_path, raw)
    } else {
        None
    };

    let raw_start = raw.len().saturating_sub(max_bytes);
    let partial = raw_start > 0 && raw[raw_start - 1] != b'\n';
    let aligned_start = char_boundary(raw, raw_start);
    let window = raw.get(aligned_start..).unwrap_or_default();

    let line_end = raw.len() - usize::from(raw_ends_nl);
    let last_line_len = || {
        let line_start = raw[..line_end]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |idx| idx + 1);
        line_end.saturating_sub(line_start)
    };

    format_tail_window(
        window,
        partial,
        total_lines,
        last_line_len,
        output_path,
        save_err.as_deref(),
        max_lines,
    )
}

/// Capture and tail-truncate output directly from a streamed log file in bounded memory.
#[must_use]
pub fn capture_from_file(output_path: &Path, max_lines: usize, max_bytes: usize) -> ShellCapture {
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut file) = std::fs::File::open(output_path) else {
        return empty_capture();
    };
    let len = usize::try_from(file.metadata().map_or(0, |m| m.len())).unwrap_or(usize::MAX);
    if len == 0 {
        return empty_capture();
    }
    if len <= max_bytes {
        let mut buf = Vec::with_capacity(len);
        if file.read_to_end(&mut buf).is_err() {
            return empty_capture();
        }
        return truncate_shell_output(&buf, output_path, max_lines, max_bytes, false);
    }

    let start = len.saturating_sub(max_bytes);
    let before = start.saturating_sub(1);
    let mut chunk = vec![0u8; 64 * 1024];
    let mut total_newlines = 0usize;
    let mut last_byte = b'\n';
    let mut last_nl_offset: Option<usize> = None;
    let mut pos = 0usize;

    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                for (i, &b) in chunk[..n].iter().enumerate() {
                    let abs = pos + i;
                    if b == b'\n' {
                        total_newlines += 1;
                        if abs < len - 1 {
                            last_nl_offset = Some(abs);
                        }
                    }
                    last_byte = b;
                }
                pos += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }

    let actual_len = pos;
    let raw_ends_nl = actual_len > 0 && last_byte == b'\n';
    let total_lines = total_newlines + usize::from(!raw_ends_nl);

    let mut tail_buf = Vec::with_capacity(actual_len.saturating_sub(before));
    if file.seek(SeekFrom::Start(before as u64)).is_err()
        || file.read_to_end(&mut tail_buf).is_err()
    {
        return empty_capture();
    }

    let lead = start - before;
    let partial = start > 0 && tail_buf.first().copied() != Some(b'\n');
    let aligned_in_tail = char_boundary(&tail_buf, lead);
    let window = tail_buf.get(aligned_in_tail..).unwrap_or_default();

    let line_end = actual_len - usize::from(raw_ends_nl);
    let last_line_len = || {
        let line_start = last_nl_offset.map_or(0, |idx| idx + 1);
        line_end.saturating_sub(line_start)
    };

    format_tail_window(
        window,
        partial,
        total_lines,
        last_line_len,
        output_path,
        None,
        max_lines,
    )
}

fn empty_capture() -> ShellCapture {
    ShellCapture {
        output: "(no output)".to_string(),
        truncated: false,
        output_path: None,
        killed_reason: None,
    }
}

fn format_tail_window(
    window: &[u8],
    partial: bool,
    total_lines: usize,
    last_line_len: impl FnOnce() -> usize,
    output_path: &Path,
    save_err: Option<&str>,
    max_lines: usize,
) -> ShellCapture {
    let suffix = match save_err {
        None => format!("full output saved to {}]", output_path.display()),
        Some(err) => format!("full output could not be saved: {err}]"),
    };

    let page = String::from_utf8_lossy(window);
    let page_ends_nl = page.ends_with('\n');
    let mut lines: Vec<&str> = page.split('\n').collect();
    if page_ends_nl {
        lines.pop();
    }

    let formatted = if partial && lines.len() <= 1 {
        let shown_text = lines.first().copied().unwrap_or_default();
        let line_size = format_size_kb(last_line_len());
        let shown_size = format_size_kb(shown_text.len());
        format!(
            "{shown_text}\n\n[showing the last {shown_size} of line {total_lines} ({line_size}); {suffix}"
        )
    } else {
        let available = if partial && !lines.is_empty() {
            &lines[1..]
        } else {
            &lines[..]
        };
        let keep = available.len().min(max_lines.max(1));
        let kept = &available[available.len().saturating_sub(keep)..];
        let first_line = total_lines.saturating_sub(kept.len()).saturating_add(1);
        format!(
            "{}\n\n[showing lines {first_line}-{total_lines} of {total_lines}; {suffix}",
            kept.join("\n")
        )
    };

    ShellCapture {
        output: formatted,
        truncated: true,
        output_path: save_err.is_none().then(|| output_path.to_path_buf()),
        killed_reason: None,
    }
}

fn spill_to_file(path: &Path, bytes: &[u8]) -> Option<String> {
    if let Some(parent) = path.parent() {
        if let Err(err) = std::fs::create_dir_all(parent) {
            return Some(err.to_string());
        }
    }
    std::fs::write(path, bytes).err().map(|e| e.to_string())
}

/// Exit/timeout/killed notice appended after command output.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn format_exit_notice(
    exit_code: Option<i32>,
    signal: Option<&str>,
    timed_out: bool,
    timeout_ms: Option<u64>,
    killed_reason: Option<&str>,
) -> Option<String> {
    if let Some(reason) = killed_reason {
        return Some(reason.to_string());
    }
    let code_text = format_exit_code(exit_code, signal);
    if timed_out {
        let after = timeout_ms
            .filter(|&ms| ms > 0)
            .map(|ms| format!(" after {} seconds", ms as f64 / 1000.0))
            .unwrap_or_default();
        return Some(format!(
            "Command timed out{after}. If it needs longer and isn't waiting for input, rerun with a larger timeout.\nExit code: {code_text}"
        ));
    }
    if signal.is_some() || exit_code.is_some_and(|c| c != 0) {
        return Some(format!("Exit code: {code_text}"));
    }
    None
}

fn format_exit_code(exit_code: Option<i32>, signal: Option<&str>) -> String {
    if let Some(code) = exit_code {
        return code.to_string();
    }
    if let Some(sig) = signal {
        if let Some(num) = signal_number(sig) {
            return format!("{} ({sig})", 128 + num);
        }
    }
    "unknown".to_string()
}

fn signal_number(name: &str) -> Option<i32> {
    match name {
        "SIGHUP" => Some(1),
        "SIGINT" => Some(2),
        "SIGQUIT" => Some(3),
        "SIGILL" => Some(4),
        "SIGABRT" => Some(6),
        "SIGKILL" => Some(9),
        "SIGTERM" => Some(15),
        _ => None,
    }
}

/// Format an interrupted command result matching `OpenCode` `ShellResult.interrupted`.
#[must_use]
pub fn format_interrupted(
    shell_id: &str,
    still_running: bool,
    capture: &ShellCapture,
    output_path: &Path,
) -> InterruptedNotice {
    let stopping = if still_running {
        "; it is still being stopped"
    } else {
        ""
    };
    let stopped = format!("Command interrupted by the user (shell ID: {shell_id}){stopping}.");
    let path_str = output_path.display();
    let (output, notice) = if capture.truncated {
        (capture.output.clone(), stopped)
    } else if capture.output == "(no output)" {
        (
            String::new(),
            format!("[no output; output file: {path_str}]\n\n{stopped}"),
        )
    } else {
        (
            capture.output.trim_end_matches('\n').to_string(),
            format!("[full output saved to {path_str}]\n\n{stopped}"),
        )
    };
    let message = if output.is_empty() {
        notice.clone()
    } else {
        format!("{output}\n\n{notice}")
    };
    InterruptedNotice {
        output,
        notice,
        message,
    }
}

/// Text shown immediately when a command starts in or moves to the background.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn format_background_text(
    shell_id: &str,
    pid: Option<u32>,
    output_path: &Path,
    timeout_ms: Option<u64>,
) -> String {
    let mut lines = vec![format!(
        "Command moved to the background (shell ID: {shell_id})."
    )];
    if let Some(pid) = pid {
        lines.push(format!("PID: {pid}"));
    }
    lines.push(format!("Output is streaming to: {}", output_path.display()));
    if let Some(ms) = timeout_ms {
        lines.push(String::new());
        lines.push(format!(
            "The command did not finish within its timeout of {} seconds and was moved to the background. Do not start another copy while it is running.",
            ms as f64 / 1000.0
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn no_truncation_when_within_limits() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("out.log");
        let empty = truncate_shell_output(b"", &file, 2000, 50 * 1024, false);
        assert_eq!(empty.output, "(no output)");
        assert!(!empty.truncated);

        let small = truncate_shell_output(b"hello\nworld\n", &file, 2000, 50 * 1024, false);
        assert_eq!(small.output, "hello\nworld\n");
        assert!(!small.truncated);
    }

    #[test]
    fn truncates_multiline_dropping_partial_first_line() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("sh_test.out");
        let lines: Vec<String> = (1..=10)
            .map(|i| format!("{i}{}", "x".repeat(10 * 1024)))
            .collect();
        let raw = format!("{}\n", lines.join("\n"));

        let cap = truncate_shell_output(raw.as_bytes(), &file, 2000, 50 * 1024, true);
        assert!(cap.truncated);
        assert!(cap.output.starts_with("7xxx"));
        assert!(cap.output.contains(&format!(
            "[showing lines 7-10 of 10; full output saved to {}]",
            file.display()
        )));
        assert_eq!(std::fs::read(&file).unwrap(), raw.as_bytes());
    }

    #[test]
    fn truncates_single_long_line_showing_last_bytes() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("long.out");
        let raw = format!("head\n{}", "x".repeat(200 * 1024));

        let cap = truncate_shell_output(raw.as_bytes(), &file, 2000, 50 * 1024, true);
        assert!(cap.truncated);
        assert!(cap.output.starts_with(&"x".repeat(50 * 1024)));
        assert!(cap.output.contains(&format!(
            "[showing the last 50 KB of line 2 (200 KB); full output saved to {}]",
            file.display()
        )));
    }

    #[test]
    fn aligns_utf8_char_boundary_at_tail_start() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("utf8.out");
        let raw = "😀".repeat(20_000); // 4 bytes each = 80 KB
        let cap = truncate_shell_output(raw.as_bytes(), &file, 2000, 50 * 1024, true);
        assert!(cap.truncated);
        assert!(!cap.output.contains('\u{FFFD}'));
    }

    #[test]
    fn interrupted_formats_match_opencode() {
        let p = Path::new("/tmp/sh_result.out");
        let partial = ShellCapture {
            output: "partial\n".to_string(),
            truncated: false,
            output_path: None,
            killed_reason: None,
        };
        let n = format_interrupted("sh_result", false, &partial, p);
        assert_eq!(n.output, "partial");
        assert_eq!(
            n.message,
            format!(
                "partial\n\n[full output saved to {}]\n\nCommand interrupted by the user (shell ID: sh_result).",
                p.display()
            )
        );

        let none = ShellCapture {
            output: "(no output)".to_string(),
            truncated: false,
            output_path: None,
            killed_reason: None,
        };
        let n2 = format_interrupted("sh_result", true, &none, p);
        assert_eq!(n2.output, "");
        assert!(n2.notice.contains("[no output; output file:"));
        assert!(n2.notice.ends_with("; it is still being stopped."));
    }

    #[test]
    fn exit_notice_formats_nonzero_and_timeout() {
        assert_eq!(format_exit_notice(Some(0), None, false, None, None), None);
        assert_eq!(
            format_exit_notice(Some(7), None, false, None, None).as_deref(),
            Some("Exit code: 7")
        );
        assert_eq!(
            format_exit_notice(None, Some("SIGTERM"), false, None, None).as_deref(),
            Some("Exit code: 143 (SIGTERM)")
        );
        let t = format_exit_notice(None, Some("SIGTERM"), true, Some(5000), None).unwrap();
        assert!(t.contains("Command timed out after 5 seconds"));
        assert!(t.contains("Exit code: 143 (SIGTERM)"));
    }
}
