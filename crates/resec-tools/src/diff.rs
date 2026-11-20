//! Line-by-line diff computation and unified diff patch generator.
//!
//! Adapted from upstream tool harness (`pa-core/src/tools/jsdiff.rs`).
//! Myers O(ND) line diff producing OpenCode-parity `FileDiff` structures.

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Context lines included before and after each diff hunk.
const CONTEXT_LINES: usize = 3;

/// UTF-8 Byte Order Mark character (`\u{FEFF}`).
pub const BOM_CHAR: char = '\u{FEFF}';
/// UTF-8 Byte Order Mark raw bytes (`[0xEF, 0xBB, 0xBF]`).
pub const BOM_BYTES: [u8; 3] = [0xef, 0xbb, 0xbf];

/// Split a string into a boolean indicating whether a UTF-8 BOM was present,
/// and the remaining string content.
#[must_use]
pub fn split_bom(text: &str) -> (bool, &str) {
    if let Some(stripped) = text.strip_prefix(BOM_CHAR) {
        (true, stripped)
    } else {
        (false, text)
    }
}

/// Check if a byte slice begins with the UTF-8 BOM.
#[must_use]
pub fn has_bom_bytes(bytes: &[u8]) -> bool {
    bytes.starts_with(&BOM_BYTES)
}

/// Attach or remove the UTF-8 BOM based on `has_bom`.
#[must_use]
pub fn join_bom(text: &str, has_bom: bool) -> String {
    let (_, stripped) = split_bom(text);
    if has_bom {
        format!("{BOM_CHAR}{stripped}")
    } else {
        stripped.to_string()
    }
}

/// File modification status in a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiffStatus {
    Added,
    Deleted,
    Modified,
}

/// Structured diff result for a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiff {
    pub file: String,
    pub patch: String,
    pub additions: usize,
    pub deletions: usize,
    pub status: DiffStatus,
}

/// An individual line change fragment produced by `diff_lines`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffPart {
    pub value: String,
    pub added: bool,
    pub removed: bool,
    pub count: usize,
}

/// Tokenize string into lines, retaining line breaks in each token.
fn jsdiff_line_tokenize(value: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\n' {
            parts.push(std::mem::take(&mut current));
            parts.push("\n".to_string());
        } else if c == '\r' && chars.peek() == Some(&'\n') {
            chars.next();
            parts.push(std::mem::take(&mut current));
            parts.push("\r\n".to_string());
        } else {
            current.push(c);
        }
    }
    parts.push(current);

    if parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }

    let mut ret_lines: Vec<String> = Vec::new();
    for (i, part) in parts.into_iter().enumerate() {
        if i % 2 == 1 {
            if let Some(last) = ret_lines.last_mut() {
                last.push_str(&part);
            }
        } else {
            ret_lines.push(part);
        }
    }
    ret_lines
}

#[derive(Debug, Clone, Copy)]
struct Component {
    count: usize,
    added: bool,
    removed: bool,
    previous: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
struct PathEntry {
    old_pos: isize,
    last_component: Option<usize>,
}

struct DiffEngine<'a> {
    old_tokens: &'a [String],
    new_tokens: &'a [String],
    components: Vec<Component>,
}

impl DiffEngine<'_> {
    fn add_to_path(
        &mut self,
        path: &PathEntry,
        added: bool,
        removed: bool,
        old_pos_inc: isize,
    ) -> PathEntry {
        if let Some(last_idx) = path.last_component {
            let last = self.components[last_idx];
            if last.added == added && last.removed == removed {
                let idx = self.components.len();
                self.components.push(Component {
                    count: last.count + 1,
                    added,
                    removed,
                    previous: last.previous,
                });
                return PathEntry {
                    old_pos: path.old_pos + old_pos_inc,
                    last_component: Some(idx),
                };
            }
        }
        let idx = self.components.len();
        self.components.push(Component {
            count: 1,
            added,
            removed,
            previous: path.last_component,
        });
        PathEntry {
            old_pos: path.old_pos + old_pos_inc,
            last_component: Some(idx),
        }
    }

    fn extract_common(&mut self, base_path: &mut PathEntry, diagonal_path: isize) -> isize {
        let new_len = isize::try_from(self.new_tokens.len()).unwrap_or(isize::MAX);
        let old_len = isize::try_from(self.old_tokens.len()).unwrap_or(isize::MAX);
        let mut old_pos = base_path.old_pos;
        let mut new_pos = old_pos - diagonal_path;
        let mut common_count = 0usize;

        while new_pos + 1 < new_len
            && old_pos + 1 < old_len
            && usize::try_from(old_pos + 1)
                .ok()
                .and_then(|i| self.old_tokens.get(i))
                == usize::try_from(new_pos + 1)
                    .ok()
                    .and_then(|i| self.new_tokens.get(i))
        {
            new_pos += 1;
            old_pos += 1;
            common_count += 1;
        }

        if common_count > 0 {
            let idx = self.components.len();
            self.components.push(Component {
                count: common_count,
                added: false,
                removed: false,
                previous: base_path.last_component,
            });
            base_path.last_component = Some(idx);
        }
        base_path.old_pos = old_pos;
        new_pos
    }

    fn build_values(&self, last_component: Option<usize>) -> Vec<DiffPart> {
        let mut component_indices = Vec::new();
        let mut next = last_component;
        while let Some(idx) = next {
            component_indices.push(idx);
            next = self.components[idx].previous;
        }
        component_indices.reverse();

        let mut parts = Vec::with_capacity(component_indices.len());
        let mut new_pos = 0usize;
        let mut old_pos = 0usize;

        for idx in component_indices {
            let component = self.components[idx];
            if component.removed {
                let slice = &self.old_tokens[old_pos..(old_pos + component.count)];
                let value = slice.concat();
                old_pos += component.count;
                parts.push(DiffPart {
                    value,
                    added: component.added,
                    removed: component.removed,
                    count: component.count,
                });
            } else {
                let slice = &self.new_tokens[new_pos..(new_pos + component.count)];
                let value = slice.concat();
                new_pos += component.count;
                if !component.added {
                    old_pos += component.count;
                }
                parts.push(DiffPart {
                    value,
                    added: component.added,
                    removed: component.removed,
                    count: component.count,
                });
            }
        }
        parts
    }

    #[allow(clippy::too_many_lines)]
    fn run(&mut self) -> Vec<DiffPart> {
        let new_len = isize::try_from(self.new_tokens.len()).unwrap_or(isize::MAX);
        let old_len = isize::try_from(self.old_tokens.len()).unwrap_or(isize::MAX);
        let mut edit_length: isize = 1;
        let max_edit_length = new_len + old_len;

        let mut best_path = std::collections::HashMap::new();
        best_path.insert(
            0,
            PathEntry {
                old_pos: -1,
                last_component: None,
            },
        );

        let mut base = match best_path.get(&0) {
            Some(entry) => *entry,
            None => return Vec::new(),
        };
        let mut new_pos = self.extract_common(&mut base, 0);
        best_path.insert(0, base);
        if base.old_pos + 1 >= old_len && new_pos + 1 >= new_len {
            return self.build_values(base.last_component);
        }

        let mut min_diagonal: isize = isize::MIN;
        let mut max_diagonal: isize = isize::MAX;

        while edit_length <= max_edit_length {
            let mut done = None;
            let diag_start = min_diagonal.max(-edit_length);
            let diag_end = max_diagonal.min(edit_length);

            let mut diagonal_path = diag_start;
            while diagonal_path <= diag_end {
                let remove_path = best_path.get(&(diagonal_path - 1)).copied();
                let add_path = best_path.get(&(diagonal_path + 1)).copied();

                let mut can_add = false;
                if let Some(add) = add_path {
                    let add_path_new_pos = add.old_pos - diagonal_path;
                    can_add = 0 <= add_path_new_pos && add_path_new_pos < new_len;
                }
                let can_remove = remove_path.is_some_and(|remove| remove.old_pos + 1 < old_len);

                if !can_add && !can_remove {
                    best_path.remove(&diagonal_path);
                    diagonal_path += 2;
                    continue;
                }

                let mut base_path = match (can_remove, can_add, remove_path, add_path) {
                    (false, true, _, Some(add)) => self.add_to_path(&add, true, false, 0),
                    (true, true, Some(rem), Some(add)) if rem.old_pos < add.old_pos => {
                        self.add_to_path(&add, true, false, 0)
                    }
                    (true, _, Some(rem), _) => self.add_to_path(&rem, false, true, 1),
                    _ => {
                        diagonal_path += 2;
                        continue;
                    }
                };

                new_pos = self.extract_common(&mut base_path, diagonal_path);
                if base_path.old_pos + 1 >= old_len && new_pos + 1 >= new_len {
                    done = Some(self.build_values(base_path.last_component));
                    break;
                }
                best_path.insert(diagonal_path, base_path);
                if base_path.old_pos + 1 >= old_len {
                    max_diagonal = max_diagonal.min(diagonal_path - 1);
                }
                if new_pos + 1 >= new_len {
                    min_diagonal = min_diagonal.max(diagonal_path + 1);
                }
                diagonal_path += 2;
            }

            if let Some(parts) = done {
                return parts;
            }
            edit_length += 1;
        }

        self.build_values(
            best_path
                .get(&(-max_edit_length))
                .and_then(|p| p.last_component),
        )
    }
}

/// Compute line differences between `old_str` and `new_str`.
#[must_use]
pub fn diff_lines(old_str: &str, new_str: &str) -> Vec<DiffPart> {
    let mut old_tokens = jsdiff_line_tokenize(old_str);
    let mut new_tokens = jsdiff_line_tokenize(new_str);
    old_tokens.retain(|t| !t.is_empty());
    new_tokens.retain(|t| !t.is_empty());

    let mut engine = DiffEngine {
        old_tokens: &old_tokens,
        new_tokens: &new_tokens,
        components: Vec::new(),
    };
    engine.run()
}

#[derive(Debug, Clone)]
enum LineKind {
    Context,
    Removed,
    Added,
}

#[derive(Debug, Clone)]
struct TaggedLine {
    kind: LineKind,
    text: String,
    old_line: Option<usize>,
    new_line: Option<usize>,
}

/// Generate unified diff patch and counts matching `OpenCode` `fileDiff` contract.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn create_unified_diff(file: &str, before: &str, after: &str, status: DiffStatus) -> FileDiff {
    let parts = diff_lines(before, after);

    let mut additions = 0usize;
    let mut deletions = 0usize;
    for part in &parts {
        if part.added {
            additions += part.count;
        } else if part.removed {
            deletions += part.count;
        }
    }

    if additions == 0 && deletions == 0 {
        let patch = format!("--- a/{file}\n+++ b/{file}\n");
        return FileDiff {
            file: file.to_string(),
            patch,
            additions: 0,
            deletions: 0,
            status,
        };
    }

    // Explode diff parts into tagged lines with 1-based old/new line numbers
    let mut tagged_lines: Vec<TaggedLine> = Vec::new();
    let mut old_cursor = 1usize;
    let mut new_cursor = 1usize;

    for part in &parts {
        let mut raw: Vec<&str> = part.value.split('\n').collect();
        if raw.last() == Some(&"") {
            raw.pop();
        }
        for line in raw {
            let clean = line.strip_suffix('\r').unwrap_or(line).to_string();
            if part.added {
                tagged_lines.push(TaggedLine {
                    kind: LineKind::Added,
                    text: clean,
                    old_line: None,
                    new_line: Some(new_cursor),
                });
                new_cursor += 1;
            } else if part.removed {
                tagged_lines.push(TaggedLine {
                    kind: LineKind::Removed,
                    text: clean,
                    old_line: Some(old_cursor),
                    new_line: None,
                });
                old_cursor += 1;
            } else {
                tagged_lines.push(TaggedLine {
                    kind: LineKind::Context,
                    text: clean,
                    old_line: Some(old_cursor),
                    new_line: Some(new_cursor),
                });
                old_cursor += 1;
                new_cursor += 1;
            }
        }
    }

    // Build hunks with context lines
    let mut hunks: Vec<Vec<TaggedLine>> = Vec::new();
    let mut current_hunk: Vec<TaggedLine> = Vec::new();
    let mut context_buffer: Vec<TaggedLine> = Vec::new();
    let mut trailing_context_needed = 0usize;

    for line in tagged_lines {
        match line.kind {
            LineKind::Added | LineKind::Removed => {
                if current_hunk.is_empty() {
                    let start = context_buffer.len().saturating_sub(CONTEXT_LINES);
                    current_hunk.extend(context_buffer.drain(start..));
                } else {
                    current_hunk.append(&mut context_buffer);
                }
                current_hunk.push(line);
                trailing_context_needed = CONTEXT_LINES;
            }
            LineKind::Context => {
                if trailing_context_needed > 0 {
                    current_hunk.push(line);
                    trailing_context_needed -= 1;
                } else if !current_hunk.is_empty() {
                    hunks.push(std::mem::take(&mut current_hunk));
                    context_buffer.push(line);
                } else {
                    if context_buffer.len() >= CONTEXT_LINES {
                        context_buffer.remove(0);
                    }
                    context_buffer.push(line);
                }
            }
        }
    }
    if !current_hunk.is_empty() {
        hunks.push(current_hunk);
    }

    let mut patch_out = format!("--- a/{file}\n+++ b/{file}\n");

    for hunk in hunks {
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        let mut old_start = None;
        let mut new_start = None;

        for line in &hunk {
            match line.kind {
                LineKind::Context => {
                    old_count += 1;
                    new_count += 1;
                    if old_start.is_none() {
                        old_start = line.old_line;
                    }
                    if new_start.is_none() {
                        new_start = line.new_line;
                    }
                }
                LineKind::Removed => {
                    old_count += 1;
                    if old_start.is_none() {
                        old_start = line.old_line;
                    }
                }
                LineKind::Added => {
                    new_count += 1;
                    if new_start.is_none() {
                        new_start = line.new_line;
                    }
                }
            }
        }

        let old_s = old_start.unwrap_or_else(|| usize::from(old_count != 0));
        let new_s = new_start.unwrap_or_else(|| usize::from(new_count != 0));

        let _ = writeln!(patch_out, "@@ -{old_s},{old_count} +{new_s},{new_count} @@");
        for line in hunk {
            match line.kind {
                LineKind::Context => {
                    patch_out.push(' ');
                    patch_out.push_str(&line.text);
                    patch_out.push('\n');
                }
                LineKind::Removed => {
                    patch_out.push('-');
                    patch_out.push_str(&line.text);
                    patch_out.push('\n');
                }
                LineKind::Added => {
                    patch_out.push('+');
                    patch_out.push_str(&line.text);
                    patch_out.push('\n');
                }
            }
        }
    }

    FileDiff {
        file: file.to_string(),
        patch: patch_out,
        additions,
        deletions,
        status,
    }
}

/// Strip common leading whitespace indent from unified diff content lines.
///
/// Parity with `OpenCode` `trimDiff`: ignores `---` / `+++` headers and empty lines,
/// finds minimum leading whitespace across all content lines (`+`, `-`, ` `), and
/// strips that common indent while preserving the diff prefix character.
#[must_use]
pub fn trim_diff(diff: &str) -> String {
    let lines: Vec<&str> = diff.split('\n').collect();
    let mut min_indent = usize::MAX;

    for line in &lines {
        if (line.starts_with('+') || line.starts_with('-') || line.starts_with(' '))
            && !line.starts_with("---")
            && !line.starts_with("+++")
        {
            let val = &line[1..];
            if val.trim().is_empty() {
                continue;
            }
            let leading = val.len() - val.trim_start().len();
            if leading < min_indent {
                min_indent = leading;
            }
        }
    }

    if min_indent == usize::MAX || min_indent == 0 {
        return diff.to_string();
    }

    let mut result = Vec::with_capacity(lines.len());
    for line in lines {
        if (line.starts_with('+') || line.starts_with('-') || line.starts_with(' '))
            && !line.starts_with("---")
            && !line.starts_with("+++")
        {
            let prefix = &line[..1];
            let val = &line[1..];
            let trimmed = if val.len() >= min_indent {
                &val[min_indent..]
            } else {
                val
            };
            result.push(format!("{prefix}{trimmed}"));
        } else {
            result.push(line.to_string());
        }
    }

    result.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bom_split_and_join() {
        let with_bom = "\u{FEFF}hello world";
        let (has, text) = split_bom(with_bom);
        assert!(has);
        assert_eq!(text, "hello world");

        let joined = join_bom(text, true);
        assert_eq!(joined, with_bom);

        let without = join_bom(text, false);
        assert_eq!(without, "hello world");
    }

    #[test]
    fn test_diff_lines_basic() {
        let old_s = "one\ntwo\nthree\n";
        let new_s = "one\ntwo modified\nthree\n";
        let parts = diff_lines(old_s, new_s);
        assert_eq!(parts.len(), 4);
    }

    #[test]
    fn test_create_unified_diff_added() {
        let diff = create_unified_diff("test.txt", "", "line1\nline2\n", DiffStatus::Added);
        assert_eq!(diff.status, DiffStatus::Added);
        assert_eq!(diff.additions, 2);
        assert_eq!(diff.deletions, 0);
        assert!(diff.patch.contains("--- a/test.txt"));
        assert!(diff.patch.contains("+++ b/test.txt"));
        assert!(diff.patch.contains("@@ -0,0 +1,2 @@"));
        assert!(diff.patch.contains("+line1"));
        assert!(diff.patch.contains("+line2"));
    }

    #[test]
    fn test_create_unified_diff_modified() {
        let diff = create_unified_diff(
            "file.rs",
            "fn main() {\n    println!(\"old\");\n}\n",
            "fn main() {\n    println!(\"new\");\n}\n",
            DiffStatus::Modified,
        );
        assert_eq!(diff.status, DiffStatus::Modified);
        assert_eq!(diff.additions, 1);
        assert_eq!(diff.deletions, 1);
        assert!(diff.patch.contains("-    println!(\"old\");"));
        assert!(diff.patch.contains("+    println!(\"new\");"));
    }

    #[test]
    fn test_trim_diff_common_indent() {
        let diff = "--- a/test.txt\n+++ b/test.txt\n@@ -1,3 +1,3 @@\n    ctx line\n-   old line\n+   new line\n";
        let trimmed = trim_diff(diff);
        assert!(trimmed.contains(" ctx line"));
        assert!(trimmed.contains("-old line"));
        assert!(trimmed.contains("+new line"));
    }
}
