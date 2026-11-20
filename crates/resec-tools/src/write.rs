//! OpenCode-parity `write` tool for file creation and overwrite.
//!
//! Adapted from `OpenCode` (`packages/core/src/tool/plugin/write.ts` and `file-write.ts`).

use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::diff::{create_unified_diff, has_bom_bytes, join_bom, split_bom, DiffStatus};
use crate::error::{ErrorCode, ToolError};
use crate::mutation_queue::with_file_mutation_queue;
use crate::tool_def::{schema_of, Tool, ToolContext, ToolFuture, ToolOutput};

/// Input parameters for the `write` tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WriteParams {
    /// Path to the file to write to.
    #[schemars(description = "Path to the file to write to")]
    pub path: String,
    /// Content to write to the file.
    #[schemars(description = "Content to write to the file")]
    pub content: String,
}

/// OpenCode-parity file write tool (`write`).
#[derive(Debug, Default, Clone, Copy)]
pub struct WriteTool;

impl WriteTool {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Tool for WriteTool {
    fn id(&self) -> &'static str {
        "write"
    }

    fn description(&self) -> &'static str {
        "Writes a file to the local filesystem, overwriting if one exists.\n\n\
         Missing parent directories are created automatically.\n\n\
         Use this tool to create new files or overwrite existing files. For partial changes, use the edit tool instead."
    }

    fn parameters_schema(&self) -> Value {
        schema_of::<WriteParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, input: Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;

            let params: WriteParams = serde_json::from_value(input)
                .map_err(|e| ToolError::invalid(format!("Invalid write parameters: {e}")))?;

            if params.path.trim().is_empty() {
                return Err(ToolError::invalid("Path cannot be empty"));
            }

            let target = resolve_path(&ctx.cwd, &params.path);
            let display_path = params.path.replace('\\', "/");

            with_file_mutation_queue(&target, || async {
                ctx.cancel.check().map_err(ToolError::from)?;
                execute_write(&target, &display_path, &params.content)
            })
            .await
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

fn execute_write(
    target: &Path,
    display_path: &str,
    content: &str,
) -> Result<ToolOutput, ToolError> {
    if target.is_dir() {
        return Err(ToolError::new(
            ErrorCode::FileError,
            format!("Cannot write to {display_path}: path is an existing directory"),
        ));
    }

    let existed = target.exists();
    let (existing_text_clean, existing_had_bom) = if existed {
        let raw_bytes = std::fs::read(target).map_err(|e| {
            ToolError::io(
                format!("Failed to read existing file before write: {display_path}"),
                &e,
            )
        })?;
        let had_bom = has_bom_bytes(&raw_bytes);
        let raw_str = String::from_utf8_lossy(&raw_bytes);
        let (_, clean) = split_bom(&raw_str);
        (clean.to_string(), had_bom)
    } else {
        (String::new(), false)
    };

    let (input_had_bom, input_text_clean) = split_bom(content);
    let preserve_bom = existing_had_bom || input_had_bom;
    let final_content = join_bom(input_text_clean, preserve_bom);

    let status = if existed {
        DiffStatus::Modified
    } else {
        DiffStatus::Added
    };

    let diff = create_unified_diff(display_path, &existing_text_clean, input_text_clean, status);

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ToolError::io(
                    format!("Failed to create parent directories for {display_path}"),
                    &e,
                )
            })?;
        }
    }

    std::fs::write(target, final_content.as_bytes())
        .map_err(|e| ToolError::io(format!("Failed to write file {display_path}"), &e))?;

    let action = if existed { "Wrote" } else { "Created" };
    let message = format!("{action} file successfully: {display_path}");
    let diff_json = serde_json::to_value(&diff).unwrap_or(Value::Null);

    Ok(ToolOutput::text(message).with_details(serde_json::json!({ "diff": diff_json })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::BOM_CHAR;
    use tempfile::tempdir;

    #[tokio::test]
    async fn creates_new_file_and_missing_parents() {
        let dir = tempdir().expect("tempdir");
        let tool = WriteTool::new();
        let ctx = ToolContext::new(dir.path());

        let input = serde_json::json!({
            "path": "nested/sub/hello.txt",
            "content": "Hello, world!\nLine two\n"
        });

        let out = tool.run(&ctx, input).await.expect("run write");
        assert!(!out.is_error);
        assert_eq!(
            out.first_text(),
            Some("Created file successfully: nested/sub/hello.txt")
        );

        let written =
            std::fs::read_to_string(dir.path().join("nested/sub/hello.txt")).expect("read written");
        assert_eq!(written, "Hello, world!\nLine two\n");

        let details = out.details.expect("details");
        let diff = &details["diff"];
        assert_eq!(diff["status"], "added");
        assert_eq!(diff["additions"], 2);
        assert_eq!(diff["deletions"], 0);
    }

    #[tokio::test]
    async fn overwrites_existing_file() {
        let dir = tempdir().expect("tempdir");
        let file_path = dir.path().join("overwrite.txt");
        std::fs::write(&file_path, "original line 1\noriginal line 2\n").expect("write initial");

        let tool = WriteTool::new();
        let ctx = ToolContext::new(dir.path());

        let input = serde_json::json!({
            "path": "overwrite.txt",
            "content": "original line 1\nmodified line 2\nadded line 3\n"
        });

        let out = tool.run(&ctx, input).await.expect("run write");
        assert!(!out.is_error);
        assert_eq!(
            out.first_text(),
            Some("Wrote file successfully: overwrite.txt")
        );

        let details = out.details.expect("details");
        let diff = &details["diff"];
        assert_eq!(diff["status"], "modified");
        assert_eq!(diff["additions"], 2);
        assert_eq!(diff["deletions"], 1);
    }

    #[tokio::test]
    async fn preserves_utf8_bom() {
        let dir = tempdir().expect("tempdir");
        let file_path = dir.path().join("bom.txt");
        let initial = format!("{BOM_CHAR}first line\n");
        std::fs::write(&file_path, initial.as_bytes()).expect("write initial bom");

        let tool = WriteTool::new();
        let ctx = ToolContext::new(dir.path());

        let input = serde_json::json!({
            "path": "bom.txt",
            "content": "second line\n"
        });

        let out = tool.run(&ctx, input).await.expect("run write");
        assert!(!out.is_error);

        let raw = std::fs::read(&file_path).expect("read");
        assert!(has_bom_bytes(&raw));
        let read_str = String::from_utf8(raw).expect("utf8");
        assert_eq!(read_str, format!("{BOM_CHAR}second line\n"));
    }

    #[tokio::test]
    async fn rejects_directory_target() {
        let dir = tempdir().expect("tempdir");
        let sub = dir.path().join("existing_dir");
        std::fs::create_dir_all(&sub).expect("create_dir");

        let tool = WriteTool::new();
        let ctx = ToolContext::new(dir.path());

        let input = serde_json::json!({
            "path": "existing_dir",
            "content": "text"
        });

        let err = tool.run(&ctx, input).await.expect_err("should fail");
        assert_eq!(err.code, ErrorCode::FileError);
        assert!(err.message.contains("existing directory"));
    }
}
