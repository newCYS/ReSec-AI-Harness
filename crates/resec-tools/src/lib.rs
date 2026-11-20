//! `OpenCode`-parity discrete tool set, schema repair, and execution registry.
//!
//! Adapted from upstream tool harness (`crates/pa-core/src/tools`), Craft Anything
//! (`crates/evidence`), and `OpenCode` (`packages/core/src/tool`).

#![forbid(unsafe_code)]

pub mod diff;
pub mod edit;
pub mod error;
pub mod glob;
pub mod grep;
pub mod mcp_resource;
pub mod mutation_queue;
pub mod patch;
pub mod question;
pub mod read;
pub mod registry;
pub mod repair;
pub mod schedule;
pub mod shell;
pub mod skill;
pub mod subagent;
pub mod todo;
pub mod tool_def;
pub mod webfetch;
pub mod websearch;
pub mod write;

pub use diff::{create_unified_diff, diff_lines, DiffPart, DiffStatus, FileDiff};
pub use edit::{EditParams, EditTool};
pub use error::{ErrorCategory, ErrorCode, ToolError};
pub use glob::{GlobEntry, GlobParams, GlobTool, DEFAULT_GLOB_LIMIT};
pub use grep::{
    GrepMatch, GrepParams, GrepSubmatch, GrepTool, DEFAULT_GREP_LIMIT, MAX_GREP_LINE_CHARS,
    MAX_GREP_SUBMATCHES,
};
pub use mcp_resource::{
    ListMcpResourcesParams, ListMcpResourcesTool, McpResource, McpResourceCatalog,
    McpResourceContent, McpResourceListing, McpResourcePart, McpResourceProvider,
    McpResourceTemplate, ReadMcpResourceParams, ReadMcpResourceTool,
};
pub use mutation_queue::{
    get_mutation_queue_key, with_file_mutation_queue, with_files_mutation_queue,
};
pub use patch::{FileUpdate, Hunk, PatchParams, PatchTool, UpdateChunk};
pub use question::{
    format_question_answers, QuestionAnswer, QuestionHandler, QuestionOption, QuestionParams,
    QuestionPrompt, QuestionResponse, QuestionTool,
};
pub use read::{
    ReadParams, ReadTool, MAX_LINE_LENGTH, MAX_MEDIA_INGEST_BYTES, MAX_READ_BYTES, MAX_READ_LINES,
};
pub use registry::ToolRegistry;
pub use repair::{aliased_tool_note, repair_input, resolve_alias, ALIASES};
pub use schedule::{
    parse_duration_ms, summarize_schedule, ScheduleCondition, ScheduleConditionInput,
    ScheduleCreateParams, ScheduleCreateTool, ScheduleDeleteTool, ScheduleEnds, ScheduleIdParams,
    ScheduleListParams, ScheduleListTool, ScheduleOutcome, SchedulePauseTool, ScheduleResumeTool,
    ScheduleStatus, ScheduleStore, ScheduleView, ScheduleWhen, ScheduleWhenInput,
};
pub use shell::jobs::{ShellJobInfo, ShellJobManager, ShellJobResult, ShellStatus};
pub use shell::scan::{scan_command, OpaqueReason, ScannedCommand, ShellScanOutput};
pub use shell::{ShellParams, ShellTool};
pub use skill::{
    format_skill_output, parse_skill_file, SkillCatalog, SkillInfo, SkillParams, SkillTool,
    MAX_SAMPLED_SKILL_FILES, MAX_SKILL_SCAN_DEPTH,
};
pub use subagent::{
    background_result, format_subagent_completion, format_subagent_envelope, parse_model_ref,
    AgentMode, AgentProfile, ModelKind, ModelSpec, RunningBackgroundItem, SubagentLaunchHook,
    SubagentLaunchKind, SubagentManager, SubagentParams, SubagentSession, SubagentStatus,
    SubagentTool, DEFAULT_SUBAGENT_DEPTH_LIMIT, NO_SUBAGENT_TEXT,
};
pub use todo::{
    summarize_todos, TodoItem, TodoListener, TodoParams, TodoStatus, TodoStore, TodoTool,
};
pub use tool_def::{schema_of, Tool, ToolContent, ToolContext, ToolFuture, ToolOutput};
pub use webfetch::ssrf::{SsrfBlockedError, SsrfDnsResolver, SsrfPolicy};
pub use webfetch::{
    WebFetchFormat, WebFetchParams, WebFetchTool, DEFAULT_TIMEOUT_SECONDS, MAX_REDIRECTS,
    MAX_RESPONSE_BYTES, MAX_TIMEOUT_SECONDS,
};
pub use websearch::providers::{
    ExaProvider, FirecrawlProvider, ParallelProvider, TavilyProvider, TinyFishProvider,
};
pub use websearch::{
    WebSearchError, WebSearchParams, WebSearchProvider, WebSearchResult, WebSearchSelection,
    WebSearchTool, NO_RESULTS,
};
pub use write::{WriteParams, WriteTool};
