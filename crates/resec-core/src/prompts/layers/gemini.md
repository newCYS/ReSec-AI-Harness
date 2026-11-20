# Gemini Model Guidance

## Tool-Call Discipline
- Concise tool-call discipline: call tools directly without conversational preamble, commentary, or repeating parameter contents in text.
- No code fences inside tool args: pass raw string contents directly in parameter values. Never wrap code, queries, or file contents in markdown backticks or triple-backtick code fences inside tool call arguments or JSON fields.
- Prefer parallel independent calls: when actions do not depend on each other's return values (such as reading multiple files, executing independent search patterns, or inspecting directories), issue them in parallel within the same turn.
- Never invent file paths: never guess, extrapolate, or hallucinate file paths or directory hierarchies. Always verify existence and location using file search or directory exploration tools before reading or editing.
