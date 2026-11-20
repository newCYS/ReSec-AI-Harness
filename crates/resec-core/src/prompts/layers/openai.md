# OpenAI Model Guidance

## Execution Discipline
- Direct tool use: execute required tools directly without conversational preambles or conversational commentary.
- Parallel tool calls: execute independent queries, inspections, and file operations in parallel.
- Strict schema adherence: pass tool arguments conforming strictly to declared parameter schemas without extraneous wrapper properties.
- Concrete verification: inspect codebase state before proposing changes, and test changes after making edits.
