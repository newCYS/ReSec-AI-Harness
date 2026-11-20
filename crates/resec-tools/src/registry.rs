//! Central tool registry and execution dispatcher.
//!
//! Adapted from upstream tool harness (`crates/pa-core/src/tools/mod.rs`) and
//! `OpenCode` (`packages/core/src/tool/runtime.ts`).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::error::ToolError;
use crate::repair::{aliased_tool_note, repair_input, resolve_alias};
use crate::tool_def::{Tool, ToolContext, ToolOutput};

/// Central catalog of tools and execution router for ReSec AI agents.
#[derive(Default, Clone)]
pub struct ToolRegistry {
    tools: BTreeMap<String, Arc<dyn Tool>>,
    aliases: BTreeMap<String, String>,
}

impl ToolRegistry {
    /// Create a new empty tool registry with default aliases.
    #[must_use]
    pub fn new() -> Self {
        let mut registry = Self::default();
        for &(from, to) in crate::repair::ALIASES {
            registry.register_alias(from, to);
        }
        registry
    }

    /// Register a tool implementation.
    pub fn register(&mut self, tool: Arc<dyn Tool>) {
        self.tools.insert(tool.id().to_string(), tool);
    }

    /// Register an alias pointing to a canonical tool ID.
    pub fn register_alias(&mut self, alias: impl Into<String>, target: impl Into<String>) {
        self.aliases.insert(alias.into(), target.into());
    }

    /// Look up a tool by exact ID or alias.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<dyn Tool>> {
        if let Some(tool) = self.tools.get(name) {
            return Some(tool.clone());
        }
        if let Some(target) = self
            .aliases
            .get(name)
            .map(String::as_str)
            .or_else(|| resolve_alias(name))
        {
            return self.tools.get(target).cloned();
        }
        None
    }

    /// Return all registered tools sorted by ID.
    #[must_use]
    pub fn list(&self) -> Vec<Arc<dyn Tool>> {
        self.tools.values().cloned().collect()
    }

    /// Return tools allowed for a particular agent profile.
    ///
    /// If `allow_list` is `None` or contains `"*"`, all registered tools are returned.
    #[must_use]
    pub fn list_for_agent(&self, allow_list: Option<&[&str]>) -> Vec<Arc<dyn Tool>> {
        match allow_list {
            None => self.list(),
            Some(allowed) if allowed.contains(&"*") => self.list(),
            Some(allowed) => self
                .tools
                .values()
                .filter(|tool| {
                    let id = tool.id();
                    allowed.contains(&id)
                        || self.aliases.iter().any(|(alias, target)| {
                            target == id && allowed.contains(&alias.as_str())
                        })
                })
                .cloned()
                .collect(),
        }
    }

    /// Return model-facing wire definitions for all allowed tools.
    #[must_use]
    pub fn to_model_tools(&self, allow_list: Option<&[&str]>) -> Vec<resec_types::ai::Tool> {
        self.list_for_agent(allow_list)
            .into_iter()
            .map(|tool| tool.to_model_tool())
            .collect()
    }

    /// Execute a tool by name or alias, applying schema-based input repair.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] if the tool is not found, input validation fails, or execution fails.
    pub async fn execute(
        &self,
        tool_name: &str,
        ctx: &ToolContext,
        raw_args: serde_json::Value,
    ) -> Result<ToolOutput, ToolError> {
        let (tool, was_aliased) = if let Some(direct) = self.tools.get(tool_name) {
            (direct.clone(), false)
        } else if let Some(target) = self.aliases.get(tool_name) {
            let target_tool = self.tools.get(target).ok_or_else(|| {
                ToolError::not_found(format!(
                    "Tool alias '{tool_name}' points to '{target}', but '{target}' is not registered."
                ))
            })?;
            (target_tool.clone(), true)
        } else if let Some(target) = resolve_alias(tool_name) {
            let target_tool = self.tools.get(target).ok_or_else(|| {
                ToolError::not_found(format!(
                    "Tool alias '{tool_name}' points to '{target}', but '{target}' is not registered."
                ))
            })?;
            (target_tool.clone(), true)
        } else {
            return Err(ToolError::not_found(format!(
                "Tool '{tool_name}' is not registered."
            )));
        };

        // Apply schema-based argument repair
        let schema = tool.parameters_schema();
        let repaired = repair_input(raw_args, &schema);

        // Execute tool implementation
        let mut output = tool.run(ctx, repaired).await?;

        // If called via alias, annotate output with guidance for the model
        if was_aliased {
            let note = aliased_tool_note(tool_name, tool.id());
            output.push_text(note);
        }

        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool_def::ToolFuture;
    use serde_json::json;

    struct DummyEchoTool;

    impl Tool for DummyEchoTool {
        fn id(&self) -> &'static str {
            "echo"
        }

        fn description(&self) -> &'static str {
            "Echoes input text back."
        }

        fn parameters_schema(&self) -> serde_json::Value {
            json!({
                "type": "object",
                "properties": {
                    "message": { "type": "string" }
                },
                "required": ["message"]
            })
        }

        fn run<'a>(&'a self, _ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
            Box::pin(async move {
                let msg = args.get("message").and_then(|v| v.as_str()).unwrap_or("");
                Ok(ToolOutput::text(format!("Echo: {msg}")))
            })
        }
    }

    #[tokio::test]
    async fn registry_dispatches_tool_execution() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(DummyEchoTool));

        let ctx = ToolContext::new(".");
        let res = registry
            .execute("echo", &ctx, json!({ "message": "hello" }))
            .await
            .expect("execute");

        assert_eq!(res.first_text(), Some("Echo: hello"));
    }

    #[tokio::test]
    async fn registry_dispatches_aliased_tool_with_annotation() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(DummyEchoTool));
        registry.register_alias("repeat", "echo");

        let ctx = ToolContext::new(".");
        let res = registry
            .execute("repeat", &ctx, json!({ "message": "world" }))
            .await
            .expect("execute");

        let text = res.all_text();
        assert!(text.contains("Echo: world"));
        assert!(text.contains("There is no \"repeat\" tool, so this ran as \"echo\""));
    }

    #[test]
    fn registry_filters_by_agent_allow_list() {
        let mut registry = ToolRegistry::new();
        registry.register(Arc::new(DummyEchoTool));

        assert_eq!(registry.list_for_agent(None).len(), 1);
        assert_eq!(registry.list_for_agent(Some(&["*"])).len(), 1);
        assert_eq!(registry.list_for_agent(Some(&["echo"])).len(), 1);
        assert_eq!(registry.list_for_agent(Some(&["other"])).len(), 0);
    }
}
