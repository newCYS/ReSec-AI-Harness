//! `OpenCode`-parity MCP resource discovery and reading tools
//! (`list_mcp_resources`, `read_mcp_resource`).

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::ToolError;
use crate::tool_def::{schema_of, Tool, ToolContent, ToolContext, ToolFuture, ToolOutput};

const MEDIA_MIMES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "application/pdf",
];

/// Metadata descriptor for an MCP server resource (`OpenCode` `Mcp.Resource`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpResource {
    /// Server name hosting this resource.
    pub server: String,
    /// Resource URI exposed by the server.
    pub uri: String,
    /// Human-readable resource title/name.
    pub name: String,
    /// Optional resource summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional MIME media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// Parameterized URI template exposed by an MCP server (`OpenCode` `Mcp.ResourceTemplate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct McpResourceTemplate {
    /// Server name exposing this template.
    pub server: String,
    /// RFC 6570 URI template string.
    pub uri_template: String,
    /// Human-readable template name.
    pub name: String,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional expected MIME type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// Resource payload chunk returned by [`McpResourceContent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum McpResourcePart {
    /// UTF-8 textual resource content.
    Text {
        /// Resolved resource URI.
        uri: String,
        /// Text content body.
        text: String,
        /// Optional MIME type.
        #[serde(default, skip_serializing_if = "Option::is_none", rename = "mimeType")]
        mime_type: Option<String>,
    },
    /// Base64-encoded binary resource blob.
    Blob {
        /// Resolved resource URI.
        uri: String,
        /// Base64 payload string.
        blob: String,
        /// Optional MIME type.
        #[serde(default, skip_serializing_if = "Option::is_none", rename = "mimeType")]
        mime_type: Option<String>,
    },
}

/// Complete response returned by reading one MCP resource.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct McpResourceContent {
    /// Content parts returned for the URI.
    pub contents: Vec<McpResourcePart>,
}

/// Resource listing pair (`resources` and `templates`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct McpResourceListing {
    /// Concrete resources exposed by server(s).
    pub resources: Vec<McpResource>,
    /// Parameterized resource templates exposed by server(s).
    pub templates: Vec<McpResourceTemplate>,
}

/// Parameters accepted by [`ListMcpResourcesTool`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ListMcpResourcesParams {
    /// Optional MCP server name filter. Omit to list every connected server.
    #[serde(default)]
    pub server: Option<String>,
}

/// Parameters accepted by [`ReadMcpResourceTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadMcpResourceParams {
    /// MCP server name owning the resource.
    pub server: String,
    /// Exact resource URI (or expanded `uriTemplate`).
    pub uri: String,
}

/// Async backend trait supplying MCP resource discovery and reads.
pub trait McpResourceProvider: Send + Sync {
    /// List resources and templates across all servers or a specific `server`.
    fn list_resources<'a>(
        &'a self,
        server: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<McpResourceListing, ToolError>> + Send + 'a>>;

    /// Read resource `uri` from `server`. Returns `Ok(None)` when missing/disconnected.
    fn read_resource<'a>(
        &'a self,
        server: &'a str,
        uri: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<McpResourceContent>, ToolError>> + Send + 'a>>;
}

#[derive(Default)]
struct ServerEntry {
    resources: Vec<McpResource>,
    templates: Vec<McpResourceTemplate>,
    contents: HashMap<String, McpResourceContent>,
}

/// Thread-safe in-memory [`McpResourceProvider`] implementation useful for
/// connected server snapshots and tests.
#[derive(Clone, Default)]
pub struct McpResourceCatalog {
    servers: Arc<Mutex<HashMap<String, ServerEntry>>>,
}

impl fmt::Debug for McpResourceCatalog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self
            .servers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("McpResourceCatalog")
            .field("server_count", &len)
            .finish()
    }
}

impl McpResourceCatalog {
    /// Create an empty [`McpResourceCatalog`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace a server's advertised resources and templates.
    pub fn add_server(
        &self,
        server: &str,
        resources: Vec<McpResource>,
        templates: Vec<McpResourceTemplate>,
    ) {
        let mut guard = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.entry(server.to_string()).or_default();
        entry.resources = resources;
        entry.templates = templates;
    }

    /// Store readable resource content for `(server, uri)`.
    pub fn put_content(&self, server: &str, uri: &str, content: McpResourceContent) {
        let mut guard = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.entry(server.to_string()).or_default();
        entry.contents.insert(uri.to_string(), content);
    }
}

impl McpResourceProvider for McpResourceCatalog {
    fn list_resources<'a>(
        &'a self,
        server: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<McpResourceListing, ToolError>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
            let mut listing = McpResourceListing::default();
            if let Some(target) = server {
                if let Some(entry) = guard.get(target) {
                    listing.resources.extend(entry.resources.iter().cloned());
                    listing.templates.extend(entry.templates.iter().cloned());
                }
            } else {
                let mut names: Vec<&String> = guard.keys().collect();
                names.sort();
                for name in names {
                    if let Some(entry) = guard.get(name) {
                        listing.resources.extend(entry.resources.iter().cloned());
                        listing.templates.extend(entry.templates.iter().cloned());
                    }
                }
            }
            Ok(listing)
        })
    }

    fn read_resource<'a>(
        &'a self,
        server: &'a str,
        uri: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<McpResourceContent>, ToolError>> + Send + 'a>>
    {
        Box::pin(async move {
            let guard = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = guard.get(server) else {
                return Ok(None);
            };
            Ok(entry.contents.get(uri).cloned())
        })
    }
}

/// Tool listing resources and URI templates exposed by MCP servers (`list_mcp_resources`).
pub struct ListMcpResourcesTool {
    provider: Arc<dyn McpResourceProvider>,
}

impl fmt::Debug for ListMcpResourcesTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListMcpResourcesTool")
            .finish_non_exhaustive()
    }
}

impl Default for ListMcpResourcesTool {
    fn default() -> Self {
        Self::new()
    }
}

impl ListMcpResourcesTool {
    /// Create a [`ListMcpResourcesTool`] backed by an empty [`McpResourceCatalog`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            provider: Arc::new(McpResourceCatalog::new()),
        }
    }

    /// Create a [`ListMcpResourcesTool`] backed by `provider`.
    #[must_use]
    pub fn with_provider(provider: Arc<dyn McpResourceProvider>) -> Self {
        Self { provider }
    }
}

impl Tool for ListMcpResourcesTool {
    fn id(&self) -> &'static str {
        "list_mcp_resources"
    }

    fn description(&self) -> &'static str {
        "List documents, records, and other data exposed by MCP servers. Use this when the user refers to something that is not a local file, such as a URI with a custom scheme, then load a match with read_mcp_resource."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<ListMcpResourcesParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;
            let params: ListMcpResourcesParams = serde_json::from_value(args).map_err(|err| {
                ToolError::invalid(format!("Invalid list_mcp_resources arguments: {err}"))
            })?;
            let filter = params.server.as_deref().filter(|s| !s.is_empty());
            let listing = self.provider.list_resources(filter).await?;
            let details = serde_json::to_value(&listing).map_err(|err| {
                ToolError::internal(format!("Failed to serialize MCP listing: {err}"))
            })?;
            let text = serde_json::to_string_pretty(&listing).unwrap_or_default();
            Ok(ToolOutput::text(text).with_details(details))
        })
    }
}

/// Tool reading one resource from a connected MCP server (`read_mcp_resource`).
pub struct ReadMcpResourceTool {
    provider: Arc<dyn McpResourceProvider>,
}

impl fmt::Debug for ReadMcpResourceTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadMcpResourceTool")
            .finish_non_exhaustive()
    }
}

impl Default for ReadMcpResourceTool {
    fn default() -> Self {
        Self::new()
    }
}

impl ReadMcpResourceTool {
    /// Create a [`ReadMcpResourceTool`] backed by an empty [`McpResourceCatalog`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            provider: Arc::new(McpResourceCatalog::new()),
        }
    }

    /// Create a [`ReadMcpResourceTool`] backed by `provider`.
    #[must_use]
    pub fn with_provider(provider: Arc<dyn McpResourceProvider>) -> Self {
        Self { provider }
    }
}

impl Tool for ReadMcpResourceTool {
    fn id(&self) -> &'static str {
        "read_mcp_resource"
    }

    fn description(&self) -> &'static str {
        "Read one MCP resource by server and URI. Not for local files. Images and PDFs are shown to you directly."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<ReadMcpResourceParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;
            let params: ReadMcpResourceParams = serde_json::from_value(args).map_err(|err| {
                ToolError::invalid(format!("Invalid read_mcp_resource arguments: {err}"))
            })?;
            if params.server.trim().is_empty() || params.uri.trim().is_empty() {
                return Err(ToolError::invalid(
                    "read_mcp_resource requires non-empty `server` and `uri`",
                ));
            }

            let Some(resource) = self
                .provider
                .read_resource(&params.server, &params.uri)
                .await?
            else {
                return Err(ToolError::not_found(format!(
                    "MCP server \"{}\" is not connected or does not expose resources",
                    params.server
                )));
            };

            let mut content_blocks = Vec::new();
            for part in &resource.contents {
                match part {
                    McpResourcePart::Text { text, .. } => {
                        content_blocks.push(ToolContent::text(text.clone()));
                    }
                    McpResourcePart::Blob {
                        blob,
                        mime_type: Some(mime),
                        ..
                    } if MEDIA_MIMES.contains(&mime.as_str()) => {
                        content_blocks.push(ToolContent::image(blob.clone(), mime.clone()));
                    }
                    McpResourcePart::Blob { uri, .. } => {
                        content_blocks.push(ToolContent::text(format!("[Binary resource {uri}]")));
                    }
                }
            }

            let details = serde_json::to_value(&resource).map_err(|err| {
                ToolError::internal(format!("Failed to serialize MCP resource: {err}"))
            })?;
            Ok(ToolOutput {
                content: content_blocks,
                details: Some(details),
                is_error: false,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::error::ErrorCode;

    use super::*;

    fn test_ctx() -> ToolContext {
        ToolContext {
            cwd: std::path::PathBuf::from("."),
            cancel: resec_sandbox::CancelToken::new(),
            on_update: None,
            metadata: serde_json::Value::Null,
        }
    }

    fn sample_catalog() -> Arc<McpResourceCatalog> {
        let catalog = Arc::new(McpResourceCatalog::new());
        catalog.add_server(
            "docs",
            vec![McpResource {
                server: "docs".into(),
                uri: "docs://guide".into(),
                name: "Guide".into(),
                description: Some("User guide".into()),
                mime_type: Some("text/markdown".into()),
            }],
            vec![McpResourceTemplate {
                server: "docs".into(),
                uri_template: "docs://page/{slug}".into(),
                name: "Page".into(),
                description: None,
                mime_type: None,
            }],
        );
        catalog.add_server(
            "media",
            vec![McpResource {
                server: "media".into(),
                uri: "media://diagram".into(),
                name: "Diagram".into(),
                description: None,
                mime_type: Some("image/png".into()),
            }],
            Vec::new(),
        );
        catalog.put_content(
            "docs",
            "docs://guide",
            McpResourceContent {
                contents: vec![McpResourcePart::Text {
                    uri: "docs://guide".into(),
                    text: "# Welcome".into(),
                    mime_type: Some("text/markdown".into()),
                }],
            },
        );
        catalog.put_content(
            "media",
            "media://diagram",
            McpResourceContent {
                contents: vec![McpResourcePart::Blob {
                    uri: "media://diagram".into(),
                    blob: "iVBORw0KGgo=".into(),
                    mime_type: Some("image/png".into()),
                }],
            },
        );
        catalog
    }

    #[tokio::test]
    async fn lists_and_reads_mcp_text_and_media_resources() {
        let catalog = sample_catalog();

        let list_tool = ListMcpResourcesTool::with_provider(Arc::clone(&catalog) as _);
        let read_tool = ReadMcpResourceTool::with_provider(catalog);
        let ctx = test_ctx();

        let all = list_tool.run(&ctx, serde_json::json!({})).await.unwrap();
        assert_eq!(
            all.details.as_ref().unwrap()["resources"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            all.details.as_ref().unwrap()["templates"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let docs_only = list_tool
            .run(&ctx, serde_json::json!({ "server": "docs" }))
            .await
            .unwrap();
        assert_eq!(
            docs_only.details.as_ref().unwrap()["resources"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let text_out = read_tool
            .run(
                &ctx,
                serde_json::json!({ "server": "docs", "uri": "docs://guide" }),
            )
            .await
            .unwrap();
        assert_eq!(text_out.first_text(), Some("# Welcome"));

        let media_out = read_tool
            .run(
                &ctx,
                serde_json::json!({ "server": "media", "uri": "media://diagram" }),
            )
            .await
            .unwrap();
        match media_out.content.first() {
            Some(ToolContent::Image { mime_type, data }) => {
                assert_eq!(mime_type, "image/png");
                assert_eq!(data, "iVBORw0KGgo=");
            }
            other => panic!("Expected image ToolContent, got {other:?}"),
        }

        let missing = read_tool
            .run(
                &ctx,
                serde_json::json!({ "server": "unknown", "uri": "x://y" }),
            )
            .await
            .unwrap_err();
        assert_eq!(missing.code, ErrorCode::NotFound);

        ctx.cancel.cancel();
        let cancel_err = list_tool
            .run(&ctx, serde_json::json!({}))
            .await
            .unwrap_err();
        assert_eq!(cancel_err.code, ErrorCode::Cancelled);
    }
}
