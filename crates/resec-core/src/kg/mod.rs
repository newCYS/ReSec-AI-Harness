//! Dynamic knowledge-graph host handlers and deterministic fact extraction.
#![forbid(unsafe_code)]

pub mod extract;
pub mod host;

pub use extract::{
    extract_facts_from_text, ingest_extracted_facts, ExtractedFacts, IngestReport,
    DEFAULT_FUNCTIONAL_RELATIONS,
};
pub use host::{register_kg_host_handlers, SharedKgStore};
pub use resec_store::kg::KnowledgeGraphStore;
