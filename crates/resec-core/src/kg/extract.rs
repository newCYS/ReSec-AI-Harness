//! Deterministic fact extractor and knowledge-graph ingestion helper.
#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap, HashSet};

use resec_store::kg::KnowledgeGraphStore;
use resec_types::kg::{KgEntityInput, KgRelationInput};
use resec_types::JsonMap;

/// Relations whose semantics are single-valued per `(source_id, relation)` so new
/// observations temporally supersede prior targets.
pub const DEFAULT_FUNCTIONAL_RELATIONS: &[&str] = &["status", "owner", "uses_model"];

const WORKSPACE_PATH_PREFIXES: &[&str] = &[
    "crates/",
    "skills/",
    "resec-runtime/",
    "xtask/",
    "vendor/",
    ".github/",
];

/// Facts deterministically extracted from turn output or tool logs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExtractedFacts {
    pub entities: Vec<KgEntityInput>,
    pub relations: Vec<KgRelationInput>,
    pub functional_relations: Vec<String>,
}

/// Summary of applying [`ExtractedFacts`] into a [`KnowledgeGraphStore`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngestReport {
    pub entities_created: usize,
    pub entities_updated: usize,
    pub relations_created: usize,
    pub relations_updated: usize,
    pub relations_superseded: usize,
}

/// Deterministically extracts entities (`file`, `vulnerability`, `crate`, structured
/// triple subjects/objects) and relations (`FACT:` / `SUPERSEDE:`) from text.
#[must_use]
pub fn extract_facts_from_text(text: &str, session_id: Option<&str>) -> ExtractedFacts {
    let mut facts = ExtractedFacts::default();
    let mut seen_entities: HashSet<(String, String)> = HashSet::new();
    let mut functional: BTreeSet<String> = DEFAULT_FUNCTIONAL_RELATIONS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let session = session_id;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("FACT:") {
            push_triple(
                rest,
                false,
                session,
                &mut seen_entities,
                &mut facts,
                &mut functional,
            );
        } else if let Some(rest) = trimmed.strip_prefix("SUPERSEDE:") {
            push_triple(
                rest,
                true,
                session,
                &mut seen_entities,
                &mut facts,
                &mut functional,
            );
        }
    }

    for token in text.split_whitespace() {
        extract_token_entities(token, session, &mut seen_entities, &mut facts.entities);
    }

    facts.functional_relations = functional.into_iter().collect();
    facts
}

/// Resolves extracted entities and relations into `store`, applying temporal
/// supersession for functional relations.
///
/// # Errors
///
/// Returns an error when underlying `SQLite` / validation calls fail.
pub fn ingest_extracted_facts(
    store: &mut KnowledgeGraphStore,
    facts: &ExtractedFacts,
) -> anyhow::Result<IngestReport> {
    let mut report = IngestReport::default();
    let mut id_by_name: HashMap<String, String> = HashMap::new();
    let functional: HashSet<String> = DEFAULT_FUNCTIONAL_RELATIONS
        .iter()
        .map(|s| (*s).to_string())
        .chain(facts.functional_relations.iter().cloned())
        .collect();

    for entity_input in &facts.entities {
        let (entity, created) = store.upsert_entity(entity_input)?;
        if created {
            report.entities_created += 1;
        } else {
            report.entities_updated += 1;
        }
        id_by_name.insert(
            format!("{}:{}", entity.kind, entity.name),
            entity.id.clone(),
        );
        id_by_name.entry(entity.name).or_insert(entity.id);
    }

    for rel_input in &facts.relations {
        let source_id = resolve_endpoint(store, &mut id_by_name, &rel_input.source_id, rel_input)?;
        let target_id = resolve_endpoint(store, &mut id_by_name, &rel_input.target_id, rel_input)?;
        let resolved = KgRelationInput {
            source_id,
            relation: rel_input.relation.clone(),
            target_id,
            properties: rel_input.properties.clone(),
            confidence: rel_input.confidence,
            source_session_id: rel_input.source_session_id.clone(),
        };
        if functional.contains(&resolved.relation) {
            let (_rel, expired) = store.supersede_relation(&resolved)?;
            report.relations_created += 1;
            report.relations_superseded += expired;
        } else {
            let (_rel, created) = store.upsert_relation(&resolved)?;
            if created {
                report.relations_created += 1;
            } else {
                report.relations_updated += 1;
            }
        }
    }

    Ok(report)
}

fn push_triple(
    raw: &str,
    supersede: bool,
    session_id: Option<&str>,
    seen: &mut HashSet<(String, String)>,
    facts: &mut ExtractedFacts,
    functional: &mut BTreeSet<String>,
) {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() < 3 {
        return;
    }
    let subject = clean_token(parts[0]);
    let relation = clean_token(parts[1]);
    let object = clean_token(&parts[2..].join(" "));
    if subject.is_empty() || relation.is_empty() || object.is_empty() {
        return;
    }
    let sub_kind = infer_kind(&subject);
    let obj_kind = infer_kind(&object);
    push_unique_entity(
        sub_kind,
        &subject,
        0.9,
        session_id,
        seen,
        &mut facts.entities,
    );
    push_unique_entity(
        obj_kind,
        &object,
        0.9,
        session_id,
        seen,
        &mut facts.entities,
    );
    if supersede {
        functional.insert(relation.clone());
    }
    facts.relations.push(KgRelationInput {
        source_id: subject,
        relation,
        target_id: object,
        properties: JsonMap::new(),
        confidence: Some(0.9),
        source_session_id: session_id.map(str::to_string),
    });
}

fn extract_token_entities(
    raw: &str,
    session_id: Option<&str>,
    seen: &mut HashSet<(String, String)>,
    out: &mut Vec<KgEntityInput>,
) {
    let cleaned = clean_token(raw);
    if cleaned.is_empty() {
        return;
    }
    if let Some(path) = cleaned.strip_prefix("file:") {
        let path = path.trim();
        if !path.is_empty() {
            push_unique_entity("file", path, 0.9, session_id, seen, out);
        }
        return;
    }
    if let Some(crate_name) = cleaned.strip_prefix("crate:") {
        let crate_name = crate_name.trim();
        if !crate_name.is_empty() {
            push_unique_entity("crate", crate_name, 0.85, session_id, seen, out);
        }
        return;
    }
    if is_workspace_path(&cleaned) {
        push_unique_entity("file", &cleaned, 0.9, session_id, seen, out);
    } else if is_cve_id(&cleaned) {
        push_unique_entity(
            "vulnerability",
            &cleaned.to_ascii_uppercase(),
            0.95,
            session_id,
            seen,
            out,
        );
    } else if is_resec_crate_token(&cleaned) {
        push_unique_entity("crate", &cleaned, 0.85, session_id, seen, out);
    }
}

fn resolve_endpoint(
    store: &mut KnowledgeGraphStore,
    id_by_name: &mut HashMap<String, String>,
    raw_ref: &str,
    rel: &KgRelationInput,
) -> anyhow::Result<String> {
    if let Some(existing) = id_by_name.get(raw_ref) {
        return Ok(existing.clone());
    }
    if store.get_entity(raw_ref)?.is_some() {
        return Ok(raw_ref.to_string());
    }
    let kind = infer_kind(raw_ref);
    let (entity, _) = store.upsert_entity(&KgEntityInput {
        id: None,
        kind: kind.to_string(),
        name: raw_ref.to_string(),
        properties: JsonMap::new(),
        confidence: rel.confidence,
        source_session_id: rel.source_session_id.clone(),
    })?;
    id_by_name.insert(raw_ref.to_string(), entity.id.clone());
    Ok(entity.id)
}

fn push_unique_entity(
    kind: &str,
    name: &str,
    confidence: f64,
    session_id: Option<&str>,
    seen: &mut HashSet<(String, String)>,
    out: &mut Vec<KgEntityInput>,
) {
    let key = (kind.to_string(), name.to_string());
    if seen.insert(key) {
        out.push(KgEntityInput {
            id: None,
            kind: kind.to_string(),
            name: name.to_string(),
            properties: JsonMap::new(),
            confidence: Some(confidence),
            source_session_id: session_id.map(str::to_string),
        });
    }
}

fn infer_kind(token: &str) -> &'static str {
    if is_cve_id(token) {
        "vulnerability"
    } else if is_workspace_path(token) || token.starts_with("file:") {
        "file"
    } else if is_resec_crate_token(token) || token.starts_with("crate:") {
        "crate"
    } else {
        "concept"
    }
}

fn clean_token(raw: &str) -> String {
    raw.trim_matches(|ch: char| matches!(ch, ',' | ';' | ')' | '(' | '`' | '\'' | '"' | '.'))
        .to_string()
}

fn is_workspace_path(token: &str) -> bool {
    WORKSPACE_PATH_PREFIXES
        .iter()
        .any(|prefix| token.starts_with(prefix))
        && token.contains('.')
}

fn is_cve_id(token: &str) -> bool {
    let upper = token.to_ascii_uppercase();
    let Some(rest) = upper.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, seq)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && seq.len() >= 4
        && seq.bytes().all(|b| b.is_ascii_digit())
}

fn is_resec_crate_token(token: &str) -> bool {
    token.starts_with("resec-")
        && token.len() > "resec-".len()
        && !token.contains('/')
        && token
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extractor_finds_paths_cves_crates_and_triples_and_supersedes() {
        let text = "\
            Inspected crates/resec-core/src/modes.rs and resec-store for CVE-2026-8841.\n\
            FACT: resec-core depends_on resec-store\n\
            SUPERSEDE: decision-api uses_model deepseek-chat\n";
        let facts = extract_facts_from_text(text, Some("sess-1"));
        assert!(facts
            .entities
            .iter()
            .any(|e| e.kind == "file" && e.name == "crates/resec-core/src/modes.rs"));
        assert!(facts
            .entities
            .iter()
            .any(|e| e.kind == "vulnerability" && e.name == "CVE-2026-8841"));
        assert!(facts
            .entities
            .iter()
            .any(|e| e.kind == "crate" && e.name == "resec-store"));
        assert_eq!(facts.relations.len(), 2);

        let mut store = KnowledgeGraphStore::in_memory().expect("store");
        let rep1 = ingest_extracted_facts(&mut store, &facts).expect("ingest 1");
        assert_eq!(rep1.relations_created, 2);
        assert_eq!(rep1.relations_superseded, 0);

        let second = extract_facts_from_text(
            "SUPERSEDE: decision-api uses_model gpt-4o-mini\n",
            Some("sess-2"),
        );
        let rep2 = ingest_extracted_facts(&mut store, &second).expect("ingest 2");
        assert_eq!(rep2.relations_superseded, 1);
    }
}
