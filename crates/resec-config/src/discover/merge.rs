//! Config layer representation, v1/v2 alias canonicalization, and deep merge.

use std::collections::HashSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::schema::{ConfigSchemaError, PermissionConfig};

/// Configuration source priority tier (lowest to highest precedence).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigLayerKind {
    Managed,
    Global,
    Project,
    ExplicitFile,
    InlineEnv,
}

/// One discovered configuration layer along with its normalized JSON value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigLayerSource {
    pub kind: ConfigLayerKind,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    pub value: Value,
}

/// Normalize v1/v2 alias keys inside a single config object before merging so
/// equivalent keys from different layers combine without duplicate-field conflicts.
///
/// # Errors
///
/// Returns [`ConfigSchemaError`] if merging `permission` and `permissions` fails validation.
pub fn normalize_raw_layer_json(val: &mut Value) -> Result<(), ConfigSchemaError> {
    let Some(obj) = val.as_object_mut() else {
        return Ok(());
    };

    merge_alias_object(obj, "providers", "provider")?;
    merge_alias_object(obj, "agents", "agent")?;
    merge_alias_object(obj, "commands", "command")?;
    merge_alias_array(obj, "plugins", "plugin");
    move_alias_scalar(obj, "update", "autoupdate");
    move_alias_scalar(obj, "snapshot", "snapshots");
    merge_alias_object(obj, "attachment", "media")?;
    merge_alias_object(obj, "reference", "references")?;
    normalize_permission_alias(obj)?;

    if obj.get("mode").is_some_and(Value::is_object) {
        if let Some(Value::Object(mode_map)) = obj.remove("mode") {
            let mut upgraded = Map::new();
            for (name, mut entry) in mode_map {
                if let Some(m) = entry.as_object_mut() {
                    m.entry(String::from("mode"))
                        .or_insert_with(|| Value::String(String::from("primary")));
                }
                upgraded.insert(name, entry);
            }
            let target = obj
                .entry(String::from("agent"))
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(agent_obj) = target.as_object_mut() {
                deep_merge_object_maps(agent_obj, Value::Object(upgraded))?;
            }
        }
    }

    if let Some(Value::Object(agent_map)) = obj.get_mut("agent") {
        for agent_val in agent_map.values_mut() {
            if let Some(agent_obj) = agent_val.as_object_mut() {
                normalize_agent_json(agent_obj)?;
            }
        }
    }

    Ok(())
}

/// Canonicalize agent-level alias keys (`permissions` -> `permission`, `prompt` -> `system`,
/// `disable` -> `disabled`, `maxSteps` -> `steps`).
///
/// # Errors
///
/// Returns [`ConfigSchemaError`] if merging `permission` and `permissions` fails validation.
pub fn normalize_agent_json(agent_obj: &mut Map<String, Value>) -> Result<(), ConfigSchemaError> {
    normalize_permission_alias(agent_obj)?;
    move_alias_scalar(agent_obj, "prompt", "system");
    move_alias_scalar(agent_obj, "disable", "disabled");
    move_alias_scalar(agent_obj, "maxSteps", "steps");
    Ok(())
}

/// Deep-merge all normalized layers in order (`Managed < Global < Project < ExplicitFile < InlineEnv`).
///
/// # Errors
///
/// Returns [`ConfigSchemaError`] if any layer root is not a JSON object or if conflicting/mixed
/// permission structures fail validation.
pub fn merge_layer_values(layers: &[ConfigLayerSource]) -> Result<Value, ConfigSchemaError> {
    let mut merged = Map::new();
    for layer in layers {
        if !layer.value.is_object() {
            return Err(ConfigSchemaError::RootNotObject);
        }
        let mut normalized = layer.value.clone();
        normalize_raw_layer_json(&mut normalized)?;
        merge_top_level_object(&mut merged, normalized)?;
    }

    // Legacy `small_model` seeds `agent.title.model` unless explicitly configured.
    if let Some(small) = merged.get("small_model").cloned() {
        let agents = merged
            .entry(String::from("agent"))
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(agent_map) = agents.as_object_mut() {
            let title = agent_map
                .entry(String::from("title"))
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(title_map) = title.as_object_mut() {
                title_map.entry(String::from("model")).or_insert(small);
            }
        }
    }

    Ok(Value::Object(merged))
}

fn normalize_permission_alias(obj: &mut Map<String, Value>) -> Result<(), ConfigSchemaError> {
    let Some(extra_perms) = obj.remove("permissions") else {
        return Ok(());
    };
    if let Some(base_perms) = obj.get_mut("permission") {
        let prev = std::mem::replace(base_perms, Value::Null);
        *base_perms = merge_permission_values(prev, extra_perms)?;
    } else {
        obj.insert(String::from("permission"), extra_perms);
    }
    Ok(())
}

fn merge_alias_object(
    obj: &mut Map<String, Value>,
    alias: &str,
    canonical: &str,
) -> Result<(), ConfigSchemaError> {
    let Some(alias_val) = obj.remove(alias) else {
        return Ok(());
    };
    if let Some(existing) = obj.get_mut(canonical) {
        if existing.is_object() && alias_val.is_object() {
            if let Some(base) = existing.as_object_mut() {
                deep_merge_object_maps(base, alias_val)?;
            }
            return Ok(());
        }
    }
    obj.insert(String::from(canonical), alias_val);
    Ok(())
}

fn merge_alias_array(obj: &mut Map<String, Value>, alias: &str, canonical: &str) {
    let Some(alias_val) = obj.remove(alias) else {
        return;
    };
    if let (Some(Value::Array(base)), Value::Array(extra)) = (obj.get_mut(canonical), &alias_val) {
        base.extend(extra.iter().cloned());
        return;
    }
    obj.insert(String::from(canonical), alias_val);
}

fn move_alias_scalar(obj: &mut Map<String, Value>, alias: &str, canonical: &str) {
    if let Some(val) = obj.remove(alias) {
        obj.entry(String::from(canonical)).or_insert(val);
    }
}

fn merge_top_level_object(
    target: &mut Map<String, Value>,
    overlay: Value,
) -> Result<(), ConfigSchemaError> {
    let Value::Object(overlay_map) = overlay else {
        return Ok(());
    };

    for (key, value) in overlay_map {
        match (key.as_str(), target.get_mut(&key)) {
            ("instructions" | "skills", Some(Value::Array(existing))) => {
                if let Value::Array(incoming) = value {
                    extend_unique_strings(existing, incoming);
                } else {
                    target.insert(key, value);
                }
            }
            ("plugin" | "policies", Some(Value::Array(existing))) => {
                if let Value::Array(incoming) = value {
                    existing.extend(incoming);
                } else {
                    target.insert(key, value);
                }
            }
            ("permission", Some(existing)) => {
                let prev = std::mem::replace(existing, Value::Null);
                *existing = merge_permission_values(prev, value)?;
            }
            ("mcp", Some(existing)) => {
                let prev = std::mem::replace(existing, Value::Null);
                *existing = merge_mcp_values(prev, value)?;
            }
            (_, Some(existing)) if existing.is_object() && value.is_object() => {
                if let Some(base_map) = existing.as_object_mut() {
                    deep_merge_object_maps(base_map, value)?;
                }
            }
            _ => {
                target.insert(key, value);
            }
        }
    }
    Ok(())
}

fn deep_merge_object_maps(
    base: &mut Map<String, Value>,
    overlay: Value,
) -> Result<(), ConfigSchemaError> {
    let Value::Object(overlay_map) = overlay else {
        return Ok(());
    };
    for (key, value) in overlay_map {
        if key == "permission" || key == "permissions" {
            if let Some(existing) = base.get_mut(&key) {
                let prev = std::mem::replace(existing, Value::Null);
                *existing = merge_permission_values(prev, value)?;
                continue;
            }
        }
        if let Some(existing) = base.get_mut(&key) {
            if existing.is_object() && value.is_object() {
                if let Some(nested) = existing.as_object_mut() {
                    deep_merge_object_maps(nested, value)?;
                    continue;
                }
            }
        }
        base.insert(key, value);
    }
    Ok(())
}

fn extend_unique_strings(base: &mut Vec<Value>, extra: Vec<Value>) {
    let mut seen: HashSet<String> = base
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    for item in extra {
        if let Some(s) = item.as_str() {
            if !seen.insert(s.to_string()) {
                continue;
            }
        }
        base.push(item);
    }
}

fn merge_permission_values(base: Value, overlay: Value) -> Result<Value, ConfigSchemaError> {
    match (base, overlay) {
        (Value::Object(mut base_obj), Value::Object(overlay_obj)) => {
            for (k, v) in overlay_obj {
                match (base_obj.remove(&k), v) {
                    (Some(Value::Object(prev_inner)), Value::Object(next_inner)) => {
                        let merged_inner = merge_permission_values(
                            Value::Object(prev_inner),
                            Value::Object(next_inner),
                        )?;
                        base_obj.insert(k, merged_inner);
                    }
                    (Some(Value::String(prev_effect)), Value::Object(next_inner)) => {
                        let mut expanded = Map::new();
                        expanded.insert(String::from("*"), Value::String(prev_effect));
                        let merged_inner = merge_permission_values(
                            Value::Object(expanded),
                            Value::Object(next_inner),
                        )?;
                        base_obj.insert(k, merged_inner);
                    }
                    (_, next) => {
                        base_obj.insert(k, next);
                    }
                }
            }
            Ok(Value::Object(base_obj))
        }
        (base_val, overlay_val) => {
            let mut rules = serde_json::from_value::<PermissionConfig>(base_val)?.to_rules();
            let extra = serde_json::from_value::<PermissionConfig>(overlay_val)?.to_rules();
            rules.extend(extra);
            serde_json::to_value(rules).map_err(ConfigSchemaError::from)
        }
    }
}

fn merge_mcp_values(base: Value, overlay: Value) -> Result<Value, ConfigSchemaError> {
    let base_is_v2 = is_v2_mcp_object(&base);
    let overlay_is_v2 = is_v2_mcp_object(&overlay);
    let mut base_norm = if !base_is_v2 && overlay_is_v2 {
        wrap_flat_mcp_as_v2(base)
    } else {
        base
    };
    let overlay_norm = if base_is_v2 && !overlay_is_v2 {
        wrap_flat_mcp_as_v2(overlay)
    } else {
        overlay
    };

    if let Some(base_map) = base_norm.as_object_mut() {
        deep_merge_object_maps(base_map, overlay_norm)?;
        Ok(base_norm)
    } else {
        Ok(overlay_norm)
    }
}

fn is_v2_mcp_object(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.keys().all(|k| k == "timeout" || k == "servers")
        && (obj.is_empty()
            || obj.get("servers").is_some_and(Value::is_object)
            || obj.get("timeout").is_some_and(Value::is_object))
}

fn wrap_flat_mcp_as_v2(val: Value) -> Value {
    let mut map = Map::new();
    map.insert(String::from("servers"), val);
    Value::Object(map)
}
