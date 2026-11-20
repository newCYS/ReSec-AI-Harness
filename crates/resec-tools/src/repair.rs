//! Deterministic tool input repair based on JSON schema.
//!
//! Adapted from `OpenCode` (`packages/core/src/plugin/tool-input-repair.ts`), MIT.

use serde_json::{Map, Value};

const MAX_DEPTH: usize = 6;

/// Canonical aliases for tool names carried over from other harnesses.
pub const ALIASES: &[(&str, &str)] = &[("bash", "shell")];

/// Resolve a potential alias to its canonical tool ID.
#[must_use]
pub fn resolve_alias(name: &str) -> Option<&'static str> {
    ALIASES
        .iter()
        .find_map(|&(from, to)| if from == name { Some(to) } else { None })
}

/// Generate a notice explaining tool aliasing to the model.
#[must_use]
pub fn aliased_tool_note(called: &str, ran: &str) -> String {
    format!("There is no \"{called}\" tool, so this ran as \"{ran}\". Call \"{ran}\" directly.")
}

/// Repair input values against the tool's JSON schema according to `OpenCode` rules.
#[must_use]
pub fn repair_input(value: Value, schema: &Value) -> Value {
    repair_step(value, schema, schema, 0)
}

fn repair_step(value: Value, schema: &Value, root: &Value, depth: usize) -> Value {
    if depth > MAX_DEPTH {
        return value;
    }

    // Resolve local schema references ($ref)
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) {
        if let Some(target) = resolve_ref(ref_str, root) {
            return repair_step(value, target, root, depth + 1);
        }
        return value;
    }

    // Handle union types (anyOf / oneOf)
    if let Some(candidates) = schema
        .get("anyOf")
        .or_else(|| schema.get("oneOf"))
        .and_then(Value::as_array)
    {
        let non_null: Vec<&Value> = candidates
            .iter()
            .filter(|c| c.get("type").and_then(Value::as_str) != Some("null"))
            .collect();
        if non_null.len() == 1 {
            return repair_step(value, non_null[0], root, depth + 1);
        }
        return value;
    }

    // Inspect declared schema type
    let schema_type = schema.get("type").and_then(Value::as_str);

    match schema_type {
        Some("integer") => match value {
            Value::String(s) => s
                .trim()
                .parse::<i64>()
                .map_or(Value::String(s), |i| Value::Number(i.into())),
            other => other,
        },
        Some("number") => match value {
            Value::String(s) => s.trim().parse::<f64>().map_or(Value::String(s), |f| {
                serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number)
            }),
            other => other,
        },
        Some("boolean") => match value {
            Value::String(s) if s.trim().eq_ignore_ascii_case("true") => Value::Bool(true),
            Value::String(s) if s.trim().eq_ignore_ascii_case("false") => Value::Bool(false),
            other => other,
        },
        Some("object") => repair_object(value, schema, root, depth),
        Some("array") => repair_array(value, schema, root, depth),
        _ => {
            // If schema doesn't specify type but has properties, treat as object
            if schema.get("properties").is_some() {
                repair_object(value, schema, root, depth)
            } else {
                value
            }
        }
    }
}

fn repair_object(value: Value, schema: &Value, root: &Value, depth: usize) -> Value {
    let parsed = match value {
        Value::String(s) => serde_json::from_str::<Value>(&s).unwrap_or(Value::String(s)),
        other => other,
    };

    let Value::Object(map) = parsed else {
        return parsed;
    };

    let properties = schema.get("properties").and_then(Value::as_object);
    let required: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let allow_additional = schema
        .get("additionalProperties")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let mut out = Map::new();

    for (k, v) in map {
        let prop_schema = properties.and_then(|p| p.get(&k));

        // Drop undeclared properties when additionalProperties is explicitly false
        if prop_schema.is_none() && !allow_additional {
            continue;
        }

        // Drop optional null or empty object placeholders
        if let Some(ps) = prop_schema {
            let is_required = required.contains(&k.as_str());
            let declared_type = ps.get("type").and_then(Value::as_str);

            if !is_required {
                if v.is_null() && declared_type != Some("null") {
                    continue;
                }
                if let Value::Object(ref empty) = v {
                    if empty.is_empty() && declared_type != Some("object") {
                        continue;
                    }
                }
            }

            let repaired = repair_step(v, ps, root, depth + 1);
            out.insert(k, repaired);
        } else {
            out.insert(k, v);
        }
    }

    Value::Object(out)
}

fn repair_array(value: Value, schema: &Value, root: &Value, depth: usize) -> Value {
    let parsed = match value {
        Value::String(s) => serde_json::from_str::<Value>(&s).unwrap_or(Value::String(s)),
        other => other,
    };

    let item_schema = schema.get("items");

    match parsed {
        Value::Array(items) => {
            if let Some(is) = item_schema {
                let repaired: Vec<Value> = items
                    .into_iter()
                    .map(|it| repair_step(it, is, root, depth + 1))
                    .collect();
                Value::Array(repaired)
            } else {
                Value::Array(items)
            }
        }
        // Wrap single scalar/object in array if schema expects an array
        scalar if item_schema.is_some() => {
            if let Some(is) = item_schema {
                let repaired = repair_step(scalar, is, root, depth + 1);
                Value::Array(vec![repaired])
            } else {
                Value::Array(vec![scalar])
            }
        }
        other => other,
    }
}

fn resolve_ref<'a>(ref_str: &'a str, root: &'a Value) -> Option<&'a Value> {
    let path = ref_str.strip_prefix('#')?;
    let mut current = root;
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        current = current.get(segment)?;
    }
    Some(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn repairs_stringified_json_object() {
        let schema = json!({
            "type": "object",
            "properties": {
                "limit": { "type": "integer" }
            }
        });
        let input = json!("{\"limit\":\"20\"}");
        let repaired = repair_input(input, &schema);
        assert_eq!(repaired, json!({ "limit": 20 }));
    }

    #[test]
    fn removes_additional_properties_when_forbidden() {
        let schema = json!({
            "type": "object",
            "properties": {
                "limit": { "type": "integer" }
            },
            "additionalProperties": false
        });
        let input = json!({ "limit": 20, "extra": true });
        let repaired = repair_input(input, &schema);
        assert_eq!(repaired, json!({ "limit": 20 }));
    }

    #[test]
    fn drops_optional_null_and_empty_object_placeholders() {
        let schema = json!({
            "type": "object",
            "properties": {
                "limit": { "type": "integer" },
                "target": { "type": "string" }
            },
            "required": ["limit"]
        });
        let input = json!({ "limit": 20, "target": null });
        let repaired = repair_input(input, &schema);
        assert_eq!(repaired, json!({ "limit": 20 }));

        let input_empty = json!({ "limit": 20, "target": {} });
        let repaired_empty = repair_input(input_empty, &schema);
        assert_eq!(repaired_empty, json!({ "limit": 20 }));
    }

    #[test]
    fn repairs_string_boolean_and_numeric_values() {
        let schema = json!({
            "type": "object",
            "properties": {
                "enabled": { "type": "boolean" },
                "count": { "type": "integer" },
                "rate": { "type": "number" }
            }
        });
        let input = json!({
            "enabled": "true",
            "count": "42",
            "rate": "2.75"
        });
        let repaired = repair_input(input, &schema);
        assert_eq!(repaired["enabled"], json!(true));
        assert_eq!(repaired["count"], json!(42));
        assert_eq!(repaired["rate"], json!(2.75));
    }

    #[test]
    fn wraps_scalar_into_array_when_schema_demands_array() {
        let schema = json!({
            "type": "object",
            "properties": {
                "tags": {
                    "type": "array",
                    "items": { "type": "string" }
                }
            }
        });
        let input = json!({ "tags": "security" });
        let repaired = repair_input(input, &schema);
        assert_eq!(repaired, json!({ "tags": ["security"] }));
    }

    #[test]
    fn resolves_tool_aliases() {
        assert_eq!(resolve_alias("bash"), Some("shell"));
        assert_eq!(resolve_alias("shell"), None);
        let note = aliased_tool_note("bash", "shell");
        assert!(note.contains("There is no \"bash\" tool"));
    }
}
