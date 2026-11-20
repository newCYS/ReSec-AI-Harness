//! Gemini function declaration JSON Schema sanitization.
//!
//! Gemini's Function Declaration endpoint (`parameters` / `parametersJsonSchema`) accepts
//! an `OpenAPI` 3.0-compatible subset of JSON Schema, rejecting or misinterpreting standard
//! JSON Schema keywords such as `$ref` / `$defs`, `additionalProperties`, `oneOf`, and tuple
//! array `items`.
//!
//! This module normalizes tool parameter schemas into compliant Gemini schemas:
//! - Guarantees root object structure (`type: "object"`).
//! - Inlines local `$ref` definitions (`#/$defs/...`, `#/definitions/...`) and strips definitions.
//! - Detects recursive cycles in `$ref` and breaks loops with unconstrained schemas.
//! - Drops meta-schema keywords (`$schema`, `$id`, `$anchor`, `$dynamicAnchor`, `$vocabulary`, `$comment`).
//! - Strips unsupported properties (`additionalProperties`, `patternProperties`, `unevaluatedProperties`).
//! - Converts `oneOf` to `anyOf`.
//! - Normalizes tuple `items` and `prefixItems` to single schema objects using `anyOf`.
//! - Validates and filters `required` arrays to only reference declared properties.
//! - Normalizes Draft-04 boolean `exclusiveMinimum` / `exclusiveMaximum` to numeric form.
//! - Normalizes array `type` declarations (e.g. `["string", "null"]` -> `type: "string", nullable: true`).
//! - Converts `const` values to single-element `enum` arrays with inferred types.
//! - Infers missing `type` for homogeneous `enum`s.

use std::collections::HashSet;

use serde_json::{json, Map, Value};

const META_DECLARATIONS: [&str; 8] = [
    "$schema",
    "$id",
    "$anchor",
    "$dynamicAnchor",
    "$vocabulary",
    "$comment",
    "$defs",
    "definitions",
];

const UNSUPPORTED_PROPERTIES: [&str; 3] = [
    "additionalProperties",
    "patternProperties",
    "unevaluatedProperties",
];

/// Resolve a local JSON pointer (e.g. `#/definitions/MyType` or `#/$defs/MyType`) against the root document.
fn resolve_json_pointer<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
    if pointer == "#" || pointer.is_empty() {
        return Some(root);
    }
    let path = pointer.strip_prefix("#/")?;
    let mut current = root;
    for segment in path.split('/') {
        let unescaped = segment.replace("~1", "/").replace("~0", "~");
        match current {
            Value::Object(map) => {
                current = map.get(&unescaped)?;
            }
            Value::Array(arr) => {
                let idx = unescaped.parse::<usize>().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

/// Recursively inline `$ref` pointers and sanitize each node.
fn inline_and_sanitize(node: &Value, root: &Value, active_refs: &mut Vec<String>) -> Value {
    match node {
        Value::Object(map) => {
            // Check for $ref
            if let Some(Value::String(ref_target)) = map.get("$ref") {
                if active_refs.iter().any(|r| r == ref_target) {
                    // Recursive reference cycle detected; break loop with unconstrained schema
                    return Value::Object(Map::new());
                }

                if let Some(target_val) = resolve_json_pointer(root, ref_target) {
                    active_refs.push(ref_target.clone());
                    let inlined = inline_and_sanitize(target_val, root, active_refs);
                    active_refs.pop();

                    // If sibling properties are present alongside $ref (e.g. description), merge them
                    if map.len() > 1 {
                        if let Value::Object(mut inlined_map) = inlined {
                            for (k, v) in map {
                                if k != "$ref"
                                    && !META_DECLARATIONS.contains(&k.as_str())
                                    && !UNSUPPORTED_PROPERTIES.contains(&k.as_str())
                                {
                                    inlined_map.insert(
                                        k.clone(),
                                        inline_and_sanitize(v, root, active_refs),
                                    );
                                }
                            }
                            return sanitize_object_map(inlined_map, root, active_refs);
                        }
                    }
                    return inlined;
                }

                // If pointer could not be resolved, remove $ref and sanitize remaining
                let mut fallback_map = map.clone();
                fallback_map.remove("$ref");
                return sanitize_object_map(fallback_map, root, active_refs);
            }

            sanitize_object_map(map.clone(), root, active_refs)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|item| inline_and_sanitize(item, root, active_refs))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Strip metadata keywords and unsupported properties.
fn strip_meta_and_unsupported(map: &mut Map<String, Value>) {
    for meta in META_DECLARATIONS {
        map.remove(meta);
    }
    for unsupported in UNSUPPORTED_PROPERTIES {
        map.remove(unsupported);
    }
}

/// Convert `oneOf` to `anyOf` and recursively sanitize composition arrays.
fn normalize_composition(
    map: &mut Map<String, Value>,
    root: &Value,
    active_refs: &mut Vec<String>,
) {
    if let Some(one_of_val) = map.remove("oneOf") {
        let branches = match one_of_val {
            Value::Array(arr) => arr
                .iter()
                .map(|item| inline_and_sanitize(item, root, active_refs))
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        if let Some(Value::Array(existing_any_of)) = map.get_mut("anyOf") {
            existing_any_of.extend(branches);
        } else if !branches.is_empty() {
            map.insert("anyOf".to_string(), Value::Array(branches));
        }
    }

    if let Some(Value::Array(arr)) = map.get_mut("anyOf") {
        *arr = arr
            .iter()
            .map(|item| inline_and_sanitize(item, root, active_refs))
            .collect();
    }

    if let Some(Value::Array(arr)) = map.get_mut("allOf") {
        *arr = arr
            .iter()
            .map(|item| inline_and_sanitize(item, root, active_refs))
            .collect();
    }
}

/// Normalize Draft-04 boolean exclusive bounds.
fn normalize_bounds(map: &mut Map<String, Value>) {
    if let Some(Value::Bool(true)) = map.get("exclusiveMinimum") {
        if let Some(min_val) = map.remove("minimum") {
            map.insert("exclusiveMinimum".to_string(), min_val);
        } else {
            map.remove("exclusiveMinimum");
        }
    } else if let Some(Value::Bool(false)) = map.get("exclusiveMinimum") {
        map.remove("exclusiveMinimum");
    }

    if let Some(Value::Bool(true)) = map.get("exclusiveMaximum") {
        if let Some(max_val) = map.remove("maximum") {
            map.insert("exclusiveMaximum".to_string(), max_val);
        } else {
            map.remove("exclusiveMaximum");
        }
    } else if let Some(Value::Bool(false)) = map.get("exclusiveMaximum") {
        map.remove("exclusiveMaximum");
    }
}

/// Normalize tuple items and prefixItems into a single schema object.
fn normalize_items(map: &mut Map<String, Value>, root: &Value, active_refs: &mut Vec<String>) {
    let prefix_items = map.remove("prefixItems");
    let items = map.remove("items");
    let additional_items = map.remove("additionalItems");

    let mut collected_items = Vec::new();
    if let Some(Value::Array(arr)) = prefix_items {
        collected_items.extend(arr);
    }
    if let Some(val) = items {
        match val {
            Value::Array(arr) => collected_items.extend(arr),
            Value::Object(_) => {
                if collected_items.is_empty() {
                    map.insert(
                        "items".to_string(),
                        inline_and_sanitize(&val, root, active_refs),
                    );
                } else {
                    collected_items.push(val);
                }
            }
            _ => {}
        }
    }
    if let Some(Value::Object(add_map)) = additional_items {
        if !collected_items.is_empty() {
            collected_items.push(Value::Object(add_map));
        }
    }
    if !collected_items.is_empty() {
        if collected_items.len() == 1 {
            let sanitized_item = inline_and_sanitize(&collected_items[0], root, active_refs);
            map.insert("items".to_string(), sanitized_item);
        } else {
            let any_of_items: Vec<Value> = collected_items
                .iter()
                .map(|item| inline_and_sanitize(item, root, active_refs))
                .collect();
            map.insert("items".to_string(), json!({ "anyOf": any_of_items }));
        }
    }
}

/// Normalize array `type` declarations (e.g. `["string", "null"]` -> `type: "string", nullable: true`).
fn normalize_types(map: &mut Map<String, Value>) {
    if let Some(Value::Array(arr)) = map.get("type") {
        let type_strings: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        let has_null = type_strings.iter().any(|s| s == "null");
        let non_null_types: Vec<&str> = type_strings
            .iter()
            .filter(|s| s.as_str() != "null")
            .map(String::as_str)
            .collect();

        if non_null_types.is_empty() {
            map.remove("type");
            if has_null {
                map.insert("nullable".to_string(), Value::Bool(true));
            }
        } else if non_null_types.len() == 1 {
            let single_type = non_null_types[0];
            map.insert("type".to_string(), json!(single_type));
            if has_null {
                map.insert("nullable".to_string(), Value::Bool(true));
            }
        } else {
            map.remove("type");
            let branches: Vec<Value> = non_null_types
                .iter()
                .map(|t| json!({ "type": t }))
                .collect();
            if has_null {
                map.insert("nullable".to_string(), Value::Bool(true));
            }
            if let Some(Value::Array(existing_any_of)) = map.get_mut("anyOf") {
                existing_any_of.extend(branches);
            } else {
                map.insert("anyOf".to_string(), Value::Array(branches));
            }
        }
    }
}

/// Convert `const` to `enum` and infer missing `type` for homogeneous `enum`s.
fn normalize_const_and_enum(map: &mut Map<String, Value>) {
    if let Some(const_val) = map.remove("const") {
        if !map.contains_key("type") {
            match &const_val {
                Value::String(_) => {
                    map.insert("type".to_string(), json!("string"));
                }
                Value::Number(n) => {
                    if n.is_i64() || n.is_u64() {
                        map.insert("type".to_string(), json!("integer"));
                    } else {
                        map.insert("type".to_string(), json!("number"));
                    }
                }
                Value::Bool(_) => {
                    map.insert("type".to_string(), json!("boolean"));
                }
                Value::Array(_) => {
                    map.insert("type".to_string(), json!("array"));
                }
                Value::Object(_) => {
                    map.insert("type".to_string(), json!("object"));
                }
                Value::Null => {
                    map.insert("nullable".to_string(), Value::Bool(true));
                }
            }
        }
        map.insert("enum".to_string(), Value::Array(vec![const_val]));
    }

    if !map.contains_key("type") && !map.contains_key("anyOf") {
        if let Some(Value::Array(arr)) = map.get("enum") {
            if !arr.is_empty() {
                if arr.iter().all(Value::is_string) {
                    map.insert("type".to_string(), json!("string"));
                } else if arr
                    .iter()
                    .all(|v| v.as_i64().is_some() || v.as_u64().is_some())
                {
                    map.insert("type".to_string(), json!("integer"));
                } else if arr.iter().all(Value::is_number) {
                    map.insert("type".to_string(), json!("number"));
                } else if arr.iter().all(Value::is_boolean) {
                    map.insert("type".to_string(), json!("boolean"));
                }
            }
        }
    }
}

/// Recursively sanitize `properties` and validate `required` against declared properties.
fn normalize_properties_and_required(
    map: &mut Map<String, Value>,
    root: &Value,
    active_refs: &mut Vec<String>,
) {
    if let Some(Value::Object(props_map)) = map.remove("properties") {
        let mut sanitized_props = Map::new();
        for (prop_name, prop_schema) in props_map {
            sanitized_props.insert(
                prop_name,
                inline_and_sanitize(&prop_schema, root, active_refs),
            );
        }
        map.insert("properties".to_string(), Value::Object(sanitized_props));
    }

    if let Some(Value::Array(req_arr)) = map.remove("required") {
        if let Some(Value::Object(props_map)) = map.get("properties") {
            let mut filtered_req = Vec::new();
            let mut seen = HashSet::new();
            for item in req_arr {
                if let Value::String(ref s) = item {
                    if props_map.contains_key(s) && seen.insert(s.clone()) {
                        filtered_req.push(item);
                    }
                }
            }
            map.insert("required".to_string(), Value::Array(filtered_req));
        }
    }
}

/// Strip Effect empty-struct marker `{ not: { type: "null" } }`.
fn strip_effect_markers(map: &mut Map<String, Value>) {
    if let Some(Value::Object(not_obj)) = map.get("not") {
        if not_obj.get("type").and_then(Value::as_str) == Some("null") && not_obj.len() == 1 {
            map.remove("not");
        }
    }
}

/// Sanitize an object map according to Gemini's schema constraints.
fn sanitize_object_map(
    mut map: Map<String, Value>,
    root: &Value,
    active_refs: &mut Vec<String>,
) -> Value {
    strip_meta_and_unsupported(&mut map);
    normalize_composition(&mut map, root, active_refs);
    normalize_bounds(&mut map);
    normalize_items(&mut map, root, active_refs);
    normalize_types(&mut map);
    normalize_const_and_enum(&mut map);
    normalize_properties_and_required(&mut map, root, active_refs);
    strip_effect_markers(&mut map);

    Value::Object(map)
}

/// Sanitize a JSON Schema for Gemini Function Declaration.
///
/// Gemini accepts an `OpenAPI`-style subset of JSON Schema. Unsupported keywords
/// (`$ref`, `$defs`, `definitions`, `additionalProperties`, `oneOf`, tuple `items`, etc.)
/// are inlined, converted, or stripped to guarantee API compatibility.
#[must_use]
pub fn sanitize_tool_schema_for_gemini(schema: &Value) -> Value {
    let mut active_refs = vec!["#".to_string()];
    let sanitized = inline_and_sanitize(schema, schema, &mut active_refs);

    match sanitized {
        Value::Object(mut map) => {
            // Ensure root is an object schema
            if !map.contains_key("type") {
                map.insert("type".to_string(), json!("object"));
            }
            if map.get("type").and_then(Value::as_str) == Some("object")
                && !map.contains_key("properties")
                && !map.contains_key("anyOf")
                && !map.contains_key("allOf")
            {
                map.insert("properties".to_string(), json!({}));
            }
            Value::Object(map)
        }
        _ => json!({
            "type": "object",
            "properties": {}
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gemini_schema_root_normalization() {
        // Empty object gets type: "object" and properties: {}
        let empty = json!({});
        assert_eq!(
            sanitize_tool_schema_for_gemini(&empty),
            json!({ "type": "object", "properties": {} })
        );

        // Primitive / null input gets fallback object schema
        let null_val = json!(null);
        assert_eq!(
            sanitize_tool_schema_for_gemini(&null_val),
            json!({ "type": "object", "properties": {} })
        );

        // Missing type but properties present adds type: "object"
        let missing_type = json!({
            "properties": {
                "name": { "type": "string" }
            }
        });
        assert_eq!(
            sanitize_tool_schema_for_gemini(&missing_type),
            json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" }
                }
            })
        );

        // Effect empty-struct marker `{ not: { type: "null" } }` is stripped
        let effect_marker = json!({
            "not": { "type": "null" }
        });
        assert_eq!(
            sanitize_tool_schema_for_gemini(&effect_marker),
            json!({ "type": "object", "properties": {} })
        );
    }

    #[test]
    fn test_gemini_schema_ref_inlining() {
        // Inlining $defs
        let with_defs = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "action": { "$ref": "#/$defs/ActionType" }
            },
            "$defs": {
                "ActionType": {
                    "type": "string",
                    "enum": ["start", "stop"]
                }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&with_defs);
        assert_eq!(
            sanitized,
            json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["start", "stop"]
                    }
                }
            })
        );

        // Inlining definitions (Draft-07 style)
        let with_definitions = json!({
            "type": "object",
            "properties": {
                "filter": { "$ref": "#/definitions/FilterOptions" }
            },
            "definitions": {
                "FilterOptions": {
                    "type": "object",
                    "properties": {
                        "limit": { "type": "integer" }
                    }
                }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&with_definitions);
        assert_eq!(
            sanitized,
            json!({
                "type": "object",
                "properties": {
                    "filter": {
                        "type": "object",
                        "properties": {
                            "limit": { "type": "integer" }
                        }
                    }
                }
            })
        );

        // Sibling fields alongside $ref (e.g. description) override / merge
        let with_sibling = json!({
            "type": "object",
            "properties": {
                "user": {
                    "$ref": "#/$defs/User",
                    "description": "The destination user"
                }
            },
            "$defs": {
                "User": {
                    "type": "string",
                    "description": "Original user"
                }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&with_sibling);
        assert_eq!(
            sanitized["properties"]["user"]["description"],
            "The destination user"
        );
        assert_eq!(sanitized["properties"]["user"]["type"], "string");
    }

    #[test]
    fn test_gemini_schema_ref_cycle_breaking() {
        // Self-referential schema with cycle
        let cycle_schema = json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "parent": { "$ref": "#" }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&cycle_schema);
        assert_eq!(sanitized["type"], "object");
        assert_eq!(sanitized["properties"]["name"]["type"], "string");
        assert_eq!(sanitized["properties"]["parent"], json!({}));
    }

    #[test]
    fn test_gemini_schema_meta_and_unsupported_stripping() {
        let dirty = json!({
            "$schema": "https://json-schema.org/draft-07/schema#",
            "$id": "http://example.com/schema",
            "$comment": "internal note",
            "type": "object",
            "properties": {
                "flag": { "type": "boolean" }
            },
            "additionalProperties": false,
            "patternProperties": {
                "^[a-z]+$": { "type": "string" }
            },
            "unevaluatedProperties": false
        });
        let sanitized = sanitize_tool_schema_for_gemini(&dirty);
        assert_eq!(
            sanitized,
            json!({
                "type": "object",
                "properties": {
                    "flag": { "type": "boolean" }
                }
            })
        );
    }

    #[test]
    fn test_gemini_schema_one_of_to_any_of() {
        let with_one_of = json!({
            "type": "object",
            "properties": {
                "value": {
                    "oneOf": [
                        { "type": "string" },
                        { "type": "number" }
                    ]
                }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&with_one_of);
        assert_eq!(
            sanitized,
            json!({
                "type": "object",
                "properties": {
                    "value": {
                        "anyOf": [
                            { "type": "string" },
                            { "type": "number" }
                        ]
                    }
                }
            })
        );
    }

    #[test]
    fn test_gemini_schema_tuple_items_normalization() {
        // Multi-item tuple array converted to anyOf
        let tuple_schema = json!({
            "type": "object",
            "properties": {
                "point": {
                    "type": "array",
                    "items": [
                        { "type": "number", "description": "x" },
                        { "type": "number", "description": "y" }
                    ]
                }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&tuple_schema);
        assert_eq!(
            sanitized,
            json!({
                "type": "object",
                "properties": {
                    "point": {
                        "type": "array",
                        "items": {
                            "anyOf": [
                                { "type": "number", "description": "x" },
                                { "type": "number", "description": "y" }
                            ]
                        }
                    }
                }
            })
        );

        // Single item tuple normalized directly
        let single_tuple = json!({
            "type": "object",
            "properties": {
                "list": {
                    "type": "array",
                    "items": [{ "type": "string" }]
                }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&single_tuple);
        assert_eq!(
            sanitized["properties"]["list"]["items"],
            json!({ "type": "string" })
        );

        // Draft 2020-12 prefixItems combined with items
        let prefix_items_schema = json!({
            "type": "object",
            "properties": {
                "cmd": {
                    "type": "array",
                    "prefixItems": [{ "type": "string" }],
                    "items": { "type": "number" }
                }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&prefix_items_schema);
        assert_eq!(
            sanitized["properties"]["cmd"]["items"],
            json!({
                "anyOf": [
                    { "type": "string" },
                    { "type": "number" }
                ]
            })
        );
    }

    #[test]
    fn test_gemini_schema_required_array_filtering() {
        let with_invalid_required = json!({
            "type": "object",
            "properties": {
                "cmd": { "type": "string" }
            },
            "required": ["cmd", "missing_field", "cmd"]
        });
        let sanitized = sanitize_tool_schema_for_gemini(&with_invalid_required);
        // Only existing declared property is retained, deduplicated
        assert_eq!(
            sanitized,
            json!({
                "type": "object",
                "properties": {
                    "cmd": { "type": "string" }
                },
                "required": ["cmd"]
            })
        );

        // Required without properties is removed
        let no_props_required = json!({
            "type": "object",
            "required": ["anything"]
        });
        let sanitized = sanitize_tool_schema_for_gemini(&no_props_required);
        assert!(sanitized.get("required").is_none());
    }

    #[test]
    fn test_gemini_schema_numeric_bounds() {
        let with_bounds = json!({
            "type": "object",
            "properties": {
                "score": {
                    "type": "number",
                    "minimum": 10,
                    "exclusiveMinimum": true,
                    "maximum": 100,
                    "exclusiveMaximum": true
                },
                "count": {
                    "type": "integer",
                    "exclusiveMinimum": false,
                    "exclusiveMaximum": false
                }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&with_bounds);
        let score = &sanitized["properties"]["score"];
        assert_eq!(score["exclusiveMinimum"], 10);
        assert_eq!(score["exclusiveMaximum"], 100);
        assert!(score.get("minimum").is_none());
        assert!(score.get("maximum").is_none());

        let count = &sanitized["properties"]["count"];
        assert!(count.get("exclusiveMinimum").is_none());
        assert!(count.get("exclusiveMaximum").is_none());
    }

    #[test]
    fn test_gemini_schema_type_array_normalization() {
        // Single type with null becomes nullable
        let nullable_str = json!({
            "type": "object",
            "properties": {
                "nickname": { "type": ["string", "null"] }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&nullable_str);
        assert_eq!(
            sanitized["properties"]["nickname"],
            json!({ "type": "string", "nullable": true })
        );

        // Multiple non-null types become anyOf
        let multi_type = json!({
            "type": "object",
            "properties": {
                "val": { "type": ["string", "number"] }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&multi_type);
        assert_eq!(
            sanitized["properties"]["val"],
            json!({
                "anyOf": [
                    { "type": "string" },
                    { "type": "number" }
                ]
            })
        );

        // Multiple non-null types with null becomes anyOf with nullable: true
        let multi_nullable = json!({
            "type": "object",
            "properties": {
                "val": { "type": ["string", "integer", "null"] }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&multi_nullable);
        assert_eq!(
            sanitized["properties"]["val"],
            json!({
                "anyOf": [
                    { "type": "string" },
                    { "type": "integer" }
                ],
                "nullable": true
            })
        );
    }

    #[test]
    fn test_gemini_schema_const_and_enum() {
        // String const to enum with inferred type
        let with_const_str = json!({
            "type": "object",
            "properties": {
                "action": { "const": "execute" }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&with_const_str);
        assert_eq!(
            sanitized["properties"]["action"],
            json!({ "type": "string", "enum": ["execute"] })
        );

        // Number const
        let with_const_num = json!({
            "type": "object",
            "properties": {
                "code": { "const": 404 }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&with_const_num);
        assert_eq!(
            sanitized["properties"]["code"],
            json!({ "type": "integer", "enum": [404] })
        );

        // Enum without type infers string
        let with_enum = json!({
            "type": "object",
            "properties": {
                "mode": { "enum": ["fast", "safe"] }
            }
        });
        let sanitized = sanitize_tool_schema_for_gemini(&with_enum);
        assert_eq!(
            sanitized["properties"]["mode"],
            json!({ "type": "string", "enum": ["fast", "safe"] })
        );
    }

    #[test]
    fn test_gemini_schema_registered_tools_table() {
        // Table of registered tool schemas in ReSec AI
        let registered_tools = vec![
            (
                "bash",
                json!({
                    "type": "object",
                    "required": ["command"],
                    "properties": {
                        "command": {
                            "type": "string",
                            "description": "Bash command to execute"
                        },
                        "timeout": {
                            "type": "number",
                            "description": "Optional timeout in seconds"
                        }
                    }
                }),
            ),
            (
                "edit",
                json!({
                    "type": "object",
                    "required": ["path", "edits"],
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Path to the file to edit (relative or absolute)"
                        },
                        "edits": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["oldText", "newText"],
                                "properties": {
                                    "oldText": {
                                        "type": "string",
                                        "description": "Exact text for one targeted replacement."
                                    },
                                    "newText": {
                                        "type": "string",
                                        "description": "Replacement text for this targeted edit."
                                    }
                                }
                            }
                        }
                    }
                }),
            ),
            (
                "python_repl",
                json!({
                    "type": "object",
                    "required": ["code"],
                    "properties": {
                        "code": {
                            "type": "string",
                            "description": "Python code to execute in the persistent Python REPL."
                        }
                    }
                }),
            ),
        ];

        for (name, schema) in registered_tools {
            let sanitized = sanitize_tool_schema_for_gemini(&schema);
            assert_eq!(
                sanitized["type"], "object",
                "tool {name} root must be object"
            );
            assert!(
                sanitized.get("properties").is_some(),
                "tool {name} must have properties"
            );

            // Verify every required item exists in properties
            if let Some(Value::Array(req_arr)) = sanitized.get("required") {
                let props = sanitized["properties"].as_object().unwrap();
                for req in req_arr {
                    let req_str = req.as_str().unwrap();
                    assert!(
                        props.contains_key(req_str),
                        "tool {name} required prop {req_str} must be in properties"
                    );
                }
            }

            // Verify unsupported keywords are absent
            assert!(
                sanitized.get("additionalProperties").is_none(),
                "tool {name} must not have additionalProperties"
            );
            assert!(
                sanitized.get("$schema").is_none(),
                "tool {name} must not have $schema"
            );
            assert!(
                sanitized.get("$defs").is_none(),
                "tool {name} must not have $defs"
            );
        }
    }
}
