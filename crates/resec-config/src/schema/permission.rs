//! Ordered permission ruleset and enterprise policy schema types.

use schemars::JsonSchema;
use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Permission decision for a tool or resource rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PermissionEffect {
    Allow,
    Ask,
    Deny,
}

/// Ordered v2 permission rule (`{ action, resource, effect }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PermissionRuleConfig {
    pub action: String,
    pub resource: String,
    pub effect: PermissionEffect,
}

/// Value of an action entry in v1 map-shaped permission configs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum PermissionEntryValue {
    /// Single effect applied to `"*"` for this action.
    Effect(PermissionEffect),
    /// Ordered list of `(resource_glob, effect)` pairs preserving JSON key order.
    Map(PermissionOrderMap<PermissionEffect>),
}

/// Insertion-ordered string map preserving last-match-wins permission rule order.
#[derive(Debug, Clone, PartialEq, Eq, Default, JsonSchema)]
#[schemars(with = "std::collections::BTreeMap<String, serde_json::Value>")]
pub struct PermissionOrderMap<T>(pub Vec<(String, T)>);

impl<T> Serialize for PermissionOrderMap<T>
where
    T: Serialize,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl<'de, T> Deserialize<'de> for PermissionOrderMap<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct MapVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T> Visitor<'de> for MapVisitor<T>
        where
            T: Deserialize<'de>,
        {
            type Value = PermissionOrderMap<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an ordered JSON object")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut entries = Vec::with_capacity(access.size_hint().unwrap_or(0));
                while let Some((key, value)) = access.next_entry::<String, T>()? {
                    entries.push((key, value));
                }
                Ok(PermissionOrderMap(entries))
            }
        }

        deserializer.deserialize_map(MapVisitor(std::marker::PhantomData))
    }
}

/// Permission configuration supporting v2 rule lists, v1 action shorthands, and v1 ordered maps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum PermissionConfig {
    /// Ordered array of v2 permission rules.
    Rules(Vec<PermissionRuleConfig>),
    /// Single global shorthand (`"allow"`, `"ask"`, `"deny"` -> action `"*"`, resource `"*"`).
    Global(PermissionEffect),
    /// Insertion-ordered map (`{ "read": "allow", "shell": { "git *": "allow", "*": "ask" } }`).
    Map(PermissionOrderMap<PermissionEntryValue>),
}

impl PermissionConfig {
    /// Flatten into ordered `{ action, resource, effect }` rules (last-match-wins).
    #[must_use]
    pub fn to_rules(&self) -> Vec<PermissionRuleConfig> {
        match self {
            Self::Rules(rules) => rules.clone(),
            Self::Global(effect) => vec![PermissionRuleConfig {
                action: String::from("*"),
                resource: String::from("*"),
                effect: *effect,
            }],
            Self::Map(entries) => {
                let mut out = Vec::new();
                for (action, entry) in &entries.0 {
                    match entry {
                        PermissionEntryValue::Effect(effect) => out.push(PermissionRuleConfig {
                            action: action.clone(),
                            resource: String::from("*"),
                            effect: *effect,
                        }),
                        PermissionEntryValue::Map(globs) => {
                            for (resource, effect) in &globs.0 {
                                out.push(PermissionRuleConfig {
                                    action: action.clone(),
                                    resource: resource.clone(),
                                    effect: *effect,
                                });
                            }
                        }
                    }
                }
                out
            }
        }
    }
}

impl<'de> Deserialize<'de> for PermissionConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Rules(Vec<PermissionRuleConfig>),
            Global(PermissionEffect),
            Map(PermissionOrderMap<PermissionEntryValue>),
        }

        const ACTION_ONLY: &[&str] = &["question", "websearch", "doom_loop"];
        match Helper::deserialize(deserializer)? {
            Helper::Rules(r) => Ok(Self::Rules(r)),
            Helper::Global(e) => Ok(Self::Global(e)),
            Helper::Map(m) => {
                for (k, v) in &m.0 {
                    if ACTION_ONLY.contains(&k.as_str())
                        && matches!(v, PermissionEntryValue::Map(_))
                    {
                        return Err(de::Error::custom(format!(
                            "permission entry '{k}' must be ask, allow, or deny"
                        )));
                    }
                }
                Ok(Self::Map(m))
            }
        }
    }
}

/// Enterprise policy effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PolicyEffect {
    Allow,
    Deny,
}

/// Policy target action domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum PolicyAction {
    #[serde(rename = "provider.use")]
    ProviderUse,
    #[serde(rename = "tool.use")]
    ToolUse,
    #[serde(rename = "integration.connect")]
    IntegrationConnect,
    #[serde(rename = "integration.use")]
    IntegrationUse,
    #[serde(rename = "mcp.use")]
    McpUse,
    #[serde(rename = "skill.use")]
    SkillUse,
    #[serde(rename = "plugin.use")]
    PluginUse,
    #[serde(rename = "websearch.use")]
    WebSearchUse,
}

/// Single enterprise policy statement (`{ action, resource, effect }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyConfig {
    pub action: PolicyAction,
    pub resource: String,
    pub effect: PolicyEffect,
}
