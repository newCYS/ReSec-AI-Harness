//! Model selection and web search configuration types.

use schemars::JsonSchema;
use serde::de;
use serde::{Deserialize, Deserializer, Serialize};

use crate::schema::ConfigSchemaError;

/// Model selection specified either as `"providerID/modelID[#variant]"` shorthand
/// or as `{ "providerID": "...", "model": "...", "variant": "..." }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(with = "ModelSelectionSchema")]
pub struct ModelSelection {
    #[serde(rename = "providerID")]
    pub provider_id: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

#[derive(JsonSchema)]
#[schemars(untagged)]
#[allow(dead_code)]
enum ModelSelectionSchema {
    Shorthand(String),
    Explicit {
        #[serde(rename = "providerID")]
        provider_id: String,
        model: String,
        variant: Option<String>,
    },
}

impl ModelSelection {
    /// Parse a shorthand `"providerID/modelID"` or `"providerID/modelID#variant"` string.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigSchemaError::InvalidModelRef`] when the format is invalid.
    pub fn parse_str(raw: &str) -> Result<Self, ConfigSchemaError> {
        let trimmed = raw.trim();
        let (base, variant) = match trimmed.split_once('#') {
            Some((left, right)) => {
                if right.is_empty() || right.contains('#') {
                    return Err(ConfigSchemaError::InvalidModelRef(raw.to_string()));
                }
                (left, Some(right.to_string()))
            }
            None => (trimmed, None),
        };
        let Some((provider_id, model)) = base.split_once('/') else {
            return Err(ConfigSchemaError::InvalidModelRef(raw.to_string()));
        };
        if provider_id.is_empty() || model.is_empty() || provider_id.contains('#') {
            return Err(ConfigSchemaError::InvalidModelRef(raw.to_string()));
        }
        Ok(Self {
            provider_id: provider_id.to_string(),
            model: model.to_string(),
            variant,
        })
    }

    /// Format as `"providerID/modelID"` or `"providerID/modelID#variant"`.
    #[must_use]
    pub fn to_short_string(&self) -> String {
        match &self.variant {
            Some(variant) => format!("{}/{}#{variant}", self.provider_id, self.model),
            None => format!("{}/{}", self.provider_id, self.model),
        }
    }
}

impl<'de> Deserialize<'de> for ModelSelection {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Shorthand(String),
            Explicit {
                #[serde(rename = "providerID", alias = "provider_id")]
                provider_id: String,
                model: String,
                #[serde(default)]
                variant: Option<String>,
            },
        }

        match Helper::deserialize(deserializer)? {
            Helper::Shorthand(s) => Self::parse_str(&s).map_err(de::Error::custom),
            Helper::Explicit {
                provider_id,
                model,
                variant,
            } => {
                if provider_id.is_empty()
                    || provider_id.contains('/')
                    || provider_id.contains('#')
                    || model.is_empty()
                    || model.contains('#')
                {
                    return Err(de::Error::custom("invalid explicit model selection fields"));
                }
                if let Some(ref v) = variant {
                    if v.is_empty() || v.contains('#') {
                        return Err(de::Error::custom("invalid model variant"));
                    }
                }
                Ok(Self {
                    provider_id,
                    model,
                    variant,
                })
            }
        }
    }
}

/// Web search configuration (`false` to disable or `{ "provider": "random" | "<id>" }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(with = "WebSearchSelectionSchema")]
pub enum WebSearchConfig {
    Disabled,
    Provider { provider: String },
}

#[derive(JsonSchema)]
#[schemars(untagged)]
#[allow(dead_code)]
enum WebSearchSelectionSchema {
    Disabled(bool),
    Provider { provider: String },
}

impl<'de> Deserialize<'de> for WebSearchConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Bool(bool),
            Object { provider: String },
        }

        match Helper::deserialize(deserializer)? {
            Helper::Bool(false) => Ok(Self::Disabled),
            Helper::Bool(true) => Err(de::Error::custom(
                "websearch must be `false` or `{ \"provider\": \"...\" }`",
            )),
            Helper::Object { provider } => Ok(Self::Provider { provider }),
        }
    }
}
