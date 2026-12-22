// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Restricts the models a request can name.
use crate::config::{ModelConfig, split_list};
use serde::Deserialize;
use serde::de::{Deserializer, Error, IgnoredAny, MapAccess, Visitor};
use std::fmt;

/// Value of `allowed_models` disabling the check.
const ANY_MODEL: &str = "*";

#[derive(Debug, PartialEq)]
pub enum Refusal {
    /// The models can't be read: the provider may understand something else.
    InvalidBody(String),
    Model(String),
}

pub fn is_model_allowed(conf: &ModelConfig, model: &str) -> bool {
    let mut allowed = split_list(&conf.allowed_models).peekable();
    if allowed.peek().is_none() {
        return model == conf.model_name;
    }
    allowed.any(|allowed| allowed == ANY_MODEL || allowed == model)
}

/// Checks all the models named by the body against `allowed_models`, which
/// defaults to `model_name`.
///
/// A body without a model is accepted: either the URL of the provider sets it,
/// or the provider refuses the request.
pub fn check_requested_models(conf: &ModelConfig, body: &[u8]) -> Result<(), Refusal> {
    let is_any_allowed = split_list(&conf.allowed_models).any(|allowed| allowed == ANY_MODEL);
    if is_any_allowed || body.is_empty() {
        return Ok(());
    }
    let NamedModels(requested) =
        serde_json::from_slice(body).map_err(|e| Refusal::InvalidBody(e.to_string()))?;
    match requested.into_iter().find(|model| !is_model_allowed(conf, model)) {
        Some(model) => Err(Refusal::Model(model)),
        None => Ok(()),
    }
}

/// The models named by a request: `model`, but also
/// - `fallbacks`, the models used by Anthropic when `model` refuses to answer
/// - `tools[].model`, e.g. the advisor tool of Anthropic
/// - `models`, the alternatives of OpenRouter
#[derive(Debug, PartialEq)]
struct NamedModels(Vec<String>);

/// Repeated fields are refused by serde.
#[derive(Deserialize)]
struct WithModel {
    model: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Alternative {
    Name(String),
    Object(WithModel),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Fallbacks {
    /// `"default"`: chosen by the provider.
    Name(String),
    List(Vec<Alternative>),
}

impl<'de> Deserialize<'de> for NamedModels {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(NamedModelsVisitor)
    }
}

struct NamedModelsVisitor;

impl<'de> Visitor<'de> for NamedModelsVisitor {
    type Value = NamedModels;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NamedModels, A::Error> {
        let mut models = Vec::new();
        let mut seen = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            // Ollama ignores the case of the keys.
            let key = key.to_ascii_lowercase();
            match key.as_str() {
                "model" => models.extend(map.next_value::<Option<String>>()?),
                "models" => {
                    models.extend(map.next_value::<Option<Vec<String>>>()?.unwrap_or_default())
                }
                "fallbacks" => match map.next_value::<Option<Fallbacks>>()? {
                    None => {}
                    Some(Fallbacks::Name(name)) => models.push(name),
                    Some(Fallbacks::List(list)) => {
                        models.extend(list.into_iter().filter_map(|item| match item {
                            Alternative::Name(name) => Some(name),
                            Alternative::Object(object) => object.model,
                        }))
                    }
                },
                "tools" => {
                    let tools = map.next_value::<Option<Vec<WithModel>>>()?.unwrap_or_default();
                    models.extend(tools.into_iter().filter_map(|tool| tool.model));
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
            }
            // Providers disagree on which value is used.
            if seen.contains(&key) {
                return Err(A::Error::custom(format!("duplicate field `{key}`")));
            }
            seen.push(key);
        }
        Ok(NamedModels(models))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(allowed_models: &str, body: &str) -> Result<(), Refusal> {
        let yaml = format!(
            "{{location: /m, model_name: small, proxy_pass: '', allowed_models: '{allowed_models}'}}"
        );
        check_requested_models(&serde_yaml::from_str(&yaml).unwrap(), body.as_bytes())
    }

    fn refused(model: &str) -> Result<(), Refusal> {
        Err(Refusal::Model(model.to_string()))
    }

    #[test]
    fn defaults_to_the_model_name() {
        assert_eq!(check("", r#"{"model": "small", "messages": []}"#), Ok(()));
        assert_eq!(check("", r#"{"model": "large"}"#), refused("large"));
        assert_eq!(check("", r#"{"messages": [{"content": "model"}]}"#), Ok(()));
        assert_eq!(check("", r#"{"model": null}"#), Ok(()));
        assert_eq!(check("", ""), Ok(()));
    }

    #[test]
    fn allow_list_replaces_the_model_name() {
        assert_eq!(check("medium, large", r#"{"model": "large"}"#), Ok(()));
        assert_eq!(check("medium, large", r#"{"model": "small"}"#), refused("small"));
        assert_eq!(check("*", r#"{"model": "any"}"#), Ok(()));
        assert_eq!(check("*", "not JSON"), Ok(()));
    }

    #[test]
    fn other_fields_can_not_name_another_model() {
        for body in [
            r#"{"Model": "large"}"#,
            r#"{"model": "small", "models": ["large"]}"#,
            r#"{"model": "small", "fallbacks": [{"model": "large", "max_tokens": 1}]}"#,
            r#"{"model": "small", "fallbacks": ["large"]}"#,
            r#"{"model": "small", "tools": [{"name": "a"}, {"type": "advisor", "model": "large"}]}"#,
            r#"{"model": "small", "\u006dodels": ["large"]}"#,
        ] {
            assert_eq!(check("", body), refused("large"), "{body}");
        }
        assert_eq!(check("", r#"{"fallbacks": "default"}"#), refused("default"));
        let schema =
            r#"{"tools": [{"input_schema": {"properties": {"model": {"type": "string"}}}}]}"#;
        assert_eq!(check("", schema), Ok(()));
    }

    #[test]
    fn ambiguous_bodies_are_refused() {
        for body in [
            r#"{"model": "large", "model": "small"}"#,
            r#"{"MODEL": "small", "model": "small"}"#,
            r#"{"tools": [{"model": "large", "model": "small"}]}"#,
            r#"{"fallbacks": [{"model": "large", "model": "small"}]}"#,
            r#"{"model": ["small"]}"#,
            r#"[{"model": "large"}]"#,
            r#"{"model": "small"} {"model": "large"}"#,
            "model=large",
        ] {
            assert!(matches!(check("", body), Err(Refusal::InvalidBody(_))), "{body}");
        }
    }
}
