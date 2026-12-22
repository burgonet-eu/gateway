// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Limits on the arguments of the tools.
use super::{is_ambiguous, matches, message};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};
use std::cmp::Ordering;

/// Rule on an argument of some tools. All the rules of a tool apply.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ArgumentRule {
    /// Names separated by commas. A final `*` stands for any end.
    pub tools: String,
    pub argument: Path,
    /// The only values accepted, with their type.
    pub values: Option<Vec<Value>>,
    /// Start of a text.
    pub prefix: Option<String>,
    pub min: Option<Number>,
    pub max: Option<Number>,
    /// The argument is a list, whose items all follow the rule.
    #[serde(default)]
    pub items: bool,
    /// The argument can be missing. The server then chooses a value itself.
    #[serde(default)]
    pub optional: bool,
}

/// Name of an argument, or the names that lead to it in nested objects.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(untagged)]
pub enum Path {
    Name(String),
    Nested(Vec<String>),
}

impl Path {
    fn names(&self) -> &[String] {
        match self {
            Self::Name(name) => std::slice::from_ref(name),
            Self::Nested(names) => names,
        }
    }
}

fn compare(a: &Number, b: &Number) -> Option<Ordering> {
    match (a.as_i128(), b.as_i128()) {
        // Large integers are not exact as floating point numbers.
        (Some(a), Some(b)) => Some(a.cmp(&b)),
        _ => a.as_f64()?.partial_cmp(&b.as_f64()?),
    }
}

impl ArgumentRule {
    pub fn check_configuration(&self) -> Result<()> {
        let names = self.argument.names();
        ensure!(!names.is_empty() && names.iter().all(|n| !n.is_empty()), "empty argument");
        let limits = [&self.min, &self.max];
        ensure!(
            self.values.is_some() || self.prefix.is_some() || limits.iter().any(|l| l.is_some()),
            "{}: values, prefix, min or max is missing",
            names.join(".")
        );
        if let Some(values) = &self.values {
            ensure!(!values.is_empty(), "values is empty");
            if values.iter().any(|value| value.is_object() || value.is_array()) {
                bail!("values can't have lists or objects");
            }
        }
        if let Some(prefix) = &self.prefix {
            ensure!(!prefix.is_empty() && !is_ambiguous(prefix), "invalid prefix {prefix:?}");
            // https://example.com would accept https://example.com.evil.eu.
            if let Some((_, rest)) = prefix.split_once("://") {
                ensure!(rest.contains('/'), "{prefix:?} must have a / after the host");
            }
        }
        Ok(())
    }

    pub fn applies_to(&self, tool: &str) -> bool {
        matches(&self.tools, tool)
    }

    /// Fails with what the client is told. The value is not in it: the audit
    /// keeps this message.
    pub fn check(&self, arguments: Option<&Value>) -> Result<(), String> {
        let names = self.argument.names();
        let shown = names.join(".");
        let mut value = arguments;
        for name in names {
            let object = match value {
                None => break,
                Some(Value::Object(object)) => object,
                Some(_) => return Err(format!("Argument {shown:?}: not in an object")),
            };
            // The server could read `Project` where the rule reads `project`.
            message::check_names(object, &[name.as_str()])
                .map_err(|_| format!("Argument {shown:?}: another one has almost the same name"))?;
            value = object.get(name);
        }
        let Some(value) = value else {
            return if self.optional {
                Ok(())
            } else {
                Err(format!("Argument {shown:?} is required"))
            };
        };
        let is_accepted = match value {
            Value::Array(items) if self.items => items.iter().all(|item| self.accepts(item)),
            _ if self.items => return Err(format!("Argument {shown:?} must be a list")),
            value => self.accepts(value),
        };
        if is_accepted { Ok(()) } else { Err(format!("Argument {shown:?}: {}", self.describe())) }
    }

    fn accepts(&self, value: &Value) -> bool {
        let is_within = |limit: &Option<Number>, refused: Ordering| {
            let Some(limit) = limit else { return true };
            let Value::Number(value) = value else { return false };
            compare(value, limit).is_some_and(|order| order != refused)
        };
        self.values.as_ref().is_none_or(|values| values.contains(value))
            && is_within(&self.min, Ordering::Less)
            && is_within(&self.max, Ordering::Greater)
            && self.prefix.as_ref().is_none_or(|prefix| {
                value.as_str().is_some_and(|text| text.starts_with(prefix) && !is_ambiguous(text))
            })
    }

    fn describe(&self) -> String {
        let mut limits = Vec::new();
        if let Some(values) = &self.values {
            limits.push(format!("must be one of {}", Value::from(values.clone())));
        }
        if let Some(prefix) = &self.prefix {
            limits.push(format!("must start with {prefix:?}, without .. or \\"));
        }
        if let Some(min) = &self.min {
            limits.push(format!("must be a number from {min}"));
        }
        if let Some(max) = &self.max {
            limits.push(format!("must be a number up to {max}"));
        }
        limits.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(yaml: &str) -> ArgumentRule {
        serde_yaml::from_str(&format!("{{tools: pay, {yaml}}}")).unwrap()
    }

    fn accepts(yaml: &str, arguments: &str) -> bool {
        let rule = rule(yaml);
        rule.check_configuration().unwrap();
        rule.check(Some(&serde_json::from_str(arguments).unwrap())).is_ok()
    }

    #[test]
    fn values_have_their_type() {
        let yaml = "argument: project, values: [web, 5, true]";
        for value in [r#""web""#, r#""\u0077eb""#, "5", "true"] {
            assert!(accepts(yaml, &format!("{{\"project\": {value}}}")), "{value}");
        }
        for value in
            [r#""Web""#, r#""web ""#, r#""5""#, "5.0", "1", "null", r#"["web"]"#, r#"{"a": "web"}"#]
        {
            assert!(!accepts(yaml, &format!("{{\"project\": {value}}}")), "{value}");
        }
    }

    #[test]
    fn missing_and_lookalike_arguments() {
        let yaml = "argument: project, values: [web]";
        for arguments in [
            "{}",
            "null",
            "[]",
            r#""web""#,
            r#"{"project ": "web"}"#,
            r#"{"Project": "web"}"#,
            r#"{"project": "web", "Project": "secret"}"#,
            r#"{"project": "web", "PROJECT": "web"}"#,
            // The last one is the only one that the server receives.
            r#"{"project": "web", "project": "secret"}"#,
        ] {
            assert!(!accepts(yaml, arguments), "{arguments}");
        }
        assert!(rule(yaml).check(None).is_err());
        let optional = "argument: project, values: [web], optional: true";
        assert!(accepts(optional, "{}") && rule(optional).check(None).is_ok());
        assert!(accepts(optional, r#"{"project": "web"}"#));
        for arguments in [r#"{"project": null}"#, r#"{"Project": "secret"}"#, "[]"] {
            assert!(!accepts(optional, arguments), "{arguments}");
        }
    }

    #[test]
    fn nested_arguments_and_lists() {
        let nested = "argument: [order, amount], max: 10";
        assert!(accepts(nested, r#"{"order": {"amount": 10}}"#));
        for arguments in [
            r#"{"order": {"amount": 11}}"#,
            r#"{"order": {}, "amount": 1}"#,
            r#"{"order.amount": 1}"#,
            r#"{"order": [{"amount": 1}]}"#,
            r#"{"order": "{\"amount\": 1}"}"#,
            r#"{"order": {"amount": 1}, "Order": {"amount": 99}}"#,
            r#"{"order": {"amount": 1, "Amount": 99}}"#,
        ] {
            assert!(!accepts(nested, arguments), "{arguments}");
        }
        let list = "argument: paths, prefix: /public/, items: true";
        assert!(accepts(list, r#"{"paths": ["/public/a", "/public/b"]}"#));
        for arguments in [
            r#"{"paths": ["/public/a", "/private"]}"#,
            r#"{"paths": [["/public/a"]]}"#,
            r#"{"paths": "/public/a"}"#,
        ] {
            assert!(!accepts(list, arguments), "{arguments}");
        }
    }

    #[test]
    fn prefixes_and_numbers() {
        let prefix = "argument: path, prefix: /public/";
        assert!(accepts(prefix, r#"{"path": "/public/a%20b"}"#));
        for path in [
            "/private",
            "/publicity",
            "/public/../private",
            "/public/%2e%2e/private",
            "/public/%252e./private",
            "/public/..\\\\private",
            "/public/\\u0000",
            "/Public/a",
            " /public/a",
        ] {
            assert!(!accepts(prefix, &format!("{{\"path\": \"{path}\"}}")), "{path}");
        }
        assert!(!accepts(prefix, r#"{"path": 5}"#));

        let amount = "argument: amount, min: 0, max: 100";
        for value in ["0", "100", "99.99", "1e2", "-0.0"] {
            assert!(accepts(amount, &format!("{{\"amount\": {value}}}")), "{value}");
        }
        for value in ["-1", "101", "100.01", "1e3", "1e308", r#""5""#, "true", "null", "[5]"] {
            assert!(!accepts(amount, &format!("{{\"amount\": {value}}}")), "{value}");
        }
        let exact = "argument: amount, max: 9007199254740992";
        assert!(!accepts(exact, r#"{"amount": 9007199254740993}"#));
        assert!(!accepts(exact, r#"{"amount": 100000000000000000000000000}"#));
    }

    #[test]
    fn invalid_rules_are_refused() {
        for yaml in [
            "argument: a",
            "argument: '', max: 1",
            "argument: [], max: 1",
            "argument: a, values: []",
            "argument: a, values: [[1]]",
            "argument: a, prefix: ''",
            "argument: a, prefix: 'https://example.com'",
            "argument: a, prefix: '/a/../b'",
        ] {
            assert!(rule(yaml).check_configuration().is_err(), "{yaml}");
        }
        for yaml in ["argument: a, maximum: 1", "argument: a, max: '1'", "max: 1"] {
            let rule = serde_yaml::from_str::<ArgumentRule>(&format!("{{tools: pay, {yaml}}}"));
            assert!(rule.is_err(), "{yaml}");
        }
    }
}
