// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use anyhow::{Result, anyhow, bail};
use serde_json::Value;

/// Extracts the (input, output) token counts from a provider response.
pub fn parse(response: &Value, parser: &str) -> Result<(u64, u64)> {
    let (input, output) = match parser {
        "echo" => return Ok((0, 0)),
        "anthropic" => return parse_anthropic(response),
        "ollama" => ("/prompt_eval_count", "/eval_count"),
        "openai" | "deepseek" => ("/usage/prompt_tokens", "/usage/completion_tokens"),
        "llamacpp" => ("/tokens_evaluated", "/tokens_predicted"),
        "gemini" => ("/usageMetadata/promptTokenCount", "/usageMetadata/candidatesTokenCount"),
        "" => bail!("Parser not set for model"),
        other => bail!("Unknown parser {other}"),
    };
    Ok((count(response, input)?, count(response, output)?))
}

/// All input tokens count, whether they were written to the cache, read from it
/// or neither: `input_tokens` only contains the latter.
///
/// `iterations`, if any, details every model call of the request. The main
/// counts leave out some of them: compaction, advisor, refused attempts.
fn parse_anthropic(response: &Value) -> Result<(u64, u64)> {
    let usage = response.get("usage").ok_or_else(|| anyhow!("Missing usage"))?;
    let optional = |usage: &Value, name: &str| usage[name].as_u64().unwrap_or(0);
    let cached = |usage: &Value| {
        optional(usage, "cache_creation_input_tokens") + optional(usage, "cache_read_input_tokens")
    };

    let input = count(usage, "/input_tokens")? + cached(usage);
    let output = count(usage, "/output_tokens")?;
    let (all_input, all_output) =
        usage["iterations"].as_array().into_iter().flatten().fold((0, 0), |(i, o), iteration| {
            let input = optional(iteration, "input_tokens") + cached(iteration);
            (i + input, o + optional(iteration, "output_tokens"))
        });
    Ok((input.max(all_input), output.max(all_output)))
}

fn count(response: &Value, pointer: &str) -> Result<u64> {
    response
        .pointer(pointer)
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow!("Missing or invalid {pointer}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn anthropic_counts_cache_and_all_iterations() {
        let parse = |usage: Value| parse(&json!({ "usage": usage }), "anthropic");
        assert_eq!(parse(json!({"input_tokens": 3, "output_tokens": 5})).unwrap(), (3, 5));
        let cached = json!({
            "input_tokens": 50, "output_tokens": 5,
            "cache_read_input_tokens": 100_000, "cache_creation_input_tokens": 248,
            "iterations": [{
                "type": "message", "input_tokens": 50, "output_tokens": 5,
                "cache_read_input_tokens": 100_000, "cache_creation_input_tokens": 248}],
        });
        assert_eq!(parse(cached).unwrap(), (100_298, 5));
        let nullable = json!({
            "input_tokens": 3, "output_tokens": 5,
            "cache_read_input_tokens": null, "iterations": null});
        assert_eq!(parse(nullable).unwrap(), (3, 5));
        let compacted = json!({
            "input_tokens": 23_000, "output_tokens": 1_000,
            "iterations": [
                {"type": "compaction", "input_tokens": 180_000, "output_tokens": 3_500},
                {"type": "message", "input_tokens": 23_000, "output_tokens": 1_000}],
        });
        assert_eq!(parse(compacted).unwrap(), (203_000, 4_500));
        assert!(parse(json!({"input_tokens": 3})).is_err());
        assert!(super::parse(&json!({}), "anthropic").is_err());
    }

    #[test]
    fn extracts_token_counts() {
        let openai = json!({"usage": {"prompt_tokens": 3, "completion_tokens": 5}});
        let cases = [
            ("openai", openai.clone()),
            ("deepseek", openai),
            ("ollama", json!({"prompt_eval_count": 3, "eval_count": 5})),
            ("llamacpp", json!({"tokens_evaluated": 3, "tokens_predicted": 5})),
            (
                "gemini",
                json!({"usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 5}}),
            ),
        ];
        for (parser, response) in cases {
            assert_eq!(parse(&response, parser).unwrap(), (3, 5), "{parser}");
            assert!(parse(&json!({}), parser).is_err(), "{parser}");
        }
        assert_eq!(parse(&json!({"a": 1}), "echo").unwrap(), (0, 0));
        assert!(parse(&json!({}), "").is_err());
    }
}
