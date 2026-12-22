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
        "ollama" => ("/prompt_eval_count", "/eval_count"),
        "openai" | "deepseek" => ("/usage/prompt_tokens", "/usage/completion_tokens"),
        "llamacpp" => ("/tokens_evaluated", "/tokens_predicted"),
        "gemini" => ("/usageMetadata/promptTokenCount", "/usageMetadata/candidatesTokenCount"),
        "" => bail!("Parser not set for model"),
        other => bail!("Unknown parser {other}"),
    };
    Ok((count(response, input)?, count(response, output)?))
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
