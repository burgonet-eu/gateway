// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Conversion between the OpenAI Chat Completions format and the native formats
//! of Anthropic Messages, Gemini generateContent and Ollama /api/chat.
//!
//! What has no equivalent is refused, except:
//! - the `reasoning_content` of previous assistant messages: Anthropic and Gemini
//!   only take back signed reasoning, and clients return it without knowing
//! - the fields that only identify the end user, for Gemini and Ollama

use crate::streaming::{
    Decoder, Frame, Framing, Provider, Rewriter, Tally, TextFilter, Usage, UsageMeter,
};
use anyhow::Result;
use bytes::Bytes;
use serde_json::{Map, Value, json};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Value of the `anthropic-version` header for the converted requests, and for
/// the others that don't set it.
///
/// Not the latest one: 2026-10-21 refuses `temperature`, `top_p` and `top_k`,
/// even with their default value, and OpenAI clients often send them. Nothing
/// else that matters here differs.
/// <https://platform.claude.com/docs/en/api/migration-2026-10-21>
pub const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Anthropic requires `max_tokens`, that OpenAI clients usually omit. Reaching
/// it is reported as `finish_reason: "length"`.
const ANTHROPIC_MAX_TOKENS: u64 = 16_384;

/// Documented value for the function calls whose signature is unknown, because
/// the client dropped it or another model made the call. Gemini 3 and later
/// refuse unsigned calls.
const GEMINI_NO_SIGNATURE: &str = "skip_thought_signature_validator";

/// An error, ready to be sent in the OpenAI format.
#[derive(Debug, Clone, PartialEq)]
pub struct ConvertError {
    pub status: u16,
    pub body: Value,
}

impl fmt::Display for ConvertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.body["error"]["message"].as_str().unwrap_or("Conversion error"))
    }
}

impl std::error::Error for ConvertError {}

type Converted<T> = Result<T, ConvertError>;

pub fn error_body(message: &str, kind: &str, param: Value, code: Value) -> Value {
    json!({"error": {"message": message, "type": kind, "param": param, "code": code}})
}

/// The request is invalid or has no equivalent.
fn invalid(param: &str, message: impl fmt::Display) -> ConvertError {
    let message = format!("{param}: {message}");
    let body = error_body(&message, "invalid_request_error", json!(param), Value::Null);
    ConvertError { status: 400, body }
}

fn unsupported(param: &str, provider: Provider) -> ConvertError {
    invalid(param, format_args!("not supported with a model of {provider:?}"))
}

/// The response of the provider can't be converted.
fn upstream(message: impl fmt::Display) -> ConvertError {
    let body = error_body(&message.to_string(), "api_error", Value::Null, json!("bad_response"));
    ConvertError { status: 502, body }
}

/// Converts the body of an error response.
pub fn error_from_provider(provider: Provider, status: u16, body: &[u8]) -> Value {
    let json: Value = serde_json::from_slice(body).unwrap_or_default();
    // Gemini wraps the errors of its non SSE streams in an array.
    let error = json.pointer("/0/error").or_else(|| json.get("error")).unwrap_or(&Value::Null);
    let default_kind = match status {
        401 => "authentication_error",
        403 => "permission_error",
        429 => "rate_limit_error",
        400..500 => "invalid_request_error",
        _ => "api_error",
    };
    let message = error.as_str().or_else(|| error["message"].as_str());
    let message = message.map_or_else(|| format!("Provider error {status}"), str::to_owned);
    let (kind, code) = match provider {
        Provider::Anthropic => (error["type"].as_str(), error.pointer("/details/error_code")),
        Provider::Gemini => (None, error.get("status")),
        _ => (error["type"].as_str(), error.get("code")),
    };
    let param = error.get("param").cloned().unwrap_or_default();
    error_body(&message, kind.unwrap_or(default_kind), param, code.cloned().unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Requests

enum Part<'a> {
    Text(&'a str),
    Image { mime: &'a str, data: &'a str },
    ImageUrl(&'a str),
}

struct Call<'a> {
    id: &'a str,
    name: &'a str,
    arguments: Value,
    signature: Option<&'a str>,
}

struct ToolResult<'a> {
    id: &'a str,
    name: &'a str,
    text: String,
}

enum Message<'a> {
    System(String),
    User(Vec<Part<'a>>),
    Assistant {
        texts: Vec<&'a str>,
        reasoning: Option<&'a str>,
        calls: Vec<Call<'a>>,
    },
    /// Results of consecutive messages
    Tools(Vec<ToolResult<'a>>),
}

struct Tool<'a> {
    name: &'a str,
    description: Option<&'a str>,
    parameters: Value,
    strict: bool,
}

enum ToolChoice<'a> {
    Auto,
    None,
    Required,
    Named(&'a str),
    Allowed { names: Vec<&'a str>, required: bool },
}

enum Format<'a> {
    Text,
    Json,
    Schema(&'a Value, Option<&'a str>),
}

impl Format<'_> {
    /// Schema including the description, which guides the model.
    fn schema(schema: &Value, description: Option<&str>) -> Value {
        let mut schema = schema.clone();
        if let (Some(description), Some(fields)) = (description, schema.as_object_mut()) {
            fields.entry("description").or_insert_with(|| json!(description));
        }
        schema
    }
}

/// A validated OpenAI request
struct Chat<'a> {
    messages: Vec<Message<'a>>,
    stream: bool,
    max_tokens: Option<u64>,
    temperature: Option<f64>,
    top_p: Option<f64>,
    presence_penalty: Option<f64>,
    frequency_penalty: Option<f64>,
    seed: Option<i64>,
    stop: Vec<&'a str>,
    tools: Vec<Tool<'a>>,
    tool_choice: ToolChoice<'a>,
    parallel_tool_calls: bool,
    format: Format<'a>,
    reasoning_effort: Option<&'a str>,
    user: Option<&'a str>,
}

/// Converts an OpenAI request for a provider. `model` is its name at the provider.
///
/// The model and the streaming mode of Gemini are not in the body but in the
/// URL: `/models/{model}:generateContent`, or
/// `/models/{model}:streamGenerateContent?alt=sse`.
pub fn request_to_provider(provider: Provider, request: &Value, model: &str) -> Converted<Value> {
    match provider {
        Provider::OpenAi | Provider::DeepSeek => {
            let mut request = request.clone();
            let fields =
                request.as_object_mut().ok_or_else(|| invalid("body", "must be an object"))?;
            fields.insert("model".to_owned(), json!(model));
            Ok(request)
        }
        Provider::Anthropic => anthropic_request(&Chat::parse(request, provider)?, model),
        Provider::Gemini => gemini_request(&Chat::parse(request, provider)?, model),
        Provider::Ollama => ollama_request(&Chat::parse(request, provider)?, model),
        Provider::LlamaCpp => Err(invalid(
            "model",
            "/completion of llama.cpp has no chat format, \
             configure its /v1/chat/completions with the openai parser",
        )),
    }
}

/// `null` and empty lists or objects ask for nothing.
fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        _ => false,
    }
}

fn get<'a>(object: &'a Value, name: &str) -> Option<&'a Value> {
    object.get(name).filter(|value| !value.is_null())
}

fn typed<'a, T>(
    object: &'a Value,
    path: &str,
    name: &str,
    read: impl Fn(&'a Value) -> Option<T>,
) -> Converted<Option<T>> {
    let path = join(path, name);
    get(object, name).map(|v| read(v).ok_or_else(|| invalid(&path, "invalid value"))).transpose()
}

fn string<'a>(object: &'a Value, path: &str, name: &str) -> Converted<&'a str> {
    typed(object, path, name, Value::as_str)?.ok_or_else(|| invalid(&join(path, name), "missing"))
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() { name.to_owned() } else { format!("{path}.{name}") }
}

/// Refuses the fields that are neither known nor empty.
fn only(object: &Value, path: &str, known: &[&str], provider: Provider) -> Converted<()> {
    let fields = object
        .as_object()
        .ok_or_else(|| invalid(if path.is_empty() { "body" } else { path }, "must be an object"))?;
    match fields.iter().find(|(name, value)| !known.contains(&name.as_str()) && !is_empty(value)) {
        Some((name, _)) => Err(unsupported(&join(path, name), provider)),
        None => Ok(()),
    }
}

impl<'a> Chat<'a> {
    fn parse(request: &'a Value, provider: Provider) -> Converted<Self> {
        // Accepted when they ask for the default behaviour.
        let defaults = [
            ("n", json!(1)),
            ("store", json!(false)),
            ("logprobs", json!(false)),
            ("modalities", json!(["text"])),
            ("service_tier", json!("auto")),
            ("verbosity", json!("medium")),
        ];
        let mut known = vec![
            "model",
            "messages",
            "stream",
            "stream_options",
            "max_tokens",
            "max_completion_tokens",
            "temperature",
            "top_p",
            "presence_penalty",
            "frequency_penalty",
            "seed",
            "stop",
            "tools",
            "tool_choice",
            "parallel_tool_calls",
            "response_format",
            "reasoning_effort",
            "user",
            "safety_identifier",
        ];
        known.extend(
            defaults
                .iter()
                .filter(|(name, value)| request.get(name) == Some(value))
                .map(|(name, _)| *name),
        );
        only(request, "", &known, provider)?;
        if let Some(options) = get(request, "stream_options") {
            only(options, "stream_options", &["include_usage"], provider)?;
        }

        let limits = (
            typed(request, "", "max_completion_tokens", Value::as_u64)?,
            typed(request, "", "max_tokens", Value::as_u64)?,
        );
        let max_tokens = match limits {
            (Some(a), Some(b)) if a != b => {
                return Err(invalid("max_tokens", "differs from max_completion_tokens"));
            }
            (a, b) => a.or(b),
        };

        let tools = parse_tools(request, provider)?;
        Ok(Self {
            messages: parse_messages(request, provider)?,
            stream: typed(request, "", "stream", Value::as_bool)?.unwrap_or(false),
            max_tokens,
            temperature: typed(request, "", "temperature", Value::as_f64)?,
            top_p: typed(request, "", "top_p", Value::as_f64)?,
            presence_penalty: typed(request, "", "presence_penalty", Value::as_f64)?
                .filter(|penalty| *penalty != 0.0),
            frequency_penalty: typed(request, "", "frequency_penalty", Value::as_f64)?
                .filter(|penalty| *penalty != 0.0),
            seed: typed(request, "", "seed", Value::as_i64)?,
            stop: typed(request, "", "stop", |stop| match stop {
                Value::String(stop) => Some(vec![stop.as_str()]),
                stop => stop.as_array()?.iter().map(Value::as_str).collect(),
            })?
            .unwrap_or_default(),
            tool_choice: parse_tool_choice(request, &tools, provider)?,
            tools,
            parallel_tool_calls: typed(request, "", "parallel_tool_calls", Value::as_bool)?
                .unwrap_or(true),
            format: parse_format(request, provider)?,
            reasoning_effort: typed(request, "", "reasoning_effort", Value::as_str)?,
            // The second one replaces the first one at OpenAI.
            user: typed(request, "", "safety_identifier", Value::as_str)?.or(typed(
                request,
                "",
                "user",
                Value::as_str,
            )?),
        })
    }

    /// System messages, put together for the providers that have a single
    /// prompt outside of the conversation.
    fn system(&self) -> Vec<&str> {
        self.messages
            .iter()
            .filter_map(|message| match message {
                Message::System(text) => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }
}

fn parse_messages(request: &Value, provider: Provider) -> Converted<Vec<Message<'_>>> {
    let list = typed(request, "", "messages", Value::as_array)?
        .filter(|messages| !messages.is_empty())
        .ok_or_else(|| invalid("messages", "missing"))?;
    let mut messages: Vec<Message> = Vec::new();
    for (i, message) in list.iter().enumerate() {
        let path = format!("messages[{i}]");
        match string(message, &path, "role")? {
            "system" | "developer" => {
                only(message, &path, &["role", "content"], provider)?;
                messages.push(Message::System(parse_text(message, &path, provider)?));
            }
            "user" => {
                only(message, &path, &["role", "content"], provider)?;
                messages.push(Message::User(parse_parts(message, &path, true, provider)?));
            }
            "assistant" => {
                let known =
                    ["role", "content", "refusal", "reasoning_content", "reasoning", "tool_calls"];
                only(message, &path, &known, provider)?;
                let mut texts = Vec::new();
                for part in parse_parts(message, &path, false, provider)? {
                    if let Part::Text(text) = part {
                        texts.push(text);
                    }
                }
                texts.extend(typed(message, &path, "refusal", Value::as_str)?);
                let reasoning = typed(message, &path, "reasoning_content", Value::as_str)?;
                let reasoning = reasoning.or(typed(message, &path, "reasoning", Value::as_str)?);
                let calls = parse_calls(message, &path, provider)?;
                messages.push(Message::Assistant { texts, reasoning, calls });
            }
            "tool" => {
                only(message, &path, &["role", "content", "tool_call_id", "name"], provider)?;
                let id = string(message, &path, "tool_call_id")?;
                let called = messages.iter().rev().find_map(|message| match message {
                    Message::Assistant { calls, .. } => {
                        calls.iter().find(|call| call.id == id).map(|call| call.name)
                    }
                    _ => None,
                });
                let name = called.ok_or_else(|| {
                    invalid(&join(&path, "tool_call_id"), "matches no previous tool call")
                })?;
                let result = ToolResult { id, name, text: parse_text(message, &path, provider)? };
                match messages.last_mut() {
                    Some(Message::Tools(results)) => results.push(result),
                    _ => messages.push(Message::Tools(vec![result])),
                }
            }
            _ => return Err(unsupported(&join(&path, "role"), provider)),
        }
    }
    Ok(messages)
}

fn parse_text(message: &Value, path: &str, provider: Provider) -> Converted<String> {
    let texts = parse_parts(message, path, false, provider)?.into_iter().map(|part| match part {
        Part::Text(text) => text,
        _ => "",
    });
    Ok(texts.collect::<Vec<_>>().join("\n"))
}

/// Reads the content of a message, without its empty texts.
fn parse_parts<'a>(
    message: &'a Value,
    path: &str,
    images: bool,
    provider: Provider,
) -> Converted<Vec<Part<'a>>> {
    let path = join(path, "content");
    let list = match get(message, "content") {
        None => return Ok(Vec::new()),
        Some(Value::String(text)) => {
            return Ok(if text.is_empty() { Vec::new() } else { vec![Part::Text(text)] });
        }
        Some(Value::Array(list)) => list,
        Some(_) => return Err(invalid(&path, "invalid value")),
    };
    let mut parts = Vec::new();
    for (i, part) in list.iter().enumerate() {
        let path = format!("{path}[{i}]");
        match string(part, &path, "type")? {
            kind @ ("text" | "refusal") => {
                only(part, &path, &["type", kind], provider)?;
                let text = string(part, &path, kind)?;
                if !text.is_empty() {
                    parts.push(Part::Text(text));
                }
            }
            "image_url" if images => {
                only(part, &path, &["type", "image_url"], provider)?;
                let path = join(&path, "image_url");
                let image = get(part, "image_url").ok_or_else(|| invalid(&path, "missing"))?;
                only(image, &path, &["url", "detail"], provider)?;
                // The whole image is sent, so only a lower resolution is an issue.
                if get(image, "detail").is_some_and(|detail| detail == "low") {
                    return Err(unsupported(&join(&path, "detail"), provider));
                }
                parts.push(parse_image(string(image, &path, "url")?, &join(&path, "url"))?);
            }
            _ => return Err(unsupported(&join(&path, "type"), provider)),
        }
    }
    Ok(parts)
}

fn parse_image<'a>(url: &'a str, path: &str) -> Converted<Part<'a>> {
    if url.starts_with("https://") || url.starts_with("http://") {
        return Ok(Part::ImageUrl(url));
    }
    url.strip_prefix("data:")
        .and_then(|url| url.split_once(','))
        .and_then(|(header, data)| {
            let mime = header.strip_suffix(";base64")?.split(';').next()?;
            mime.starts_with("image/").then_some(Part::Image { mime, data })
        })
        .ok_or_else(|| invalid(path, "must be an HTTP or a base64 data URL of an image"))
}

fn parse_calls<'a>(message: &'a Value, path: &str, provider: Provider) -> Converted<Vec<Call<'a>>> {
    let list = typed(message, path, "tool_calls", Value::as_array)?;
    let mut calls = Vec::new();
    for (i, call) in list.into_iter().flatten().enumerate() {
        let path = format!("{path}.tool_calls[{i}]");
        only(call, &path, &["id", "type", "index", "function", "extra_content"], provider)?;
        if get(call, "type").is_some_and(|kind| kind != "function") {
            return Err(unsupported(&join(&path, "type"), provider));
        }
        let function = &call["function"];
        let function_path = join(&path, "function");
        only(function, &function_path, &["name", "arguments"], provider)?;
        let text = typed(function, &function_path, "arguments", Value::as_str)?.unwrap_or("");
        // Some models send nothing for a tool without parameters.
        let arguments: Value = if text.trim().is_empty() { json!({}) } else { parse_json(text) };
        if !arguments.is_object() {
            return Err(invalid(&join(&function_path, "arguments"), "must be a JSON object"));
        }
        calls.push(Call {
            id: string(call, &path, "id")?,
            name: string(function, &function_path, "name")?,
            arguments,
            signature: call
                .pointer("/extra_content/google/thought_signature")
                .and_then(Value::as_str),
        });
    }
    Ok(calls)
}

fn parse_json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_default()
}

fn parse_tools(request: &Value, provider: Provider) -> Converted<Vec<Tool<'_>>> {
    let list = typed(request, "", "tools", Value::as_array)?;
    let mut tools = Vec::new();
    for (i, tool) in list.into_iter().flatten().enumerate() {
        let path = format!("tools[{i}]");
        if string(tool, &path, "type")? != "function" {
            return Err(unsupported(&join(&path, "type"), provider));
        }
        only(tool, &path, &["type", "function"], provider)?;
        let function = &tool["function"];
        let path = join(&path, "function");
        only(function, &path, &["name", "description", "parameters", "strict"], provider)?;
        tools.push(Tool {
            name: string(function, &path, "name")?,
            description: typed(function, &path, "description", Value::as_str)?,
            parameters: get(function, "parameters")
                .filter(|parameters| !is_empty(parameters))
                .cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
            strict: typed(function, &path, "strict", Value::as_bool)?.unwrap_or(false),
        });
    }
    Ok(tools)
}

fn parse_tool_choice<'a>(
    request: &'a Value,
    tools: &[Tool],
    provider: Provider,
) -> Converted<ToolChoice<'a>> {
    let path = "tool_choice";
    let choice = match get(request, path) {
        None => ToolChoice::Auto,
        Some(Value::String(mode)) => match mode.as_str() {
            "auto" => ToolChoice::Auto,
            "none" => ToolChoice::None,
            "required" => ToolChoice::Required,
            _ => return Err(invalid(path, "invalid value")),
        },
        Some(choice) => match string(choice, path, "type")? {
            "function" => {
                ToolChoice::Named(string(&choice["function"], "tool_choice.function", "name")?)
            }
            "allowed_tools" => {
                let path = "tool_choice.allowed_tools";
                let allowed = &choice["allowed_tools"];
                let names = typed(allowed, path, "tools", Value::as_array)?
                    .into_iter()
                    .flatten()
                    .map(|tool| tool.pointer("/function/name").and_then(Value::as_str))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| unsupported(&join(path, "tools"), provider))?;
                let required = match string(allowed, path, "mode")? {
                    "auto" => false,
                    "required" => true,
                    _ => return Err(invalid(&join(path, "mode"), "invalid value")),
                };
                ToolChoice::Allowed { names, required }
            }
            _ => return Err(unsupported("tool_choice.type", provider)),
        },
    };
    if tools.is_empty() && !matches!(choice, ToolChoice::Auto | ToolChoice::None) {
        return Err(invalid(path, "requires tools"));
    }
    Ok(choice)
}

fn parse_format(request: &Value, provider: Provider) -> Converted<Format<'_>> {
    let path = "response_format";
    let Some(format) = get(request, path) else {
        return Ok(Format::Text);
    };
    match string(format, path, "type")? {
        "text" => Ok(Format::Text),
        "json_object" => Ok(Format::Json),
        "json_schema" => {
            let path = "response_format.json_schema";
            let schema = &format["json_schema"];
            // The name is only a label.
            only(schema, path, &["name", "description", "schema", "strict"], provider)?;
            Ok(Format::Schema(
                get(schema, "schema").ok_or_else(|| invalid(&join(path, "schema"), "missing"))?,
                typed(schema, path, "description", Value::as_str)?,
            ))
        }
        _ => Err(unsupported("response_format.type", provider)),
    }
}

/// Adds a field, unless there is nothing to say.
fn set(object: &mut Map<String, Value>, name: &str, value: impl Into<Value>) {
    let value = value.into();
    if !is_empty(&value) {
        object.insert(name.to_owned(), value);
    }
}

fn into_object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(fields) => fields,
        _ => Map::new(),
    }
}

fn anthropic_request(chat: &Chat, model: &str) -> Converted<Value> {
    let provider = Provider::Anthropic;
    let refused = [
        ("seed", chat.seed.is_some()),
        ("presence_penalty", chat.presence_penalty.is_some()),
        ("frequency_penalty", chat.frequency_penalty.is_some()),
    ];
    if let Some((name, _)) = refused.iter().find(|(_, present)| *present) {
        return Err(unsupported(name, provider));
    }
    if chat.temperature.is_some_and(|temperature| temperature > 1.0) {
        return Err(invalid("temperature", "must be at most 1 with a model of Anthropic"));
    }

    let text = |text: &str| json!({"type": "text", "text": text});
    let mut messages = Vec::new();
    for message in &chat.messages {
        let (role, content): (_, Vec<Value>) = match message {
            Message::System(_) => continue,
            Message::User(parts) => (
                "user",
                parts
                    .iter()
                    .map(|part| match part {
                        Part::Text(part) => text(part),
                        Part::Image { mime, data } => json!({
                            "type": "image",
                            "source": {"type": "base64", "media_type": mime, "data": data},
                        }),
                        Part::ImageUrl(url) => {
                            json!({"type": "image", "source": {"type": "url", "url": url}})
                        }
                    })
                    .collect(),
            ),
            Message::Assistant { texts, calls, .. } => {
                let calls = calls.iter().map(|call| {
                    json!({
                        "type": "tool_use",
                        "id": call.id,
                        "name": call.name,
                        "input": call.arguments,
                    })
                });
                ("assistant", texts.iter().map(|t| text(t)).chain(calls).collect())
            }
            Message::Tools(results) => (
                "user",
                results
                    .iter()
                    .map(|result| {
                        json!({
                            "type": "tool_result",
                            "tool_use_id": result.id,
                            "content": result.text,
                        })
                    })
                    .collect(),
            ),
        };
        // Refused by Anthropic, and says nothing.
        if !content.is_empty() {
            messages.push(json!({"role": role, "content": content}));
        }
    }

    let mut body = into_object(json!({
        "model": model,
        "max_tokens": chat.max_tokens.unwrap_or(ANTHROPIC_MAX_TOKENS),
        "messages": messages,
    }));
    let system = chat.system().into_iter().filter(|system| !system.is_empty()).map(text);
    set(&mut body, "system", system.collect::<Vec<_>>());
    if chat.stream {
        set(&mut body, "stream", true);
    }
    set(&mut body, "temperature", chat.temperature);
    set(&mut body, "top_p", chat.top_p);
    set(&mut body, "stop_sequences", chat.stop.clone());
    if let Some(user) = chat.user {
        set(&mut body, "metadata", json!({"user_id": user}));
    }

    let mut output = Map::new();
    match chat.reasoning_effort {
        // How to turn it off depends on the model, and some can't.
        Some("none" | "minimal") => return Err(unsupported("reasoning_effort", provider)),
        effort => set(&mut output, "effort", effort),
    }
    match chat.format {
        Format::Text => {}
        Format::Json => return Err(unsupported("response_format.type", provider)),
        Format::Schema(schema, description) => {
            let schema = Format::schema(schema, description);
            set(&mut output, "format", json!({"type": "json_schema", "schema": schema}));
        }
    }
    set(&mut body, "output_config", output);

    if chat.tools.is_empty() {
        return Ok(Value::Object(body));
    }
    let tools = chat.tools.iter().map(|tool| {
        let mut fields = into_object(json!({
            "name": tool.name,
            "input_schema": tool.parameters,
        }));
        set(&mut fields, "description", tool.description);
        if tool.strict {
            set(&mut fields, "strict", true);
        }
        Value::Object(fields)
    });
    set(&mut body, "tools", tools.collect::<Vec<_>>());
    let mut choice = match &chat.tool_choice {
        ToolChoice::Auto => json!({"type": "auto"}),
        ToolChoice::None => json!({"type": "none"}),
        ToolChoice::Required => json!({"type": "any"}),
        ToolChoice::Named(name) => json!({"type": "tool", "name": name}),
        ToolChoice::Allowed { .. } => return Err(unsupported("tool_choice.type", provider)),
    };
    if !chat.parallel_tool_calls && !matches!(chat.tool_choice, ToolChoice::None) {
        choice["disable_parallel_tool_use"] = json!(true);
    }
    set(&mut body, "tool_choice", choice);
    Ok(Value::Object(body))
}

fn gemini_request(chat: &Chat, model: &str) -> Converted<Value> {
    let provider = Provider::Gemini;
    let mut contents = Vec::new();
    for message in &chat.messages {
        let (role, parts): (_, Vec<Value>) = match message {
            Message::System(_) => continue,
            Message::User(parts) => {
                let parts = parts.iter().map(|part| match part {
                    Part::Text(text) => Ok(json!({"text": text})),
                    Part::Image { mime, data } => {
                        Ok(json!({"inlineData": {"mimeType": mime, "data": data}}))
                    }
                    Part::ImageUrl(_) => {
                        Err(invalid("messages", "images must be data URLs with a model of Gemini"))
                    }
                });
                ("user", parts.collect::<Converted<_>>()?)
            }
            Message::Assistant { texts, calls, .. } => {
                let mut parts: Vec<_> = texts.iter().map(|text| json!({"text": text})).collect();
                for (i, call) in calls.iter().enumerate() {
                    let mut part = json!({
                        "functionCall": {
                            "id": call.id,
                            "name": call.name,
                            "args": call.arguments,
                        },
                    });
                    // Only the first of parallel calls is signed.
                    let default = (i == 0).then_some(GEMINI_NO_SIGNATURE);
                    if let Some(signature) = call.signature.or(default) {
                        part["thoughtSignature"] = json!(signature);
                    }
                    parts.push(part);
                }
                ("model", parts)
            }
            Message::Tools(results) => (
                "user",
                results
                    .iter()
                    .map(|result| {
                        let response = match parse_json(&result.text) {
                            response @ Value::Object(_) => response,
                            _ => json!({"result": result.text}),
                        };
                        json!({"functionResponse": {
                            "id": result.id,
                            "name": result.name,
                            "response": response,
                        }})
                    })
                    .collect(),
            ),
        };
        if !parts.is_empty() {
            contents.push(json!({"role": role, "parts": parts}));
        }
    }

    let mut config = Map::new();
    set(&mut config, "maxOutputTokens", chat.max_tokens);
    set(&mut config, "temperature", chat.temperature);
    set(&mut config, "topP", chat.top_p);
    set(&mut config, "presencePenalty", chat.presence_penalty);
    set(&mut config, "frequencyPenalty", chat.frequency_penalty);
    set(&mut config, "seed", chat.seed);
    set(&mut config, "stopSequences", chat.stop.clone());
    if let Some(effort) = chat.reasoning_effort {
        // Same table as the OpenAI compatible endpoint of Gemini.
        let thinking = match effort {
            "none" => json!({"thinkingBudget": 0}),
            "minimal" | "low" if model.contains("gemini-2.5") => json!({"thinkingBudget": 1024}),
            "medium" if model.contains("gemini-2.5") => json!({"thinkingBudget": 8192}),
            "high" if model.contains("gemini-2.5") => json!({"thinkingBudget": 24_576}),
            "minimal" | "low" | "medium" | "high" | "xhigh" => {
                json!({"thinkingLevel": effort.to_uppercase()})
            }
            _ => return Err(unsupported("reasoning_effort", provider)),
        };
        set(&mut config, "thinkingConfig", thinking);
    }
    let format = match chat.format {
        Format::Text => Value::Null,
        Format::Json => json!({"mimeType": "APPLICATION_JSON"}),
        Format::Schema(schema, description) => json!({
            "mimeType": "APPLICATION_JSON",
            "schema": Format::schema(schema, description),
        }),
    };
    if !format.is_null() {
        set(&mut config, "responseFormat", json!({"text": format}));
    }

    let mut body = into_object(json!({"contents": contents}));
    let system = chat.system().into_iter().filter(|system| !system.is_empty());
    let system: Vec<_> = system.map(|text| json!({"text": text})).collect();
    if !system.is_empty() {
        set(&mut body, "systemInstruction", json!({"parts": system}));
    }
    set(&mut body, "generationConfig", config);

    if chat.tools.is_empty() {
        return Ok(Value::Object(body));
    }
    if !chat.parallel_tool_calls {
        return Err(unsupported("parallel_tool_calls", provider));
    }
    let functions = chat.tools.iter().map(|tool| {
        json!({
            "name": tool.name,
            // Required
            "description": tool.description.unwrap_or(tool.name),
            "parametersJsonSchema": tool.parameters,
        })
    });
    set(&mut body, "tools", json!([{"functionDeclarations": functions.collect::<Vec<_>>()}]));
    let choice = match &chat.tool_choice {
        // Validates the calls, as `strict` asks.
        ToolChoice::Auto if chat.tools.iter().any(|t| t.strict) => json!({"mode": "VALIDATED"}),
        ToolChoice::Auto => json!({"mode": "AUTO"}),
        ToolChoice::None => json!({"mode": "NONE"}),
        ToolChoice::Required => json!({"mode": "ANY"}),
        ToolChoice::Named(name) => json!({"mode": "ANY", "allowedFunctionNames": [name]}),
        ToolChoice::Allowed { names, required } => json!({
            "mode": if *required { "ANY" } else { "VALIDATED" },
            "allowedFunctionNames": names,
        }),
    };
    set(&mut body, "toolConfig", json!({"functionCallingConfig": choice}));
    Ok(Value::Object(body))
}

fn ollama_request(chat: &Chat, model: &str) -> Converted<Value> {
    let provider = Provider::Ollama;
    let mut messages = Vec::new();
    for message in &chat.messages {
        match message {
            Message::System(text) => messages.push(json!({"role": "system", "content": text})),
            // The format has no order between texts and images.
            Message::User(parts) => {
                let (mut texts, mut images) = (Vec::new(), Vec::new());
                for part in parts {
                    match part {
                        Part::Text(text) => texts.push(*text),
                        Part::Image { data, .. } => images.push(*data),
                        Part::ImageUrl(_) => {
                            let message = "images must be data URLs with a model of Ollama";
                            return Err(invalid("messages", message));
                        }
                    }
                }
                let content = json!({"role": "user", "content": texts.join("\n")});
                let mut message = into_object(content);
                set(&mut message, "images", images);
                messages.push(Value::Object(message));
            }
            Message::Assistant { texts, reasoning, calls } => {
                let mut message =
                    into_object(json!({"role": "assistant", "content": texts.join("\n")}));
                set(&mut message, "thinking", *reasoning);
                let calls = calls.iter().map(|call| {
                    json!({
                        "id": call.id,
                        "function": {"name": call.name, "arguments": call.arguments},
                    })
                });
                set(&mut message, "tool_calls", calls.collect::<Vec<_>>());
                messages.push(Value::Object(message));
            }
            Message::Tools(results) => messages.extend(results.iter().map(|result| {
                json!({
                    "role": "tool",
                    "content": result.text,
                    "tool_name": result.name,
                    "tool_call_id": result.id,
                })
            })),
        }
    }

    // Ollama streams by default.
    let mut body =
        into_object(json!({"model": model, "messages": messages, "stream": chat.stream}));
    let mut options = Map::new();
    set(&mut options, "num_predict", chat.max_tokens);
    set(&mut options, "temperature", chat.temperature);
    set(&mut options, "top_p", chat.top_p);
    set(&mut options, "presence_penalty", chat.presence_penalty);
    set(&mut options, "frequency_penalty", chat.frequency_penalty);
    set(&mut options, "seed", chat.seed);
    set(&mut options, "stop", chat.stop.clone());
    set(&mut body, "options", options);
    match chat.reasoning_effort {
        Some("none") => set(&mut body, "think", false),
        effort => set(&mut body, "think", effort),
    }
    match chat.format {
        Format::Text => {}
        Format::Json => set(&mut body, "format", "json"),
        Format::Schema(schema, description) => {
            set(&mut body, "format", Format::schema(schema, description));
        }
    }

    match &chat.tool_choice {
        _ if chat.tools.is_empty() => return Ok(Value::Object(body)),
        ToolChoice::Auto => {}
        // There is no such mode, but the model can't call what it doesn't know.
        ToolChoice::None => return Ok(Value::Object(body)),
        _ => return Err(unsupported("tool_choice", provider)),
    }
    if !chat.parallel_tool_calls {
        return Err(unsupported("parallel_tool_calls", provider));
    }
    let mut tools = Vec::new();
    for (i, tool) in chat.tools.iter().enumerate() {
        if tool.strict {
            return Err(unsupported(&format!("tools[{i}].function.strict"), provider));
        }
        let mut function = into_object(json!({"name": tool.name, "parameters": tool.parameters}));
        set(&mut function, "description", tool.description);
        tools.push(json!({"type": "function", "function": function}));
    }
    set(&mut body, "tools", tools);
    Ok(Value::Object(body))
}

// ---------------------------------------------------------------------------
// Responses

/// Usage in the OpenAI format. What the provider did not report is estimated.
fn openai_usage(tally: Tally, usage: Usage) -> Value {
    json!({
        "prompt_tokens": tally.input,
        "completion_tokens": tally.output,
        "total_tokens": tally.input + tally.output,
        "prompt_tokens_details": {"cached_tokens": usage.cached.unwrap_or(0)},
        "completion_tokens_details": {"reasoning_tokens": usage.reasoning.unwrap_or(0)},
    })
}

/// Converts a complete response. `model` is the name to give to the client.
pub fn response_from_provider(
    provider: Provider,
    response: &Value,
    model: &str,
    estimated_input: u64,
) -> Converted<Value> {
    if provider.speaks_openai() {
        return Ok(response.clone());
    }
    let mut meter = UsageMeter::new(provider, estimated_input);
    let mut converter = ChunkConverter::new(provider, model, false);
    let mut chunks = Vec::new();
    // Replayed as a stream, so that both forms are converted the same way.
    for event in as_events(provider, response) {
        meter.observe(&event);
        chunks.extend(converter.convert(&event, &meter)?);
    }
    chunks.extend(converter.finish(&meter)?);

    let mut texts = Map::new();
    let mut calls: Vec<Value> = Vec::new();
    let mut finish = Map::new();
    for chunk in &chunks {
        let choice = &chunk["choices"][0];
        for name in ["content", "refusal", "reasoning_content"] {
            if let Some(delta) = choice["delta"][name].as_str().filter(|delta| !delta.is_empty()) {
                match texts.entry(name).or_insert_with(|| json!("")) {
                    Value::String(text) => text.push_str(delta),
                    _ => unreachable!("only strings are inserted"),
                }
            }
        }
        for delta in choice["delta"]["tool_calls"].as_array().into_iter().flatten() {
            if delta.get("id").is_some() {
                let mut call = into_object(delta.clone());
                call.remove("index");
                calls.push(Value::Object(call));
            } else if let Some(Value::String(arguments)) =
                calls.last_mut().and_then(|call| call.pointer_mut("/function/arguments"))
            {
                arguments.push_str(delta["function"]["arguments"].as_str().unwrap_or_default());
            }
        }
        for name in ["finish_reason", "native_finish_reason"] {
            set(&mut finish, name, choice[name].clone());
        }
    }

    let mut message = into_object(json!({"role": "assistant", "content": null, "refusal": null}));
    if calls.is_empty() {
        message.insert("content".to_owned(), json!(""));
    }
    message.extend(texts);
    set(&mut message, "tool_calls", calls);
    let mut choice = into_object(json!({"index": 0, "message": message, "logprobs": null}));
    choice.extend(finish);
    Ok(json!({
        "id": converter.id,
        "object": "chat.completion",
        "created": converter.created,
        "model": model,
        "choices": [choice],
        "usage": openai_usage(meter.tally(), meter.usage()),
    }))
}

fn as_events(provider: Provider, response: &Value) -> Vec<Value> {
    if provider != Provider::Anthropic || response["type"] == "error" {
        return vec![response.clone()];
    }
    let mut events = vec![json!({"type": "message_start", "message": {"id": response["id"]}})];
    for (i, block) in response["content"].as_array().into_iter().flatten().enumerate() {
        events.push(json!({"type": "content_block_start", "index": i, "content_block": block}));
        events.push(json!({"type": "content_block_stop", "index": i}));
    }
    events.push(json!({
        "type": "message_delta",
        "delta": {
            "stop_reason": response["stop_reason"],
            "stop_details": response["stop_details"],
        },
        "usage": response["usage"],
    }));
    events.push(json!({"type": "message_stop"}));
    events
}

struct Finish {
    reason: &'static str,
    /// Reason of the provider, when `reason` does not say it all.
    native: Option<String>,
}

fn finish_reason(native: &str, called: bool) -> Converted<Finish> {
    let mut exact = true;
    let reason = match native {
        // Gemini and Ollama have no reason of their own for the tools.
        "STOP" | "stop" if called => "tool_calls",
        "STOP" | "stop" | "end_turn" | "stop_sequence" => "stop",
        "tool_use" => "tool_calls",
        "MAX_TOKENS" | "max_tokens" | "length" => "length",
        // The last one is what the OpenAI compatible endpoint of Anthropic does.
        "CONTINUATION" | "model_context_window_exceeded" | "schema_enforcement_failed" => {
            exact = false;
            "length"
        }
        "refusal"
        | "SAFETY"
        | "RECITATION"
        | "LANGUAGE"
        | "BLOCKLIST"
        | "PROHIBITED_CONTENT"
        | "SPII"
        | "ESCALATION"
        | "PUP_LIMITED_DISABLED"
        | "IMAGE_SAFETY"
        | "IMAGE_PROHIBITED_CONTENT"
        | "IMAGE_RECITATION" => {
            exact = false;
            "content_filter"
        }
        "MALFORMED_FUNCTION_CALL"
        | "UNEXPECTED_TOOL_CALL"
        | "TOO_MANY_TOOL_CALLS"
        | "MISSING_THOUGHT_SIGNATURE"
        | "MALFORMED_RESPONSE" => {
            return Err(upstream(format_args!("The model failed to answer: {native}")));
        }
        _ => {
            exact = false;
            "stop"
        }
    };
    Ok(Finish { reason, native: (!exact).then(|| native.to_owned()) })
}

/// Converts the events of a stream to OpenAI chunks.
pub struct ChunkConverter {
    provider: Provider,
    id: String,
    created: u64,
    model: String,
    include_usage: bool,
    started: bool,
    calls: u64,
    /// The arguments of the last tool call are still empty.
    needs_arguments: bool,
    finish: Option<Finish>,
    ended: bool,
}

impl ChunkConverter {
    /// `model` is the name to give to the client.
    pub fn new(provider: Provider, model: &str, include_usage: bool) -> Self {
        Self {
            provider,
            id: format!("chatcmpl-{}", Uuid::new_v4().simple()),
            created: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            model: model.to_owned(),
            include_usage,
            started: false,
            calls: 0,
            needs_arguments: false,
            finish: None,
            ended: false,
        }
    }

    /// The last chunk has been returned: `[DONE]` can be sent.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// Converts an event, already counted by the meter.
    pub fn convert(&mut self, event: &Value, meter: &UsageMeter) -> Converted<Vec<Value>> {
        let mut chunks = Vec::new();
        if self.ended {
            return Ok(chunks);
        }
        if get(event, "error").is_some() {
            let status = event.pointer("/error/code").and_then(Value::as_u64);
            let status = status.and_then(|status| u16::try_from(status).ok()).unwrap_or(502);
            let body = error_from_provider(self.provider, status, event.to_string().as_bytes());
            return Err(ConvertError { status, body });
        }
        match self.provider {
            Provider::Anthropic => self.anthropic(event, meter, &mut chunks)?,
            Provider::Gemini => self.gemini(event, &mut chunks)?,
            Provider::Ollama => self.ollama(event, meter, &mut chunks)?,
            _ => return Err(upstream(format_args!("No conversion from {:?}", self.provider))),
        }
        Ok(chunks)
    }

    /// Ends the stream when the provider closes it.
    pub fn finish(&mut self, meter: &UsageMeter) -> Converted<Vec<Value>> {
        let mut chunks = Vec::new();
        if !self.ended {
            if self.finish.is_none() {
                return Err(upstream("The response of the provider was interrupted"));
            }
            self.end(meter, &mut chunks);
        }
        Ok(chunks)
    }

    fn anthropic(
        &mut self,
        event: &Value,
        meter: &UsageMeter,
        chunks: &mut Vec<Value>,
    ) -> Converted<()> {
        match event["type"].as_str().unwrap_or_default() {
            "message_start" => {
                if let Some(id) = event.pointer("/message/id").and_then(Value::as_str) {
                    self.id = id.to_owned();
                }
                self.start(chunks);
            }
            "content_block_start" => {
                self.end_call(chunks);
                let block = &event["content_block"];
                match block["type"].as_str().unwrap_or_default() {
                    "text" => self.text("content", &block["text"], chunks),
                    "thinking" => self.text("reasoning_content", &block["thinking"], chunks),
                    // Encrypted
                    "redacted_thinking" => {}
                    "tool_use" => {
                        let input = get(block, "input").filter(|input| !is_empty(input));
                        self.call(&block["id"], &block["name"], input, None, chunks)?;
                    }
                    other => return Err(unknown_content(other)),
                }
            }
            "content_block_delta" => {
                let delta = &event["delta"];
                match delta["type"].as_str().unwrap_or_default() {
                    "text_delta" => self.text("content", &delta["text"], chunks),
                    "thinking_delta" => self.text("reasoning_content", &delta["thinking"], chunks),
                    "signature_delta" => {}
                    "input_json_delta" => {
                        if self.calls == 0 {
                            return Err(upstream("Arguments without a tool call"));
                        }
                        let json = delta["partial_json"].as_str().unwrap_or_default();
                        self.arguments(json, chunks);
                    }
                    other => return Err(unknown_content(other)),
                }
            }
            "content_block_stop" => self.end_call(chunks),
            "message_delta" => {
                let delta = &event["delta"];
                self.text("refusal", &delta["stop_details"]["explanation"], chunks);
                if let Some(reason) = delta["stop_reason"].as_str() {
                    self.finish = Some(finish_reason(reason, self.calls > 0)?);
                }
            }
            "message_stop" => chunks.extend(self.finish(meter)?),
            // `ping`, and the events that may be added.
            _ => {}
        }
        Ok(())
    }

    fn gemini(&mut self, event: &Value, chunks: &mut Vec<Value>) -> Converted<()> {
        if !self.started
            && let Some(id) = event["responseId"].as_str()
        {
            self.id = id.to_owned();
        }
        let candidate = &event["candidates"][0];
        for part in
            candidate.pointer("/content/parts").and_then(Value::as_array).into_iter().flatten()
        {
            if get(part, "text").is_some() {
                let thought = part["thought"] == true;
                let field = if thought { "reasoning_content" } else { "content" };
                self.text(field, &part["text"], chunks);
            } else if let Some(call) = get(part, "functionCall") {
                let empty = json!({});
                let arguments = get(call, "args").unwrap_or(&empty);
                let signature = get(part, "thoughtSignature");
                self.call(&call["id"], &call["name"], Some(arguments), signature, chunks)?;
            } else if get(part, "thoughtSignature").is_none() {
                let kind = part.as_object().and_then(|part| part.keys().next());
                return Err(unknown_content(kind.map_or("empty part", String::as_str)));
            }
        }
        // Usage may follow: the end is the one of the connection.
        if let Some(reason) = candidate["finishReason"].as_str() {
            self.finish = Some(finish_reason(reason, self.calls > 0)?);
        } else if let Some(reason) = event.pointer("/promptFeedback/blockReason") {
            let native = reason.as_str().map(str::to_owned);
            self.finish = Some(Finish { reason: "content_filter", native });
        }
        Ok(())
    }

    fn ollama(
        &mut self,
        event: &Value,
        meter: &UsageMeter,
        chunks: &mut Vec<Value>,
    ) -> Converted<()> {
        let message = &event["message"];
        self.text("reasoning_content", &message["thinking"], chunks);
        self.text("content", &message["content"], chunks);
        if get(message, "images").is_some_and(|images| !is_empty(images)) {
            return Err(unknown_content("images"));
        }
        for call in message["tool_calls"].as_array().into_iter().flatten() {
            let function = &call["function"];
            let empty = json!({});
            let arguments = get(function, "arguments").unwrap_or(&empty);
            self.call(&call["id"], &function["name"], Some(arguments), None, chunks)?;
        }
        if event["done"] == true {
            let reason = event["done_reason"].as_str().unwrap_or("stop");
            self.finish = Some(finish_reason(reason, self.calls > 0)?);
            self.end(meter, chunks);
        }
        Ok(())
    }

    fn chunk(&self, choices: Value) -> Value {
        let mut chunk = json!({
            "id": self.id,
            "object": "chat.completion.chunk",
            "created": self.created,
            "model": self.model,
            "choices": choices,
        });
        if self.include_usage {
            chunk["usage"] = Value::Null;
        }
        chunk
    }

    fn delta(&self, delta: Value) -> Value {
        self.chunk(json!([{"index": 0, "delta": delta, "finish_reason": null}]))
    }

    fn start(&mut self, chunks: &mut Vec<Value>) {
        if !std::mem::replace(&mut self.started, true) {
            chunks.push(self.delta(json!({"role": "assistant", "content": ""})));
        }
    }

    fn text(&mut self, field: &str, text: &Value, chunks: &mut Vec<Value>) {
        if let Some(text) = text.as_str().filter(|text| !text.is_empty()) {
            self.start(chunks);
            chunks.push(self.delta(json!({field: text})));
        }
    }

    fn call(
        &mut self,
        id: &Value,
        name: &Value,
        arguments: Option<&Value>,
        signature: Option<&Value>,
        chunks: &mut Vec<Value>,
    ) -> Converted<()> {
        let name = name.as_str().ok_or_else(|| upstream("Tool call without a name"))?;
        let id = match id.as_str().filter(|id| !id.is_empty()) {
            Some(id) => id.to_owned(),
            None => format!("call_{}", Uuid::new_v4().simple()),
        };
        self.start(chunks);
        let mut call = json!({
            "index": self.calls,
            "id": id,
            "type": "function",
            "function": {
                "name": name,
                "arguments": arguments.map(Value::to_string).unwrap_or_default(),
            },
        });
        // Expected back by Gemini in the next request.
        if let Some(signature) = signature {
            call["extra_content"] = json!({"google": {"thought_signature": signature}});
        }
        chunks.push(self.delta(json!({"tool_calls": [call]})));
        self.calls += 1;
        self.needs_arguments = arguments.is_none();
        Ok(())
    }

    fn arguments(&mut self, json: &str, chunks: &mut Vec<Value>) {
        if !json.is_empty() {
            self.needs_arguments = false;
            let call = json!({"index": self.calls - 1, "function": {"arguments": json}});
            chunks.push(self.delta(json!({"tool_calls": [call]})));
        }
    }

    /// Arguments must be a JSON document, even without any.
    fn end_call(&mut self, chunks: &mut Vec<Value>) {
        if self.needs_arguments {
            self.arguments("{}", chunks);
        }
    }

    fn end(&mut self, meter: &UsageMeter, chunks: &mut Vec<Value>) {
        self.start(chunks);
        self.end_call(chunks);
        if let Some(finish) = self.finish.take() {
            let mut choice = json!({"index": 0, "delta": {}, "finish_reason": finish.reason});
            if let Some(native) = finish.native {
                choice["native_finish_reason"] = json!(native);
            }
            chunks.push(self.chunk(json!([choice])));
        }
        if self.include_usage {
            let mut chunk = self.chunk(json!([]));
            chunk["usage"] = openai_usage(meter.tally(), meter.usage());
            chunks.push(chunk);
        }
        self.ended = true;
    }
}

fn unknown_content(kind: &str) -> ConvertError {
    upstream(format_args!("The provider sent a content without OpenAI equivalent: {kind}"))
}

// ---------------------------------------------------------------------------
// Whole pipeline

/// Response of a provider on its way to the client: decoded, counted, converted
/// if needed, filtered and encoded.
pub struct ResponseStream {
    framing: Framing,
    decoder: Decoder,
    meter: UsageMeter,
    provider: Provider,
    converter: Option<ChunkConverter>,
    rewriter: Option<Rewriter>,
    hide_usage: bool,
    /// An error has been sent: what follows is only counted.
    failed: bool,
}

impl ResponseStream {
    /// Keeps the format of the provider. `hide_usage` is the result of
    /// [`request_usage`](crate::streaming::request_usage), and `framing` the one
    /// of the content type of the response.
    pub fn native(
        provider: Provider,
        framing: Framing,
        estimated_input: u64,
        hide_usage: bool,
    ) -> Self {
        Self {
            framing,
            decoder: Decoder::new(framing),
            meter: UsageMeter::new(provider, estimated_input),
            provider,
            converter: None,
            rewriter: None,
            hide_usage,
            failed: false,
        }
    }

    /// Converts to OpenAI chunks, sent as `text/event-stream`. `model` is the
    /// name to give to the client.
    pub fn openai(
        provider: Provider,
        framing: Framing,
        estimated_input: u64,
        hide_usage: bool,
        model: &str,
    ) -> Self {
        let mut stream = Self::native(provider, framing, estimated_input, hide_usage);
        if !provider.speaks_openai() {
            stream.converter = Some(ChunkConverter::new(provider, model, !hide_usage));
        }
        stream
    }

    pub fn with_filter(mut self, filter: Box<dyn TextFilter>) -> Self {
        let provider = if self.converter.is_some() { Provider::OpenAi } else { self.provider };
        self.rewriter = Some(Rewriter::new(provider, filter));
        self
    }

    /// Tokens used so far, whether the stream is complete or not.
    pub fn tally(&self) -> Tally {
        self.meter.tally()
    }

    /// Returns what to send for a chunk of the response. An error means that the
    /// stream can't be decoded, hence counted: the connection must be closed.
    pub fn push(&mut self, chunk: Option<Bytes>, end_of_stream: bool) -> Result<Option<Bytes>> {
        let mut frames = match &chunk {
            Some(chunk) => self.decoder.push(chunk)?,
            None => Vec::new(),
        };
        if end_of_stream {
            frames.extend(self.decoder.finish());
        }
        let mut out = Vec::new();
        for frame in frames {
            self.frame(frame, &mut out);
        }
        if self.is_untouched() {
            return Ok(chunk);
        }
        if end_of_stream
            && !self.failed
            && let Some(converter) = &mut self.converter
        {
            let ended = converter.ended();
            let chunks = converter.finish(&self.meter);
            if !ended {
                self.send(chunks, &mut out);
            }
        }
        Ok((!out.is_empty()).then(|| out.into()))
    }

    /// The bytes of the provider are forwarded as they are.
    fn is_untouched(&self) -> bool {
        self.converter.is_none() && self.rewriter.is_none() && !self.hide_usage
    }

    fn frame(&mut self, frame: Frame, out: &mut Vec<u8>) {
        let Frame::Event { name, data } = &frame else {
            return frame.encode(self.framing, out);
        };
        if data.trim() == "[DONE]" {
            if self.converter.is_none() {
                frame.encode(self.framing, out);
            }
            return;
        }
        let Ok(event) = serde_json::from_str::<Value>(data) else {
            self.meter.observe_raw(data);
            if self.converter.is_none() {
                frame.encode(self.framing, out);
            } else {
                self.send(Err(upstream("The provider sent an invalid event")), out);
            }
            return;
        };
        self.meter.observe(&event);

        if let Some(converter) = &mut self.converter {
            if !self.failed && !converter.ended() {
                let chunks = converter.convert(&event, &self.meter);
                self.send(chunks, out);
            }
            return;
        }
        if self.hide_usage
            && event["choices"].as_array().is_some_and(Vec::is_empty)
            && get(&event, "usage").is_some()
        {
            return;
        }
        match &mut self.rewriter {
            None => frame.encode(self.framing, out),
            Some(rewriter) => {
                for event in rewriter.apply(event) {
                    // Anthropic names its events after their type.
                    let name =
                        name.as_ref().map(|name| event["type"].as_str().unwrap_or(name).to_owned());
                    Frame::Event { name, data: event.to_string() }.encode(self.framing, out);
                }
            }
        }
    }

    /// Sends converted chunks, or the error that ends the stream.
    fn send(&mut self, chunks: Converted<Vec<Value>>, out: &mut Vec<u8>) {
        if self.failed {
            return;
        }
        match chunks {
            Ok(chunks) => {
                for chunk in chunks {
                    let chunks = match &mut self.rewriter {
                        Some(rewriter) => rewriter.apply(chunk),
                        None => vec![chunk],
                    };
                    for chunk in chunks {
                        Frame::data(chunk).encode(Framing::Sse, out);
                    }
                }
                if self.converter.as_ref().is_some_and(ChunkConverter::ended) {
                    Frame::data("[DONE]").encode(Framing::Sse, out);
                }
            }
            Err(error) => {
                self.failed = true;
                Frame::data(error.body).encode(Framing::Sse, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::streaming::{Channel, TextKind, estimate_input_tokens, request_usage};

    const OPENAI: &str = include_str!("../tests/fixtures/streams/openai.sse");
    const DEEPSEEK: &str = include_str!("../tests/fixtures/streams/deepseek.sse");
    const ANTHROPIC: &str = include_str!("../tests/fixtures/streams/anthropic.sse");
    const ANTHROPIC_ERROR: &str = include_str!("../tests/fixtures/streams/anthropic_error.sse");
    const GEMINI: &str = include_str!("../tests/fixtures/streams/gemini.sse");
    const OLLAMA: &str = include_str!("../tests/fixtures/streams/ollama.ndjson");
    const NATIVE: [Provider; 3] = [Provider::Anthropic, Provider::Gemini, Provider::Ollama];

    fn framing(provider: Provider) -> Framing {
        if provider == Provider::Ollama { Framing::NdJson } else { Framing::Sse }
    }

    fn run(mut stream: ResponseStream, chunks: &[&[u8]]) -> (String, Tally) {
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend(stream.push(Some(Bytes::copy_from_slice(chunk)), false).unwrap());
        }
        out.extend(stream.push(None, true).unwrap());
        (String::from_utf8(out.concat()).unwrap(), stream.tally())
    }

    fn unified(provider: Provider) -> ResponseStream {
        ResponseStream::openai(provider, framing(provider), 1000, false, "my-model")
    }

    /// Payloads of a stream, checking and removing what changes at each run.
    fn payloads(sse: &str) -> Vec<Value> {
        let events = sse.split_terminator("\n\n");
        let data = events.filter_map(|event| {
            event.lines().find_map(|line| line.strip_prefix("data: ")).map(str::to_owned)
        });
        data.map(|data| {
            if data == "[DONE]" {
                return json!(data);
            }
            let mut json: Value = serde_json::from_str(&data).unwrap();
            if let Some(fields) = json.as_object_mut()
                && fields.contains_key("choices")
            {
                assert!(fields.remove("id").unwrap().is_string());
                assert!(fields.remove("created").unwrap().as_u64() > Some(1_700_000_000));
            }
            json
        })
        .collect()
    }

    /// What an OpenAI client would assemble from the deltas.
    fn assemble(payloads: &[Value]) -> Value {
        let mut message = json!({"content": "", "reasoning_content": "", "calls": []});
        for choice in payloads.iter().filter_map(|payload| payload.pointer("/choices/0")) {
            let delta = &choice["delta"];
            for field in ["content", "reasoning_content"] {
                let text = message[field].as_str().unwrap().to_owned();
                message[field] = json!(text + delta[field].as_str().unwrap_or_default());
            }
            for call in delta["tool_calls"].as_array().into_iter().flatten() {
                let index = usize::try_from(call["index"].as_u64().unwrap()).unwrap();
                let calls = message["calls"].as_array_mut().unwrap();
                if let Some(id) = call.get("id") {
                    assert_eq!(index, calls.len());
                    calls.push(json!([id, call["function"]["name"], ""]));
                }
                let text = calls[index][2].as_str().unwrap().to_owned();
                calls[index][2] =
                    json!(text + call["function"]["arguments"].as_str().unwrap_or_default());
            }
            if !choice["finish_reason"].is_null() {
                message["finish"] = choice["finish_reason"].clone();
            }
        }
        message
    }

    #[test]
    fn streams_are_converted() {
        let paris = "{\"city\":\"Orléans\"}";
        let cases = [
            (
                Provider::Anthropic,
                ANTHROPIC,
                json!({
                    "content": "Okay, let's check ☀️:",
                    "reasoning_content": "Look up the météo.",
                    "calls": [
                        ["toolu_01T1", "get_weather", "{\"city\": \"Orléans\"}"],
                        ["toolu_01T2", "get_time", "{}"],
                    ],
                    "finish": "tool_calls",
                }),
                (600, 89, 28, 0),
            ),
            (
                Provider::Gemini,
                GEMINI,
                json!({
                    "content": "Let me chéck 🌍",
                    "reasoning_content": "Comparing the météo.",
                    "calls": [["fc1", "get_weather", paris], ["fc2", "get_time", "{}"]],
                    "finish": "tool_calls",
                }),
                (8, 43, 0, 12),
            ),
            (
                Provider::Ollama,
                OLLAMA,
                json!({
                    "content": "Let me chéck 🌍",
                    "reasoning_content": "Need the météo.",
                    "calls": [["call_o1", "get_weather", paris]],
                    "finish": "tool_calls",
                }),
                (26, 28, 0, 0),
            ),
        ];
        for (provider, stream, message, (input, output, cached, reasoning)) in cases {
            let (out, tally) = run(unified(provider), &[stream.as_bytes()]);
            assert_eq!((tally.input, tally.output, tally.estimated), (input, output, false));

            let payloads = payloads(&out);
            assert_eq!(assemble(&payloads), message, "{provider:?}");
            assert_eq!(payloads[0]["choices"][0]["delta"]["role"], "assistant");
            assert_eq!(payloads[0]["model"], "my-model");
            assert_eq!(payloads[0]["object"], "chat.completion.chunk");
            let [.., last, done] = &payloads[..] else { panic!("{out}") };
            assert_eq!(done, "[DONE]");
            assert_eq!(last["choices"], json!([]));
            assert_eq!(
                last["usage"],
                json!({
                    "prompt_tokens": input,
                    "completion_tokens": output,
                    "total_tokens": input + output,
                    "prompt_tokens_details": {"cached_tokens": cached},
                    "completion_tokens_details": {"reasoning_tokens": reasoning},
                })
            );
        }
    }

    #[test]
    fn streams_can_be_cut_anywhere() {
        for (provider, stream) in [
            (Provider::Anthropic, ANTHROPIC),
            (Provider::Anthropic, ANTHROPIC_ERROR),
            (Provider::Gemini, GEMINI),
            (Provider::Ollama, OLLAMA),
            (Provider::DeepSeek, DEEPSEEK),
        ] {
            let bytes = stream.as_bytes();
            let (out, tally) = run(unified(provider), &[bytes]);
            let expected = payloads(&out);
            for cut in 0..=bytes.len() {
                let (out, same) = run(unified(provider), &[&bytes[..cut], &bytes[cut..]]);
                assert_eq!(payloads(&out), expected, "{provider:?} {cut}");
                assert_eq!(same, tally);
            }
            let single: Vec<_> = bytes.chunks(1).collect();
            assert_eq!(payloads(&run(unified(provider), &single).0), expected);
        }
    }

    #[test]
    fn interruptions_are_reported() {
        for (provider, stream) in [
            (Provider::Anthropic, ANTHROPIC),
            (Provider::Gemini, GEMINI),
            (Provider::Ollama, OLLAMA),
        ] {
            // At a line boundary, then in the middle of an event.
            for cut in [stream[..stream.len() * 2 / 3].rfind('\n').unwrap() + 1, stream.len() / 2] {
                let (out, tally) = run(unified(provider), &[&stream.as_bytes()[..cut]]);
                assert!(!out.contains("[DONE]"));
                let last = payloads(&out).pop().unwrap();
                assert_eq!(last["error"]["type"], "api_error", "{provider:?} {out}");
                assert_eq!(out.matches("\"error\"").count(), 1);
                assert!(tally.output > 0);
            }
        }
        let (out, tally) = run(unified(Provider::Anthropic), &[ANTHROPIC_ERROR.as_bytes()]);
        let last = payloads(&out).pop().unwrap();
        assert_eq!(last["error"]["type"], "overloaded_error");
        assert_eq!(last["error"]["message"], "Overloaded");
        assert_eq!(tally, Tally { input: 600, output: 6, cached: 28, estimated: true });

        let error = b"{\"error\":\"the model failed\"}\n";
        let (out, _) = run(unified(Provider::Ollama), &[error]);
        assert_eq!(payloads(&out)[0]["error"]["message"], "the model failed");
    }

    #[test]
    fn native_streams_are_untouched() {
        for (provider, stream) in [
            (Provider::OpenAi, OPENAI),
            (Provider::Anthropic, ANTHROPIC),
            (Provider::Ollama, OLLAMA),
        ] {
            let native = ResponseStream::native(provider, framing(provider), 0, false);
            let (out, tally) = run(native, &[stream.as_bytes()]);
            assert_eq!(out, stream);
            assert!(!tally.estimated);
        }
        // What can't be parsed is forwarded, but not for free.
        let native = ResponseStream::native(Provider::OpenAi, Framing::Sse, 7, false);
        let (out, tally) = run(native, &[b"data: oops oops oops\n\n"]);
        assert_eq!(out, "data: oops oops oops\n\n");
        assert_eq!(tally, Tally { input: 7, output: 5, estimated: true, ..Default::default() });
    }

    #[test]
    fn unexpected_usage_is_hidden() {
        for (provider, stream, removed) in
            [(Provider::OpenAi, OPENAI, 1), (Provider::DeepSeek, DEEPSEEK, 0)]
        {
            let native = ResponseStream::native(provider, Framing::Sse, 0, true);
            let (out, tally) = run(native, &[stream.as_bytes()]);
            assert_eq!(out.matches("data: ").count() + removed, stream.matches("data: ").count());
            assert!(out.ends_with("data: [DONE]\n\n") && !out.contains("\"choices\":[]"));
            assert!(!tally.estimated);
        }
        let hidden = ResponseStream::openai(Provider::Gemini, Framing::Sse, 0, true, "m");
        assert!(!run(hidden, &[GEMINI.as_bytes()]).0.contains("usage"));
    }

    /// Replaces `<X>`, even when it is split, and everything in capitals in the values.
    #[derive(Default)]
    struct Restore(Vec<(Channel, String)>);

    impl TextFilter for Restore {
        fn text(&mut self, channel: Channel, delta: &str) -> String {
            if channel.kind == TextKind::ToolValue {
                return delta.to_uppercase();
            }
            let held = self.0.iter().position(|(held, _)| *held == channel);
            let mut text = held.map_or_else(String::new, |i| self.0.swap_remove(i).1);
            text.push_str(delta);
            let mut text = text.replace("<X>", "Dussé");
            if let Some(start) = text.rfind('<') {
                self.0.push((channel, text.split_off(start)));
            }
            text
        }

        fn end(&mut self, channel: Channel) -> String {
            let held = self.0.iter().position(|(held, _)| *held == channel);
            held.map_or_else(String::new, |i| self.0.swap_remove(i).1)
        }
    }

    #[test]
    fn text_can_be_filtered() {
        let anthropic = |deltas: &[&str], kind: &str, field: &str| {
            let block = if field == "text" {
                json!({"type": "text", "text": ""})
            } else {
                json!({"type": "tool_use", "id": "t", "name": "f", "input": {}})
            };
            let mut events = vec![
                json!({"type": "message_start", "message": {"id": "m"}}),
                json!({"type": "content_block_start", "index": 0, "content_block": block}),
            ];
            events.extend(deltas.iter().map(|text| {
                let delta = json!({"type": kind, field: text});
                json!({"type": "content_block_delta", "index": 0, "delta": delta})
            }));
            events.push(json!({"type": "content_block_stop", "index": 0}));
            events.push(json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                "usage": {"output_tokens": 1}}));
            events.push(json!({"type": "message_stop"}));
            events
                .iter()
                .map(|event| {
                    format!("event: {}\ndata: {event}\n\n", event["type"].as_str().unwrap())
                })
                .collect::<String>()
        };
        let text = anthropic(&["Hi M. <", "X", ">, 1 <", " 2 <"], "text_delta", "text");
        let (out, _) = run(
            unified(Provider::Anthropic).with_filter(Box::<Restore>::default()),
            &[text.as_bytes()],
        );
        assert_eq!(assemble(&payloads(&out))["content"], "Hi M. Dussé, 1 < 2 <");

        let arguments = anthropic(&["{\"a\":\"<", "X>\"", "}"], "input_json_delta", "partial_json");
        let (out, _) = run(
            unified(Provider::Anthropic).with_filter(Box::<Restore>::default()),
            &[arguments.as_bytes()],
        );
        assert_eq!(assemble(&payloads(&out))["calls"][0][2], "{\"a\":\"Dussé\"}");

        // In the native format, what was held back comes before the end of the block.
        let native = ResponseStream::native(Provider::Anthropic, Framing::Sse, 0, false)
            .with_filter(Box::<Restore>::default());
        let (out, _) = run(native, &[text.as_bytes()]);
        let events = payloads(&out);
        let text: String =
            events.iter().filter_map(|event| event.pointer("/delta/text")?.as_str()).collect();
        assert_eq!(text, "Hi M. Dussé, 1 < 2 <");
        let tail = events.iter().rposition(|event| event["type"] == "content_block_delta").unwrap();
        assert_eq!(events[tail + 1]["type"], "content_block_stop");
        assert_eq!(out.matches("event: content_block_delta").count(), 5);

        for (provider, stream, pointer) in [
            (
                Provider::Gemini,
                "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"a <\"}]}}]}\n\n\
                 data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"X> <\"},{\"functionCall\":{\"name\":\"f\",\"args\":{\"a\":[\"b\"]}}}]},\"finishReason\":\"STOP\"}]}\n\n",
                "/candidates/0/content/parts/0/text",
            ),
            (
                Provider::Ollama,
                "{\"message\":{\"content\":\"a <\"},\"done\":false}\n\
                 {\"message\":{\"content\":\"X> <\",\"tool_calls\":[{\"function\":{\"name\":\"f\",\"arguments\":{\"a\":[\"b\"]}}}]},\"done\":true}\n",
                "/message/content",
            ),
        ] {
            let native = ResponseStream::native(provider, framing(provider), 0, false)
                .with_filter(Box::<Restore>::default());
            let (out, _) = run(native, &[stream.as_bytes()]);
            let events: Vec<Value> = out
                .lines()
                .filter(|line| !line.is_empty())
                .map(|line| serde_json::from_str(line.trim_start_matches("data: ")).unwrap())
                .collect();
            let mut text: String =
                events.iter().filter_map(|event| event.pointer(pointer)?.as_str()).collect();
            // Gemini has a list of parts.
            let tail = events[1].pointer("/candidates/0/content/parts/2/text");
            text.extend(tail.and_then(Value::as_str));
            assert_eq!(text, "a Dussé <", "{out}");
            assert!(out.contains("[\"B\"]"), "{out}");
        }
    }

    /// Models generate the properties in the order of the schema.
    #[test]
    fn schemas_keep_their_order() {
        let schema = r#"{"properties":{"reasoning":{},"answer":{},"confidence":{}}}"#;
        let request = format!(
            r#"{{"messages":[{{"role":"user","content":"Hi"}}],"tools":[{{"type":"function",
            "function":{{"name":"f","parameters":{schema}}}}}]}}"#
        );
        let request = serde_json::from_str(&request).unwrap();
        for provider in NATIVE {
            let body = request_to_provider(provider, &request, "m").unwrap().to_string();
            assert!(body.contains(schema), "{body}");
        }
    }

    #[test]
    fn complete_responses_can_be_filtered() {
        let text = "Hi M. <X>, 1 <";
        let call = json!({"function": {"name": "f", "arguments": "{\"a\":\"<X>\"}"}});
        let args = json!({"function": {"name": "f", "arguments": {"a": ["b"]}}});
        let cases = [
            (
                Provider::OpenAi,
                json!({"choices": [{"message": {"content": text, "tool_calls": [call]},
                    "finish_reason": "stop"}]}),
                "/choices/0/message/content",
                "{\\\"a\\\":\\\"Dussé\\\"}",
            ),
            (
                Provider::Anthropic,
                json!({"content": [{"type": "text", "text": text},
                    {"type": "tool_use", "input": {"a": ["b"]}}]}),
                "/content/0/text",
                "[\"B\"]",
            ),
            (
                Provider::Gemini,
                json!({"candidates": [{"content": {"parts": [{"text": text}]}}]}),
                "/candidates/0/content/parts/0/text",
                "Dussé",
            ),
            (
                Provider::Ollama,
                json!({"message": {"content": text, "tool_calls": [args]}, "done": true}),
                "/message/content",
                "[\"B\"]",
            ),
        ];
        for (provider, response, pointer, other) in cases {
            let mut rewriter = Rewriter::new(provider, Box::<Restore>::default());
            let response = rewriter.apply_complete(response);
            let filtered = response.pointer(pointer).unwrap().as_str().unwrap();
            assert!(filtered.starts_with("Hi M. Dussé, 1 "), "{response}");
            assert!(response.to_string().contains(other), "{response}");
        }
    }

    fn conversation() -> Value {
        json!({
            "model": "my-model",
            "messages": [
                {"role": "system", "content": "Be brief."},
                {"role": "developer", "content": [{"type": "text", "text": "In French."}]},
                {"role": "user", "content": [
                    {"type": "text", "text": "Weather here?"},
                    {"type": "image_url",
                     "image_url": {"url": "data:image/png;base64,iVBORw0=", "detail": "auto"}},
                ]},
                {"role": "assistant", "content": null, "refusal": null, "annotations": [],
                 "reasoning_content": "Hmm", "tool_calls": [
                    {"id": "call_1", "type": "function",
                     "function": {"name": "get_weather", "arguments": "{\"city\":\"Orléans\"}"}},
                    {"id": "call_2", "type": "function",
                     "function": {"name": "get_time", "arguments": ""}},
                ]},
                {"role": "tool", "tool_call_id": "call_1", "content": "{\"sky\":\"grey\"}"},
                {"role": "tool", "tool_call_id": "call_2", "content": "10:00"},
                {"role": "user", "content": "So?"},
            ],
            "max_completion_tokens": 200,
            "temperature": 0.5,
            "top_p": 0.9,
            "stop": "END",
            "stream": true,
            "stream_options": {"include_usage": true},
            "n": 1,
            "presence_penalty": 0,
            "reasoning_effort": "low",
            "tools": [
                {"type": "function", "function": {
                    "name": "get_weather",
                    "description": "Weather of a city",
                    "parameters": {"type": "object", "properties": {"city": {"type": "string"}}},
                }},
                {"type": "function", "function": {"name": "get_time"}},
            ],
            "tool_choice": "auto",
            "response_format": {"type": "json_schema", "json_schema": {
                "name": "answer", "description": "The answer", "schema": {"type": "object"},
            }},
        })
    }

    #[test]
    fn requests_are_converted_to_anthropic() {
        let body = request_to_provider(Provider::Anthropic, &conversation(), "claude").unwrap();
        let expected = json!({
            "model": "claude",
            "system": [{"type": "text", "text": "Be brief."}, {"type": "text", "text": "In French."}],
            "messages": [
                {"role": "user", "content": [
                    {"type": "text", "text": "Weather here?"},
                    {"type": "image", "source":
                        {"type": "base64", "media_type": "image/png", "data": "iVBORw0="}},
                ]},
                {"role": "assistant", "content": [
                    {"type": "tool_use", "id": "call_1", "name": "get_weather",
                     "input": {"city": "Orléans"}},
                    {"type": "tool_use", "id": "call_2", "name": "get_time", "input": {}},
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "call_1", "content": "{\"sky\":\"grey\"}"},
                    {"type": "tool_result", "tool_use_id": "call_2", "content": "10:00"},
                ]},
                {"role": "user", "content": [{"type": "text", "text": "So?"}]},
            ],
            "max_tokens": 200,
            "temperature": 0.5,
            "top_p": 0.9,
            "stop_sequences": ["END"],
            "stream": true,
            "output_config": {
                "effort": "low",
                "format": {"type": "json_schema",
                           "schema": {"type": "object", "description": "The answer"}},
            },
            "tools": [
                {"name": "get_weather", "description": "Weather of a city", "input_schema":
                    {"type": "object", "properties": {"city": {"type": "string"}}}},
                {"name": "get_time", "input_schema": {"type": "object", "properties": {}}},
            ],
            "tool_choice": {"type": "auto"},
        });
        assert_eq!(body, expected);
    }

    #[test]
    fn requests_are_converted_to_gemini() {
        let body = request_to_provider(Provider::Gemini, &conversation(), "gemini-4").unwrap();
        let expected = json!({
            "systemInstruction": {"parts": [{"text": "Be brief."}, {"text": "In French."}]},
            "contents": [
                {"role": "user", "parts": [
                    {"text": "Weather here?"},
                    {"inlineData": {"mimeType": "image/png", "data": "iVBORw0="}},
                ]},
                {"role": "model", "parts": [
                    {"functionCall": {"id": "call_1", "name": "get_weather",
                                      "args": {"city": "Orléans"}},
                     "thoughtSignature": "skip_thought_signature_validator"},
                    {"functionCall": {"id": "call_2", "name": "get_time", "args": {}}},
                ]},
                {"role": "user", "parts": [
                    {"functionResponse": {"id": "call_1", "name": "get_weather",
                                          "response": {"sky": "grey"}}},
                    {"functionResponse": {"id": "call_2", "name": "get_time",
                                          "response": {"result": "10:00"}}},
                ]},
                {"role": "user", "parts": [{"text": "So?"}]},
            ],
            "generationConfig": {
                "maxOutputTokens": 200,
                "temperature": 0.5,
                "topP": 0.9,
                "stopSequences": ["END"],
                "thinkingConfig": {"thinkingLevel": "LOW"},
                "responseFormat": {"text": {
                    "mimeType": "APPLICATION_JSON",
                    "schema": {"type": "object", "description": "The answer"},
                }},
            },
            "tools": [{"functionDeclarations": [
                {"name": "get_weather", "description": "Weather of a city", "parametersJsonSchema":
                    {"type": "object", "properties": {"city": {"type": "string"}}}},
                {"name": "get_time", "description": "get_time", "parametersJsonSchema":
                    {"type": "object", "properties": {}}},
            ]}],
            "toolConfig": {"functionCallingConfig": {"mode": "AUTO"}},
        });
        assert_eq!(body, expected);
    }

    #[test]
    fn requests_are_converted_to_ollama() {
        let body = request_to_provider(Provider::Ollama, &conversation(), "qwen3").unwrap();
        let expected = json!({
            "model": "qwen3",
            "messages": [
                {"role": "system", "content": "Be brief."},
                {"role": "system", "content": "In French."},
                {"role": "user", "content": "Weather here?", "images": ["iVBORw0="]},
                {"role": "assistant", "content": "", "thinking": "Hmm", "tool_calls": [
                    {"id": "call_1", "function":
                        {"name": "get_weather", "arguments": {"city": "Orléans"}}},
                    {"id": "call_2", "function": {"name": "get_time", "arguments": {}}},
                ]},
                {"role": "tool", "content": "{\"sky\":\"grey\"}", "tool_name": "get_weather",
                 "tool_call_id": "call_1"},
                {"role": "tool", "content": "10:00", "tool_name": "get_time",
                 "tool_call_id": "call_2"},
                {"role": "user", "content": "So?"},
            ],
            "stream": true,
            "options": {"num_predict": 200, "temperature": 0.5, "top_p": 0.9, "stop": ["END"]},
            "think": "low",
            "format": {"type": "object", "description": "The answer"},
            "tools": [
                {"type": "function", "function": {
                    "name": "get_weather",
                    "description": "Weather of a city",
                    "parameters": {"type": "object", "properties": {"city": {"type": "string"}}},
                }},
                {"type": "function", "function":
                    {"name": "get_time", "parameters": {"type": "object", "properties": {}}}},
            ],
        });
        assert_eq!(body, expected);
    }

    #[test]
    fn small_requests_have_the_required_fields() {
        let request = json!({"messages": [{"role": "user", "content": "Hi"}]});
        let convert = |provider| request_to_provider(provider, &request, "m").unwrap();
        assert_eq!(
            convert(Provider::Anthropic),
            json!({"model": "m", "max_tokens": ANTHROPIC_MAX_TOKENS, "messages":
                [{"role": "user", "content": [{"type": "text", "text": "Hi"}]}]})
        );
        assert_eq!(
            convert(Provider::Gemini),
            json!({"contents": [{"role": "user", "parts": [{"text": "Hi"}]}]})
        );
        // Ollama streams unless told otherwise.
        assert_eq!(
            convert(Provider::Ollama),
            json!({"model": "m", "stream": false, "messages": [{"role": "user", "content": "Hi"}]})
        );
        assert_eq!(convert(Provider::OpenAi)["model"], "m");
        assert!(request_to_provider(Provider::LlamaCpp, &request, "m").is_err());
    }

    #[test]
    fn tool_choices_are_converted() {
        let convert = |provider, choice: Value, parallel: bool| {
            let mut request = conversation();
            request["tool_choice"] = choice;
            request["parallel_tool_calls"] = json!(parallel);
            request_to_provider(provider, &request, "m")
        };
        let named = json!({"type": "function", "function": {"name": "get_time"}});
        let allowed = json!({"type": "allowed_tools",
            "allowed_tools": {"mode": "required", "tools": [named]}});
        let cases = [
            (json!("none"), json!({"type": "none"}), json!({"mode": "NONE"})),
            (json!("required"), json!({"type": "any"}), json!({"mode": "ANY"})),
            (
                named.clone(),
                json!({"type": "tool", "name": "get_time"}),
                json!({"mode": "ANY", "allowedFunctionNames": ["get_time"]}),
            ),
        ];
        for (choice, anthropic, gemini) in cases {
            let body = convert(Provider::Anthropic, choice.clone(), true).unwrap();
            assert_eq!(body["tool_choice"], anthropic);
            let body = convert(Provider::Gemini, choice.clone(), true).unwrap();
            assert_eq!(body["toolConfig"]["functionCallingConfig"], gemini);
            let body = convert(Provider::Ollama, choice.clone(), true);
            if choice == "none" {
                assert!(body.unwrap().get("tools").is_none());
            } else {
                assert!(body.unwrap_err().to_string().starts_with("tool_choice: "));
            }
        }
        let body = convert(Provider::Anthropic, json!("auto"), false).unwrap();
        assert_eq!(body["tool_choice"], json!({"type": "auto", "disable_parallel_tool_use": true}));
        assert!(convert(Provider::Gemini, json!("auto"), false).is_err());
        assert!(convert(Provider::Gemini, allowed.clone(), true).is_ok());
        assert!(convert(Provider::Anthropic, allowed, true).is_err());
    }

    #[test]
    fn what_has_no_equivalent_is_refused() {
        let message = |message: Value| ("messages", json!([message]));
        let user = |part: Value| ("messages", json!([{"role": "user", "content": [part]}]));
        // Field, value, and parameter given in the error.
        let everywhere = [
            (("n", json!(2)), "n"),
            (("logprobs", json!(true)), "logprobs"),
            (("logit_bias", json!({"50256": -100})), "logit_bias"),
            (("functions", json!([{"name": "f"}])), "functions"),
            (("future_option", json!("x")), "future_option"),
            (("stream", json!("yes")), "stream"),
            (("max_tokens", json!(5)), "max_tokens"),
            (("messages", json!([])), "messages"),
            (("tools", json!([{"type": "custom", "custom": {"name": "f"}}])), "tools[0].type"),
            (("response_format", json!({"type": "grammar"})), "response_format.type"),
            (message(json!({"role": "function", "content": "x"})), "messages[0].role"),
            (message(json!({"role": "user", "content": "x", "name": "Al"})), "messages[0].name"),
            (
                message(json!({"role": "tool", "content": "x", "tool_call_id": "?"})),
                "messages[0].tool_call_id",
            ),
            (
                message(json!({"role": "assistant", "tool_calls": [
                    {"id": "a", "function": {"name": "f", "arguments": "{\"a"}}]})),
                "messages[0].tool_calls[0].function.arguments",
            ),
            (
                user(json!({"type": "input_audio", "input_audio": {"data": "", "format": "wav"}})),
                "messages[0].content[0].type",
            ),
            (
                user(json!({"type": "image_url", "image_url": {"url": "file:///etc/passwd"}})),
                "messages[0].content[0].image_url.url",
            ),
            (
                user(json!({"type": "image_url",
                    "image_url": {"url": "https://a.eu/b.png", "detail": "low"}})),
                "messages[0].content[0].image_url.detail",
            ),
        ];
        let specific = [
            (Provider::Anthropic, "seed", json!(1)),
            (Provider::Anthropic, "temperature", json!(1.5)),
            (Provider::Anthropic, "frequency_penalty", json!(0.5)),
            (Provider::Anthropic, "reasoning_effort", json!("none")),
        ];
        let check = |provider, field: &str, value: &Value, param: &str| {
            let mut request = conversation();
            request[field] = value.clone();
            let error = request_to_provider(provider, &request, "m").unwrap_err();
            assert_eq!(error.status, 400);
            assert_eq!(error.body["error"]["type"], "invalid_request_error");
            assert_eq!(error.body["error"]["param"], param, "{error}");
        };
        for provider in NATIVE {
            for ((field, value), param) in &everywhere {
                check(provider, field, value, param);
            }
        }
        for (provider, field, value) in specific {
            check(provider, field, &value, field);
        }

        // These only say who asks.
        for field in ["user", "safety_identifier"] {
            for provider in [Provider::Gemini, Provider::Ollama] {
                let mut request = conversation();
                let body = request_to_provider(provider, &request, "m").unwrap();
                request[field] = json!("alice");
                assert_eq!(request_to_provider(provider, &request, "m").unwrap(), body);
            }
        }

        // Only Anthropic can fetch images.
        let mut request = conversation();
        request["messages"] = json!([{"role": "user", "content":
            [{"type": "image_url", "image_url": {"url": "https://a.eu/b.png"}}]}]);
        let body = request_to_provider(Provider::Anthropic, &request, "m").unwrap();
        assert_eq!(
            body["messages"][0]["content"][0]["source"],
            json!({"type": "url", "url": "https://a.eu/b.png"})
        );
        assert!(request_to_provider(Provider::Gemini, &request, "m").is_err());
        assert!(request_to_provider(Provider::Ollama, &request, "m").is_err());
    }

    /// The answer of each provider, given back in the next request, is the same.
    #[test]
    fn conversations_round_trip() {
        let anthropic = json!([
            {"type": "text", "text": "Let me check."},
            {"type": "tool_use", "id": "toolu_1", "name": "get_weather",
             "input": {"city": "Orléans", "days": 2}},
            {"type": "tool_use", "id": "toolu_2", "name": "get_time", "input": {}},
        ]);
        let gemini = json!([
            {"text": "Let me check."},
            {"functionCall": {"id": "fc1", "name": "get_weather",
                              "args": {"city": "Orléans", "days": 2}},
             "thoughtSignature": "c2ln"},
            {"functionCall": {"id": "fc2", "name": "get_time", "args": {}}},
        ]);
        let ollama = json!({"role": "assistant", "content": "Let me check.", "thinking": "Hmm",
            "tool_calls": [{"id": "call_1", "function":
                {"name": "get_weather", "arguments": {"city": "Orléans", "days": 2}}}]});
        let cases = [
            (
                Provider::Anthropic,
                json!({"id": "msg_1", "type": "message", "role": "assistant", "content": anthropic,
                    "stop_reason": "tool_use", "stop_sequence": null, "stop_details": null,
                    "usage": {"input_tokens": 3, "output_tokens": 5}}),
                "/messages/1/content",
                anthropic,
            ),
            (
                Provider::Gemini,
                json!({"candidates": [{"content": {"role": "model", "parts": gemini},
                        "finishReason": "STOP", "index": 0}],
                    "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 5}}),
                "/contents/1/parts",
                gemini,
            ),
            (
                Provider::Ollama,
                json!({"model": "qwen3", "message": ollama, "done": true, "done_reason": "stop",
                    "prompt_eval_count": 3, "eval_count": 5}),
                "/messages/1",
                ollama,
            ),
        ];
        for (provider, native, pointer, content) in cases {
            let response = response_from_provider(provider, &native, "my-model", 0).unwrap();
            assert_eq!(response["object"], "chat.completion");
            assert_eq!(response["model"], "my-model");
            let choice = &response["choices"][0];
            assert_eq!(choice["finish_reason"], "tool_calls");
            assert_eq!(choice["message"]["content"], "Let me check.");
            assert_eq!(response["usage"]["prompt_tokens"], 3);
            assert_eq!(response["usage"]["completion_tokens"], 5);
            assert_eq!(response["usage"]["total_tokens"], 8);

            let request =
                json!({"messages": [{"role": "user", "content": "Hi"}, choice["message"]]});
            let body = request_to_provider(provider, &request, "m").unwrap();
            assert_eq!(body.pointer(pointer), Some(&content), "{provider:?}");
        }
    }

    #[test]
    fn finish_reasons_are_converted() {
        let anthropic = |reason: &str| {
            json!({"id": "m", "content": [{"type": "text", "text": "Hi"}], "stop_reason": reason,
                "usage": {"input_tokens": 3, "output_tokens": 5}})
        };
        let gemini = |reason: &str| {
            json!({"candidates": [{"content": {"parts": [{"text": "Hi"}]}, "finishReason": reason}],
                "usageMetadata": {"promptTokenCount": 3}})
        };
        let ollama = |reason: &str| json!({"message": {"content": "Hi"}, "done": true, "done_reason": reason});
        let cases = [
            (Provider::Anthropic, anthropic("end_turn"), "stop", None),
            (Provider::Anthropic, anthropic("stop_sequence"), "stop", None),
            (Provider::Anthropic, anthropic("max_tokens"), "length", None),
            (Provider::Anthropic, anthropic("refusal"), "content_filter", Some("refusal")),
            (Provider::Anthropic, anthropic("new_one"), "stop", Some("new_one")),
            (Provider::Gemini, gemini("STOP"), "stop", None),
            (Provider::Gemini, gemini("MAX_TOKENS"), "length", None),
            (Provider::Gemini, gemini("SAFETY"), "content_filter", Some("SAFETY")),
            (
                Provider::Gemini,
                json!({"promptFeedback": {"blockReason": "SAFETY"}}),
                "content_filter",
                Some("SAFETY"),
            ),
            (Provider::Ollama, ollama("stop"), "stop", None),
            (Provider::Ollama, ollama("length"), "length", None),
        ];
        for (provider, native, reason, detail) in cases {
            let response = response_from_provider(provider, &native, "m", 0).unwrap();
            let choice = &response["choices"][0];
            assert_eq!(choice["finish_reason"], reason);
            assert_eq!(choice["native_finish_reason"].as_str(), detail);
        }
        for (provider, native) in [
            (Provider::Gemini, gemini("MALFORMED_FUNCTION_CALL")),
            (Provider::Gemini, json!({"candidates": []})),
            (
                Provider::Gemini,
                json!({"candidates": [{"content": {"parts": [{"inlineData": {}}]}}]}),
            ),
            (Provider::Anthropic, json!({"content": [{"type": "server_tool_use"}]})),
        ] {
            let error = response_from_provider(provider, &native, "m", 0).unwrap_err();
            assert_eq!(error.status, 502, "{error}");
        }
    }

    #[test]
    fn errors_are_converted() {
        let cases = [
            (
                Provider::Anthropic,
                404,
                r#"{"type":"error","error":{"type":"not_found_error","message":"No model"}}"#,
                json!({"message": "No model", "type": "not_found_error",
                       "param": null, "code": null}),
            ),
            (
                Provider::Gemini,
                429,
                r#"[{"error":{"code":429,"message":"Slow down","status":"RESOURCE_EXHAUSTED"}}]"#,
                json!({"message": "Slow down", "type": "rate_limit_error",
                       "param": null, "code": "RESOURCE_EXHAUSTED"}),
            ),
            (
                Provider::Ollama,
                404,
                r#"{"error":"model not found"}"#,
                json!({"message": "model not found", "type": "invalid_request_error",
                       "param": null, "code": null}),
            ),
            (
                Provider::OpenAi,
                503,
                "<html>Unavailable</html>",
                json!({"message": "Provider error 503", "type": "api_error",
                       "param": null, "code": null}),
            ),
        ];
        for (provider, status, body, error) in cases {
            let converted = error_from_provider(provider, status, body.as_bytes());
            assert_eq!(converted, json!({"error": error}));
        }
    }

    #[test]
    fn unified_endpoint() {
        // Same steps as the gateway.
        let mut request = json!({"model": "my-model", "stream": true,
            "messages": [{"role": "user", "content": "Weather in Orléans?"}]});
        let hide_usage = request_usage(Provider::OpenAi, &mut request);
        let body = request_to_provider(Provider::Gemini, &request, "gemini-4").unwrap();
        assert!(hide_usage && body.get("stream_options").is_none());
        let estimate = estimate_input_tokens(&request);
        let stream = ResponseStream::openai(
            Provider::Gemini,
            Framing::Sse,
            estimate,
            hide_usage,
            "my-model",
        );
        let (out, tally) = run(stream, &[GEMINI.as_bytes()]);
        assert!(out.ends_with("data: [DONE]\n\n"));
        assert_eq!(tally, Tally { input: 8, output: 43, estimated: false, ..Default::default() });
    }
}
