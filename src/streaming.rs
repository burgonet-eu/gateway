// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Incremental decoding of provider streams, and accounting of their tokens.

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

/// Largest event accepted. An event is one token or so, but may carry an image.
pub const MAX_EVENT_BYTES: usize = 8 * 1024 * 1024;

/// UTF-8 bytes per token used by the estimates. Usual tokenizers are around 4
/// for English prose: 3 errs on the high side, so that hanging up before the
/// usage is sent is not a way to save quota.
const BYTES_PER_TOKEN: u64 = 3;
/// Flat estimate for an image, whose base64 size says nothing about its tokens.
const IMAGE_BYTES: u64 = 1_500 * BYTES_PER_TOKEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    /// OpenAI and the many servers speaking the same format.
    OpenAi,
    DeepSeek,
    Anthropic,
    Gemini,
    Ollama,
    /// Native `/completion` endpoint. Its `/v1/chat/completions` is `OpenAi`.
    LlamaCpp,
}

impl Provider {
    /// Finds the provider from the `parser` of a model.
    pub fn from_parser(parser: &str) -> Option<Self> {
        Some(match parser {
            "openai" => Self::OpenAi,
            "deepseek" => Self::DeepSeek,
            "anthropic" => Self::Anthropic,
            "gemini" => Self::Gemini,
            "ollama" => Self::Ollama,
            "llamacpp" => Self::LlamaCpp,
            _ => return None,
        })
    }

    pub fn speaks_openai(self) -> bool {
        matches!(self, Self::OpenAi | Self::DeepSeek)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Server-sent events
    Sse,
    /// One JSON document per line
    NdJson,
}

impl Framing {
    /// `None` when the response is not a stream, whatever the request asked.
    pub fn from_content_type(content_type: &str) -> Option<Self> {
        let mime = content_type.split(';').next().unwrap_or_default().trim();
        if mime.eq_ignore_ascii_case("text/event-stream") {
            Some(Self::Sse)
        } else if mime.eq_ignore_ascii_case("application/x-ndjson") {
            Some(Self::NdJson)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Event {
        name: Option<String>,
        data: String,
    },
    /// SSE comment, sent by some providers to keep the connection open.
    Comment(String),
}

impl Frame {
    pub fn data(data: impl ToString) -> Self {
        Self::Event { name: None, data: data.to_string() }
    }

    pub fn encode(&self, framing: Framing, out: &mut Vec<u8>) {
        match (self, framing) {
            (Self::Event { data, .. }, Framing::NdJson) => {
                out.extend_from_slice(data.as_bytes());
                out.push(b'\n');
            }
            (Self::Event { name, data }, Framing::Sse) => {
                if let Some(name) = name {
                    out.extend_from_slice(format!("event: {name}\n").as_bytes());
                }
                for line in data.split('\n') {
                    out.extend_from_slice(format!("data: {line}\n").as_bytes());
                }
                out.push(b'\n');
            }
            (Self::Comment(text), Framing::Sse) => {
                out.extend_from_slice(format!(":{text}\n\n").as_bytes());
            }
            (Self::Comment(_), Framing::NdJson) => {}
        }
    }
}

/// Splits a byte stream, cut anywhere, into frames.
pub struct Decoder {
    framing: Framing,
    max_event: usize,
    line: Vec<u8>,
    /// The last byte was a CR: a LF would belong to the same line ending.
    after_cr: bool,
    first_line: bool,
    name: Option<String>,
    data: Option<String>,
}

impl Decoder {
    pub fn new(framing: Framing) -> Self {
        Self::with_limit(framing, MAX_EVENT_BYTES)
    }

    pub fn with_limit(framing: Framing, max_event: usize) -> Self {
        Self {
            framing,
            max_event,
            line: Vec::new(),
            after_cr: false,
            first_line: true,
            name: None,
            data: None,
        }
    }

    /// Returns the frames completed by a chunk. The stream can't be resumed
    /// after an error.
    pub fn push(&mut self, mut chunk: &[u8]) -> Result<Vec<Frame>> {
        let mut frames = Vec::new();
        while !chunk.is_empty() {
            if std::mem::take(&mut self.after_cr) && chunk[0] == b'\n' {
                chunk = &chunk[1..];
                continue;
            }
            let end = chunk.iter().position(|b| matches!(b, b'\n' | b'\r'));
            let part = &chunk[..end.unwrap_or(chunk.len())];
            let pending = self.data.as_ref().map_or(0, String::len) + self.line.len();
            if pending + part.len() > self.max_event {
                bail!("Event of more than {} bytes in the response stream", self.max_event);
            }
            self.line.extend_from_slice(part);
            let Some(end) = end else { break };
            self.after_cr = chunk[end] == b'\r';
            chunk = &chunk[end + 1..];
            frames.extend(self.end_line());
        }
        Ok(frames)
    }

    /// Returns the event left without its final blank line. It may be truncated
    /// if the connection was cut.
    pub fn finish(&mut self) -> Vec<Frame> {
        let last = if self.line.is_empty() { None } else { self.end_line() };
        last.into_iter().chain(self.end_event()).collect()
    }

    fn end_line(&mut self) -> Option<Frame> {
        // Decoded once the line is complete, so characters are never cut.
        let bytes = std::mem::take(&mut self.line);
        let line = String::from_utf8_lossy(&bytes);
        let mut line = &*line;
        if std::mem::take(&mut self.first_line) {
            line = line.strip_prefix('\u{feff}').unwrap_or(line);
        }

        if self.framing == Framing::NdJson {
            return (!line.trim().is_empty()).then(|| Frame::data(line));
        }
        if line.is_empty() {
            return self.end_event();
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        if field.is_empty() {
            return Some(Frame::Comment(value.to_owned()));
        }
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => self.name = Some(value.to_owned()),
            "data" => match &mut self.data {
                Some(data) => {
                    data.push('\n');
                    data.push_str(value);
                }
                None => self.data = Some(value.to_owned()),
            },
            // `id` and `retry` are about reconnections, which don't apply to a POST.
            _ => {}
        }
        None
    }

    fn end_event(&mut self) -> Option<Frame> {
        let name = self.name.take();
        self.data.take().map(|data| Frame::Event { name, data })
    }
}

/// Tokens reported by a provider.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// Whole prompt, including the tokens read from or written to a cache.
    pub input: Option<u64>,
    /// Whole generation, including reasoning.
    pub output: Option<u64>,
    /// Part of `input` read from a cache.
    pub cached: Option<u64>,
    /// Part of `output` spent on reasoning.
    pub reasoning: Option<u64>,
}

impl Usage {
    /// Reads the usage of a response, or of an event of a stream.
    pub fn read(provider: Provider, json: &Value) -> Self {
        let get = |pointer: &str| json.pointer(pointer).and_then(Value::as_u64);
        match provider {
            Provider::OpenAi | Provider::DeepSeek => Self {
                input: get("/usage/prompt_tokens"),
                output: get("/usage/completion_tokens"),
                cached: get("/usage/prompt_tokens_details/cached_tokens"),
                reasoning: get("/usage/completion_tokens_details/reasoning_tokens"),
            },
            Provider::Anthropic => {
                // In the message of `message_start`, at the top level elsewhere.
                let usage = json.pointer("/message/usage").or_else(|| json.get("usage"));
                let main = usage.map(Self::anthropic).unwrap_or_default();
                // Details every model call of the request, if present. The main
                // counts leave out some of them: compaction, advisor, refused
                // attempts.
                let iterations = usage.and_then(|usage| usage["iterations"].as_array());
                let all = iterations.into_iter().flatten().map(Self::anthropic).fold(
                    Self::default(),
                    |all, call| Self {
                        input: sum(all.input, call.input),
                        output: sum(all.output, call.output),
                        cached: sum(all.cached, call.cached),
                        reasoning: None,
                    },
                );
                Self {
                    input: main.input.max(all.input),
                    output: main.output.max(all.output),
                    cached: main.cached.max(all.cached),
                    reasoning: usage
                        .and_then(|u| u.pointer("/output_tokens_details/thinking_tokens"))
                        .and_then(Value::as_u64),
                }
            }
            Provider::Gemini => {
                let answer = get("/usageMetadata/candidatesTokenCount");
                let reasoning = get("/usageMetadata/thoughtsTokenCount");
                let tools = get("/usageMetadata/toolUsePromptTokenCount").unwrap_or(0);
                Self {
                    input: get("/usageMetadata/promptTokenCount").map(|input| input + tools),
                    output: sum(answer, reasoning),
                    cached: get("/usageMetadata/cachedContentTokenCount"),
                    reasoning,
                }
            }
            // Both are omitted when they are zero.
            Provider::Ollama => Self {
                input: get("/prompt_eval_count"),
                output: get("/eval_count"),
                cached: get("/prompt_eval_cached_count"),
                reasoning: None,
            },
            Provider::LlamaCpp => Self {
                input: get("/tokens_evaluated"),
                output: get("/tokens_predicted"),
                cached: None,
                reasoning: None,
            },
        }
    }

    /// All input tokens count, whether they were written to the cache, read from
    /// it or neither: `input_tokens` only contains the latter.
    fn anthropic(usage: &Value) -> Self {
        let get = |name: &str| usage.get(name).and_then(Value::as_u64);
        let cached = get("cache_read_input_tokens");
        let written = get("cache_creation_input_tokens").unwrap_or(0);
        Self {
            input: get("input_tokens").map(|input| input + cached.unwrap_or(0) + written),
            output: get("output_tokens"),
            cached,
            reasoning: None,
        }
    }

    /// Counts are cumulative: the latest ones replace the previous ones.
    fn update(&mut self, latest: Self) {
        self.input = latest.input.or(self.input);
        self.output = latest.output.or(self.output);
        self.cached = latest.cached.or(self.cached);
        self.reasoning = latest.reasoning.or(self.reasoning);
    }
}

fn sum(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    if a.is_none() && b.is_none() { None } else { Some(a.unwrap_or(0) + b.unwrap_or(0)) }
}

/// What a request costs to the quotas of the user.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    pub input: u64,
    pub output: u64,
    /// Part of `input` read from a cache, which some providers sell cheaper.
    pub cached: u64,
    /// The provider did not report everything.
    pub estimated: bool,
}

/// Counts the tokens of a stream, which may stop at any time.
///
/// The figures of the provider are used when they cover everything received.
/// Otherwise (client gone, connection cut, provider silent) the output is
/// estimated from the text received, and never below what was reported; the
/// input is the one reported, or else the estimate of the request. Reasoning
/// that the provider does not send can't be estimated.
pub struct UsageMeter {
    provider: Provider,
    estimated_input: u64,
    usage: Usage,
    received_bytes: u64,
    /// `usage.output` covers everything received so far.
    settled: bool,
    failed: bool,
}

impl UsageMeter {
    /// `estimated_input` comes from [`estimate_input_tokens`].
    pub fn new(provider: Provider, estimated_input: u64) -> Self {
        Self {
            provider,
            estimated_input,
            usage: Usage::default(),
            received_bytes: 0,
            settled: false,
            failed: false,
        }
    }

    pub fn observe(&mut self, event: &Value) {
        let content = match self.provider {
            Provider::OpenAi | Provider::DeepSeek => &["choices"][..],
            // `content` is the one of a complete response.
            Provider::Anthropic => &["content_block", "delta", "content"],
            Provider::Gemini => &["candidates"],
            Provider::Ollama => &["message", "response", "thinking"],
            Provider::LlamaCpp => &["content"],
        };
        let bytes: u64 = content.iter().filter_map(|key| event.get(key)).map(output_bytes).sum();
        if bytes > 0 {
            self.received_bytes += bytes;
            self.settled = false;
        }
        self.failed |= event.get("error").is_some_and(|error| !error.is_null());

        let usage = Usage::read(self.provider, event);
        self.usage.update(usage);
        // The output of `message_start` is only a beginning.
        let partial = event.get("type").is_some_and(|t| t == "message_start");
        self.settled |= usage.output.is_some() && !partial;
    }

    /// Counts data that could not be parsed.
    pub fn observe_raw(&mut self, data: &str) {
        self.received_bytes += data.len() as u64;
        self.settled = false;
    }

    /// Last usage reported by the provider.
    pub fn usage(&self) -> Usage {
        self.usage
    }

    /// Can be called at any time, and in particular when the client is gone.
    pub fn tally(&self) -> Tally {
        let Usage { input, output, cached, .. } = self.usage;
        if self.failed && self.received_bytes == 0 && input.is_none() && output.is_none() {
            // Refused by the provider: same as an HTTP error.
            return Tally::default();
        }
        let received = self.received_bytes.div_ceil(BYTES_PER_TOKEN);
        let input_tokens = input.unwrap_or(self.estimated_input);
        Tally {
            input: input_tokens,
            cached: cached.unwrap_or(0).min(input_tokens),
            output: match output {
                Some(output) if self.settled => output,
                output => output.unwrap_or(0).max(received),
            },
            estimated: input.is_none() || !self.settled,
        }
    }
}

/// Size of the generated text in the content of an event, whatever its layout.
fn output_bytes(value: &Value) -> u64 {
    match value {
        Value::String(text) => text.len() as u64,
        Value::Array(items) => items.iter().map(output_bytes).sum(),
        Value::Object(fields) => fields
            .iter()
            .filter(|(name, _)| {
                !matches!(
                    name.as_str(),
                    "id" | "role"
                        | "type"
                        | "finish_reason"
                        | "finishReason"
                        | "finishMessage"
                        | "safetyRatings"
                        | "content_filter_results"
                        | "stop_reason"
                        | "stop_sequence"
                        | "stop_details"
                        | "signature"
                        | "thoughtSignature"
                        | "logprobs"
                        | "logprobsResult"
                )
            })
            .map(
                |(name, value)| {
                    if is_image(fields, name) { IMAGE_BYTES } else { output_bytes(value) }
                },
            )
            .sum(),
        _ => 0,
    }
}

/// Estimates the tokens of a request, for the streams that end before their
/// usage. Covers messages, system prompt and tools of all the providers.
pub fn estimate_input_tokens(request: &Value) -> u64 {
    fn bytes(value: &Value) -> u64 {
        match value {
            Value::String(text) => text.len() as u64,
            Value::Array(items) => items.iter().map(bytes).sum(),
            Value::Object(fields) => fields
                .iter()
                .map(|(name, value)| match value {
                    _ if is_image(fields, name) => IMAGE_BYTES,
                    // Ollama
                    Value::Array(images) if name == "images" => images.len() as u64 * IMAGE_BYTES,
                    _ => name.len() as u64 + bytes(value),
                })
                .sum(),
            _ => 1,
        }
    }
    bytes(request).div_ceil(BYTES_PER_TOKEN)
}

/// Tells if a field holds an inline image: `url` of OpenAI, `data` of Anthropic
/// and Gemini.
fn is_image(fields: &Map<String, Value>, name: &str) -> bool {
    let starts = |field: &str, prefix| {
        fields.get(field).and_then(Value::as_str).is_some_and(|text| text.starts_with(prefix))
    };
    match name {
        "url" => starts("url", "data:image/"),
        "data" => ["media_type", "mimeType", "mime_type"].iter().any(|f| starts(f, "image/")),
        _ => false,
    }
}

/// Makes a streamed request ask for its usage, without which it could not be
/// counted. Returns `true` if the client did not ask for it: OpenAI then sends
/// a last chunk without choices, that the client may not expect and that
/// should be hidden from it.
///
/// Only the OpenAI format needs it: the other providers always send the usage. On
/// the unified endpoint, call it with `Provider::OpenAi` before the conversion:
/// the result says if the client expects the usage.
pub fn request_usage(provider: Provider, request: &mut Value) -> bool {
    let Some(fields) = request.as_object_mut() else {
        return false;
    };
    // Some servers coerce `1` or `"true"` to a boolean.
    let stream = !matches!(fields.get("stream"), None | Some(Value::Null | Value::Bool(false)));
    if !stream || !provider.speaks_openai() {
        return false;
    }
    let options = fields.entry("stream_options").or_insert_with(|| json!({}));
    if !options.is_object() {
        *options = json!({});
    }
    let asked = options.get("include_usage").is_some_and(|include| include == true);
    options["include_usage"] = json!(true);
    !asked
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextKind {
    Answer,
    Refusal,
    Reasoning,
    /// Fragment of a JSON document: what is inserted in it must be escaped.
    ToolArguments,
    /// Complete string in the arguments of a tool, not escaped.
    ToolValue,
}

/// Text split over successive events. A pattern may be cut between two deltas
/// of the same channel, never between two channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Channel {
    pub kind: TextKind,
    pub choice: u64,
    /// Content block of Anthropic, tool call of OpenAI, no meaning otherwise.
    pub index: u64,
}

/// Transforms the generated text on its way to the client.
pub trait TextFilter: Send + Sync {
    /// Returns the text to send in place of a delta. An incomplete pattern at
    /// the end of the delta can be held back until the next one.
    fn text(&mut self, channel: Channel, delta: &str) -> String;

    /// Returns what was held back, when the channel is complete. Not called for
    /// `ToolValue`, nor when the stream is interrupted.
    fn end(&mut self, channel: Channel) -> String {
        let _ = channel;
        String::new()
    }
}

/// Applies a [`TextFilter`] to the events of a provider.
pub struct Rewriter {
    provider: Provider,
    filter: Box<dyn TextFilter>,
    /// Channels in progress, and the field they are read from.
    open: Vec<(Channel, &'static str)>,
}

impl Rewriter {
    pub fn new(provider: Provider, filter: Box<dyn TextFilter>) -> Self {
        Self { provider, filter, open: Vec::new() }
    }

    /// Returns the events to send in place of one, in order.
    pub fn apply(&mut self, mut event: Value) -> Vec<Value> {
        match self.provider {
            Provider::OpenAi | Provider::DeepSeek => {
                for (position, choice) in items(event.get_mut("choices")).enumerate() {
                    self.openai_choice(choice, position as u64);
                }
            }
            Provider::Anthropic => return self.anthropic(event),
            Provider::Gemini => {
                for (position, candidate) in items(event.get_mut("candidates")).enumerate() {
                    self.gemini_candidate(candidate, position as u64);
                }
            }
            Provider::Ollama => {
                let done = event["done"] == true;
                // /api/generate has them at the top level, /api/chat in a message.
                self.field(&mut event, "response", TextKind::Answer, 0, 1);
                self.field(&mut event, "thinking", TextKind::Reasoning, 0, 1);
                if let Some(message) = event.get_mut("message") {
                    self.field(message, "content", TextKind::Answer, 0, 0);
                    self.field(message, "thinking", TextKind::Reasoning, 0, 0);
                    for call in items(message.get_mut("tool_calls")) {
                        self.values(call.pointer_mut("/function/arguments"), 0);
                    }
                }
                if done {
                    for (channel, field, tail) in self.close(|_| true) {
                        if channel.index == 1 {
                            append(&mut event, field, &tail);
                        } else {
                            append(&mut event["message"], field, &tail);
                        }
                    }
                }
            }
            Provider::LlamaCpp => {
                self.field(&mut event, "content", TextKind::Answer, 0, 0);
                if event["stop"] == true {
                    for (_, field, tail) in self.close(|_| true) {
                        append(&mut event, field, &tail);
                    }
                }
            }
        }
        vec![event]
    }

    /// Filters a complete response.
    pub fn apply_complete(&mut self, mut response: Value) -> Value {
        match self.provider {
            Provider::OpenAi | Provider::DeepSeek => {
                for (position, choice) in items(response.get_mut("choices")).enumerate() {
                    let number = position as u64;
                    self.whole(choice, "text", TextKind::Answer, number, 0);
                    let Some(message) = choice.get_mut("message") else { continue };
                    self.whole(message, "content", TextKind::Answer, number, 0);
                    self.whole(message, "refusal", TextKind::Refusal, number, 0);
                    self.whole(message, "reasoning_content", TextKind::Reasoning, number, 0);
                    self.whole(message, "reasoning", TextKind::Reasoning, number, 1);
                    for (index, call) in items(message.get_mut("tool_calls")).enumerate() {
                        let (kind, index) = (TextKind::ToolArguments, index as u64);
                        if let Some(function) = call.get_mut("function") {
                            self.whole(function, "arguments", kind, number, index);
                        }
                    }
                }
            }
            Provider::Anthropic => {
                for (index, block) in items(response.get_mut("content")).enumerate() {
                    self.whole(block, "text", TextKind::Answer, 0, index as u64);
                    self.values(block.get_mut("input"), 0);
                }
            }
            // Same format as the events of a stream, in a single one.
            Provider::Gemini | Provider::Ollama | Provider::LlamaCpp => {
                return self.apply(response).into_iter().next().unwrap_or_default();
            }
        }
        response
    }

    /// Filters a field that holds all the text of its channel.
    fn whole(&mut self, holder: &mut Value, name: &str, kind: TextKind, choice: u64, index: u64) {
        if let Some(Value::String(text)) = holder.get_mut(name) {
            let channel = Channel { kind, choice, index };
            *text = self.filter.text(channel, text);
            text.push_str(&self.filter.end(channel));
        }
    }

    fn openai_choice(&mut self, choice: &mut Value, position: u64) {
        let number = choice["index"].as_u64().unwrap_or(position);
        // Legacy completions
        self.field(choice, "text", TextKind::Answer, number, 0);
        if let Some(delta) = choice.get_mut("delta") {
            self.field(delta, "content", TextKind::Answer, number, 0);
            self.field(delta, "refusal", TextKind::Refusal, number, 0);
            self.field(delta, "reasoning_content", TextKind::Reasoning, number, 0);
            self.field(delta, "reasoning", TextKind::Reasoning, number, 1);
            for (position, call) in items(delta.get_mut("tool_calls")).enumerate() {
                let index = call["index"].as_u64().unwrap_or(position as u64);
                if let Some(function) = call.get_mut("function") {
                    self.field(function, "arguments", TextKind::ToolArguments, number, index);
                }
            }
        }
        if choice.get("finish_reason").is_none_or(Value::is_null) {
            return;
        }
        for (channel, field, tail) in self.close(|channel| channel.choice == number) {
            if channel.kind == TextKind::ToolArguments {
                let call = json!({"index": channel.index, "function": {"arguments": tail}});
                match &mut choice["delta"]["tool_calls"] {
                    Value::Array(calls) => calls.push(call),
                    calls => *calls = json!([call]),
                }
            } else if field == "text" {
                append(choice, field, &tail);
            } else {
                append(&mut choice["delta"], field, &tail);
            }
        }
    }

    fn anthropic(&mut self, mut event: Value) -> Vec<Value> {
        let index = event["index"].as_u64().unwrap_or(0);
        let mut events = Vec::new();
        match event["type"].as_str() {
            Some("content_block_start") => {
                self.field(&mut event["content_block"], "text", TextKind::Answer, 0, index);
            }
            Some("content_block_delta") => {
                // Thinking is signed: the client could not send it back if it
                // was modified.
                let delta = &mut event["delta"];
                self.field(delta, "text", TextKind::Answer, 0, index);
                self.field(delta, "partial_json", TextKind::ToolArguments, 0, index);
            }
            // The last block may not have been stopped.
            Some(kind @ ("content_block_stop" | "message_delta")) => {
                let all = kind == "message_delta";
                for (channel, field, tail) in self.close(|c| all || c.index == index) {
                    let kind = if field == "text" { "text_delta" } else { "input_json_delta" };
                    events.push(json!({
                        "type": "content_block_delta",
                        "index": channel.index,
                        "delta": {"type": kind, field: tail},
                    }));
                }
            }
            _ => {}
        }
        events.push(event);
        events
    }

    fn gemini_candidate(&mut self, candidate: &mut Value, position: u64) {
        let number = candidate["index"].as_u64().unwrap_or(position);
        for part in items(candidate.pointer_mut("/content/parts")) {
            let kind = if part["thought"] == true { TextKind::Reasoning } else { TextKind::Answer };
            self.field(part, "text", kind, number, 0);
            self.values(part.pointer_mut("/functionCall/args"), number);
        }
        if candidate.get("finishReason").is_none_or(Value::is_null) {
            return;
        }
        for (channel, _, tail) in self.close(|channel| channel.choice == number) {
            let mut part = json!({"text": tail});
            if channel.kind == TextKind::Reasoning {
                part["thought"] = json!(true);
            }
            match &mut candidate["content"]["parts"] {
                Value::Array(parts) => parts.push(part),
                parts => *parts = json!([part]),
            }
        }
    }

    fn field(
        &mut self,
        holder: &mut Value,
        name: &'static str,
        kind: TextKind,
        choice: u64,
        index: u64,
    ) {
        if let Some(Value::String(text)) = holder.get_mut(name)
            && !text.is_empty()
        {
            let channel = Channel { kind, choice, index };
            if !self.open.contains(&(channel, name)) {
                self.open.push((channel, name));
            }
            *text = self.filter.text(channel, text);
        }
    }

    /// Filters the strings of the arguments of a tool, received in one piece.
    fn values(&mut self, arguments: Option<&mut Value>, choice: u64) {
        match arguments {
            Some(Value::String(text)) => {
                let channel = Channel { kind: TextKind::ToolValue, choice, index: 0 };
                *text = self.filter.text(channel, text);
            }
            Some(Value::Array(items)) => {
                items.iter_mut().for_each(|item| self.values(Some(item), choice));
            }
            Some(Value::Object(fields)) => {
                fields.values_mut().for_each(|value| self.values(Some(value), choice));
            }
            _ => {}
        }
    }

    /// Ends the matching channels, and returns what they held back.
    fn close(&mut self, matches: impl Fn(Channel) -> bool) -> Vec<(Channel, &'static str, String)> {
        let (closed, open) =
            std::mem::take(&mut self.open).into_iter().partition(|(channel, _)| matches(*channel));
        self.open = open;
        let closed: Vec<(Channel, &'static str)> = closed;
        closed
            .into_iter()
            .map(|(channel, field)| (channel, field, self.filter.end(channel)))
            .filter(|(_, _, tail)| !tail.is_empty())
            .collect()
    }
}

fn items(array: Option<&mut Value>) -> impl Iterator<Item = &mut Value> {
    array.and_then(Value::as_array_mut).into_iter().flatten()
}

fn append(holder: &mut Value, field: &str, tail: &str) {
    match &mut holder[field] {
        Value::String(text) => text.push_str(tail),
        other => *other = json!(tail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENAI: &str = include_str!("../tests/fixtures/streams/openai.sse");
    const OPENAI_TOOLS: &str = include_str!("../tests/fixtures/streams/openai_tools.sse");
    const DEEPSEEK: &str = include_str!("../tests/fixtures/streams/deepseek.sse");
    const ANTHROPIC: &str = include_str!("../tests/fixtures/streams/anthropic.sse");
    const ANTHROPIC_ERROR: &str = include_str!("../tests/fixtures/streams/anthropic_error.sse");
    const GEMINI: &str = include_str!("../tests/fixtures/streams/gemini.sse");
    const OLLAMA: &str = include_str!("../tests/fixtures/streams/ollama.ndjson");
    const LLAMACPP: &str = include_str!("../tests/fixtures/streams/llamacpp.sse");

    fn decode(framing: Framing, chunks: &[&[u8]]) -> Vec<Frame> {
        let mut decoder = Decoder::new(framing);
        let mut frames = Vec::new();
        for chunk in chunks {
            frames.extend(decoder.push(chunk).unwrap());
        }
        frames.extend(decoder.finish());
        frames
    }

    fn event(name: Option<&str>, data: &str) -> Frame {
        Frame::Event { name: name.map(str::to_owned), data: data.to_owned() }
    }

    /// Input, output, and whether they are estimated
    fn tally(provider: Provider, framing: Framing, stream: &str) -> (u64, u64, bool) {
        let mut meter = UsageMeter::new(provider, 1000);
        for frame in decode(framing, &[stream.as_bytes()]) {
            if let Frame::Event { data, .. } = frame
                && let Ok(event) = serde_json::from_str(&data)
            {
                meter.observe(&event);
            }
        }
        let Tally { input, output, estimated, .. } = meter.tally();
        (input, output, estimated)
    }

    #[test]
    fn decodes_sse() {
        let stream = "\u{feff}event: a\ndata: 1\ndata:2\nid: 7\n\n: ping\n\nevent: lost\n\n\
                      data\n\ndata:  é \n\ndata: [DONE]";
        let expected = [
            event(Some("a"), "1\n2"),
            Frame::Comment(" ping".to_owned()),
            event(None, ""),
            event(None, " é "),
            event(None, "[DONE]"),
        ];
        for ending in ["\n", "\r\n", "\r"] {
            let stream = stream.replace('\n', ending);
            assert_eq!(decode(Framing::Sse, &[stream.as_bytes()]), expected, "{ending:?}");
        }
    }

    #[test]
    fn frames_are_encoded_back() {
        for (framing, stream) in [(Framing::Sse, ANTHROPIC), (Framing::NdJson, OLLAMA)] {
            let mut out = Vec::new();
            for frame in decode(framing, &[stream.as_bytes()]) {
                frame.encode(framing, &mut out);
            }
            assert_eq!(String::from_utf8(out).unwrap(), stream);
        }
        let frames = [event(Some("a"), "1\n2"), Frame::Comment(" x".to_owned())];
        let mut out = Vec::new();
        frames.iter().for_each(|frame| frame.encode(Framing::Sse, &mut out));
        assert_eq!(decode(Framing::Sse, &[&out]), frames);
    }

    #[test]
    fn chunks_can_be_cut_anywhere() {
        let mut streams = vec![(Framing::NdJson, OLLAMA.to_owned())];
        for sse in [OPENAI, OPENAI_TOOLS, DEEPSEEK, ANTHROPIC, ANTHROPIC_ERROR, GEMINI, LLAMACPP] {
            streams.push((Framing::Sse, sse.to_owned()));
            streams.push((Framing::Sse, sse.replace('\n', "\r\n")));
        }
        for (framing, stream) in &streams {
            let bytes = stream.as_bytes();
            let expected = decode(*framing, &[bytes]);
            assert!(expected.len() > 2);
            for cut in 0..=bytes.len() {
                assert_eq!(decode(*framing, &[&bytes[..cut], &bytes[cut..]]), expected, "{cut}");
            }
            let single: Vec<_> = bytes.chunks(1).collect();
            assert_eq!(decode(*framing, &single), expected);
        }
    }

    #[test]
    fn events_are_bounded() {
        for framing in [Framing::Sse, Framing::NdJson] {
            let mut decoder = Decoder::with_limit(framing, 100);
            // The limit is about an event, not about the stream.
            decoder.push("data: 12345678\n\n".repeat(50).as_bytes()).unwrap();
            decoder.push(&[b'x'; 60]).unwrap();
            let error = decoder.push(&[b'x'; 60]).unwrap_err();
            assert!(error.to_string().contains("more than 100 bytes"), "{error}");
        }
        let mut decoder = Decoder::with_limit(Framing::Sse, 100);
        assert!((0..50).any(|_| decoder.push(b"data: 12345678\n").is_err()));
    }

    #[test]
    fn reads_the_usage_of_each_provider() {
        let cases = [
            (Provider::OpenAi, OPENAI, 19, 10),
            (Provider::OpenAi, OPENAI_TOOLS, 82, 17),
            (Provider::DeepSeek, DEEPSEEK, 17, 9),
            // Includes the cache.
            (Provider::Anthropic, ANTHROPIC, 600, 89),
            // Includes the thoughts.
            (Provider::Gemini, GEMINI, 8, 43),
            (Provider::Ollama, OLLAMA, 26, 28),
            (Provider::LlamaCpp, LLAMACPP, 6, 3),
        ];
        for (provider, stream, input, output) in cases {
            let framing = if provider == Provider::Ollama { Framing::NdJson } else { Framing::Sse };
            assert_eq!(tally(provider, framing, stream), (input, output, false), "{provider:?}");
        }
    }

    #[test]
    fn reads_the_usage_of_complete_responses() {
        let read = |provider, response: Value| {
            let Usage { input, output, cached, .. } = Usage::read(provider, &response);
            (input, output, cached)
        };
        let openai = json!({"usage": {
            "prompt_tokens": 3, "completion_tokens": 5,
            "prompt_tokens_details": {"cached_tokens": 2}}});
        assert_eq!(read(Provider::OpenAi, openai), (Some(3), Some(5), Some(2)));
        let ollama = json!({"prompt_eval_count": 3, "eval_count": 5});
        assert_eq!(read(Provider::Ollama, ollama), (Some(3), Some(5), None));
        let llamacpp = json!({"tokens_evaluated": 3, "tokens_predicted": 5});
        assert_eq!(read(Provider::LlamaCpp, llamacpp), (Some(3), Some(5), None));
        let gemini = json!({"usageMetadata": {
            "promptTokenCount": 3, "candidatesTokenCount": 5, "thoughtsTokenCount": 40}});
        assert_eq!(read(Provider::Gemini, gemini), (Some(3), Some(45), None));
        assert_eq!(read(Provider::Gemini, json!({})), (None, None, None));
    }

    #[test]
    fn anthropic_counts_cache_and_all_iterations() {
        let read = |usage: Value| {
            let usage = Usage::read(Provider::Anthropic, &json!({ "usage": usage }));
            (usage.input, usage.output, usage.cached)
        };
        assert_eq!(read(json!({"input_tokens": 3, "output_tokens": 5})), (Some(3), Some(5), None));
        let cached = json!({
            "input_tokens": 50, "output_tokens": 5,
            "cache_read_input_tokens": 100_000, "cache_creation_input_tokens": 248,
            "iterations": [{
                "type": "message", "input_tokens": 50, "output_tokens": 5,
                "cache_read_input_tokens": 100_000, "cache_creation_input_tokens": 248}],
        });
        assert_eq!(read(cached), (Some(100_298), Some(5), Some(100_000)));
        let nullable = json!({
            "input_tokens": 3, "output_tokens": 5,
            "cache_read_input_tokens": null, "iterations": null});
        assert_eq!(read(nullable), (Some(3), Some(5), None));
        let compacted = json!({
            "input_tokens": 23_000, "output_tokens": 1_000,
            "iterations": [
                {"type": "compaction", "input_tokens": 180_000, "output_tokens": 3_500},
                {"type": "message", "input_tokens": 23_000, "output_tokens": 1_000}],
        });
        assert_eq!(read(compacted), (Some(203_000), Some(4_500), None));
    }

    #[test]
    fn interrupted_streams_are_estimated() {
        // Without its last events, the usage is missing or partial.
        let cut = OPENAI.find(r#"data: {"id":"chatcmpl-123","object":"chat.completion.chunk","created":1793084907,"model":"gpt-6.2-sol","choices":[],"#).unwrap();
        let text = "Héllo 👋 wörld".len() as u64;
        assert_eq!(
            tally(Provider::OpenAi, Framing::Sse, &OPENAI[..cut]),
            (1000, text.div_ceil(3), true)
        );
        // The input is known from the start, but the output of message_start is not enough.
        assert_eq!(tally(Provider::Anthropic, Framing::Sse, ANTHROPIC_ERROR), (600, 6, true));
        // Cumulative usage in every event: a cut costs what was generated so far.
        let first = &GEMINI[..GEMINI.find("\n\n").unwrap()];
        assert_eq!(tally(Provider::Gemini, Framing::Sse, first), (8, 12, false));
        assert_eq!(tally(Provider::OpenAi, Framing::Sse, ""), (1000, 0, true));
        let refused = r#"data: {"type":"error","error":{"type":"overloaded_error"}}"#;
        assert_eq!(tally(Provider::Anthropic, Framing::Sse, refused), (0, 0, false));
    }

    #[test]
    fn images_are_not_counted_as_text() {
        let image = "A".repeat(3_000_000);
        let requests = [
            json!({"image_url": {"url": format!("data:image/png;base64,{image}")}}),
            json!({"source": {"type": "base64", "media_type": "image/png", "data": image}}),
            json!({"inlineData": {"mimeType": "image/png", "data": image}}),
            json!({"images": [image]}),
        ];
        for request in requests {
            let tokens = estimate_input_tokens(&request);
            assert!((1500..1600).contains(&tokens), "{tokens}");
        }
        let text = json!({"messages": [{"role": "user", "content": "data:image/".repeat(300)}]});
        assert!(estimate_input_tokens(&text) > 1000);
    }

    #[test]
    fn usage_is_requested() {
        let mut request = json!({"stream": true, "stream_options": {"include_obfuscation": false}});
        assert!(request_usage(Provider::OpenAi, &mut request));
        assert_eq!(
            request["stream_options"],
            json!({"include_obfuscation": false, "include_usage": true})
        );
        assert!(!request_usage(Provider::OpenAi, &mut request), "asked by the client");

        for mut request in [
            json!({"stream": "true"}),
            json!({"stream": true, "stream_options": null}),
            json!({"stream": true, "stream_options": {"include_usage": false}}),
        ] {
            assert!(request_usage(Provider::DeepSeek, &mut request));
            assert_eq!(request["stream_options"]["include_usage"], true);
        }
        for (provider, request) in [
            (Provider::OpenAi, json!({"stream": false})),
            (Provider::OpenAi, json!({})),
            (Provider::Anthropic, json!({"stream": true})),
        ] {
            let mut unchanged = request.clone();
            assert!(!request_usage(provider, &mut unchanged));
            assert_eq!(unchanged, request);
        }
    }

    #[test]
    fn content_type_tells_the_framing() {
        let framing = Framing::from_content_type;
        assert_eq!(framing("Text/Event-Stream; charset=utf-8"), Some(Framing::Sse));
        assert_eq!(framing("application/x-ndjson"), Some(Framing::NdJson));
        assert_eq!(framing("application/json"), None);
    }
}
