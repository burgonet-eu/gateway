// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Conversion between the Responses and the Chat Completions formats of OpenAI.
//!
//! A request becomes a chat completion before any check, so that the checks and
//! the providers are the same. Nothing is stored: the client sends the whole
//! conversation each time.
//!
//! What has no equivalent is refused, except hints that don't change the answer
//! (`prompt_cache_key`, `client_metadata`, `reasoning.summary`), and the encrypted or summarized
//! reasoning of previous turns, which only means something to its provider.
use super::{Converted, get, invalid, is_empty, join, string, typed};
use crate::streaming::{Decoder, Frame, Framing};
use anyhow::Result;
use bytes::Bytes;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const NOT_STORED: &str =
    "the gateway doesn't store the responses, send the whole conversation in input";

/// Refuses the fields that are neither known nor empty.
fn only(object: &Value, path: &str, known: &[&str]) -> Converted<()> {
    let fields = object.as_object().ok_or_else(|| invalid(path, "must be an object"))?;
    let is_default = |value: &Value| is_empty(value) || *value == false;
    match fields.iter().find(|(name, value)| !known.contains(&name.as_str()) && !is_default(value))
    {
        Some((name, _)) => Err(unsupported(&join(path, name))),
        None => Ok(()),
    }
}

fn unsupported(param: &str) -> super::ConvertError {
    invalid(param, "not supported by the gateway")
}

/// What a response needs from its request.
pub struct Echo {
    /// Repeated in the response
    fields: Map<String, Value>,
    /// Namespace and name of the functions renamed by [`flat_name`].
    namespaces: Namespaces,
}

type Namespaces = BTreeMap<String, (String, String)>;

/// Name given to a function of a namespace, which chat completions don't have.
fn flat_name(namespace: &str, name: &str) -> String {
    format!("{namespace}__{name}")
}

/// Converts a request. `max_tokens` is the name of the limit for the provider.
pub fn request_to_chat(request: &Value, max_tokens: &str) -> Converted<(Value, Echo)> {
    for name in ["previous_response_id", "conversation", "prompt"] {
        if get(request, name).is_some() {
            return Err(invalid(name, NOT_STORED));
        }
    }
    if request.get("store").is_some_and(|store| *store == true) {
        return Err(invalid("store", NOT_STORED));
    }
    let mut known = vec![
        "model",
        "input",
        "instructions",
        "stream",
        "stream_options",
        "max_output_tokens",
        "temperature",
        "top_p",
        "user",
        "safety_identifier",
        "metadata",
        "parallel_tool_calls",
        "prompt_cache_key",
        // Sent by Codex: describes the client
        "client_metadata",
        "service_tier",
        "include",
        "reasoning",
        "text",
        "tools",
        "tool_choice",
    ];
    // Accepted when they ask for the default behaviour.
    let defaults = [("truncation", json!("disabled")), ("top_logprobs", json!(0))];
    let is_default = |(name, value): &&(&str, Value)| request.get(name) == Some(value);
    known.extend(defaults.iter().filter(is_default).map(|(name, _)| *name));
    only(request, "", &known)?;
    for (i, name) in
        typed(request, "", "include", Value::as_array)?.into_iter().flatten().enumerate()
    {
        // Sent by default by some agents. There is none to include.
        if name != "reasoning.encrypted_content" {
            return Err(unsupported(&format!("include[{i}]")));
        }
    }

    let mut chat = Map::new();
    let mut messages = Vec::new();
    if let Some(instructions) = typed(request, "", "instructions", Value::as_str)? {
        messages.push(json!({"role": "system", "content": instructions}));
    }
    match get(request, "input") {
        Some(Value::String(text)) => messages.push(json!({"role": "user", "content": text})),
        Some(Value::Array(items)) => input(items, &mut messages)?,
        Some(_) => return Err(invalid("input", "invalid value")),
        None => return Err(invalid("input", "missing")),
    }
    chat.insert("model".to_owned(), request["model"].clone());
    chat.insert("messages".to_owned(), json!(messages));
    let same = ["temperature", "top_p", "user", "safety_identifier", "service_tier"];
    for (name, renamed) in same
        .map(|name| (name, name))
        .into_iter()
        .chain([("stream", "stream"), ("max_output_tokens", max_tokens)])
    {
        if let Some(value) = get(request, name) {
            chat.insert(renamed.to_owned(), value.clone());
        }
    }
    if typed(request, "", "stream", Value::as_bool)? == Some(true) {
        chat.insert("stream_options".to_owned(), json!({"include_usage": true}));
    }

    if let Some(reasoning) = get(request, "reasoning") {
        only(reasoning, "reasoning", &["effort", "summary", "generate_summary"])?;
        if let Some(effort) = get(reasoning, "effort") {
            chat.insert("reasoning_effort".to_owned(), effort.clone());
        }
    }
    if let Some(text) = get(request, "text") {
        only(text, "text", &["format", "verbosity"])?;
        if let Some(verbosity) = get(text, "verbosity") {
            chat.insert("verbosity".to_owned(), verbosity.clone());
        }
        if let Some(format) = get(text, "format").filter(|format| format["type"] != "text") {
            chat.insert("response_format".to_owned(), response_format(format)?);
        }
    }

    let tools = typed(request, "", "tools", Value::as_array)?;
    let (tools, namespaces) = functions(tools.map_or(&[], Vec::as_slice))?;
    if !tools.is_empty() {
        chat.insert("tools".to_owned(), json!(tools));
        // Refused by OpenAI without tools
        if let Some(parallel) = get(request, "parallel_tool_calls") {
            chat.insert("parallel_tool_calls".to_owned(), parallel.clone());
        }
    }
    if let Some(choice) = get(request, "tool_choice") {
        // Refused by OpenAI without tools, unless it asks for them
        if !tools.is_empty() || !matches!(choice.as_str(), Some("auto" | "none")) {
            chat.insert("tool_choice".to_owned(), tool_choice(choice)?);
        }
    }
    Ok((Value::Object(chat), Echo::new(request, namespaces)))
}

fn response_format(format: &Value) -> Converted<Value> {
    let path = "text.format";
    match string(format, path, "type")? {
        "json_object" => Ok(json!({"type": "json_object"})),
        "json_schema" => {
            only(format, path, &["type", "name", "description", "schema", "strict"])?;
            let mut schema = format.as_object().cloned().unwrap_or_default();
            schema.remove("type");
            Ok(json!({"type": "json_schema", "json_schema": schema}))
        }
        _ => Err(unsupported(&join(path, "type"))),
    }
}

/// Converts the tools. Those of the namespaces come one after the other.
fn functions(tools: &[Value]) -> Converted<(Vec<Value>, Namespaces)> {
    let mut functions = Vec::new();
    let mut namespaces = Namespaces::new();
    for (i, tool) in tools.iter().enumerate() {
        let path = format!("tools[{i}]");
        if tool["type"] != "namespace" {
            functions.push(function(tool, &path)?);
            continue;
        }
        only(tool, &path, &["type", "name", "description", "tools"])?;
        let namespace = string(tool, &path, "name")?;
        let members = typed(tool, &path, "tools", Value::as_array)?;
        for (j, member) in members.into_iter().flatten().enumerate() {
            let mut converted = function(member, &format!("{path}.tools[{j}]"))?;
            let name = member["name"].as_str().unwrap_or_default();
            let flat = flat_name(namespace, name);
            converted["function"]["name"] = json!(flat);
            functions.push(converted);
            namespaces.insert(flat, (namespace.to_owned(), name.to_owned()));
        }
    }
    let mut names = BTreeSet::new();
    let mut all = functions.iter().filter_map(|tool| tool["function"]["name"].as_str());
    match all.find(|name| !names.insert(*name)) {
        Some(name) => Err(invalid("tools", format_args!("two tools are named {name:?}"))),
        None => Ok((functions, namespaces)),
    }
}

fn function(tool: &Value, path: &str) -> Converted<Value> {
    let kind = string(tool, path, "type")?;
    if kind != "function" {
        return Err(invalid(&join(path, "type"), format_args!("{kind:?} is not supported")));
    }
    only(tool, path, &["type", "name", "description", "parameters", "strict"])?;
    string(tool, path, "name")?;
    let mut function = tool.as_object().cloned().unwrap_or_default();
    function.retain(|name, value| {
        ["name", "description", "parameters", "strict"].contains(&name.as_str()) && !value.is_null()
    });
    Ok(json!({"type": "function", "function": function}))
}

fn tool_choice(choice: &Value) -> Converted<Value> {
    let path = "tool_choice";
    if choice.is_string() {
        return Ok(choice.clone());
    }
    let named = |tool: &Value, path: &str| {
        if string(tool, path, "type")? != "function" {
            return Err(unsupported(&join(path, "type")));
        }
        Ok(json!({"type": "function", "function": {"name": string(tool, path, "name")?}}))
    };
    if string(choice, path, "type")? != "allowed_tools" {
        return named(choice, path);
    }
    let tools = typed(choice, path, "tools", Value::as_array)?;
    let tools: Vec<_> = tools
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, tool)| named(tool, &format!("{path}.tools[{i}]")))
        .collect::<Converted<_>>()?;
    let allowed = json!({"mode": string(choice, path, "mode")?, "tools": tools});
    Ok(json!({"type": "allowed_tools", "allowed_tools": allowed}))
}

/// Converts the items of a conversation. The reasoning, the text and the calls of
/// a same turn are separate items, but a single message.
fn input(items: &[Value], messages: &mut Vec<Value>) -> Converted<()> {
    let mut reasoning = String::new();
    for (i, item) in items.iter().enumerate() {
        let path = format!("input[{i}]");
        let kind = typed(item, &path, "type", Value::as_str)?.unwrap_or("message");
        match kind {
            "message" => {
                only(item, &path, &["type", "id", "status", "phase", "role", "content"])?;
                let role = match string(item, &path, "role")? {
                    // Same meaning, but unknown to many servers
                    "developer" => "system",
                    role @ ("system" | "user" | "assistant") => role,
                    _ => return Err(unsupported(&join(&path, "role"))),
                };
                let mut message =
                    json!({"role": role, "content": content(item, &path, "content")?});
                if role == "assistant" {
                    add_reasoning(&mut message, &mut reasoning);
                }
                messages.push(message);
            }
            "reasoning" => {
                let known = ["type", "id", "status", "summary", "content", "encrypted_content"];
                only(item, &path, &known)?;
                for part in item["content"].as_array().into_iter().flatten() {
                    reasoning.push_str(part["text"].as_str().unwrap_or_default());
                }
            }
            "function_call" => {
                let known = ["type", "id", "status", "call_id", "name", "namespace", "arguments"];
                only(item, &path, &known)?;
                let name = string(item, &path, "name")?;
                let name = match typed(item, &path, "namespace", Value::as_str)? {
                    Some(namespace) => flat_name(namespace, name),
                    None => name.to_owned(),
                };
                let call = json!({
                    "id": string(item, &path, "call_id")?,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": string(item, &path, "arguments")?,
                    },
                });
                if messages.last().is_none_or(|last| last["role"] != "assistant") {
                    messages.push(json!({"role": "assistant", "content": null}));
                }
                if let Some(message) = messages.last_mut() {
                    add_reasoning(message, &mut reasoning);
                    match &mut message["tool_calls"] {
                        Value::Array(calls) => calls.push(call),
                        calls => *calls = json!([call]),
                    }
                }
            }
            "function_call_output" => {
                only(item, &path, &["type", "id", "status", "call_id", "output"])?;
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": string(item, &path, "call_id")?,
                    "content": content(item, &path, "output")?,
                }));
            }
            "item_reference" => return Err(invalid(&path, NOT_STORED)),
            _ => {
                let message = format_args!("{kind:?} is not supported");
                return Err(invalid(&join(&path, "type"), message));
            }
        }
    }
    Ok(())
}

/// Some models need their reasoning back, in the format in which they gave it.
fn add_reasoning(message: &mut Value, reasoning: &mut String) {
    if !reasoning.is_empty() {
        message["reasoning_content"] = json!(std::mem::take(reasoning));
    }
}

fn content(item: &Value, path: &str, name: &str) -> Converted<Value> {
    let path = join(path, name);
    let parts = match get(item, name) {
        Some(Value::String(text)) => return Ok(json!(text)),
        Some(Value::Array(parts)) => parts,
        _ => return Err(invalid(&path, "missing or invalid")),
    };
    // The most widely supported form
    if let [part] = parts.as_slice()
        && matches!(part["type"].as_str(), Some("input_text" | "output_text"))
        && let Some(text) = part["text"].as_str()
    {
        return Ok(json!(text));
    }
    let mut converted = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        let path = format!("{path}[{i}]");
        converted.push(match string(part, &path, "type")? {
            "input_text" | "output_text" | "text" => {
                json!({"type": "text", "text": string(part, &path, "text")?})
            }
            "refusal" => json!({"type": "refusal", "refusal": string(part, &path, "refusal")?}),
            "input_image" => {
                only(part, &path, &["type", "image_url", "detail"])?;
                let mut image = json!({"url": string(part, &path, "image_url")?});
                if let Some(detail) = get(part, "detail") {
                    image["detail"] = detail.clone();
                }
                json!({"type": "image_url", "image_url": image})
            }
            "input_file" => {
                only(part, &path, &["type", "filename", "file_data"])?;
                let mut file = json!({"file_data": string(part, &path, "file_data")?});
                if let Some(name) = get(part, "filename") {
                    file["filename"] = name.clone();
                }
                json!({"type": "file", "file": file})
            }
            _ => return Err(unsupported(&join(&path, "type"))),
        });
    }
    Ok(json!(converted))
}

impl Echo {
    fn new(request: &Value, namespaces: Namespaces) -> Self {
        let mut fields = Map::new();
        for (name, default) in [
            ("instructions", Value::Null),
            ("max_output_tokens", Value::Null),
            ("metadata", json!({})),
            ("parallel_tool_calls", json!(true)),
            ("previous_response_id", Value::Null),
            ("reasoning", json!({"effort": null, "summary": null})),
            ("service_tier", Value::Null),
            ("temperature", Value::Null),
            ("text", json!({"format": {"type": "text"}})),
            ("tool_choice", json!("auto")),
            ("tools", json!([])),
            ("top_p", Value::Null),
            ("truncation", json!("disabled")),
            ("user", Value::Null),
        ] {
            fields.insert(name.to_owned(), get(request, name).cloned().unwrap_or(default));
        }
        fields.insert("store".to_owned(), json!(false));
        Self { fields, namespaces }
    }
}

// ---------------------------------------------------------------------------
// Responses

/// Converts a complete chat completion.
pub fn response_from_chat(mut chat: Value, echo: Echo) -> Value {
    if let Some(choice) = chat.pointer_mut("/choices/0") {
        let mut message = choice["message"].take();
        for (i, call) in message["tool_calls"].as_array_mut().into_iter().flatten().enumerate() {
            call["index"] = json!(i);
        }
        choice["delta"] = message;
        if choice.get("finish_reason").is_none_or(Value::is_null) {
            choice["finish_reason"] = json!("stop");
        }
    }
    // Same as a stream of a single chunk.
    let mut events = Events::new(echo);
    events.chunk(&chat);
    events.end();
    events.response
}

/// An item of the response, which stays open until the end: the anonymization can
/// hold back the last characters of any of them.
struct Item {
    output_index: usize,
    /// Parts of a message by type, in the order of their creation.
    parts: Vec<&'static str>,
}

/// Converts the stream of a chat completion to the events of a response.
pub struct Events {
    decoder: Decoder,
    out: Vec<u8>,
    sequence: u64,
    /// As it is known so far, with the texts already received.
    response: Value,
    started: bool,
    message: Option<Item>,
    reasoning: Option<Item>,
    calls: BTreeMap<u64, Item>,
    namespaces: Namespaces,
    finish: Option<String>,
    ended: bool,
}

impl Events {
    pub fn new(echo: Echo) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut response = Map::new();
        response.insert("id".to_owned(), json!(new_id("resp")));
        response.insert("object".to_owned(), json!("response"));
        response.insert("created_at".to_owned(), json!(now));
        response.insert("status".to_owned(), json!("in_progress"));
        response.insert("error".to_owned(), Value::Null);
        response.insert("incomplete_details".to_owned(), Value::Null);
        response.insert("model".to_owned(), json!(""));
        response.insert("output".to_owned(), json!([]));
        response.insert("usage".to_owned(), Value::Null);
        response.extend(echo.fields);
        Self {
            decoder: Decoder::new(Framing::Sse),
            out: Vec::new(),
            sequence: 0,
            response: Value::Object(response),
            started: false,
            message: None,
            reasoning: None,
            calls: BTreeMap::new(),
            namespaces: echo.namespaces,
            finish: None,
            ended: false,
        }
    }

    /// Returns what to send for a part of the stream.
    pub fn push(&mut self, chunk: Option<Bytes>, end_of_stream: bool) -> Result<Option<Bytes>> {
        let mut frames = match &chunk {
            Some(chunk) => self.decoder.push(chunk)?,
            None => Vec::new(),
        };
        if end_of_stream {
            frames.extend(self.decoder.finish());
        }
        for frame in frames {
            match &frame {
                Frame::Comment(_) => frame.encode(Framing::Sse, &mut self.out),
                Frame::Event { data, .. } if data.trim() == "[DONE]" => self.end(),
                Frame::Event { data, .. } => match serde_json::from_str(data) {
                    Ok(chunk) => self.chunk(&chunk),
                    Err(_) => self.fail("The provider sent an invalid event", "server_error"),
                },
            }
        }
        if end_of_stream {
            self.end();
        }
        Ok((!self.out.is_empty()).then(|| std::mem::take(&mut self.out).into()))
    }

    fn emit(&mut self, kind: &str, fields: Value) {
        let mut event = json!({"type": kind, "sequence_number": self.sequence});
        if let (Some(event), Value::Object(fields)) = (event.as_object_mut(), fields) {
            event.extend(fields);
        }
        self.sequence += 1;
        let frame = Frame::Event { name: Some(kind.to_owned()), data: event.to_string() };
        frame.encode(Framing::Sse, &mut self.out);
    }

    fn start(&mut self) {
        if !self.started {
            self.started = true;
            for kind in ["response.created", "response.in_progress"] {
                self.emit(kind, json!({"response": self.response}));
            }
        }
    }

    fn chunk(&mut self, chunk: &Value) {
        if self.ended {
            return;
        }
        if let Some(model) = chunk["model"].as_str() {
            self.response["model"] = json!(model);
        }
        if let Some(error) = get(chunk, "error") {
            let message = error["message"].as_str().or(error.as_str()).unwrap_or("Provider error");
            let is_limit = ["code", "type"]
                .iter()
                .any(|name| error[name].as_str().is_some_and(|kind| kind.contains("rate_limit")));
            let code = if is_limit { "rate_limit_exceeded" } else { "server_error" };
            return self.fail(message, code);
        }
        self.start();
        if let Some(usage) = get(chunk, "usage") {
            self.response["usage"] = usage_from_chat(usage);
        }
        let choices = chunk["choices"].as_array().into_iter().flatten();
        for choice in choices.filter(|choice| choice["index"].as_u64().unwrap_or(0) == 0) {
            let delta = &choice["delta"];
            let text = |name: &str| delta[name].as_str().filter(|text| !text.is_empty());
            if let Some(text) = text("reasoning_content").or_else(|| text("reasoning")) {
                self.text("reasoning_text", text);
            }
            if let Some(text) = text("content") {
                self.text("output_text", text);
            }
            if let Some(text) = text("refusal") {
                self.text("refusal", text);
            }
            for (i, call) in delta["tool_calls"].as_array().into_iter().flatten().enumerate() {
                self.call(call["index"].as_u64().unwrap_or(i as u64), call);
            }
            if let Some(reason) = choice["finish_reason"].as_str() {
                self.finish = Some(reason.to_owned());
            }
        }
    }

    fn open(&mut self, item: Value) -> usize {
        let output_index = self.response["output"].as_array().map_or(0, Vec::len);
        self.emit(
            "response.output_item.added",
            json!({"output_index": output_index, "item": item}),
        );
        if let Some(output) = self.response["output"].as_array_mut() {
            output.push(item);
        }
        output_index
    }

    /// Adds a text to the part of this type.
    fn text(&mut self, kind: &'static str, delta: &str) {
        let is_reasoning = kind == "reasoning_text";
        let holder = if is_reasoning { &mut self.reasoning } else { &mut self.message };
        let mut item = match holder.take() {
            Some(item) => item,
            None => {
                let output_index = self.open(if is_reasoning {
                    json!({"type": "reasoning", "id": new_id("rs"), "summary": [], "content": [],
                        "status": "in_progress"})
                } else {
                    json!({"type": "message", "id": new_id("msg"), "role": "assistant",
                        "status": "in_progress", "content": []})
                });
                Item { output_index, parts: Vec::new() }
            }
        };
        let index = item.output_index;
        let content_index = match item.parts.iter().position(|part| *part == kind) {
            Some(content_index) => content_index,
            None => {
                let part = new_part(kind);
                let mut fields = self.position(index, item.parts.len());
                fields["part"] = part.clone();
                self.emit("response.content_part.added", fields);
                if let Some(parts) = self.response["output"][index]["content"].as_array_mut() {
                    parts.push(part);
                }
                item.parts.push(kind);
                item.parts.len() - 1
            }
        };
        let field = text_field(kind);
        if let Value::String(text) =
            &mut self.response["output"][index]["content"][content_index][field]
        {
            text.push_str(delta);
        }
        let mut fields = self.position(index, content_index);
        fields["delta"] = json!(delta);
        if kind == "output_text" {
            fields["logprobs"] = json!([]);
        }
        self.emit(&format!("response.{kind}.delta"), fields);
        *(if is_reasoning { &mut self.reasoning } else { &mut self.message }) = Some(item);
    }

    fn position(&self, output_index: usize, content_index: usize) -> Value {
        json!({
            "item_id": self.response["output"][output_index]["id"],
            "output_index": output_index,
            "content_index": content_index,
        })
    }

    fn call(&mut self, number: u64, call: &Value) {
        let function = &call["function"];
        let index = match self.calls.get(&number) {
            Some(item) => item.output_index,
            None => {
                let id = call["id"].as_str().map_or_else(|| new_id("call"), str::to_owned);
                let name = function["name"].as_str().unwrap_or_default();
                let mut item = json!({
                    "type": "function_call",
                    "id": new_id("fc"),
                    "call_id": id,
                    "name": name,
                    "arguments": "",
                    "status": "in_progress",
                });
                if let Some((namespace, name)) = self.namespaces.get(name) {
                    item["namespace"] = json!(namespace);
                    item["name"] = json!(name);
                }
                let output_index = self.open(item);
                self.calls.insert(number, Item { output_index, parts: Vec::new() });
                output_index
            }
        };
        if let Some(delta) = function["arguments"].as_str().filter(|delta| !delta.is_empty()) {
            self.arguments(index, delta);
        }
    }

    fn arguments(&mut self, index: usize, delta: &str) {
        let item = &mut self.response["output"][index];
        if let Value::String(arguments) = &mut item["arguments"] {
            arguments.push_str(delta);
        }
        let fields = json!({"item_id": item["id"], "output_index": index, "delta": delta});
        self.emit("response.function_call_arguments.delta", fields);
    }

    /// Ends all the items, then the response.
    fn end(&mut self) {
        if self.ended {
            return;
        }
        let incomplete = match self.finish.as_deref() {
            None => {
                let message = "The response of the provider was interrupted";
                return self.fail(message, "server_error");
            }
            Some("length") => Some("max_output_tokens"),
            Some("content_filter") => Some("content_filter"),
            Some(_) => None,
        };
        let status = if incomplete.is_some() { "incomplete" } else { "completed" };
        for index in 0..self.response["output"].as_array().map_or(0, Vec::len) {
            self.close(index, status);
        }
        self.ended = true;
        self.response["status"] = json!(status);
        if let Some(reason) = incomplete {
            self.response["incomplete_details"] = json!({"reason": reason});
        }
        self.emit(&format!("response.{status}"), json!({"response": self.response}));
    }

    fn close(&mut self, index: usize, status: &str) {
        if self.response["output"][index]["type"] == "function_call" {
            // Some models send nothing for a tool without parameters.
            if self.response["output"][index]["arguments"] == "" && status == "completed" {
                self.arguments(index, "{}");
            }
            let item = &self.response["output"][index];
            let fields = json!({"item_id": item["id"], "output_index": index,
                "name": item["name"], "arguments": item["arguments"]});
            self.emit("response.function_call_arguments.done", fields);
        } else {
            let parts = self.response["output"][index]["content"].as_array().cloned();
            for (content_index, part) in parts.into_iter().flatten().enumerate() {
                let kind = part["type"].as_str().unwrap_or_default().to_owned();
                let field = text_field(&kind);
                let mut fields = self.position(index, content_index);
                fields[field] = part[field].clone();
                if kind == "output_text" {
                    fields["logprobs"] = json!([]);
                }
                self.emit(&format!("response.{kind}.done"), fields);
                let mut fields = self.position(index, content_index);
                fields["part"] = part;
                self.emit("response.content_part.done", fields);
            }
        }
        let item = &mut self.response["output"][index];
        item["status"] = json!(status);
        let fields = json!({"output_index": index, "item": item});
        self.emit("response.output_item.done", fields);
    }

    fn fail(&mut self, message: &str, code: &str) {
        if self.ended {
            return;
        }
        self.start();
        self.ended = true;
        self.response["status"] = json!("failed");
        self.response["error"] = json!({"code": code, "message": message});
        self.emit("response.failed", json!({"response": self.response}));
    }
}

fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::new_v4().simple())
}

fn text_field(kind: &str) -> &'static str {
    if kind == "refusal" { "refusal" } else { "text" }
}

fn new_part(kind: &str) -> Value {
    match kind {
        "output_text" => json!({"type": kind, "text": "", "annotations": [], "logprobs": []}),
        _ => json!({"type": kind, text_field(kind): ""}),
    }
}

fn usage_from_chat(usage: &Value) -> Value {
    let get = |pointer: &str| usage.pointer(pointer).and_then(Value::as_u64).unwrap_or(0);
    let (input, output) = (get("/prompt_tokens"), get("/completion_tokens"));
    json!({
        "input_tokens": input,
        "input_tokens_details": {
            "cached_tokens": get("/prompt_tokens_details/cached_tokens"),
            "cache_write_tokens": get("/prompt_tokens_details/cache_write_tokens"),
        },
        "output_tokens": output,
        "output_tokens_details": {
            "reasoning_tokens": get("/completion_tokens_details/reasoning_tokens"),
        },
        "total_tokens": input + output,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOOLS: &str = include_str!("../../tests/fixtures/streams/openai_tools.sse");
    const DEEPSEEK: &str = include_str!("../../tests/fixtures/streams/deepseek.sse");

    fn chat(request: Value) -> Value {
        request_to_chat(&request, "max_completion_tokens").unwrap().0
    }

    fn error(request: Value) -> String {
        request_to_chat(&request, "max_tokens").err().expect("must be refused").to_string()
    }

    fn echo() -> Echo {
        Echo::new(&json!({}), Namespaces::new())
    }

    /// Converts a stream cut in pieces of `size` bytes.
    fn events(stream: &str, size: usize) -> Vec<Value> {
        let mut converter = Events::new(echo());
        let mut out = Vec::new();
        for chunk in stream.as_bytes().chunks(size) {
            let chunk = converter.push(Some(Bytes::copy_from_slice(chunk)), false).unwrap();
            out.extend(chunk.unwrap_or_default());
        }
        out.extend(converter.push(None, true).unwrap().unwrap_or_default());
        let out = String::from_utf8(out).unwrap();
        let events: Vec<Value> = out
            .split_terminator("\n\n")
            .filter_map(|event| event.strip_prefix("event: ")?.split_once("\ndata: "))
            .map(|(name, data)| {
                let data: Value = serde_json::from_str(data).unwrap();
                assert_eq!(data["type"], name);
                data
            })
            .collect();
        for (i, event) in events.iter().enumerate() {
            assert_eq!(event["sequence_number"], i);
        }
        events
    }

    #[test]
    fn requests_are_converted() {
        let request = json!({
            "model": "m", "instructions": "Be brief", "stream": true, "store": false,
            "max_output_tokens": 9, "temperature": 0.5, "background": false,
            "include": ["reasoning.encrypted_content"], "prompt_cache_key": "k",
            "metadata": {"a": "b"}, "parallel_tool_calls": false,
            "reasoning": {"effort": "low", "summary": "auto"},
            "text": {"verbosity": "medium", "format": {
                "type": "json_schema", "name": "n", "schema": {"type": "object"}, "strict": true}},
            "tools": [{"type": "function", "name": "f", "description": null, "strict": false,
                "parameters": {"type": "object"}}],
            "tool_choice": {"type": "function", "name": "f"},
            "input": [
                {"role": "developer", "content": "Rules"},
                {"role": "user", "content": [{"type": "input_text", "text": "Hi"},
                    {"type": "input_image", "image_url": "https://a.eu/i.png", "detail": "auto"}]},
                {"type": "reasoning", "id": "rs_1", "summary": [], "content": [
                    {"type": "reasoning_text", "text": "Hmm"}]},
                {"type": "message", "id": "msg_1", "status": "completed", "role": "assistant",
                    "content": [{"type": "output_text", "text": "OK", "annotations": []}]},
                {"type": "function_call", "id": "fc_1", "call_id": "a", "name": "f",
                    "arguments": "{}", "status": "completed"},
                {"type": "function_call", "call_id": "b", "name": "f", "arguments": "{}"},
                {"type": "function_call_output", "call_id": "a", "output": "1"},
                {"type": "function_call_output", "call_id": "b", "output": [
                    {"type": "input_text", "text": "2"}]},
            ],
        });
        let call = |id: &str| json!({"id": id, "type": "function", "function": {"name": "f", "arguments": "{}"}});
        assert_eq!(
            chat(request),
            json!({
                "model": "m", "stream": true, "stream_options": {"include_usage": true},
                "max_completion_tokens": 9, "temperature": 0.5, "parallel_tool_calls": false,
                "reasoning_effort": "low", "verbosity": "medium",
                "response_format": {"type": "json_schema", "json_schema": {
                    "name": "n", "schema": {"type": "object"}, "strict": true}},
                "tools": [{"type": "function", "function": {
                    "name": "f", "strict": false, "parameters": {"type": "object"}}}],
                "tool_choice": {"type": "function", "function": {"name": "f"}},
                "messages": [
                    {"role": "system", "content": "Be brief"},
                    {"role": "system", "content": "Rules"},
                    {"role": "user", "content": [{"type": "text", "text": "Hi"},
                        {"type": "image_url",
                            "image_url": {"url": "https://a.eu/i.png", "detail": "auto"}}]},
                    {"role": "assistant", "content": "OK", "reasoning_content": "Hmm",
                        "tool_calls": [call("a"), call("b")]},
                    {"role": "tool", "tool_call_id": "a", "content": "1"},
                    {"role": "tool", "tool_call_id": "b", "content": "2"},
                ],
            })
        );
        let request = json!({"model": "m", "input": "Hi", "tool_choice": "auto", "tools": [],
            "parallel_tool_calls": true});
        let messages = json!([{"role": "user", "content": "Hi"}]);
        assert_eq!(chat(request), json!({"model": "m", "messages": messages}));
    }

    #[test]
    fn what_has_no_equivalent_is_refused() {
        for (field, value) in [
            ("previous_response_id", json!("resp_1")),
            ("conversation", json!("conv_1")),
            ("store", json!(true)),
            ("background", json!(true)),
            ("truncation", json!("auto")),
            ("include[0]", json!(["file_search_call.results"])),
            ("tools[0].type", json!([{"type": "web_search"}])),
            ("input[0].type", json!([{"type": "web_search_call", "id": "w"}])),
            ("input[0]", json!([{"type": "item_reference", "id": "msg_1"}])),
            (
                "input[0].content[0].file_id",
                json!([{"role": "user", "content": [
                {"type": "input_image", "file_id": "f"}]}]),
            ),
            ("unknown", json!(1)),
        ] {
            let mut request = json!({"model": "m", "input": "Hi"});
            request[field.split('[').next().unwrap()] = value;
            let error = error(request);
            assert!(error.starts_with(&format!("{field}: ")), "{field}: {error}");
        }
        assert_eq!(error(json!({"model": "m"})), "input: missing");
    }

    #[test]
    fn streams_are_converted() {
        let all = events(TOOLS, 7);
        let kinds: Vec<_> = all.iter().map(|event| event["type"].as_str().unwrap()).collect();
        assert_eq!(
            kinds,
            [
                "response.created",
                "response.in_progress",
                "response.output_item.added",
                "response.function_call_arguments.delta",
                "response.function_call_arguments.delta",
                "response.output_item.added",
                "response.function_call_arguments.delta",
                "response.function_call_arguments.done",
                "response.output_item.done",
                "response.function_call_arguments.done",
                "response.output_item.done",
                "response.completed",
            ]
        );
        let response = &all.last().unwrap()["response"];
        let (first, second) = (&response["output"][0], &response["output"][1]);
        assert_eq!((&first["call_id"], &first["name"]), (&json!("call_a"), &json!("get_weather")));
        assert_eq!(first["arguments"], r#"{"city":"Orléans"}"#);
        assert_eq!((&second["arguments"], &second["status"]), (&json!("{}"), &json!("completed")));
        assert_eq!(response["usage"]["total_tokens"], 99);
        assert_eq!(all[8]["item"], *first);

        let all = events(DEEPSEEK, 1000);
        let response = &all.last().unwrap()["response"];
        assert_eq!(response["model"], "deepseek-flash");
        assert_eq!(response["output"][0]["type"], "reasoning");
        for (index, kind) in [(0, "reasoning_text"), (1, "output_text")] {
            let deltas = all.iter().filter(|e| e["type"] == format!("response.{kind}.delta"));
            let text: String = deltas.map(|event| event["delta"].as_str().unwrap()).collect();
            assert!(!text.is_empty());
            assert_eq!(response["output"][index]["content"][0]["text"], text);
        }
    }

    #[test]
    fn unfinished_streams_have_a_status() {
        let last = |stream: &str| {
            let all = events(stream, 1000);
            let ends = all.iter().filter(|e| e["response"]["status"] != "in_progress");
            assert_eq!(ends.filter(|e| e.get("response").is_some()).count(), 1, "{all:#?}");
            all.last().unwrap()["response"].clone()
        };
        let text = |finish: Value| {
            let choice = json!({"index": 0, "delta": {"content": "Hi"}, "finish_reason": finish});
            format!("data: {}\n\n", json!({"model": "m", "choices": [choice]}))
        };
        let response = last(&text(json!("length")));
        assert_eq!(response["status"], "incomplete");
        assert_eq!(response["incomplete_details"]["reason"], "max_output_tokens");
        assert_eq!(response["output"][0]["status"], "incomplete");
        assert_eq!(last(&text(Value::Null))["error"]["code"], "server_error");
        let error = r#"data: {"error": {"message": "Slow down", "code": "rate_limit_exceeded"}}"#;
        let response = last(&format!("{error}\n\ndata: [DONE]\n\n"));
        assert_eq!(response["status"], "failed");
        assert_eq!(
            response["error"],
            json!({"code": "rate_limit_exceeded", "message": "Slow down"})
        );
    }

    #[test]
    fn complete_responses_are_converted() {
        let chat = json!({
            "model": "m",
            "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
                "role": "assistant", "content": "Let me see", "refusal": null, "tool_calls": [
                    {"id": "a", "type": "function", "function": {"name": "f", "arguments": ""}}]}}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 5,
                "prompt_tokens_details": {"cached_tokens": 2}},
        });
        let echo =
            Echo::new(&json!({"temperature": 0.5, "metadata": {"a": "b"}}), Namespaces::new());
        let response = response_from_chat(chat, echo);
        assert_eq!(response["object"], "response");
        assert_eq!((&response["status"], &response["store"]), (&json!("completed"), &json!(false)));
        assert_eq!(
            (&response["temperature"], &response["metadata"]["a"]),
            (&json!(0.5), &json!("b"))
        );
        assert_eq!(response["output"][0]["content"][0]["text"], "Let me see");
        assert_eq!(response["output"][1]["arguments"], "{}");
        assert_eq!(response["usage"]["input_tokens_details"]["cached_tokens"], 2);
        assert_eq!(response["usage"]["total_tokens"], 8);
    }

    #[test]
    fn namespaces_are_restored() {
        let member = json!({"type": "function", "name": "wait", "parameters": {}});
        let namespace = json!({"type": "namespace", "name": "agents", "tools": [member]});
        let input = json!([{"type": "function_call", "namespace": "agents", "name": "wait",
            "call_id": "a", "arguments": "{}"}]);
        let request = json!({"model": "m", "input": input, "tools": [namespace, member]});
        let (chat, echo) = request_to_chat(&request, "max_tokens").unwrap();
        assert_eq!(chat["tools"][0]["function"]["name"], "agents__wait");
        assert_eq!(chat["tools"][1]["function"]["name"], "wait");
        assert_eq!(chat["messages"][0]["tool_calls"][0]["function"]["name"], "agents__wait");

        let call = |name: &str| json!({"id": name, "function": {"name": name, "arguments": "{}"}});
        let calls = json!([call("agents__wait"), call("wait")]);
        let chat = json!({"choices": [{"message": {"tool_calls": calls}}]});
        let output = response_from_chat(chat, echo)["output"].take();
        assert_eq!(
            (&output[0]["namespace"], &output[0]["name"]),
            (&json!("agents"), &json!("wait"))
        );
        assert_eq!((output[1].get("namespace"), &output[1]["name"]), (None, &json!("wait")));

        let twice = json!({"model": "m", "input": "Hi", "tools": [member, member]});
        assert_eq!(error(twice), "tools: two tools are named \"wait\"");
    }
}
