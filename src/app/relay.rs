// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Responses of the providers, on their way to the client.
use super::gateway::{GatewayContext, Outgoing};
use super::reply::{Api, Failure, Refusal, insert_cors_headers, send};
use super::upstream::{self, Response};
use crate::convert::responses::{self, Events};
use crate::convert::{ResponseStream, error_from_provider, response_from_provider};
use crate::streaming::{Framing, Provider, Usage, UsageMeter};
use bytes::Bytes;
use flate2::write::MultiGzDecoder;
use http::{HeaderValue, Version, header};
use log::error;
use pingora::connectors::http::Connector;
use pingora::http::ResponseHeader;
use pingora::prelude::*;
use serde_json::Value;
use std::io::Write;
use std::time::Duration;

/// Name of the model that answered, which may be a fallback.
const MODEL_HEADER: &str = "X-Burgonet-Model";

/// A client that stops reading keeps a connection to the provider busy.
pub const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Decompresses as the data comes. Some providers compress their responses
/// whatever Accept-Encoding says.
pub struct Body(Option<MultiGzDecoder<Vec<u8>>>);

impl Body {
    pub fn new(header: &ResponseHeader) -> Self {
        let gzip = header.headers.get(header::CONTENT_ENCODING).is_some_and(|v| v == "gzip");
        Self(gzip.then(|| MultiGzDecoder::new(Vec::new())))
    }

    pub fn decode(&mut self, chunk: Bytes) -> Result<Bytes> {
        let Some(decoder) = &mut self.0 else { return Ok(chunk) };
        decoder
            .write_all(&chunk)
            .and_then(|_| decoder.flush())
            .or_err(ErrorType::InvalidHTTPHeader, "Invalid gzip response")?;
        Ok(std::mem::take(decoder.get_mut()).into())
    }
}

/// Header for the client, without what the gateway sets itself.
fn client_header(response: &Response, outgoing: &Outgoing) -> Result<ResponseHeader> {
    let mut header = response.header.clone();
    header.set_version(Version::HTTP_11);
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        // We don't support h3
        "alt-svc",
    ] {
        header.remove_header(name);
    }
    if header.headers.get(header::CONTENT_ENCODING).is_some_and(|v| v == "gzip") {
        header.remove_header(&header::CONTENT_ENCODING);
    }
    insert_cors_headers(&mut header)?;
    header.insert_header(header::SERVER, "Burgonet")?;
    // Names that are not valid in a header are left out.
    if let Ok(name) = HeaderValue::from_str(&outgoing.model.model_name) {
        header.insert_header(MODEL_HEADER, name)?;
    }
    Ok(header)
}

/// Sends the response to the client, and counts its tokens in `ctx`.
pub async fn relay(
    session: &mut Session,
    ctx: &mut GatewayContext,
    api: Api,
    outgoing: Outgoing<'_>,
    response: Response,
    connector: &Connector,
) -> Result<(), Failure> {
    session.set_write_timeout(Some(CLIENT_WRITE_TIMEOUT));
    let content_type = response.header.headers.get(header::CONTENT_TYPE);
    let framing = content_type.and_then(|v| Framing::from_content_type(v.to_str().ok()?));
    match (outgoing.provider, framing) {
        (Some(provider), Some(framing)) if response.header.status.is_success() => {
            let mut stream = match api {
                Api::Native => ResponseStream::native(
                    provider,
                    framing,
                    outgoing.estimated_input,
                    outgoing.hide_usage,
                ),
                Api::OpenAi => ResponseStream::openai(
                    provider,
                    framing,
                    outgoing.estimated_input,
                    outgoing.hide_usage,
                    &outgoing.model.model_name,
                ),
            };
            let mut header = client_header(&response, &outgoing)?;
            if api == Api::OpenAi {
                header.insert_header(header::CONTENT_TYPE, "text/event-stream")?;
            }
            if let Some(filter) = outgoing.anonymized.and_then(|found| found.filter()) {
                stream = stream.with_filter(filter);
            }
            relay_stream(session, ctx, header, stream, response, connector).await
        }
        _ => relay_whole(session, ctx, api, outgoing, response, connector).await,
    }
}

/// Forwards each chunk as soon as it is received.
async fn relay_stream(
    session: &mut Session,
    ctx: &mut GatewayContext,
    mut header: ResponseHeader,
    mut stream: ResponseStream,
    mut response: Response,
    connector: &Connector,
) -> Result<(), Failure> {
    // Kept up to date: the stream can end at any time, whoever ends it.
    ctx.tally = stream.tally();
    if session.req_header().version == Version::HTTP_11 {
        header.insert_header(header::TRANSFER_ENCODING, "chunked")?;
    } else {
        session.set_keepalive(None);
    }
    // Asks nginx not to hold the chunks back.
    header.insert_header("X-Accel-Buffering", "no")?;
    let mut events = ctx.responses.take().map(Events::new);
    let mut body = Body::new(&response.header);
    session.write_response_header(Box::new(header), false).await?;
    loop {
        let chunk = tokio::select! {
            chunk = response.read() => chunk,
            gone = session.read_body_or_idle(true) => {
                return Err(client_gone(gone).into());
            }
        };
        let (chunk, end) = match chunk {
            Ok(Some(chunk)) => {
                let chunk = body.decode(chunk)?;
                ctx.audit_response(&chunk);
                (Some(chunk), Ok(false))
            }
            Ok(None) => (None, Ok(true)),
            Err(e) => (None, Err(e)),
        };
        let is_end = !matches!(end, Ok(false));
        let out = stream.push(chunk, is_end);
        ctx.tally = stream.tally();
        let out = match &mut events {
            Some(events) => out.and_then(|out| events.push(out, is_end)),
            None => out,
        };
        let out = out.map_err(|e| Error::explain(ErrorType::InvalidHTTPHeader, e.to_string()))?;
        if let Some(out) = out.filter(|out| !out.is_empty()) {
            session.write_response_body(Some(out), false).await?;
        }
        // An error closes the connection without the last chunk, so that the
        // client doesn't take what it has received for a complete response.
        if end? {
            break;
        }
    }
    response.release(connector).await;
    session.write_response_body(None, true).await?;
    Ok(())
}

pub fn client_gone(idle: Result<Option<Bytes>>) -> Box<Error> {
    let e = idle.err();
    e.unwrap_or_else(|| Error::explain(ErrorType::ConnectionClosed, "Client gone")).into_down()
}

/// Holds the response back until its tokens have been counted.
///
/// It is read to the end even if the client leaves: it is already paid for.
async fn relay_whole(
    session: &mut Session,
    ctx: &mut GatewayContext,
    api: Api,
    outgoing: Outgoing<'_>,
    mut response: Response,
    connector: &Connector,
) -> Result<(), Failure> {
    let status = response.header.status;
    let mut header = client_header(&response, &outgoing)?;
    let mut decoder = Body::new(&response.header);
    let mut body = Vec::new();
    let read = loop {
        match response.read().await.and_then(|c| c.map(|c| decoder.decode(c)).transpose()) {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => break Ok(()),
            Err(e) => break Err(e),
        }
    };
    // Vectors can't be read, and can reveal the texts.
    if !(status.is_success() && outgoing.model.is_embeddings()) {
        ctx.audit_response(&body);
    }
    let provider = outgoing.provider;
    if status.is_success() {
        if let Some(provider) = provider {
            // In case it can't be read below.
            let mut meter = UsageMeter::new(provider, outgoing.estimated_input);
            meter.observe_raw(&String::from_utf8_lossy(&body));
            ctx.tally = meter.tally();
        }
    } else {
        // The provider doesn't charge its errors.
        ctx.tally = Default::default();
    }
    if let Err(e) = read {
        error!("Response of {} interrupted: {e}", outgoing.model.location);
        let message = "The response of the provider was interrupted";
        return Err(Refusal::new(upstream::error_status(&e), "bad_response", message).into());
    }
    response.release(connector).await;

    let anonymized = outgoing.anonymized.as_ref().filter(|found| !found.is_empty());
    let body = match provider {
        Some(provider) if status.is_success() => {
            let body = complete(ctx, api, provider, outgoing, body)?;
            match ctx.responses.take() {
                Some(echo) => {
                    let chat = serde_json::from_slice(&body).map_err(Refusal::internal)?;
                    responses::response_from_chat(chat, echo).to_string().into()
                }
                None => body,
            }
        }
        Some(provider) if api == Api::OpenAi => {
            // Redirections are not followed.
            if status.as_u16() < 400 {
                header.set_status(502)?;
            }
            let mut error = error_from_provider(provider, header.status.as_u16(), &body);
            if let Some(found) = anonymized {
                found.restore(&mut error);
            }
            error.to_string().into()
        }
        _ => match (anonymized, serde_json::from_slice(&body)) {
            // It may quote the request.
            (Some(found), Ok(mut error)) => {
                found.restore(&mut error);
                error.to_string().into()
            }
            _ => Bytes::from(body),
        },
    };
    if api == Api::OpenAi {
        header.insert_header(header::CONTENT_TYPE, "application/json")?;
    }
    Ok(send(session, header, body).await?)
}

/// Counts, converts and filters a complete response.
fn complete(
    ctx: &mut GatewayContext,
    api: Api,
    provider: Provider,
    outgoing: Outgoing,
    body: Vec<u8>,
) -> Result<Bytes, Refusal> {
    let model = outgoing.model;
    // Not forwarded: a response that can't be counted would bypass the quotas.
    let refuse = |e: &str| {
        error!("Error parsing response of {}: {e}", model.location);
        Refusal::new(500, "bad_response", "Error parsing response")
    };
    let mut json: Value = serde_json::from_slice(&body).map_err(|e| refuse(&e.to_string()))?;
    let Usage { input, output, .. } = Usage::read(provider, &json);
    if input.is_none() && output.is_none() && json.get("error").is_none_or(Value::is_null) {
        return Err(refuse("missing usage"));
    }
    let mut meter = UsageMeter::new(provider, outgoing.estimated_input);
    meter.observe(&json);
    ctx.tally = meter.tally();

    let converted = api == Api::OpenAi && !provider.speaks_openai();
    if converted {
        json =
            response_from_provider(provider, &json, &model.model_name, outgoing.estimated_input)?;
    }
    if let Some(found) = outgoing.anonymized.filter(|found| !found.is_empty()) {
        found.restore(&mut json);
    } else if !converted {
        return Ok(body.into());
    }
    Ok(json.to_string().into())
}
