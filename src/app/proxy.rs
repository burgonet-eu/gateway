// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

//! Entry point of the requests, and reload of the configuration on SIGHUP.
use super::gateway::{BurgonetGateway, GatewayContext};
use crate::config::ServerConf;
use anyhow::{Context, Result};
use async_trait::async_trait;
use log::{error, info, warn};
use pingora::prelude::{Error, ErrorType, HttpPeer, ProxyHttp, Session};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};
use tokio::signal::unix::{SignalKind, signal};

/// Gives each request the current configuration, that it keeps until its end.
#[derive(Clone)]
pub struct Proxy(Arc<RwLock<Arc<BurgonetGateway>>>);

impl Proxy {
    pub fn new(gateway: BurgonetGateway) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(gateway))))
    }

    fn current(&self) -> Arc<BurgonetGateway> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn replace(&self, gateway: BurgonetGateway) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(gateway);
    }
}

#[async_trait]
impl ProxyHttp for Proxy {
    type CTX = GatewayContext;

    fn new_ctx(&self) -> Self::CTX {
        GatewayContext::new(self.current())
    }

    /// Answers all the requests.
    ///
    /// Pingora could forward them itself, but it only keeps the first 64 KB of a
    /// request to send it again to another provider.
    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> pingora::Result<bool> {
        let gateway = ctx.gateway.clone();
        // Boxed: the nested futures are too deep for the compiler.
        Box::pin(gateway.answer(session, ctx)).await?;
        Ok(true)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> pingora::Result<Box<HttpPeer>> {
        Error::e_explain(ErrorType::InternalError, "Requests are answered by request_filter")
    }

    async fn logging(&self, session: &mut Session, _e: Option<&Error>, ctx: &mut Self::CTX) {
        let status = session.response_written().map_or(0, |resp| resp.status.as_u16());
        info!("{} response code: {status}", self.request_summary(session, ctx));
        let gateway = ctx.gateway.clone();
        gateway.record(session, ctx, status).await;
    }
}

/// Reads the configuration again when the process receives SIGHUP.
pub struct Reloader {
    pub path: PathBuf,
    /// Configuration of the start, which still applies to the other services.
    pub started: Arc<ServerConf>,
    pub proxy: Proxy,
}

impl Reloader {
    fn reload(&self) -> Result<()> {
        let conf = ServerConf::from_file(&self.path)?;
        let ignored = conf.changes_needing_restart(&self.started);
        let conf = conf.reloadable_over(&self.started);
        conf.check().context("With the settings that need a restart")?;
        conf.warn_impersonation();
        let models = conf.models.len();
        self.proxy.replace(self.proxy.current().with_conf(conf)?);
        info!("Configuration reloaded with {models} models");
        if !ignored.is_empty() {
            warn!("⚠️ Restart to apply the changes of: {} ⚠️", ignored.join(", "));
        }
        Ok(())
    }
}

#[async_trait]
impl BackgroundService for Reloader {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut hangup = match signal(SignalKind::hangup()) {
            Ok(hangup) => hangup,
            Err(e) => return error!("The configuration can't be reloaded: {e}"),
        };
        loop {
            tokio::select! {
                _ = hangup.recv() => {}
                _ = shutdown.changed() => return,
            }
            let reloader = Self {
                path: self.path.clone(),
                started: self.started.clone(),
                proxy: self.proxy.clone(),
            };
            // Waits for the PII services.
            let result = tokio::task::spawn_blocking(move || reloader.reload()).await;
            if let Err(e) = result.map_err(Into::into).and_then(|result| result) {
                error!("Configuration not reloaded, the previous one is kept: {e:#}");
            }
        }
    }
}
