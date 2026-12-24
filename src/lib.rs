// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The gateway as a library, for the programs that add extensions to it: see
//! docs/extensions.md. Only what is exported here is meant to be used.

mod anonymize;
mod app;
mod audit;
mod auth;
mod config;
mod convert;
mod cost;
mod credentials;
mod crypto;
mod db;
mod groups;
mod mcp;
mod model_access;
mod pii;
mod pii_protection;
mod rate_limit;
mod service;
pub mod storage;
mod streaming;
mod token_limit;
mod tokens;

pub use crate::auth::GroupLookup;
pub use crate::credentials::{
    Credentials, Extensions, Renewed, RequestSigner, Settings, Token, TokenError, TokenSource,
};

use crate::app::admin::HttpAdminApp;
use crate::app::gateway::{BurgonetGateway, anonymizers};
use crate::app::mcp::Mcp;
use crate::app::proxy::{Proxy, Reloader};
use crate::audit::{Audit, Exporter};
use crate::auth::{AdminAuth, ApiTokens};
use crate::storage::{Backend, FileAudit, FileStorage, MemoryState};
use anyhow::{Context, Result, anyhow, bail};
use config::ServerConf;
use log::{info, warn};
use pingora::connectors::{ConnectorOptions, http::Connector};
use pingora::prelude::*;
use pingora::server::RunArgs;
use pingora::services::background::GenBackgroundService;
use prometheus::register_int_counter;
use std::path::Path;
use std::sync::Arc;

/// Uses `RUST_LOG` if it is set, the log4rs configuration file otherwise.
fn init_logging(conf: &ServerConf) -> Result<()> {
    if std::env::var_os("RUST_LOG").is_some() {
        env_logger::init();
    } else if Path::new(&conf.log_config_file).exists() {
        log4rs::init_file(&conf.log_config_file, Default::default())
            .with_context(|| format!("Invalid log configuration {}", conf.log_config_file))?;
    } else {
        env_logger::Builder::new().filter_level(log::LevelFilter::Info).init();
        warn!("{} not found: logging to stderr only", conf.log_config_file);
    }
    Ok(())
}

/// Before the server has its own threads.
fn block_on<T>(task: impl Future<Output = T>) -> Result<T> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    Ok(runtime.block_on(task))
}

/// Runs the gateway until it is stopped, with the arguments of the command line. The program must
/// not have started any thread before.
pub fn run(extensions: Extensions) -> Result<()> {
    // SAFETY: no other thread can read the environment at the same time.
    unsafe { std::env::set_var(pii::NO_TELEMETRY, "1") };
    let opt = Opt::parse_args();
    let conf_path =
        opt.conf.clone().ok_or_else(|| anyhow!("No configuration file provided (-c)"))?;
    let conf = Arc::new(ServerConf::from_file(&conf_path)?);
    init_logging(&conf)?;
    info!("Configuration loaded with {} models 👌", conf.models.len());

    conf.warn_impersonation();
    app::tunnel::check(&conf)?;

    let db_path = Path::new(&conf.db_filepath);
    if !db_path.exists() && Path::new("database.redb").exists() {
        warn!(
            "{} does not exist but ./database.redb does: versions before 0.2 ignored db_filepath, \
             move that file to keep your tokens and usage",
            conf.db_filepath
        );
    }
    let backend = match extensions.backend(&conf).context("storage")? {
        Some(_) if opt.daemon => bail!("storage doesn't allow --daemon"),
        Some(backend) => backend,
        None => Backend {
            storage: Arc::new(FileStorage::open(db_path)?),
            state: Arc::new(MemoryState::default()),
            audit: Arc::new(FileAudit::open(&conf.audit_directory())?),
        },
    };
    let Backend { storage, state, .. } = &backend;
    let oidc = conf.admin_auth.as_ref().and_then(|auth| auth.oidc.as_ref());
    if oidc.is_none_or(|oidc| oidc.groups_claim.is_none()) {
        block_on(storage.forget_provider_groups())??;
    }
    let directory = extensions.directory(oidc).context("admin_auth.oidc.groups_lookup")?;
    let admin_auth =
        AdminAuth::new(conf.admin_auth.as_ref(), &conf.admin_host, &backend, directory.clone())?;
    let api_tokens = match &conf.api_auth {
        Some(auth) => {
            let tokens = ApiTokens::new(auth, conf.admin_auth.as_ref(), directory.clone())
                .context("api_auth")?;
            Some(Arc::new(tokens))
        }
        None => None,
    };

    let anonymizers = anonymizers(&conf)?;
    let credentials = extensions.credentials(&conf)?;
    let secret = block_on(state.secret("mcp states"))??;
    let mcp = Arc::new(Mcp::new(&conf, &backend, &secret, directory)?);
    if let Some(accounts) = mcp.accounts() {
        block_on(accounts.change_key())??;
    }

    let audit = Arc::new(Audit::open(&conf.audit, backend.audit.clone())?);
    if conf.audit.content.is_none() {
        warn!(
            "audit.content is not set: complete prompts and responses are written in the audit \
             text log, without any limit in days. Set it to none or full, see docs/audit.md"
        );
    }

    let exporters = conf.audit.exports.iter().map(|export| {
        Exporter::new(export, audit.clone(), &extensions)
            .with_context(|| format!("audit.exports {}", export.name))
    });
    let exporters = exporters.collect::<Result<Vec<_>>>()?;

    if std::env::var("BURGONET_MODE").is_ok_and(|mode| mode == "dev") {
        warn!("🛠️ Development mode: populating database with test data 🛠️");
        block_on(db::populate_dev_data(&**storage))??;
    }

    let mut server = Server::new(opt)?;
    server.bootstrap();

    // Its thread starts with the server, which may fork before.
    server.add_service(GenBackgroundService::new("Audit".to_string(), audit.clone()));

    for exporter in exporters {
        server.add_service(GenBackgroundService::new("Export".to_string(), Arc::new(exporter)));
    }

    let proxy = Proxy::new(BurgonetGateway {
        req_metric: register_int_counter!("req_counter", "Number of requests")?,
        input_tokens: register_int_counter!("input_tokens", "Number of input tokens")?,
        output_tokens: register_int_counter!("output_tokens", "Number of output tokens")?,
        conf: conf.clone(),
        backend: backend.clone(),
        audit: audit.clone(),
        anonymizers,
        extensions: Arc::new(extensions),
        credentials,
        mcp: mcp.clone(),
        api_tokens,
        connector: Arc::new(Connector::new(Some(ConnectorOptions::from_server_conf(
            &server.configuration,
        )))),
    });
    let reloader = Reloader { path: conf_path.into(), started: conf.clone(), proxy: proxy.clone() };
    server.add_service(GenBackgroundService::new("Reload".to_string(), Arc::new(reloader)));

    let mut gateway = http_proxy_service(&server.configuration, proxy);
    gateway.add_tcp(&format!("{}:{}", conf.host, conf.port));
    server.add_service(gateway);
    info!("Gateway: http://{}:{}", conf.host, conf.port);

    let mut metrics = pingora_prometheus::prometheus_http_service();
    metrics.add_tcp(&format!("{}:{}", conf.prometheus_host, conf.prometheus_port));
    server.add_service(metrics);
    info!("Prometheus metrics: http://{}:{}", conf.prometheus_host, conf.prometheus_port);

    let mut echo = service::echo::echo_service_http();
    echo.add_tcp(&format!("{}:{}", conf.echo_host, conf.echo_port));
    server.add_service(echo);
    info!("Echo: http://{}:{}", conf.echo_host, conf.echo_port);

    let mut chat = service::chat::chat_service_http();
    chat.add_tcp(&format!("{}:{}", conf.chat_host, conf.chat_port));
    server.add_service(chat);
    info!("Chat: http://{}:{}", conf.chat_host, conf.chat_port);

    let mut admin = service::admin::admin_service_http(HttpAdminApp {
        storage: backend.storage.clone(),
        auth: admin_auth,
        currency: conf.currency.clone(),
        audit: audit.clone(),
        mcp,
    });
    admin.add_tcp(&format!("{}:{}", conf.admin_host, conf.admin_port));
    server.add_service(admin);
    info!("Admin: http://{}:{}", conf.admin_host, conf.admin_port);

    if server.configuration.daemon {
        pii::unload();
    }
    server.run(RunArgs::default());
    audit.close();
    std::process::exit(0)
}
