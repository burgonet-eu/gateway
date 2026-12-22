// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

mod anonymize;
mod app;
mod audit;
mod auth;
mod config;
mod convert;
mod cost;
mod db;
mod groups;
mod mcp;
mod model_access;
mod pii_protection;
mod rate_limit;
mod service;
mod streaming;
mod token_limit;
mod tokens;

use crate::app::admin::HttpAdminApp;
use crate::app::gateway::BurgonetGateway;
use crate::app::mcp::Mcp;
use crate::audit::Audit;
use crate::auth::{AdminAuth, is_loopback};
use anonymize::Policy;
use anyhow::{Context, Result, anyhow};
use config::ServerConf;
use log::{info, warn};
use pingora::connectors::{ConnectorOptions, http::Connector};
use pingora::prelude::*;
use pingora::server::RunArgs;
use pingora::services::background::GenBackgroundService;
use prometheus::register_int_counter;
use std::collections::HashMap;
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

fn main() -> Result<()> {
    let opt = Opt::parse_args();
    let conf_path =
        opt.conf.as_ref().ok_or_else(|| anyhow!("No configuration file provided (-c)"))?;
    let conf = Arc::new(ServerConf::from_file(conf_path)?);
    init_logging(&conf)?;
    info!("Configuration loaded with {} models 👌", conf.models.len());

    let admin_auth = AdminAuth::new(conf.admin_auth.as_ref(), &conf.admin_host)?;
    if !conf.trust_header_authentication.is_empty()
        && conf.trusted_proxies.is_none()
        && !is_loopback(&conf.host)
    {
        warn!(
            "⚠️ Any client that can reach {}:{} can impersonate a user with the headers of \
             trust_header_authentication. Set trusted_proxies ⚠️",
            conf.host, conf.port
        );
    }

    let db_path = Path::new(&conf.db_filepath);
    if !db_path.exists() && Path::new("database.redb").exists() {
        warn!(
            "{} does not exist but ./database.redb does: versions before 0.2 ignored db_filepath, \
             move that file to keep your tokens and usage",
            conf.db_filepath
        );
    }
    let db = Arc::new(db::open(db_path)?);

    let mut anonymizers = HashMap::new();
    for model in &conf.models {
        let Some(anonymization) = &model.anonymization else { continue };
        let policy = Policy::new(anonymization.clone())
            .and_then(|policy| policy.check_service().map(|()| policy))
            .with_context(|| format!("Location {}", model.location))?;
        anonymizers.insert(model.location.clone(), policy);
        for name in config::split_list(&model.fallback_models) {
            if conf.models.iter().any(|m| m.model_name == name && m.anonymization.is_none()) {
                warn!(
                    "⚠️ {} anonymizes its requests, but not its fallback model {name} ⚠️",
                    model.location
                );
            }
        }
    }

    let mcp = Arc::new(Mcp::new(&conf, db.clone())?);

    let audit = Arc::new(Audit::open(&conf.audit, &conf.audit_directory())?);
    if conf.audit.content.is_none() {
        warn!(
            "audit.content is not set: complete prompts and responses are written in the audit \
             text log, without any limit in days. Set it to none or full, see docs/audit.md"
        );
    }

    if std::env::var("BURGONET_MODE").is_ok_and(|mode| mode == "dev") {
        warn!("🛠️ Development mode: populating database with test data 🛠️");
        db::populate_dev_data(&db)?;
    }

    let mut server = Server::new(opt)?;
    server.bootstrap();

    // Its thread starts with the server, which may fork before.
    server.add_service(GenBackgroundService::new("Audit".to_string(), audit.clone()));

    let mut gateway = http_proxy_service(
        &server.configuration,
        BurgonetGateway {
            req_metric: register_int_counter!("req_counter", "Number of requests")?,
            input_tokens: register_int_counter!("input_tokens", "Number of input tokens")?,
            output_tokens: register_int_counter!("output_tokens", "Number of output tokens")?,
            conf: conf.clone(),
            db: db.clone(),
            audit: audit.clone(),
            anonymizers,
            mcp: mcp.clone(),
            connector: Connector::new(Some(ConnectorOptions::from_server_conf(
                &server.configuration,
            ))),
        },
    );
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
        db,
        auth: admin_auth,
        currency: conf.currency.clone(),
        audit: audit.clone(),
        mcp,
    });
    admin.add_tcp(&format!("{}:{}", conf.admin_host, conf.admin_port));
    server.add_service(admin);
    info!("Admin: http://{}:{}", conf.admin_host, conf.admin_port);

    server.run(RunArgs::default());
    audit.close();
    std::process::exit(0)
}
