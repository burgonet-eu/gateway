// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

use anyhow::{Context, Result};
use log::{info, warn};
use redb::{Database, DatabaseError, TableDefinition};
use std::path::{Path, PathBuf};

pub const TOKENS: TableDefinition<&str, &str> = TableDefinition::new("tokens");
pub const GROUPS: TableDefinition<&str, &str> = TableDefinition::new("groups");
pub const USAGE: TableDefinition<&str, u64> = TableDefinition::new("usage");

/// Opens (or creates) the database and makes sure all tables exist.
///
/// Databases written by burgonet-gw <= 0.1 use a file format that current redb
/// versions refuse to open: they are backed up, then upgraded in place.
pub fn open(path: &Path) -> Result<Database> {
    let db = match Database::create(path) {
        Err(DatabaseError::UpgradeRequired(version)) => {
            info!("Database {} uses file format v{version}, upgrading", path.display());
            upgrade(path)?;
            Database::create(path)
        }
        other => other,
    }
    .with_context(|| format!("Unable to open database {}", path.display()))?;

    let txn = db.begin_write()?;
    txn.open_table(TOKENS)?;
    txn.open_table(GROUPS)?;
    txn.open_table(USAGE)?;
    txn.commit()?;
    Ok(db)
}

fn upgrade(path: &Path) -> Result<()> {
    let mut backup = path.as_os_str().to_owned();
    backup.push(".v2.bak");
    let backup = PathBuf::from(backup);
    // Never overwrite an earlier backup: it may be the only good copy.
    if !backup.exists() {
        std::fs::copy(path, &backup)
            .with_context(|| format!("Unable to back up database to {}", backup.display()))?;
    }

    let mut db = redb2::Database::open(path).context("Unable to open the old database")?;
    db.upgrade().context("Unable to upgrade the old database")?;
    warn!("Database upgraded, previous version kept in {}", backup.display());
    Ok(())
}

/// Inserts the token and group used by the documentation and the tests.
pub fn populate_dev_data(db: &Database) -> Result<()> {
    let txn = db.begin_write()?;
    txn.open_table(TOKENS)?.insert("your_token_here", "alice")?;
    txn.open_table(GROUPS)?.insert("alice", "admin, it, hr")?;
    txn.commit()?;
    Ok(())
}
