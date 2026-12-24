// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::storage::{Storage, TokenRecord};
use crate::tokens;
use anyhow::{Context, Result};
use log::{info, warn};
use redb::{
    Database, DatabaseError, Key, ReadTransaction, ReadableDatabase, ReadableTable,
    ReadableTableMetadata, Table, TableDefinition, TableError, Value, WriteTransaction,
};
use std::fs;
use std::path::{Path, PathBuf};

/// Id, prefix, user, creation and expiry (seconds since the epoch) of a token.
pub type StoredToken<'a> = (&'a str, &'a str, &'a str, Option<i64>, Option<i64>);

/// SHA-256 of a token -> what is known about it.
pub const TOKENS: TableDefinition<&[u8; 32], StoredToken<'static>> =
    TableDefinition::new("token_hashes");
pub const GROUPS: TableDefinition<&str, &str> = TableDefinition::new("groups");
/// User -> time of the token that gave them, groups of the identity provider.
pub const PROVIDER_GROUPS: TableDefinition<&str, (u64, &str)> =
    TableDefinition::new("provider_groups");
/// Usage of each user, all models together, e.g. `H:2025012917:alice:in`.
pub const USAGE: TableDefinition<&str, u64> = TableDefinition::new("usage");
/// Period (e.g. `H:2025012917`), kind of owner (`user` or `group`), owner, model
/// -> input and output tokens.
pub const MODEL_USAGE: TableDefinition<(&str, &str, &str, &str), (u64, u64)> =
    TableDefinition::new("model_usage");
/// Same keys -> cost, in billionths of the currency. Computed at the time of the
/// requests, so it doesn't change with the prices.
pub const MODEL_COST: TableDefinition<(&str, &str, &str, &str), u64> =
    TableDefinition::new("model_cost");
/// Server, part and name -> definitions, in JSON. See [`crate::mcp::definitions`].
pub const MCP_DEFINITIONS: TableDefinition<(&str, &str, &str), &[u8]> =
    TableDefinition::new("mcp_definitions");

/// Server and user -> account, encrypted. See [`crate::mcp::accounts`].
pub const MCP_ACCOUNTS: TableDefinition<(&str, &str), &[u8]> = TableDefinition::new("mcp_accounts");

/// Token -> user, before version 0.3.
const PLAINTEXT_TOKENS: TableDefinition<&str, &str> = TableDefinition::new("tokens");

/// Opens (or creates) the database and makes sure all tables exist.
///
/// Older databases are backed up, then migrated:
/// - versions <= 0.1 use a file format that current redb versions refuse to open
/// - versions <= 0.2 store the tokens in plaintext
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
    create_tables(&db)?;

    if !has_plaintext_tokens(&db)? {
        return Ok(db);
    }
    drop(db);
    hash_tokens(path).context("Unable to hash the tokens of the database")?;
    let db = Database::create(path)?;
    create_tables(&db)?;
    Ok(db)
}

fn create_tables(db: &Database) -> Result<()> {
    let txn = db.begin_write()?;
    txn.open_table(TOKENS)?;
    txn.open_table(GROUPS)?;
    txn.open_table(PROVIDER_GROUPS)?;
    txn.open_table(USAGE)?;
    txn.open_table(MODEL_USAGE)?;
    txn.open_table(MODEL_COST)?;
    txn.open_table(MCP_DEFINITIONS)?;
    txn.open_table(MCP_ACCOUNTS)?;
    txn.commit()?;
    Ok(())
}

fn has_plaintext_tokens(db: &Database) -> Result<bool> {
    match db.begin_read()?.open_table(PLAINTEXT_TOKENS) {
        Ok(table) => Ok(!table.is_empty()?),
        Err(TableError::TableDoesNotExist(_)) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Copies the database, unless an earlier backup exists: it may be the only good copy.
fn back_up(path: &Path, suffix: &str) -> Result<PathBuf> {
    let backup = with_suffix(path, suffix);
    if !backup.exists() {
        // An interrupted copy must not be taken for a backup.
        let partial = with_suffix(&backup, ".partial");
        fs::copy(path, &partial)
            .and_then(|_| fs::File::open(&partial)?.sync_all())
            .and_then(|_| fs::rename(&partial, &backup))
            .with_context(|| format!("Unable to back up database to {}", backup.display()))?;
    }
    Ok(backup)
}

fn upgrade(path: &Path) -> Result<()> {
    let backup = back_up(path, ".v2.bak")?;
    let mut db = redb2::Database::open(path).context("Unable to open the old database")?;
    db.upgrade().context("Unable to upgrade the old database")?;
    warn!("Database upgraded, previous version kept in {}", backup.display());
    Ok(())
}

/// Replaces the database by a copy where tokens are hashed.
///
/// Deleting the tokens in place would leave them readable in the free pages of
/// the file. The original is untouched until it is atomically replaced, so an
/// interrupted migration starts again.
fn hash_tokens(path: &Path) -> Result<()> {
    // Replace the database itself, not a link to it.
    let path = &fs::canonicalize(path)?;
    let backup = back_up(path, ".plaintext-tokens.bak")?;

    let new_path = with_suffix(path, ".new");
    if new_path.exists() {
        fs::remove_file(&new_path)?;
    }
    let count = {
        let old = Database::create(path)?;
        let new = Database::create(&new_path)?;
        let from = old.begin_read()?;
        let to = new.begin_write()?;
        copy_table(&from, &to, GROUPS)?;
        copy_table(&from, &to, USAGE)?;
        copy_table(&from, &to, MODEL_USAGE)?;
        copy_table(&from, &to, MODEL_COST)?;
        copy_table(&from, &to, MCP_DEFINITIONS)?;
        copy_table(&from, &to, MCP_ACCOUNTS)?;
        copy_table(&from, &to, TOKENS)?;
        let plaintext = from.open_table(PLAINTEXT_TOKENS)?;
        {
            let mut hashed = to.open_table(TOKENS)?;
            for entry in plaintext.iter()? {
                let (token, user) = entry?;
                let (hash, token) = tokens::new(token.value(), user.value(), None, None);
                insert_token(&mut hashed, &hash, &token)?;
            }
        }
        to.commit()?;
        plaintext.len()?
    };
    fs::set_permissions(&new_path, fs::metadata(path)?.permissions())?;
    fs::rename(&new_path, path)
        .with_context(|| format!("Unable to replace database {}", path.display()))?;
    warn!(
        "{count} tokens hashed. The previous database still contains them in plaintext: \
         delete {} (and any .v2.bak) once you have checked that they work",
        backup.display()
    );
    Ok(())
}

/// Replaces the previous token if there is one.
pub fn insert_token(
    table: &mut Table<&'static [u8; 32], StoredToken<'static>>,
    hash: &[u8; 32],
    token: &TokenRecord,
) -> Result<()> {
    let TokenRecord { id, prefix, user, created, expires } = token;
    table.insert(hash, (id.as_str(), prefix.as_str(), user.as_str(), *created, *expires))?;
    Ok(())
}

fn copy_table<K: Key + 'static, V: Value + 'static>(
    from: &ReadTransaction,
    to: &WriteTransaction,
    definition: TableDefinition<K, V>,
) -> Result<()> {
    let source = from.open_table(definition)?;
    let mut target = to.open_table(definition)?;
    for entry in source.iter()? {
        let (key, value) = entry?;
        target.insert(key.value(), value.value())?;
    }
    Ok(())
}

const DEV_TOKEN: &str = "your_token_here";

/// Inserts the token and group used by the documentation and the tests.
pub async fn populate_dev_data(storage: &dyn Storage) -> Result<()> {
    let (hash, token) = tokens::new(DEV_TOKEN, "alice", None, None);
    if storage.token(&hash).await?.is_none() {
        storage.insert_tokens(vec![(hash, token)], None).await?;
    }
    storage.set_groups([("alice".to_owned(), "admin, it, hr".to_owned())].into()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::FileStorage;
    use chrono::Utc;

    const SECRET: &str = "plaintext-token-0123456789abcdef";

    /// Database of version 0.2, with one token and some usage.
    fn create_old_database(path: &Path) {
        let db = Database::create(path).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(PLAINTEXT_TOKENS).unwrap().insert(SECRET, "alice").unwrap();
        txn.open_table(GROUPS).unwrap().insert("alice", "it").unwrap();
        txn.open_table(USAGE).unwrap().insert("m:202612:alice:in", 42).unwrap();
        txn.commit().unwrap();
    }

    fn contains_secret(path: &Path) -> bool {
        fs::read(path).unwrap().windows(SECRET.len()).any(|w| w == SECRET.as_bytes())
    }

    #[tokio::test]
    async fn plaintext_tokens_are_hashed_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.redb");
        create_old_database(&path);
        // Left by an interrupted migration
        fs::write(dir.path().join("data.redb.new"), "partial").unwrap();

        let mut ids = Vec::new();
        for _ in 0..2 {
            let storage = FileStorage::open(&path).unwrap();
            let user = tokens::find_user(&storage, SECRET, Utc::now()).await.unwrap();
            assert_eq!(user.as_deref(), Some("alice"));
            assert_eq!(storage.list_usage("m:").await.unwrap().totals["m:202612:alice:in"], 42);
            assert_eq!(storage.groups("alice").await.unwrap().own, "it");
            let tokens = tokens::list(&storage).await.unwrap();
            assert_eq!(tokens.len(), 1);
            assert_eq!(tokens[0].created_at, None);
            ids.push(tokens[0].id.clone());
        }
        assert_eq!(ids[0], ids[1], "the second start must not migrate again");
        assert!(!contains_secret(&path));
        assert!(contains_secret(&dir.path().join("data.redb.plaintext-tokens.bak")));
        assert!(!dir.path().join("data.redb.new").exists());
    }

    #[cfg(unix)]
    #[test]
    fn migration_keeps_links_and_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (path, link) = (dir.path().join("data.redb"), dir.path().join("link.redb"));
        create_old_database(&path);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&path, &link).unwrap();

        drop(open(&link).unwrap());
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(!contains_secret(&path));
        for name in ["data.redb", "data.redb.plaintext-tokens.bak"] {
            let mode = fs::metadata(dir.path().join(name)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
    }
}
