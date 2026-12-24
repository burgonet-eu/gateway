// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Encryption of the accounts in the database.
use crate::crypto::{self, KEY_BYTES};
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};

/// AES-256-GCM, with a random nonce for each write.
pub struct Vault([u8; KEY_BYTES]);

/// What a row is about. It is authenticated: a row can't be moved to another
/// user or server.
fn context(server: &str, user: &str) -> Vec<u8> {
    let mut context = b"burgonet mcp account v1".to_vec();
    for part in [server, user] {
        context.extend((part.len() as u64).to_be_bytes());
        context.extend(part.as_bytes());
    }
    context
}

impl Vault {
    /// `key`: 32 random bytes in base64.
    pub fn new(key: &str) -> Result<Self> {
        // The errors must not contain the key.
        let key = STANDARD.decode(key.trim()).ok().and_then(|key| key.try_into().ok());
        key.map(Self).context("must be 32 random bytes in base64: openssl rand -base64 32")
    }

    pub fn seal(&self, server: &str, user: &str, content: &[u8]) -> Result<Vec<u8>> {
        crypto::seal(&self.0, &context(server, user), content)
    }

    /// Fails if the key is not the right one, or if the row has been changed or moved.
    pub fn open(&self, server: &str, user: &str, row: &[u8]) -> Result<Vec<u8>> {
        crypto::open(&self.0, &context(server, user), row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_bound_to_their_user_and_server() {
        let vault = Vault::new(&STANDARD.encode([7; 32])).unwrap();
        let row = vault.seal("mail", "alice", b"token").unwrap();
        assert_eq!(vault.open("mail", "alice", &row).unwrap(), b"token");
        assert!(!row.windows(5).any(|part| part == b"token"));
        assert_ne!(row, vault.seal("mail", "alice", b"token").unwrap());
        for (server, user) in [("mail", "bob"), ("files", "alice"), ("mai", "lalice"), ("", "")] {
            assert!(vault.open(server, user, &row).is_err(), "{server} {user}");
        }
        for i in 0..row.len() {
            let mut changed = row.clone();
            changed[i] ^= 1;
            assert!(vault.open("mail", "alice", &changed).is_err(), "{i}");
            assert!(vault.open("mail", "alice", &row[..i]).is_err(), "{i}");
        }
        let other = Vault::new(&STANDARD.encode([8; 32])).unwrap();
        assert!(other.open("mail", "alice", &row).is_err());
    }

    #[test]
    fn weak_keys_are_refused() {
        let long = STANDARD.encode([7; 33]);
        for key in ["", "secret-password", &STANDARD.encode([7; 16]), &long] {
            let error = Vault::new(key).err().unwrap().to_string();
            assert!(key.is_empty() || !error.contains(key));
        }
    }
}
