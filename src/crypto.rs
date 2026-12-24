// Copyright (c) 2026 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! AES-256-GCM, with a random nonce for each message.
use anyhow::{Context, Result, ensure};
use openssl::rand::rand_bytes;
use openssl::symm::{Cipher, decrypt_aead, encrypt_aead};

pub const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;

/// `context` is not in the result, but has to be the same to open it.
pub fn seal(key: &[u8; KEY_BYTES], context: &[u8], content: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; NONCE_BYTES];
    rand_bytes(&mut nonce)?;
    let mut tag = [0; TAG_BYTES];
    let cipher = Cipher::aes_256_gcm();
    let sealed = encrypt_aead(cipher, key, Some(&nonce), context, content, &mut tag)?;
    Ok([&nonce[..], &tag, &sealed].concat())
}

/// Fails if the key or the context is not the right one, or if the content has been changed.
pub fn open(key: &[u8; KEY_BYTES], context: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    ensure!(sealed.len() >= NONCE_BYTES + TAG_BYTES, "too short");
    let (nonce, rest) = sealed.split_at(NONCE_BYTES);
    let (tag, sealed) = rest.split_at(TAG_BYTES);
    decrypt_aead(Cipher::aes_256_gcm(), key, Some(nonce), context, sealed, tag)
        .ok()
        .context("wrong key, or changed row")
}
