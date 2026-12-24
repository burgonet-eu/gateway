// Copyright (c) 2026 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Where the records of the audit are written.
use anyhow::Result;
use chrono::NaiveDate;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ops::{ControlFlow, Range};

pub type Hash = [u8; 32];

/// Last id read in each chain
pub type Position = BTreeMap<u32, u64>;

/// Bodies of the request and of the response, compressed. They are empty if they are not stored.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Bodies {
    pub request: Vec<u8>,
    pub response: Vec<u8>,
}

#[derive(Debug)]
pub struct NewRecord {
    /// In microseconds since the epoch
    pub time: u64,
    /// Given by the storage the first time that it tries to write the record, and kept if it
    /// has to try again: the error may have come after the write. It is the time, or a little
    /// later: the ids of a chain always increase, and no other chain has the same ones.
    pub id: Option<u64>,
    /// In JSON
    pub record: Vec<u8>,
    pub bodies: Bodies,
}

#[derive(Debug)]
pub struct StoredRecord<'a> {
    pub chain: u32,
    pub id: u64,
    pub hash: Hash,
    pub record: &'a [u8],
}

/// Receives the records one by one, with a function that returns their bodies.
pub type Visitor<'a> =
    &'a mut dyn FnMut(&StoredRecord, &mut dyn FnMut() -> Result<Bodies>) -> Result<ControlFlow<()>>;

/// Result of the verification of the hash chains.
#[derive(Debug, Default, Serialize)]
pub struct Verification {
    pub valid: bool,
    pub records: u64,
    pub first_day: Option<NaiveDate>,
    pub last_day: Option<NaiveDate>,
    /// Last hash, or the one of each chain. Keep it elsewhere to detect that the whole chain
    /// has been rewritten.
    pub head: Option<String>,
    pub error: Option<String>,
}

/// Each record has a hash that depends on all those before it in its chain: see [`chain`]. An
/// instance of the gateway only writes in its own chain.
///
/// All the methods block, and are called outside of the async tasks.
pub trait AuditStore: Send + Sync {
    /// Writes the first records, one at least, and returns how many. They are on the disk.
    ///
    /// Always called by the same thread. After an error, it is called again with the same
    /// records, and maybe others after them.
    fn append(&self, records: &mut [NewRecord]) -> Result<usize>;

    /// Deletes the days before `first_kept`.
    fn purge(&self, today: NaiveDate, first_kept: NaiveDate) -> Result<()>;

    /// Nothing will be written any more.
    fn close(&self) {}

    /// Reads the records whose id is in this range, until the visitor stops. `bodies`: whether
    /// it may ask for them.
    fn newest_first(&self, ids: Range<u64>, bodies: bool, visit: Visitor) -> Result<()>;

    /// Reads the records after a position, in order inside each chain, until the visitor stops.
    /// `max`: it will not ask for more records.
    ///
    /// Returns where to continue: after the records for which the visitor has not stopped. At
    /// the end, it can be further than the last one, but no record can be added before.
    fn after(
        &self,
        position: &Position,
        bodies: bool,
        max: usize,
        visit: Visitor,
    ) -> Result<Position>;

    /// Checks all the chains.
    fn verify(&self) -> Result<Verification>;

    /// Returns where an export has to continue, or `None` if another instance does it. A new
    /// export starts after the records that already exist.
    ///
    /// Called at least every minute as long as this instance does the export.
    fn hold_export(&self, name: &str) -> Result<Option<Position>>;
    /// Fails if another instance does the export now.
    fn save_export(&self, name: &str, position: &Position) -> Result<()>;
    /// Another instance can do it.
    fn release_export(&self, _name: &str) {}
}

/// Hash of a record, which depends on all the previous ones.
pub fn chain(previous: &Hash, id: u64, record: &[u8], (request, response): (&[u8], &[u8])) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(previous);
    hasher.update(id.to_be_bytes());
    for part in [record, request, response] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn hex(hash: &Hash) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}
