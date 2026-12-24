// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Records in one redb file per day (UTC), separate from the main database:
//! - a file whose records have all expired is deleted, which is immediate, gives the space
//!   back and leaves nothing readable in the free pages of a database;
//! - the metadata are searched without reading the bodies;
//! - neither the size nor the locks of the audit affect the authentication.
use super::store::{
    AuditStore, Bodies, Hash, NewRecord, Position, StoredRecord, Verification, Visitor, chain, hex,
};
use super::{FLUSH_TIMEOUT, time_of};
use anyhow::{Context, Result, anyhow};
use chrono::{NaiveDate, NaiveTime, Utc};
use log::{error, info};
use redb::backends::FileBackend;
use redb::{
    Builder, Database, DatabaseError, ReadOnlyDatabase, ReadTransaction, ReadableDatabase,
    ReadableTable, TableDefinition,
};
use std::fs::{self, OpenOptions};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// Id -> hash of the chain, and the record in JSON.
pub const RECORDS: TableDefinition<u64, (&Hash, &[u8])> = TableDefinition::new("records");
/// Id -> bodies of the request and of the response, compressed.
pub const BODIES: TableDefinition<u64, (&[u8], &[u8])> = TableDefinition::new("bodies");
/// `previous`: last hash of the previous file.
const META: TableDefinition<&str, &Hash> = TableDefinition::new("meta");

const CACHE_BYTES: usize = 32 * 1024 * 1024;
/// The only one
const CHAIN: u32 = 0;

/// An open file.
struct Day {
    date: NaiveDate,
    db: Database,
}

/// Where the chain continues.
#[derive(Default)]
struct Head {
    last_id: u64,
    /// Hash of the last record written
    hash: Hash,
}

/// Audit in a directory, that only one process can write.
pub struct FileAudit {
    directory: PathBuf,
    /// The file being written. `None` while the disk fails.
    current: RwLock<Option<Arc<Day>>>,
    head: Mutex<Head>,
}

fn create_directory(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Day of the file that contains a record.
pub fn date_of(id: u64) -> NaiveDate {
    time_of(id).date_naive()
}

/// Smaller than the ids of a day
pub fn start_of(date: NaiveDate) -> u64 {
    date.and_time(NaiveTime::MIN).and_utc().timestamp_micros().max(0) as u64
}

fn last_record(txn: &ReadTransaction) -> Result<Option<(u64, Hash)>> {
    let records = txn.open_table(RECORDS)?;
    let last = records.last()?;
    Ok(last.map(|(id, value)| (id.value(), *value.value().0)))
}

fn previous_hash(txn: &ReadTransaction) -> Result<Hash> {
    let meta = txn.open_table(META)?;
    let hash = meta.get("previous")?.ok_or_else(|| anyhow!("no previous hash"))?;
    Ok(*hash.value())
}

fn read_bodies(
    table: &impl ReadableTable<u64, (&'static [u8], &'static [u8])>,
    id: u64,
) -> Result<Bodies> {
    let bodies = table.get(id)?.map(|bodies| {
        let (request, response) = bodies.value();
        Bodies { request: request.to_vec(), response: response.to_vec() }
    });
    Ok(bodies.unwrap_or_default())
}

/// A file open to be read.
enum Reader {
    Current(Arc<Day>),
    Past(ReadOnlyDatabase),
}

impl Reader {
    fn begin_read(&self) -> Result<ReadTransaction> {
        Ok(match self {
            Reader::Current(day) => day.db.begin_read()?,
            Reader::Past(db) => db.begin_read()?,
        })
    }
}

impl FileAudit {
    /// Continues the most recent file, or starts the one of today.
    pub fn open(directory: &Path) -> Result<Self> {
        create_directory(directory)
            .with_context(|| format!("Unable to create {}", directory.display()))?;
        let audit = Self {
            directory: directory.to_owned(),
            current: RwLock::default(),
            head: Mutex::default(),
        };
        audit
            .open_latest()
            .with_context(|| format!("Unable to open the audit in {}", directory.display()))?;
        Ok(audit)
    }

    fn head(&self) -> MutexGuard<'_, Head> {
        self.head.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn open_latest(&self) -> Result<()> {
        let head = &mut self.head();
        let today = Utc::now().date_naive();
        if let Some(latest) = self.days()?.pop() {
            if latest > today {
                error!("The audit has records of {latest}, in the future: check the clock");
            }
            let day = self.open_file(latest, head)?;
            *self.current.write().unwrap() = Some(Arc::new(day));
        }
        self.open_day(today, head)?;
        Ok(())
    }

    /// Returns the file of a day, or a later one: files are never written after the next one.
    fn open_day(&self, date: NaiveDate, head: &mut Head) -> Result<Arc<Day>> {
        let current = self.current.read().unwrap().clone();
        if let Some(day) = current {
            if day.date >= date {
                return Ok(day);
            }
            info!(target: "audit", "Hash of the audit at the end of {}: {}", day.date, hex(&head.hash));
        }
        *self.current.write().unwrap() = None;
        let latest = self.days()?.pop();
        let date = latest.map_or(date, |latest| latest.max(date));
        let day = Arc::new(self.open_file(date, head)?);
        *self.current.write().unwrap() = Some(day.clone());
        Ok(day)
    }

    /// Opens a file to write in it, and continues its chain.
    fn open_file(&self, date: NaiveDate, head: &mut Head) -> Result<Day> {
        let path = self.path(date);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&path).with_context(|| format!("{}", path.display()))?;
        let db = Builder::new()
            .set_cache_size(CACHE_BYTES)
            .create_with_backend(FileBackend::new(file))
            .with_context(|| format!("{}", path.display()))?;

        let txn = db.begin_write()?;
        {
            txn.open_table(RECORDS)?;
            txn.open_table(BODIES)?;
            let mut meta = txn.open_table(META)?;
            if meta.get("previous")?.is_none() {
                meta.insert("previous", &head.hash)?;
            }
        }
        txn.commit()?;

        // The ids stay in the day of their file, even if the clock goes back.
        head.last_id = head.last_id.max(start_of(date));
        let txn = db.begin_read()?;
        match last_record(&txn)? {
            Some((id, hash)) => {
                head.last_id = head.last_id.max(id);
                head.hash = hash;
            }
            None => head.hash = previous_hash(&txn)?,
        }
        Ok(Day { date, db })
    }

    /// Writes the first records that are in the same file.
    fn write(&self, records: &[NewRecord], head: &mut Head) -> Result<usize> {
        let id_of = |record: &NewRecord| record.id.expect("record with an id");
        let day = self.open_day(date_of(id_of(&records[0])), head)?;
        let stored = last_record(&day.db.begin_read()?)?.map_or(0, |(id, _)| id);
        let records = records.iter().take_while(|record| date_of(id_of(record)) <= day.date);
        let mut hash = head.hash;
        let mut count = 0;

        let txn = day.db.begin_write()?;
        {
            let mut table = txn.open_table(RECORDS)?;
            let mut bodies = txn.open_table(BODIES)?;
            for record in records {
                count += 1;
                let id = id_of(record);
                // The commit of a previous attempt may have succeeded despite its error.
                if id <= stored {
                    continue;
                }
                let content = (&record.bodies.request[..], &record.bodies.response[..]);
                hash = chain(&hash, id, &record.record, content);
                table.insert(id, (&hash, &record.record[..]))?;
                if content != (&[], &[]) {
                    bodies.insert(id, content)?;
                }
            }
        }
        txn.commit()?;
        head.hash = hash;
        Ok(count)
    }

    pub(super) fn path(&self, date: NaiveDate) -> PathBuf {
        self.directory.join(format!("{date}.redb"))
    }

    /// Days that have a file, in order.
    pub(super) fn days(&self) -> Result<Vec<NaiveDate>> {
        let mut days = Vec::new();
        for entry in fs::read_dir(&self.directory)? {
            let name = entry?.file_name();
            days.extend(
                name.to_str()
                    .and_then(|name| name.strip_suffix(".redb"))
                    .and_then(|date| date.parse::<NaiveDate>().ok()),
            );
        }
        days.sort();
        Ok(days)
    }

    #[cfg(test)]
    pub(super) fn is_open(&self, date: &str) -> bool {
        let current = self.current.read().unwrap();
        current.as_ref().is_some_and(|day| day.date.to_string() == date)
    }

    /// Returns `None` if the file has been purged.
    fn reader(&self, date: NaiveDate) -> Result<Option<Reader>> {
        let path = self.path(date);
        let start = Instant::now();
        loop {
            if let Some(day) = self.current.read().unwrap().as_ref()
                && day.date == date
            {
                return Ok(Some(Reader::Current(day.clone())));
            }
            match Builder::new().set_cache_size(CACHE_BYTES).open_read_only(&path) {
                Ok(db) => return Ok(Some(Reader::Past(db))),
                Err(_) if !path.exists() => return Ok(None),
                // The writer is opening or closing it.
                Err(DatabaseError::DatabaseAlreadyOpen) if start.elapsed() < FLUSH_TIMEOUT => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                // The disk failed on that day: opening it for writing repairs it.
                Err(DatabaseError::RepairAborted) if start.elapsed() < FLUSH_TIMEOUT => {
                    drop(Database::open(&path)?);
                }
                Err(e) => return Err(e).with_context(|| format!("{}", path.display())),
            }
        }
    }

    /// Id of the last record, or the start of the current file if it is empty.
    fn last_id(&self) -> Result<u64> {
        let Some(date) = self.days()?.pop() else { return Ok(0) };
        let Some(reader) = self.reader(date)? else { return Ok(0) };
        let last = last_record(&reader.begin_read()?)?;
        Ok(last.map_or(start_of(date), |(id, _)| id))
    }

    fn export_file(&self, name: &str) -> PathBuf {
        self.directory.join(format!("export-{name}"))
    }
}

impl AuditStore for FileAudit {
    fn append(&self, records: &mut [NewRecord]) -> Result<usize> {
        let head = &mut self.head();
        for record in records.iter_mut().filter(|record| record.id.is_none()) {
            // Always increasing, even if the clock goes back.
            head.last_id = record.time.max(head.last_id + 1);
            record.id = Some(head.last_id);
        }
        self.write(records, head).inspect_err(|_| {
            // A database refuses everything after an error: open it again.
            *self.current.write().unwrap() = None;
        })
    }

    fn purge(&self, today: NaiveDate, first_kept: NaiveDate) -> Result<()> {
        // Carries the chain on if there has been no request for a long time.
        let current = self.open_day(today, &mut self.head())?.date;
        for date in self.days()? {
            if date < first_kept && date < current {
                fs::remove_file(self.path(date))?;
                info!("Audit of {date} deleted, its retention period is over");
            }
        }
        Ok(())
    }

    fn newest_first(&self, ids: Range<u64>, _bodies: bool, visit: Visitor) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let (first_day, last_day) = (date_of(ids.start), date_of(ids.end - 1));
        for date in self.days()?.into_iter().rev() {
            if date < first_day || date > last_day {
                continue;
            }
            let Some(reader) = self.reader(date)? else { continue };
            let txn = reader.begin_read()?;
            let bodies = txn.open_table(BODIES)?;
            for entry in txn.open_table(RECORDS)?.range(ids.clone())?.rev() {
                let (id, value) = entry?;
                let (id, (hash, record)) = (id.value(), value.value());
                let stored = StoredRecord { chain: CHAIN, id, hash: *hash, record };
                if visit(&stored, &mut || read_bodies(&bodies, id))?.is_break() {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn after(
        &self,
        position: &Position,
        _bodies: bool,
        _max: usize,
        visit: Visitor,
    ) -> Result<Position> {
        let id = position.get(&CHAIN).copied().unwrap_or(0);
        let mut last = id;
        for date in self.days()? {
            if date < date_of(id) {
                continue;
            }
            // The files before this one are over: they will not be opened again.
            last = last.max(start_of(date));
            let Some(reader) = self.reader(date)? else { continue };
            let txn = reader.begin_read()?;
            let bodies = txn.open_table(BODIES)?;
            for entry in txn.open_table(RECORDS)?.range(id.saturating_add(1)..)? {
                let (id, value) = entry?;
                let (id, (hash, record)) = (id.value(), value.value());
                let stored = StoredRecord { chain: CHAIN, id, hash: *hash, record };
                if visit(&stored, &mut || read_bodies(&bodies, id))?.is_break() {
                    return Ok([(CHAIN, last)].into());
                }
                last = id;
            }
        }
        Ok([(CHAIN, last)].into())
    }

    fn verify(&self) -> Result<Verification> {
        let mut result = Verification::default();
        let mut head: Option<Hash> = None;
        for date in self.days()? {
            let Some(reader) = self.reader(date)? else {
                if head.is_none() {
                    continue; // Purged in the meantime
                }
                result.error = Some(format!("{date}: the file has disappeared"));
                return Ok(result);
            };
            result.first_day.get_or_insert(date);
            result.last_day = Some(date);
            let txn = reader.begin_read()?;
            let previous = previous_hash(&txn)?;
            // The start of the oldest file can't be checked: the days before it are purged.
            if head.is_some_and(|head| head != previous) {
                result.error = Some(format!("{date}: doesn't follow the previous file"));
                return Ok(result);
            }
            let mut hash = previous;
            let records = txn.open_table(RECORDS)?;
            let bodies = txn.open_table(BODIES)?;
            for entry in records.iter()? {
                let (id, value) = entry?;
                let (id, (stored, record)) = (id.value(), value.value());
                let content = bodies.get(id)?;
                let content = content.as_ref().map_or((&[][..], &[][..]), |c| c.value());
                hash = chain(&hash, id, record, content);
                if hash != *stored {
                    result.error = Some(format!("{date}: record {id} or its predecessor changed"));
                    return Ok(result);
                }
                result.records += 1;
            }
            head = Some(hash);
        }
        result.valid = true;
        result.head = head.as_ref().map(hex);
        Ok(result)
    }

    fn hold_export(&self, name: &str) -> Result<Option<Position>> {
        let file = self.export_file(name);
        // Kept now: the records of the first outage must be sent too.
        if !file.exists() {
            self.save_export(name, &[(CHAIN, self.last_id()?)].into())?;
        }
        let read = || Ok::<_, anyhow::Error>(fs::read_to_string(&file)?.trim().parse()?);
        let id = read().with_context(|| format!("Unable to read {}", file.display()))?;
        Ok(Some([(CHAIN, id)].into()))
    }

    fn save_export(&self, name: &str, position: &Position) -> Result<()> {
        let file = self.export_file(name);
        let new = file.with_extension("new");
        let id = position.get(&CHAIN).copied().unwrap_or(0);
        fs::write(&new, id.to_string())
            .and_then(|()| fs::rename(&new, &file))
            .with_context(|| format!("Unable to write {}", file.display()))
    }
}
