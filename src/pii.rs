// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Detection of personal data with a token classification model, run by ONNX Runtime.

mod cache;
mod text;

use std::collections::{BTreeSet, HashMap};
use std::iter;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use hmac::{Hmac, KeyInit, Mac};
use log::info;
use ort::environment::Environment;
use ort::session::Session;
use ort::value::Tensor;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokenizers::Tokenizer;

use cache::{Cache, Key};
use text::Hidden;

/// Context length of the model, including the 2 special tokens
const WINDOW_TOKENS: usize = 256;
/// Tokens shared by consecutive windows, so that a value is never cut from its context
const OVERLAP_TOKENS: usize = 32;
/// Size of a batch, padding included: 8 full windows, or more shorter ones
const BATCH_TOKENS: usize = 8 * WINDOW_TOKENS;

const EMAIL: &str = "EMAIL";
const CARD: &str = "CREDITCARDNUMBER";

/// Names given to the labels of the model. The others only lose their underscores.
const NAMES: &[(&str, &str)] = &[
    ("PERSON_NAME", "NAME"),
    ("EMAIL_ADDRESS", EMAIL),
    ("PHONE_NUMBER", "TELEPHONENUM"),
    ("POSTAL_ADDRESS", "ADDRESS"),
    ("LOCATION", "CITY"),
    ("DATE_OF_BIRTH", "DATEOFBIRTH"),
    ("PERSON_IDENTIFIER", "IDCARDNUM"),
    ("DOCUMENT_IDENTIFIER", "IDCARDNUM"),
    ("BANK_ACCOUNT_IDENTIFIER", "ACCOUNTNUM"),
    ("PAYMENT_CARD", CARD),
    ("PAYMENT_CARD_SECURITY", CARD),
    ("AUTH_SECRET", "PASSWORD"),
    ("ACCOUNT_IDENTIFIER", "USERNAME"),
    ("CONTACT_HANDLE", "USERNAME"),
    ("PERSON_ALIAS", "USERNAME"),
];

/// Only searched if the configuration names them: ordinary texts are full of them, or they don't
/// identify a person by themselves.
const OPTIONAL: &[&str] = &[
    "BIOMETRICDATA",
    "CRIMINALOFFENCEDATA",
    "DATETIME",
    "DEVICEIDENTIFIER",
    "DOCUMENTREFERENCE",
    "ETHNICORIGIN",
    "FINANCIALAMOUNT",
    "GEOLOCATION",
    "HEALTHDATA",
    "IDENTIFYINGLINK",
    "IPADDRESS",
    "ORGANIZATIONIDENTIFIER",
    "ORGANIZATIONNAME",
    "PERSONATTRIBUTE",
    "PERSONROLEORTITLE",
    "POLITICALOPINION",
    "PROPERNAME",
    "RELIGIONORBELIEF",
    "SEXUALORIENTATION",
    "TRADEUNIONMEMBERSHIP",
    "URL",
    "VEHICLEIDENTIFIER",
];

#[cfg(target_os = "macos")]
const LIBRARY: &str = "libonnxruntime.dylib";
#[cfg(not(target_os = "macos"))]
const LIBRARY: &str = "libonnxruntime.so";

/// Environment variable that stops ONNX Runtime from sending usage statistics to Microsoft. The
/// setting of its API is not enough: it still sends some, and an identifier of the machine.
pub const NO_TELEMETRY: &str = "ORT_DISABLE_TELEMETRY";

/// Detection by the gateway itself, see docs/pii-protection.md
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct DetectionConf {
    /// Contains ONNX Runtime and the model.
    pub directory: PathBuf,
    /// Cores used by an analysis, half of them if it is not set.
    pub threads: Option<usize>,
    /// Time during which a result is kept after its last use, 0 to keep nothing.
    pub cache_seconds: u64,
}

impl Default for DetectionConf {
    fn default() -> Self {
        Self {
            directory: PathBuf::from("/usr/share/burgonet/pii"),
            threads: None,
            cache_seconds: 3600,
        }
    }
}

static DETECTOR: Mutex<Option<Arc<Detector>>> = Mutex::new(None);

/// Loads the detector the first time. The configuration can't change afterwards.
pub fn detector(conf: &DetectionConf) -> Result<Arc<Detector>> {
    let mut loaded = DETECTOR.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(detector) = &*loaded {
        return Ok(detector.clone());
    }
    let start = Instant::now();
    let detector = Detector::load(conf).with_context(|| {
        format!("the detection of personal data can't start from {}", conf.directory.display())
    })?;
    info!("Detection of personal data ready in {} ms", start.elapsed().as_millis());
    let detector = Arc::new(detector);
    *loaded = Some(detector.clone());
    Ok(detector)
}

/// Before a fork, that its threads don't survive. The next request loads the detector again.
pub fn unload() {
    *DETECTOR.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

/// ONNX Runtime only accepts one by process.
fn environment(library: &Path) -> Result<Environment> {
    static ENVIRONMENT: Mutex<Option<Environment>> = Mutex::new(None);
    let mut environment = ENVIRONMENT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(environment) = &*environment {
        return Ok(environment.clone());
    }
    ensure!(std::env::var(NO_TELEMETRY).is_ok_and(|v| v == "1"), "{NO_TELEMETRY} must be 1");
    let new = ort::init_from(library)
        .map_err(|e| anyhow!("{LIBRARY}: {e}"))?
        .with_telemetry(false)
        .build()?;
    Ok(environment.insert(new).clone())
}

/// Index in `Detector::types`
pub type Label = u16;

/// Part of a text classified as personal data. Positions are in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub label: Label,
}

pub struct Detector {
    // Concurrent inferences would compete for the same cores.
    session: Mutex<Session>,
    /// Held by the next one to use the session
    turn: Mutex<()>,
    tokenizer: Tokenizer,
    pad_id: i64,
    /// Special tokens around each window
    first_id: i64,
    last_id: i64,
    /// Types that the model knows, sorted
    types: Vec<String>,
    /// Type of each label of the model, `None` for `O`
    outputs: Vec<Option<Label>>,
    email: Label,
    card: Label,
    cache: Option<Mutex<Cache>>,
    /// Never leaves the memory
    cache_secret: [u8; 32],
}

/// Part of a tokenized text, without the special tokens
struct Window<'a> {
    source: usize,
    ids: &'a [u32],
    offsets: &'a [(usize, usize)],
}

/// Limits of the windows of a text: they overlap, and the last one stops at its end.
fn windows(tokens: usize) -> impl Iterator<Item = Range<usize>> {
    let size = WINDOW_TOKENS - 2;
    let step = size - OVERLAP_TOKENS;
    let last = tokens.saturating_sub(size).div_ceil(step);
    (0..=last)
        .map(move |i| i * step..tokens.min(i * step + size))
        .filter(|window| !window.is_empty())
}

impl Detector {
    fn load(conf: &DetectionConf) -> Result<Self> {
        let file = |name: &str| {
            let path = conf.directory.join(name);
            ensure!(path.is_file(), "{name} is missing, download it with download-pii.sh");
            Ok(path)
        };
        let (library, model) = (file(LIBRARY)?, file("model.onnx")?);
        let tokenizer = file("tokenizer.json")?;
        let config = std::fs::read(file("config.json")?)?;
        let config: serde_json::Value = serde_json::from_slice(&config)?;
        let labels = config["id2label"].as_object().context("id2label is missing")?;
        let names = (0..labels.len())
            .map(|id| Some(type_name(labels.get(&id.to_string())?.as_str()?)))
            .collect::<Option<Vec<_>>>()
            .context("invalid id2label")?;
        let types: Vec<String> = names
            .iter()
            .filter(|&name| name != "O")
            .cloned()
            .chain([EMAIL.to_owned(), CARD.to_owned()])
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let label = |name: &str| {
            types
                .binary_search_by(|t| t.as_str().cmp(name))
                .ok()
                .and_then(|i| Label::try_from(i).ok())
        };
        let outputs = names.iter().map(|name| label(name)).collect();
        let (email, card) = label(EMAIL).zip(label(CARD)).context("too many labels")?;

        let mut tokenizer = Tokenizer::from_file(tokenizer).map_err(|e| anyhow!(e))?;
        // The windows are made here: some versions of this library lose the end of the long texts.
        tokenizer.with_truncation(None).map_err(|e| anyhow!(e))?;
        tokenizer.with_padding(None);

        let special = tokenizer.encode("", true).map_err(|e| anyhow!(e))?;
        let &[first_id, last_id] = special.get_ids() else { bail!("unexpected special tokens") };

        let mut cache_secret = [0; 32];
        openssl::rand::rand_bytes(&mut cache_secret)?;

        let environment = environment(&library)?;
        let session = Session::builder(&environment)?
            .with_intra_threads(threads(conf))
            .map_err(|e| anyhow!("{e}"))?
            // Its threads would keep their cores busy between two operations.
            .with_intra_op_spinning(false)
            .map_err(|e| anyhow!("{e}"))?
            .commit_from_file(model)?;
        Ok(Self {
            session: Mutex::new(session),
            turn: Mutex::new(()),
            tokenizer,
            pad_id: config["pad_token_id"].as_i64().context("pad_token_id is missing")?,
            first_id: first_id.into(),
            last_id: last_id.into(),
            types,
            outputs,
            email,
            card,
            cache: (conf.cache_seconds > 0)
                .then(|| Mutex::new(Cache::new(Duration::from_secs(conf.cache_seconds)))),
            cache_secret,
        })
    }

    /// All the types that can be searched
    pub fn types(&self) -> &[String] {
        &self.types
    }

    pub fn is_optional(name: &str) -> bool {
        OPTIONAL.contains(&name)
    }

    pub fn name(&self, label: Label) -> &str {
        &self.types[usize::from(label)]
    }

    pub fn label(&self, name: &str) -> Option<Label> {
        self.types.iter().position(|t| t == name).and_then(|i| Label::try_from(i).ok())
    }

    /// Finds the personal data of each text, sorted and without overlaps.
    ///
    /// It can take several seconds: don't call it from an asynchronous task. It fails as soon as
    /// `is_cancelled` is true.
    pub fn find(
        &self,
        texts: &[&str],
        labels: &BTreeSet<Label>,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<Vec<Span>>> {
        let Some(cache) = &self.cache else { return self.analyze(texts, labels, is_cancelled) };
        // A conversation is analysed again at each message, although most of it hasn't changed.
        let keys: Vec<Key> = texts.iter().map(|text| self.key(text, labels)).collect();
        let mut found: HashMap<Key, Vec<Span>> = HashMap::new();
        let mut missing: Vec<(Key, &str)> = Vec::new();
        {
            let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
            for (key, text) in keys.iter().zip(texts) {
                if found.contains_key(key) {
                    continue;
                }
                let known = cache.get(key);
                if known.is_none() {
                    missing.push((*key, text));
                }
                found.insert(*key, known.unwrap_or_default());
            }
        }
        if !missing.is_empty() {
            let texts: Vec<_> = missing.iter().map(|(_, text)| *text).collect();
            let new = self.analyze(&texts, labels, is_cancelled)?;
            let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
            for ((key, _), spans) in missing.into_iter().zip(new) {
                cache.insert(key, &spans);
                found.insert(key, spans);
            }
        }
        Ok(keys.iter().map(|key| found[key].clone()).collect())
    }

    fn key(&self, text: &str, labels: &BTreeSet<Label>) -> Key {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.cache_secret).expect("any size is valid");
        for label in labels {
            mac.update(&label.to_le_bytes());
        }
        mac.update(&Label::MAX.to_le_bytes());
        mac.update(text.as_bytes());
        mac.finalize().into_bytes().into()
    }

    fn analyze(
        &self,
        texts: &[&str],
        labels: &BTreeSet<Label>,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<Vec<Span>>> {
        let classified = self.classify(texts, labels, is_cancelled)?;
        Ok(texts
            .iter()
            .zip(classified)
            .map(|(text, spans)| {
                let spans = text::complete(text, spans, self.formats(text, labels));
                text::merge(text, spans)
            })
            .collect())
    }

    /// Finds what is recognised without the model, sorted and without overlaps.
    fn formats(&self, text: &str, labels: &BTreeSet<Label>) -> Vec<Span> {
        let span = |label| move |(start, end)| Span { start, end, label };
        let emails: Vec<Span> = if labels.contains(&self.email) {
            text::emails(text).into_iter().map(span(self.email)).collect()
        } else {
            Vec::new()
        };
        let mut found = emails.clone();
        if labels.contains(&self.card) {
            found.extend(text::cards(text).into_iter().map(span(self.card)).filter(|card| {
                let next = emails.partition_point(|email| email.end <= card.start);
                emails.get(next).is_none_or(|email| card.end <= email.start)
            }));
        }
        found.sort_unstable();
        found
    }

    /// Returns the tokens of each text that the model classifies as personal data.
    ///
    /// Tokens in an overlap may be repeated, with different labels if the windows disagree.
    /// Filtering the labels here, before merging, keeps a token if any window gave it a requested
    /// label: the other window can't hide it.
    fn classify(
        &self,
        texts: &[&str],
        labels: &BTreeSet<Label>,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<Vec<Span>>> {
        let mut found = vec![Vec::new(); texts.len()];
        let mut sources: Vec<(usize, Hidden)> =
            texts.iter().map(|text| Hidden::new(text)).enumerate().collect();
        if !labels.contains(&self.email) {
            // Nothing else would find a password in `admin:secret@example.com`.
            let originals: Vec<_> = sources
                .iter()
                .filter(|(_, hidden)| hidden.has_replacements())
                .map(|&(index, _)| (index, Hidden::unchanged(texts[index])))
                .collect();
            sources.extend(originals);
        }
        let mut encodings = Vec::with_capacity(sources.len());
        for (_, hidden) in &sources {
            ensure!(!is_cancelled(), "cancelled");
            encodings
                .push(self.tokenizer.encode(hidden.text.as_str(), false).map_err(|e| anyhow!(e))?);
        }
        let mut windows: Vec<Window> = encodings
            .iter()
            .enumerate()
            .flat_map(|(source, encoding)| {
                windows(encoding.len()).map(move |window| Window {
                    source,
                    ids: &encoding.get_ids()[window.clone()],
                    offsets: &encoding.get_offsets()[window],
                })
            })
            // Nothing but spaces
            .filter(|window| window.offsets.iter().any(|(start, end)| start < end))
            .collect();
        // Batch windows of similar lengths, whatever their text, to limit the padding.
        windows.sort_by_key(|window| std::cmp::Reverse(window.ids.len()));
        let mut rest = windows.as_slice();
        while let Some(longest) = rest.first() {
            ensure!(!is_cancelled(), "cancelled");
            let batch;
            let length = longest.ids.len() + 2;
            (batch, rest) = rest.split_at((BATCH_TOKENS / length).clamp(1, rest.len()));
            let predictions = self.predict(batch, length)?;
            for (window, predictions) in batch.iter().zip(predictions.chunks(length)) {
                let (index, hidden) = &sources[window.source];
                for (label, &(start, end)) in predictions[1..].iter().zip(window.offsets) {
                    let Some(label) = label.filter(|label| labels.contains(label)) else {
                        continue;
                    };
                    if start >= end {
                        continue;
                    }
                    // A token may be a part of a character.
                    let start = hidden.text.floor_char_boundary(start);
                    let end = hidden.text.ceil_char_boundary(end);
                    let (start, end) = hidden.original(start, end);
                    if start < end {
                        found[*index].push(Span { start, end, label });
                    }
                }
            }
        }
        Ok(found)
    }

    /// Returns the type of each token, including the padding.
    fn predict(&self, windows: &[Window], length: usize) -> Result<Vec<Option<Label>>> {
        let mut ids = vec![self.pad_id; windows.len() * length];
        let mut mask = vec![0i64; ids.len()];
        for (row, window) in windows.iter().enumerate() {
            let tokens = window.ids.iter().map(|&id| i64::from(id));
            let tokens = iter::once(self.first_id).chain(tokens).chain([self.last_id]);
            for (column, id) in tokens.enumerate() {
                ids[row * length + column] = id;
                mask[row * length + column] = 1;
            }
        }
        let shape = [windows.len(), length];
        let (ids, mask) = (Tensor::from_array((shape, ids))?, Tensor::from_array((shape, mask))?);
        // Otherwise the thread that has just released the session often takes it again, and a
        // long analysis makes the others wait.
        let turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut session = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        drop(turn);
        let outputs = session.run(ort::inputs!["input_ids" => ids, "attention_mask" => mask])?;
        let (_, logits) = outputs[0].try_extract_tensor::<f32>()?;
        ensure!(
            logits.len() == windows.len() * length * self.outputs.len(),
            "unexpected output of the model"
        );
        Ok(logits.chunks(self.outputs.len()).map(|logits| self.best_type(logits)).collect())
    }

    /// The model may hesitate between the beginning and the inside of the same value: the
    /// probabilities of its labels are added.
    fn best_type(&self, logits: &[f32]) -> Option<Label> {
        let highest = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        // The first one is for `O`. Softmax, without its denominator that doesn't change the order.
        let mut scores = vec![0.0; 1 + self.types.len()];
        for (label, logit) in self.outputs.iter().zip(logits) {
            scores[label.map_or(0, |label| 1 + usize::from(label))] +=
                f64::from((logit - highest).exp());
        }
        let best = (0..scores.len()).rev().max_by(|&a, &b| scores[a].total_cmp(&scores[b]))?;
        Label::try_from(best.checked_sub(1)?).ok()
    }
}

/// Name of a label of the model, without its prefix
fn type_name(label: &str) -> String {
    let name = label.strip_prefix("B-").or_else(|| label.strip_prefix("I-")).unwrap_or(label);
    match NAMES.iter().find(|(label, _)| *label == name) {
        Some((_, name)) => (*name).to_owned(),
        None => name.replace('_', ""),
    }
}

/// The other cores are left to the requests.
fn threads(conf: &DetectionConf) -> usize {
    let available = std::thread::available_parallelism().map_or(2, |cores| cores.get());
    conf.threads.unwrap_or(available / 2).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    /// Directory of the variable `BURGONET_PII_DIRECTORY`, see docs/pii-protection.md
    fn conf(cache_seconds: u64) -> DetectionConf {
        let directory = std::env::var_os("BURGONET_PII_DIRECTORY").expect("BURGONET_PII_DIRECTORY");
        DetectionConf { directory: directory.into(), threads: None, cache_seconds }
    }

    fn find(detector: &Detector, texts: &[&str], names: &[&str]) -> Vec<Value> {
        let labels = names.iter().map(|name| detector.label(name).unwrap()).collect();
        let found = detector.find(texts, &labels, &|| false).unwrap();
        let span = |span: &Span| json!([span.start, span.end, detector.name(span.label)]);
        found.iter().map(|spans| spans.iter().map(span).collect()).collect()
    }

    fn strings(value: &Value) -> Vec<&str> {
        value.as_array().unwrap().iter().map(|text| text.as_str().unwrap()).collect()
    }

    /// `tests/pii.json` has been made by piiserver 0.6, with invented data in several languages,
    /// and long texts.
    #[test]
    #[ignore = "needs the model"]
    fn same_results_as_piiserver() {
        let detector = Detector::load(&conf(60)).unwrap();
        let batches: Value = serde_json::from_str(include_str!("../tests/pii.json")).unwrap();
        // The second time from the cache
        for _ in 0..2 {
            // The compressed model is not calculated in the same way by all the processors: the
            // limits of some data move. Counts the bytes.
            let (mut expected_bytes, mut found_bytes, mut common) = (0, 0, 0);
            for batch in batches.as_array().unwrap() {
                let texts = strings(&batch["texts"]);
                let found = find(&detector, &texts, &strings(&batch["labels"]));
                for (found, expected) in found.iter().zip(batch["spans"].as_array().unwrap()) {
                    let (found, expected) = (bytes(found), bytes(expected));
                    expected_bytes += expected.len();
                    found_bytes += found.len();
                    common += found.intersection(&expected).count();
                }
            }
            let result = format!("{common} of {expected_bytes}, {found_bytes} found");
            assert!(expected_bytes > 10_000, "{result}");
            assert!(common * 100 >= expected_bytes * 97, "{result}");
            assert!(common * 100 >= found_bytes * 97, "{result}");
        }
    }

    /// Positions of what is protected
    fn bytes(spans: &Value) -> BTreeSet<u64> {
        let limits = |span: &Value| span[0].as_u64().unwrap()..span[1].as_u64().unwrap();
        spans.as_array().unwrap().iter().flat_map(limits).collect()
    }

    #[test]
    #[ignore = "needs the model"]
    fn the_end_of_a_long_text_is_analysed() {
        let detector = Detector::load(&conf(0)).unwrap();
        let lorem = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. ".repeat(60);
        let text = format!("{lorem}My name is Marie Martin.");
        let start = lorem.len() + 11;
        let expected = json!([[start, start + 12, "NAME"]]);
        assert_eq!(find(&detector, &[&text], &["NAME"]), [expected]);
    }

    #[test]
    #[ignore = "needs the model"]
    fn a_cancelled_analysis_is_not_a_result() {
        let detector = Detector::load(&conf(60)).unwrap();
        let labels = BTreeSet::from([detector.label("NAME").unwrap()]);
        assert!(detector.find(&["Marie Martin"], &labels, &|| true).is_err());
        let found = detector.find(&["Marie Martin"], &labels, &|| false).unwrap();
        assert_eq!(found[0].len(), 1);
    }

    #[test]
    fn missing_files_are_named() {
        let conf = DetectionConf { directory: "/nonexistent".into(), ..Default::default() };
        let error = Detector::load(&conf).err().unwrap().to_string();
        assert!(error.contains(LIBRARY), "{error}");
    }

    #[test]
    fn windows_cover_the_whole_text() {
        assert_eq!(windows(0).count(), 0);
        assert_eq!(windows(255).collect::<Vec<_>>(), [0..254, 222..255]);
        assert_eq!(windows(476).collect::<Vec<_>>(), [0..254, 222..476]);
        for tokens in 1..2000 {
            let windows: Vec<_> = windows(tokens).collect();
            assert_eq!((windows[0].start, windows.last().unwrap().end), (0, tokens));
            assert!(windows.iter().all(|window| window.len() <= 254));
            assert!(windows.windows(2).all(|pair| pair[0].end - pair[1].start == 32));
        }
    }

    #[test]
    fn names_of_the_types() {
        assert_eq!(type_name("B-PERSON_NAME"), "NAME");
        assert_eq!(type_name("I-HEALTH_DATA"), "HEALTHDATA");
        assert_eq!(type_name("O"), "O");
    }
}
