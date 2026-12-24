// Copyright (c) 2026 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Keeps a token, and renews it before it expires: for the extensions whose
//! credentials have a limited lifetime.
use super::Credentials;
use anyhow::{Result, anyhow};
use async_trait::async_trait;
use log::warn;
use std::sync::{PoisonError, RwLock};
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout_at};

/// A token is not used during its last minute: the request takes time to arrive.
const MARGIN: Duration = Duration::from_secs(60);
/// The gateway gives up after 10 seconds, without knowing the reason.
const PATIENCE: Duration = Duration::from_secs(9);
/// The current token is still valid: the request doesn't have to wait for long.
const SHORT_PATIENCE: Duration = Duration::from_secs(3);
const PAUSE_AFTER_FAILURE: Duration = Duration::from_secs(30);

/// A token, and how long it can still be used.
pub struct Token {
    pub value: String,
    pub lifetime: Duration,
}

pub enum TokenError {
    /// Worth another try
    Temporary(anyhow::Error),
    Permanent(anyhow::Error),
}

/// Asks for a new token, without keeping it.
#[async_trait]
pub trait TokenSource: Send + Sync {
    async fn fetch(&self) -> Result<Token, TokenError>;
}

#[derive(Clone)]
struct Current {
    value: String,
    renew: Instant,
    expires: Instant,
}

/// Credentials from a source of tokens. A token is renewed halfway through its
/// life, and still used if this fails. The requests share it.
pub struct Renewed<S> {
    source: S,
    current: RwLock<Option<Current>>,
    /// Held by the request that renews the token.
    renewal: Mutex<()>,
}

impl<S: TokenSource> Renewed<S> {
    pub fn new(source: S) -> Self {
        Self { source, current: RwLock::new(None), renewal: Mutex::new(()) }
    }

    fn current(&self) -> Option<Current> {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner).clone();
        current.filter(|token| Instant::now() + MARGIN < token.expires)
    }

    fn keep(&self, current: Current) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Some(current);
    }

    /// Tries again after 1, 2, then 4 seconds.
    async fn fetch(&self, patience: Duration) -> Result<String> {
        let deadline = Instant::now() + patience;
        let mut pause = Duration::from_secs(1);
        let mut last_error = None;
        loop {
            let error = match timeout_at(deadline, self.source.fetch()).await {
                Ok(Ok(token)) => {
                    let now = Instant::now();
                    self.keep(Current {
                        value: token.value.clone(),
                        renew: now + token.lifetime / 2,
                        expires: now + token.lifetime,
                    });
                    return Ok(token.value);
                }
                Ok(Err(TokenError::Permanent(error))) => return Err(error),
                Ok(Err(TokenError::Temporary(error))) => error,
                Err(_) => return Err(last_error.unwrap_or_else(|| anyhow!("no answer in time"))),
            };
            if Instant::now() + pause >= deadline {
                return Err(error);
            }
            last_error = Some(error);
            tokio::time::sleep(pause).await;
            pause *= 2;
        }
    }
}

#[async_trait]
impl<S: TokenSource> Credentials for Renewed<S> {
    async fn token(&self) -> Result<String> {
        if let Some(current) = self.current() {
            if Instant::now() < current.renew {
                return Ok(current.value);
            }
            // The other requests go on with the current token.
            let Ok(_renewal) = self.renewal.try_lock() else {
                return Ok(current.value);
            };
            return match self.fetch(SHORT_PATIENCE).await {
                Ok(value) => Ok(value),
                Err(e) => {
                    warn!("Token of a provider not renewed, the current one is still valid: {e:#}");
                    let renew = Instant::now() + PAUSE_AFTER_FAILURE;
                    self.keep(Current { renew, ..current.clone() });
                    Ok(current.value)
                }
            };
        }
        let _renewal = self.renewal.lock().await;
        // Another request may have obtained it in the meantime.
        match self.current() {
            Some(current) => Ok(current.value),
            None => self.fetch(PATIENCE).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    const HOUR: Duration = Duration::from_secs(3600);

    /// Gives `token-1`, `token-2`..., or fails.
    #[derive(Default)]
    struct Fake {
        calls: AtomicUsize,
        temporary_failures: AtomicUsize,
        is_refused: std::sync::atomic::AtomicBool,
        delay: Duration,
    }

    #[async_trait]
    impl TokenSource for Arc<Fake> {
        async fn fetch(&self) -> Result<Token, TokenError> {
            let call = self.calls.fetch_add(1, SeqCst) + 1;
            tokio::time::sleep(self.delay).await;
            if self.is_refused.load(SeqCst) {
                return Err(TokenError::Permanent(anyhow!("refused")));
            }
            // One call at a time
            let failures = self.temporary_failures.load(SeqCst);
            if failures > 0 {
                self.temporary_failures.store(failures - 1, SeqCst);
                return Err(TokenError::Temporary(anyhow!("busy")));
            }
            Ok(Token { value: format!("token-{call}"), lifetime: HOUR })
        }
    }

    fn renewed(fake: Fake) -> (Arc<Fake>, Renewed<Arc<Fake>>) {
        let fake = Arc::new(fake);
        (fake.clone(), Renewed::new(fake))
    }

    #[tokio::test(start_paused = true)]
    async fn renewed_at_half_life() {
        let (fake, credentials) = renewed(Fake::default());
        assert_eq!(credentials.token().await.unwrap(), "token-1");
        tokio::time::advance(HOUR / 2 - Duration::from_secs(1)).await;
        assert_eq!(credentials.token().await.unwrap(), "token-1");
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(credentials.token().await.unwrap(), "token-2");
        assert_eq!(fake.calls.load(SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn valid_token_survives_an_outage() {
        let (fake, credentials) = renewed(Fake::default());
        credentials.token().await.unwrap();
        tokio::time::advance(HOUR / 2).await;
        fake.is_refused.store(true, SeqCst);
        for _ in 0..3 {
            assert_eq!(credentials.token().await.unwrap(), "token-1");
        }
        // Not asked again for each request
        assert_eq!(fake.calls.load(SeqCst), 2);
        tokio::time::advance(PAUSE_AFTER_FAILURE).await;
        assert_eq!(credentials.token().await.unwrap(), "token-1");
        assert_eq!(fake.calls.load(SeqCst), 3);
        // Never used once it is too old
        tokio::time::advance(HOUR / 2 - MARGIN).await;
        assert_eq!(credentials.token().await.unwrap_err().to_string(), "refused");
    }

    #[tokio::test(start_paused = true)]
    async fn simultaneous_requests_share_the_call() {
        let (fake, credentials) = renewed(Fake { delay: MARGIN / 60, ..Default::default() });
        let (a, b) = tokio::join!(credentials.token(), credentials.token());
        assert_eq!((a.unwrap(), b.unwrap()), ("token-1".to_owned(), "token-1".to_owned()));
        assert_eq!(fake.calls.load(SeqCst), 1);
        tokio::time::advance(HOUR / 2).await;
        let (a, b) = tokio::join!(credentials.token(), credentials.token());
        assert_eq!((a.unwrap(), b.unwrap()), ("token-2".to_owned(), "token-1".to_owned()));
    }

    #[tokio::test(start_paused = true)]
    async fn only_temporary_failures_are_tried_again() {
        let (fake, credentials) =
            renewed(Fake { temporary_failures: 2.into(), ..Default::default() });
        assert_eq!(credentials.token().await.unwrap(), "token-3");

        fake.temporary_failures.store(100, SeqCst);
        tokio::time::advance(HOUR).await;
        let start = Instant::now();
        assert_eq!(credentials.token().await.unwrap_err().to_string(), "busy");
        assert!(start.elapsed() < Duration::from_secs(10));

        let (fake, credentials) = renewed(Fake { is_refused: true.into(), ..Default::default() });
        assert!(credentials.token().await.is_err());
        assert_eq!(fake.calls.load(SeqCst), 1);

        let (_, credentials) = renewed(Fake { delay: HOUR, ..Default::default() });
        assert_eq!(credentials.token().await.unwrap_err().to_string(), "no answer in time");
    }
}
