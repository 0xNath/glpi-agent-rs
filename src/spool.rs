//! Bounded offline spool (in-memory or disk-backed JSONL) with FIFO flush on reconnect
//! and full-jitter exponential backoff.

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

const SPOOL_FILE_NAME: &str = "spool.jsonl";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoolPushOutcome {
    Queued,
    EvictedAndQueued { evicted: usize },
    TooLarge,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpoolStats {
    pub queued_items: usize,
    pub queued_bytes: usize,
    pub enqueued_total: u64,
    pub flushed_total: u64,
    pub dropped_total: u64,
    pub dropped_bytes: u64,
}

/// Bounded FIFO queue for outbound WebSocket frames while offline.
#[derive(Debug)]
pub struct OfflineSpool {
    dir: Option<PathBuf>,
    max_bytes: usize,
    queue: VecDeque<String>,
    current_bytes: usize,
    enqueued_total: u64,
    flushed_total: u64,
    dropped_total: u64,
    dropped_bytes: u64,
}

impl OfflineSpool {
    /// Creates an in-memory bounded spool.
    pub fn in_memory(max_bytes: usize) -> Self {
        Self {
            dir: None,
            max_bytes: max_bytes.max(1),
            queue: VecDeque::new(),
            current_bytes: 0,
            enqueued_total: 0,
            flushed_total: 0,
            dropped_total: 0,
            dropped_bytes: 0,
        }
    }

    /// Creates a disk-backed bounded spool in `dir` and loads any persisted frames.
    pub fn with_disk(dir: PathBuf, max_bytes: usize) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut spool = Self {
            dir: Some(dir),
            max_bytes: max_bytes.max(1),
            queue: VecDeque::new(),
            current_bytes: 0,
            enqueued_total: 0,
            flushed_total: 0,
            dropped_total: 0,
            dropped_bytes: 0,
        };
        spool.load_from_disk()?;
        Ok(spool)
    }

    /// Builds either a disk-backed spool (when `dir` is `Some`) or an in-memory spool.
    pub fn from_config(dir: Option<PathBuf>, max_bytes: usize) -> Self {
        if let Some(d) = dir {
            match Self::with_disk(d.clone(), max_bytes) {
                Ok(s) => return s,
                Err(e) => {
                    tracing::warn!(
                        dir = %d.display(),
                        error = %e,
                        "failed to open disk spool, falling back to in-memory spool"
                    );
                }
            }
        }
        Self::in_memory(max_bytes)
    }

    fn spool_path(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join(SPOOL_FILE_NAME))
    }

    fn load_from_disk(&mut self) -> io::Result<()> {
        let Some(path) = self.spool_path() else {
            return Ok(());
        };
        if !path.exists() {
            return Ok(());
        }
        let content = fs::read_to_string(&path)?;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let len = trimmed.len();
            if len > self.max_bytes {
                continue;
            }
            while self.current_bytes.saturating_add(len) > self.max_bytes {
                if let Some(old) = self.queue.pop_front() {
                    self.current_bytes = self.current_bytes.saturating_sub(old.len());
                    self.dropped_total += 1;
                    self.dropped_bytes = self.dropped_bytes.saturating_add(old.len() as u64);
                } else {
                    break;
                }
            }
            self.current_bytes = self.current_bytes.saturating_add(len);
            self.queue.push_back(trimmed.to_string());
        }
        Ok(())
    }

    fn persist(&self) {
        let Some(path) = self.spool_path() else {
            return;
        };
        let mut buf = String::with_capacity(self.current_bytes + self.queue.len());
        for item in &self.queue {
            buf.push_str(item);
            buf.push('\n');
        }
        let tmp = path.with_extension("jsonl.tmp");
        if let Err(e) = fs::write(&tmp, buf.as_bytes()).and_then(|()| fs::rename(&tmp, &path)) {
            tracing::warn!(error = %e, "failed to persist offline spool");
        }
    }

    /// Enqueues a single frame (newlines are stripped to keep JSONL framing valid).
    /// Evicts oldest frames if needed to stay within `max_bytes`.
    pub fn push(&mut self, payload: String) -> SpoolPushOutcome {
        let clean = payload.replace(['\r', '\n'], "");
        let len = clean.len();
        if len > self.max_bytes {
            self.dropped_total += 1;
            self.dropped_bytes = self.dropped_bytes.saturating_add(len as u64);
            return SpoolPushOutcome::TooLarge;
        }
        let mut evicted = 0usize;
        while self.current_bytes.saturating_add(len) > self.max_bytes {
            if let Some(old) = self.queue.pop_front() {
                self.current_bytes = self.current_bytes.saturating_sub(old.len());
                self.dropped_total += 1;
                self.dropped_bytes = self.dropped_bytes.saturating_add(old.len() as u64);
                evicted += 1;
            } else {
                break;
            }
        }
        self.current_bytes = self.current_bytes.saturating_add(len);
        self.queue.push_back(clean);
        self.enqueued_total += 1;
        self.persist();
        if evicted > 0 {
            SpoolPushOutcome::EvictedAndQueued { evicted }
        } else {
            SpoolPushOutcome::Queued
        }
    }

    /// Peeks at the oldest queued frame without removing it.
    pub fn peek_front(&self) -> Option<&str> {
        self.queue.front().map(String::as_str)
    }

    /// Removes and returns the oldest queued frame (FIFO).
    pub fn pop_front(&mut self) -> Option<String> {
        let item = self.queue.pop_front()?;
        self.current_bytes = self.current_bytes.saturating_sub(item.len());
        self.flushed_total += 1;
        self.persist();
        Some(item)
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn current_bytes(&self) -> usize {
        self.current_bytes
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn stats(&self) -> SpoolStats {
        SpoolStats {
            queued_items: self.queue.len(),
            queued_bytes: self.current_bytes,
            enqueued_total: self.enqueued_total,
            flushed_total: self.flushed_total,
            dropped_total: self.dropped_total,
            dropped_bytes: self.dropped_bytes,
        }
    }
}

/// Full-jitter exponential backoff: uniform in `[0, min(cap, base * 2^attempt)]`.
pub fn full_jitter_backoff(attempt: u32, base: Duration, cap: Duration, seed: u64) -> Duration {
    let base_ms = base.as_millis().min(u128::from(u64::MAX)) as u64;
    let cap_ms = cap.as_millis().min(u128::from(u64::MAX)) as u64;
    let factor = 1u64.checked_shl(attempt.min(30)).unwrap_or(u64::MAX);
    let max_ms = base_ms.saturating_mul(factor).min(cap_ms);
    if max_ms == 0 {
        return Duration::ZERO;
    }
    let jitter_ms = seed % (max_ms.saturating_add(1));
    Duration::from_millis(jitter_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_spool_enforces_cap_and_fifo() {
        let mut spool = OfflineSpool::in_memory(20);
        assert_eq!(spool.push("aaaaaaaaaa".into()), SpoolPushOutcome::Queued);
        assert_eq!(spool.push("bbbbbbbbbb".into()), SpoolPushOutcome::Queued);
        assert_eq!(spool.current_bytes(), 20);
        assert_eq!(spool.len(), 2);

        // Adding 10 more bytes evicts the oldest ("aaaaaaaaaa").
        assert_eq!(
            spool.push("cccccccccc".into()),
            SpoolPushOutcome::EvictedAndQueued { evicted: 1 }
        );
        assert_eq!(spool.current_bytes(), 20);
        assert_eq!(spool.stats().dropped_total, 1);

        // FIFO flush: b first, then c.
        assert_eq!(spool.pop_front().as_deref(), Some("bbbbbbbbbb"));
        assert_eq!(spool.pop_front().as_deref(), Some("cccccccccc"));
        assert_eq!(spool.pop_front(), None);
        assert_eq!(spool.stats().flushed_total, 2);
    }

    #[test]
    fn rejects_oversized_single_frame() {
        let mut spool = OfflineSpool::in_memory(10);
        assert_eq!(
            spool.push("0123456789abcdef".into()),
            SpoolPushOutcome::TooLarge
        );
        assert!(spool.is_empty());
        assert_eq!(spool.stats().dropped_total, 1);
    }

    #[test]
    fn disk_spool_persists_and_reloads_fifo() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut spool = OfflineSpool::with_disk(dir.path().to_path_buf(), 1024).unwrap();
            spool.push(r#"{"seq":1}"#.into());
            spool.push(r#"{"seq":2}"#.into());
        }
        let mut reloaded = OfflineSpool::with_disk(dir.path().to_path_buf(), 1024).unwrap();
        assert_eq!(reloaded.len(), 2);
        assert_eq!(reloaded.pop_front().as_deref(), Some(r#"{"seq":1}"#));
        assert_eq!(reloaded.pop_front().as_deref(), Some(r#"{"seq":2}"#));
        assert!(reloaded.is_empty());
    }

    #[test]
    fn full_jitter_backoff_stays_within_bounds() {
        let base = Duration::from_secs(1);
        let cap = Duration::from_secs(60);
        for attempt in 0..12 {
            let max_expected = (1000u64.saturating_mul(1u64 << attempt.min(10))).min(60_000);
            for seed in [0u64, 1, 42, 999_999, u64::MAX] {
                let d = full_jitter_backoff(attempt, base, cap, seed);
                assert!(d <= Duration::from_millis(max_expected));
            }
        }
    }
}
