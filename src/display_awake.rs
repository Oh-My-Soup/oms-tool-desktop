//! Scoped RAII [`DisplayAwakeHold`] preventing display sleep during active desktop automation
//! and automatically releasing the OS assertion on `Drop` (`#![forbid(unsafe_code)]`, `CS-37`).

use std::{
    fmt,
    sync::atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};

use crate::types::DesktopError;

/// Default display-awake hold duration in seconds (`5 minutes`).
pub const DEFAULT_DISPLAY_AWAKE_SECS: u32 = 300;

/// Maximum display-awake hold duration in seconds (`1 hour`, `CS-37`).
pub const MAX_DISPLAY_AWAKE_SECS: u32 = 3600;

/// Maximum byte length of a sanitized display-awake reason string (`CS-37`).
pub const MAX_DISPLAY_AWAKE_REASON_LEN: usize = 160;

/// Maximum number of concurrent tool-managed display-awake holds tracked by a supervisor (`CS-37`).
pub const MAX_ACTIVE_DISPLAY_AWAKE_HOLDS: usize = 8;

/// Validated configuration for acquiring a scoped [`DisplayAwakeHold`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayAwakeConfig {
    /// Human-readable reason shown in OS power assertions (`systemd-inhibit`, `pmset`, etc.).
    pub reason: String,
    /// Upper bound on how long the assertion may stay active (`1..=3600` seconds).
    pub max_duration_secs: u32,
}

impl Default for DisplayAwakeConfig {
    fn default() -> Self {
        Self {
            reason: "oms-tool-desktop active desktop automation".to_owned(),
            max_duration_secs: DEFAULT_DISPLAY_AWAKE_SECS,
        }
    }
}

fn validate_reason_bounds_and_controls(raw_reason: &str) -> Result<(), DesktopError> {
    if raw_reason.len() > MAX_DISPLAY_AWAKE_REASON_LEN {
        return Err(DesktopError::InvalidCallChain {
            message: format!(
                "display-awake hold reason length {} exceeds max {MAX_DISPLAY_AWAKE_REASON_LEN}",
                raw_reason.len()
            ),
        });
    }
    if raw_reason.bytes().any(|byte| byte < 0x20 || byte == 0x7F)
        || raw_reason.chars().any(char::is_control)
    {
        return Err(DesktopError::InvalidCallChain {
            message: "display-awake hold reason must not contain control characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_duration_secs(max_duration_secs: u32) -> Result<(), DesktopError> {
    if max_duration_secs == 0 || max_duration_secs > MAX_DISPLAY_AWAKE_SECS {
        return Err(DesktopError::InvalidCallChain {
            message: format!(
                "display-awake max_duration_secs {max_duration_secs} must be in 1..={MAX_DISPLAY_AWAKE_SECS}"
            ),
        });
    }
    Ok(())
}

impl DisplayAwakeConfig {
    /// Construct and validate a bounded [`DisplayAwakeConfig`], rejecting oversized input,
    /// control characters, empty reasons, and out-of-range durations fail-closed (`CS-34`, `CS-37`).
    pub fn new(reason: impl Into<String>, max_duration_secs: u32) -> Result<Self, DesktopError> {
        let raw_reason = reason.into();
        validate_reason_bounds_and_controls(&raw_reason)?;
        let trimmed = raw_reason.trim();
        if trimmed.is_empty() {
            return Err(DesktopError::InvalidCallChain {
                message: "display-awake hold reason must not be empty".to_owned(),
            });
        }
        validate_duration_secs(max_duration_secs)?;
        Ok(Self {
            reason: trimmed.to_owned(),
            max_duration_secs,
        })
    }

    /// Validate an already-constructed [`DisplayAwakeConfig`] directly against `self.reason`
    /// without trimming away leading/trailing whitespace or control characters (`CS-34`, `CS-37`).
    pub fn validate(&self) -> Result<(), DesktopError> {
        validate_reason_bounds_and_controls(&self.reason)?;
        if self.reason.trim().is_empty() {
            return Err(DesktopError::InvalidCallChain {
                message: "display-awake hold reason must not be empty".to_owned(),
            });
        }
        if self.reason != self.reason.trim() {
            return Err(DesktopError::InvalidCallChain {
                message: "display-awake hold reason must not have leading or trailing whitespace"
                    .to_owned(),
            });
        }
        validate_duration_secs(self.max_duration_secs)
    }
}

/// Underlying backend lease controlled by a scoped [`DisplayAwakeHold`].
pub trait DisplayAwakeLease: Send + Sync {
    /// Release the underlying OS/backend power assertion (idempotent; also called on `Drop`).
    fn release(&self) -> Result<(), DesktopError>;

    /// Whether the underlying power assertion is still active.
    fn is_active(&self) -> bool;
}

/// Serializable metadata describing a [`DisplayAwakeHold`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayAwakeHoldSummary {
    pub hold_id: String,
    pub backend: String,
    pub reason: String,
    pub max_duration_secs: u32,
    pub active: bool,
}

/// Scoped RAII display-awake assertion that automatically releases its underlying OS inhibitor
/// (`systemd-inhibit`, `caffeinate`, PowerShell `SetThreadExecutionState`, or virtual counter)
/// when dropped.
pub struct DisplayAwakeHold {
    hold_id: String,
    backend: String,
    reason: String,
    max_duration_secs: u32,
    released: AtomicBool,
    lease: Box<dyn DisplayAwakeLease>,
}

impl fmt::Debug for DisplayAwakeHold {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DisplayAwakeHold")
            .field("hold_id", &self.hold_id)
            .field("backend", &self.backend)
            .field("reason", &self.reason)
            .field("max_duration_secs", &self.max_duration_secs)
            .field("active", &self.is_active())
            .finish_non_exhaustive()
    }
}

impl DisplayAwakeHold {
    /// Construct a new [`DisplayAwakeHold`] owning `lease`.
    pub fn new(
        hold_id: impl Into<String>,
        backend: impl Into<String>,
        config: &DisplayAwakeConfig,
        lease: Box<dyn DisplayAwakeLease>,
    ) -> Self {
        Self {
            hold_id: hold_id.into(),
            backend: backend.into(),
            reason: config.reason.clone(),
            max_duration_secs: config.max_duration_secs,
            released: AtomicBool::new(false),
            lease,
        }
    }

    pub fn hold_id(&self) -> &str {
        &self.hold_id
    }

    pub fn backend(&self) -> &str {
        &self.backend
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub const fn max_duration_secs(&self) -> u32 {
        self.max_duration_secs
    }

    /// True if this hold has not been released and the underlying backend lease is still active.
    pub fn is_active(&self) -> bool {
        !self.released.load(Ordering::Acquire) && self.lease.is_active()
    }

    /// Build a serializable [`DisplayAwakeHoldSummary`] for tool output and diagnostics.
    pub fn summary(&self) -> DisplayAwakeHoldSummary {
        DisplayAwakeHoldSummary {
            hold_id: self.hold_id.clone(),
            backend: self.backend.clone(),
            reason: self.reason.clone(),
            max_duration_secs: self.max_duration_secs,
            active: self.is_active(),
        }
    }

    /// Explicitly release the display-awake assertion, returning any backend release error.
    pub fn release(self) -> Result<(), DesktopError> {
        if !self.released.swap(true, Ordering::AcqRel) {
            return self.lease.release();
        }
        Ok(())
    }
}

impl Drop for DisplayAwakeHold {
    fn drop(&mut self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop cannot return errors; release is best-effort cleanup"
            )]
            let _ = self.lease.release();
        }
    }
}
