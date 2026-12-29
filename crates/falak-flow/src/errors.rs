//! Error taxonomy for Falak Flow step execution.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Class of failure returned by a Flow operation.
///
/// Only [`ErrorClass::Temporary`] is automatically retryable by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// Input failed schema or business validation.
    InvalidInput,
    /// Caller or service principal lacks permission for the operation.
    AccessDenied,
    /// Transient dependency or transport error; safe to retry under policy.
    Temporary,
    /// Metered allowance or cost ceiling was reached.
    BudgetExhausted,
    /// Required operation, binding, or resource is unavailable.
    MissingDependency,
    /// A non-idempotent remote effect may or may not have succeeded.
    /// Must route to operator reconciliation, never automatic retry.
    UncertainOutcome,
}

impl ErrorClass {
    /// Returns `true` only for error classes explicitly safe for automatic retry.
    pub fn is_recoverable(self) -> bool {
        matches!(self, Self::Temporary)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::AccessDenied => "access_denied",
            Self::Temporary => "temporary",
            Self::BudgetExhausted => "budget_exhausted",
            Self::MissingDependency => "missing_dependency",
            Self::UncertainOutcome => "uncertain_outcome",
        }
    }
}

impl fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured error produced by a Flow step execution attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepError {
    pub class: ErrorClass,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
}

impl StepError {
    pub fn new(class: ErrorClass, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            class,
            code: code.into(),
            message: message.into(),
            retry_after_ms: None,
        }
    }

    pub fn with_retry_after(mut self, retry_after_ms: u64) -> Self {
        self.retry_after_ms = Some(retry_after_ms);
        self
    }

    pub fn is_recoverable(&self) -> bool {
        self.class.is_recoverable()
    }
}

impl fmt::Display for StepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}[{}]: {}", self.class, self.code, self.message)
    }
}

impl std::error::Error for StepError {}
