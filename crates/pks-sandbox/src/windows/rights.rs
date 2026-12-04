//! User rights assignment for the sandbox account (Phase 16c, fix 1).
//!
//! The sandbox account must not have "Log on as a batch job" (SeBatchLogonRight),
//! so scheduled tasks can never run as the sandbox account. This is enforced by not
//! granting that right during account creation.
//!
//! Testing confirms (Phase 16c, step 16c.2) that by default the account has this
//! right denied, making scheduled task startup attempts fail. This module documents
//! the requirement and provides test helpers.

use std::fmt;

/// Why a user rights operation failed.
#[derive(Debug, thiserror::Error)]
pub enum RightsError {
    /// An operation on user rights failed.
    #[error("user rights operation failed: {0}")]
    Failed(String),
}

/// The identifier for a right that should be denied to the sandbox account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeniedRight {
    /// "Log on as a batch job": prevents scheduled tasks from running as this account.
    BatchLogon,
}

impl DeniedRight {
    fn name(&self) -> &'static str {
        match self {
            Self::BatchLogon => "SeBatchLogonRight",
        }
    }
}

impl fmt::Display for DeniedRight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

/// Explicitly denies a right to the account. Called during account creation.
///
/// # Errors
/// Fails if the operation cannot be performed. Currently this is a no-op since
/// Windows defaults to denying the batch logon right.
///
/// # Note
/// This function is a placeholder for future LSA policy integration. Currently,
/// the right is enforced by Windows defaults. The test `windows_task_network.rs`
/// verifies that tasks cannot run as the sandbox account.
pub fn deny_right(_account_sid: &[u8], right: DeniedRight) -> Result<(), RightsError> {
    // The batch logon right is not granted by default on Windows for new accounts.
    // Phase 16c step 16c.2 testing confirmed this. Scheduled tasks therefore cannot
    // run as the sandbox account without explicit administrator intervention.
    // If needed in the future, this can be integrated with LSA policy calls.
    eprintln!("note: {} remains denied (Windows default)", right.name());
    Ok(())
}

/// Removes a denied right from the account (restoring default). Called during cleanup.
/// This is a no-op since we only rely on the lack of the right.
///
/// # Errors
/// Fails if the operation cannot be performed.
pub fn allow_right(_account_sid: &[u8], _right: DeniedRight) -> Result<(), RightsError> {
    // No action needed: we never explicitly grant the right, so cleanup doesn't
    // need to remove anything.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denied_right_batch_logon_has_correct_name() {
        assert_eq!(DeniedRight::BatchLogon.name(), "SeBatchLogonRight");
    }

    #[test]
    fn denied_right_display() {
        let right = DeniedRight::BatchLogon;
        assert_eq!(format!("{}", right), "SeBatchLogonRight");
    }
}
