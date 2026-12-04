//! Temporary test account for Phase 17a.5: testing second-account refusal.
//!
//! This module creates a temporary local account for testing that the sandbox
//! correctly refuses to run when a second account exists (beyond the main sandbox
//! account). The temporary account is deleted after the test.
//!
//! This is for testing only and should never be used in production.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::windows::account::{self, AccountError};

/// A temporary test account that is automatically deleted on drop.
pub struct TempAccount {
    name: String,
}

impl TempAccount {
    /// Creates a new temporary account with a random name.
    ///
    /// # Errors
    /// Fails when the account cannot be created or when elevation is not available.
    pub fn create() -> Result<Self, AccountError> {
        let name = generate_temp_account_name();
        account::create(&name)?;
        Ok(Self { name })
    }

    /// The account name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for TempAccount {
    fn drop(&mut self) {
        // Best-effort cleanup: ignore errors because the account might have been
        // manually deleted or the process might not be elevated.
        let _ = account::remove(&self.name);
    }
}

impl fmt::Debug for TempAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TempAccount")
            .field("name", &self.name)
            .finish()
    }
}

/// Generates a unique temporary account name for testing.
fn generate_temp_account_name() -> String {
    // Use a timestamp-based suffix to avoid collisions if multiple tests run.
    // Format: pks-test-<4 hex digits from timestamp>
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let suffix = (timestamp % 100000000) as u32;
    format!("pks-t-{:08x}", suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_account_name_starts_with_prefix() {
        let name = generate_temp_account_name();
        assert!(name.starts_with("pks-t-"));
    }

    #[test]
    fn temp_account_name_is_short_enough() {
        let name = generate_temp_account_name();
        assert!(name.len() <= 20); // Windows limit
    }
}
