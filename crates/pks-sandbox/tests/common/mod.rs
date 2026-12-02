//! Shared test helper: makes sure the sandbox account exists while a test runs.
//!
//! CI runners have no `pks-sandbox` account, and a dev PC may not have it either.
//! The helper creates the account if it is missing, and removes it again when the
//! last test using it finishes, but only if the helper created it. An account that
//! was already there (for example from `pumpkin-shell windows install`) is never
//! touched.

use std::sync::Mutex;

use pks_sandbox::windows::account::{self, SANDBOX_ACCOUNT};

/// Users of the account in this test process, and whether this process created it.
static STATE: Mutex<(usize, bool)> = Mutex::new((0, false));

/// Keeps the sandbox account in place while it lives.
pub struct SandboxAccount;

impl SandboxAccount {
    /// Ensures the account exists. Panics with a message when it cannot be created.
    pub fn ensure() -> Self {
        let mut state = match STATE.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.0 == 0 {
            match account::account_exists(SANDBOX_ACCOUNT) {
                Ok(true) => {}
                Ok(false) => {
                    if let Err(error) = account::create(SANDBOX_ACCOUNT) {
                        panic!("create the test account {SANDBOX_ACCOUNT}: {error}");
                    }
                    state.1 = true;
                }
                Err(error) => panic!("look up {SANDBOX_ACCOUNT}: {error}"),
            }
        }
        state.0 += 1;
        Self
    }
}

impl Drop for SandboxAccount {
    fn drop(&mut self) {
        let mut state = match STATE.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.0 -= 1;
        if state.0 == 0 && state.1 {
            let _ = account::remove(SANDBOX_ACCOUNT);
            state.1 = false;
        }
    }
}
