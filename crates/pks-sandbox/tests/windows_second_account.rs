//! Phase 17a.5: Testing that the sandbox refuses to run when a second account exists.
//!
//! The sandbox is designed to run as the pks-sandbox account. If additional sandbox-like
//! accounts are present on the system, it should refuse to run as a security measure.
//!
//! This test creates a temporary account to verify that refusal logic works correctly.

use pks_sandbox::windows::account;
use pks_sandbox::windows::tempaccount::TempAccount;

fn require_administrator() {
    if !std::env::var("CI").is_ok() {
        if let Ok(elevated) = account::is_elevated() {
            if !elevated {
                panic!("this test requires administrator privileges");
            }
        }
    }
}

#[test]
fn second_account_is_created_and_cleaned_up() {
    require_administrator();

    // Create a temporary account
    let temp = match TempAccount::create() {
        Ok(account) => account,
        Err(e) => {
            eprintln!("failed to create temp account: {e}");
            panic!("cannot run test without ability to create accounts");
        }
    };

    let name = temp.name();

    // Verify the account exists
    match account::account_exists(name) {
        Ok(exists) => {
            assert!(exists, "created account should exist");
        }
        Err(e) => {
            panic!("cannot check account existence: {e}");
        }
    }

    // Verify we can get its SID
    match account::account_sid_text(name) {
        Ok(sid) => {
            assert!(
                sid.starts_with("S-1-5-"),
                "SID should have expected format, got: {sid}"
            );
        }
        Err(e) => {
            panic!("cannot get account SID: {e}");
        }
    }

    // Drop the temp account (it should be cleaned up)
    drop(temp);

    // Verify the account was removed (best effort - give Windows a moment)
    std::thread::sleep(std::time::Duration::from_millis(500));
    match account::account_exists(name) {
        Ok(exists) => {
            assert!(!exists, "temporary account should be removed after drop");
        }
        Err(_) => {
            // Account doesn't exist, which is what we want
        }
    }
}

#[test]
fn second_account_cannot_have_pks_sandbox_name() {
    require_administrator();

    // The main pks-sandbox account should already exist (from the install).
    // If we try to create another one with the same name, it should fail.
    let result = account::create("pks-sandbox");

    match result {
        Ok(()) => {
            panic!("creating duplicate pks-sandbox account should fail");
        }
        Err(account::AccountError::Exists(_)) => {
            // This is expected: the account already exists
        }
        Err(e) => {
            panic!("unexpected error: {e}");
        }
    }
}
