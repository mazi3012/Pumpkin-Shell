//! Phase 16a, step 16.2: the sandbox account. These tests create and remove real
//! local accounts, so they must run from an administrator shell. They use random
//! test names, never `pks-sandbox`. Without administrator rights they fail with
//! a message: they are never skipped.
#![cfg(windows)]

use std::process::Command;

use pks_sandbox::windows::account::{self, AccountError};

/// A random account name that is safe to create and delete in a test.
fn test_name() -> String {
    let mut bytes = [0u8; 4];
    if let Err(error) = getrandom::fill(&mut bytes) {
        panic!("random bytes for a test account name: {error}");
    }
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("pks-t-{hex}")
}

/// Deletes a test account when the test ends, even when an assertion fails.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = Command::new("net")
            .args(["user", &self.0, "/delete"])
            .output();
    }
}

fn require_administrator() {
    let elevated = match account::is_elevated() {
        Ok(value) => value,
        Err(error) => panic!("read the process token: {error}"),
    };
    assert!(
        elevated,
        "these tests create accounts: run them from an administrator shell"
    );
}

#[test]
fn account_names_are_limited_to_letters_digits_dash_and_underscore() {
    assert!(account::check_name("pks-sandbox").is_ok());
    assert!(account::check_name("pks_test_1").is_ok());
    assert!(matches!(
        account::check_name(""),
        Err(AccountError::BadName)
    ));
    assert!(matches!(
        account::check_name("a b"),
        Err(AccountError::BadName)
    ));
    assert!(matches!(
        account::check_name("a/b"),
        Err(AccountError::BadName)
    ));
    assert!(matches!(
        account::check_name("abcdefghijklmnopqrstu"),
        Err(AccountError::BadName)
    ));
}

#[test]
fn an_account_is_created_in_users_with_a_stored_password_and_removed_again() {
    require_administrator();
    let name = test_name();
    let _cleanup = Cleanup(name.clone());

    account::create(&name).expect("create the account");
    assert!(account::account_exists(&name).expect("look up the account"));

    let password = account::stored_password(&name)
        .expect("read the stored password")
        .expect("a password is stored for an account we created");
    assert_eq!(
        password.len(),
        44,
        "40 random hex digits plus the 4-character prefix"
    );
    assert!(
        password.starts_with("Aa1!"),
        "the prefix meets complexity rules"
    );

    let info = Command::new("net")
        .args(["user", &name])
        .output()
        .expect("run net user");
    let text = String::from_utf8_lossy(&info.stdout);
    assert!(
        text.contains("*Users"),
        "the account should be a member of Users: {text}"
    );

    assert!(matches!(
        account::create(&name),
        Err(AccountError::Exists(_))
    ));

    account::remove(&name).expect("remove the account");
    assert!(!account::account_exists(&name).expect("look up the account"));
    assert!(
        account::stored_password(&name)
            .expect("read the stored password")
            .is_none()
    );
    assert!(matches!(
        account::remove(&name),
        Err(AccountError::Missing(_))
    ));
}

#[test]
fn an_account_without_a_stored_password_is_not_removed() {
    require_administrator();
    let name = test_name();
    let _cleanup = Cleanup(name.clone());

    // Made by hand, the way an older install or another tool would make it.
    // 14 characters: `net user` asks a legacy question for longer passwords.
    let mut bytes = [0u8; 5];
    getrandom::fill(&mut bytes).expect("random bytes");
    let hand_password = format!(
        "Aa1!{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let made = Command::new("net")
        .args(["user", &name, &hand_password, "/add"])
        .output()
        .expect("run net user /add");
    assert!(
        made.status.success(),
        "net user /add failed: {} {}",
        String::from_utf8_lossy(&made.stdout),
        String::from_utf8_lossy(&made.stderr)
    );

    assert!(matches!(
        account::remove(&name),
        Err(AccountError::NotOurs(_))
    ));
    assert!(
        account::account_exists(&name).expect("look up the account"),
        "an account Pumpkin-Shell did not create must be left alone"
    );
}
