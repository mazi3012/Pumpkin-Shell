//! Windows sandbox pieces (PRD §6.2, Phase 16).
//!
//! The Windows APIs have no safe wrapper in the `windows` crate, so this module
//! calls them directly. Each `unsafe` block in it is a thin FFI call with a
//! SAFETY comment (tech.md). The workspace lint `unsafe_code = "deny"` is
//! overridden here for that reason and for nothing else.
#![allow(unsafe_code)]

pub mod account;
pub mod autostart;
pub mod broker;
pub mod console;
pub mod desktop;
pub mod grant_log;
pub mod ide;
pub mod launch;
pub mod listeners;
pub mod network;
pub mod owner;
pub mod pipe;
pub mod processes;
pub mod protected;
pub mod repo;
pub mod rights;
pub mod service;
pub mod tasks;
pub mod tempaccount;
