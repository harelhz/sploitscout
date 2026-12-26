//! sploitscout: one command that finds every open port, what runs on it, and the best way in.
//!
//! It only looks. Nothing in this crate runs an exploit, guesses a password or writes to a target.

pub mod advice;
pub mod checks;
pub mod detect;
pub mod exploit;
pub mod model;
pub mod net;
pub mod nmapxml;
pub mod progress;
pub mod recon;
pub mod report;
pub mod scan;
pub mod target;
pub mod update;
pub mod web;
