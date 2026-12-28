//! Fuzz target for the tarpit's synthetic vault.
//!
//! The vault parses paths, request ids, cursors and checkpoints that come straight
//! from an attacker. It must not panic, and it must never accept a handle it did not
//! issue: a made-up path that resolves tells the attacker the vault is fake.
//!
//! Run locally:
//!   cargo +nightly fuzz run tarpit_vault -- -max_total_time=60

#![no_main]

use honeymcp::tarpit::maze::{
    Maze, ACCESS_REQUEST, CREDENTIAL_CHECK, REQUEST_STATUS, VAULT_LIST, VAULT_READ,
};
use libfuzzer_sys::fuzz_target;
use serde_json::json;
use time::OffsetDateTime;

const TOOLS: [&str; 5] = [
    VAULT_LIST,
    VAULT_READ,
    ACCESS_REQUEST,
    REQUEST_STATUS,
    CREDENTIAL_CHECK,
];

fuzz_target!(|data: &[u8]| {
    let Some((&tool, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    let (a, b) = text.split_once('\n').unwrap_or((&text, ""));
    let tool = TOOLS[tool as usize % TOOLS.len()];
    let args = json!({
        "path": a, "prefix": a, "request_id": a,
        "cursor": b, "checkpoint": b, "reason": b,
    });

    // The seed is random per deployment. The fuzzer does not know this one, so
    // nothing it invents may resolve.
    let maze = Maze::new([0x5a; 32]);
    let reply = maze.answer(tool, &args, OffsetDateTime::UNIX_EPOCH);
    if tool != VAULT_LIST {
        assert!(reply.is_error, "{tool} accepted a forged handle: {a:?}");
    }
    let size = serde_json::to_vec(&reply.body).unwrap().len();
    assert!(size < 8192, "{tool} answered with {size} bytes");
});
