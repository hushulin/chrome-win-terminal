//! Browser-side Rust Wasm helper exposing `term-core` ANSI stripping and command risk preview.
//! Build with: `wasm-pack build crates/term-wasm --target web --out-dir ../../web/wasm-pkg`

use term_core::{osc, policy};
use wasm_bindgen::prelude::*;

/// Strip ANSI CSI/OSC sequences from terminal output for clean DOM mirroring.
#[wasm_bindgen]
pub fn strip_ansi_text(raw: &str) -> String {
    osc::strip_ansi(raw)
}

/// Evaluate command risk in the browser before submitting to the local daemon (returns JSON).
#[wasm_bindgen]
pub fn preview_command_risk_json(command: &str) -> String {
    let decision = policy::evaluate_command(command);
    serde_json::to_string(&decision).unwrap_or_else(|_| {
        r#"{"level":"needs_approval","reason":"serialization error","matched_rule":null,"matched_needle":null,"matched_span":null,"fallback_reason":null}"#
            .to_string()
    })
}
