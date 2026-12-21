//! Offline detections and opt-in aggregate analysis.
mod assistant;
mod quick;
mod rules;
mod sigma;

use anyhow::{Result, bail};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use std::path::Path;
use std::sync::LazyLock;

pub use assistant::interactive_endpoint;
pub use quick::enabled;
pub use rules::library;

fn digest(parts: &[&str]) -> String {
    static KEY: LazyLock<[u8; 32]> = LazyLock::new(rand::random);
    let mut mac = Hmac::<Sha256>::new_from_slice(&*KEY).expect("HMAC-SHA256");
    for part in parts {
        mac.update(&(part.len() as u64).to_le_bytes());
        mac.update(part.as_bytes());
    }
    data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes())
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

pub fn run(root: &Path, id: &str, input: &Value, cancelled: impl FnMut() -> bool) -> Result<Value> {
    rules::run(
        &mut crate::db::open(root, id)?,
        &input["Rule"],
        input["WithAuthor"] == true,
        cancelled,
    )
}

pub fn handle(op: &str, root: &Path, id: &str, input: &Value, remote: bool) -> Result<Value> {
    match op {
        "ai" | "ai-models" | "ai-settings" => assistant::handle(op, root, id, input, remote),
        "run" => run(root, id, input, || false),
        "quick-filters"
        | "quick-filters-consent"
        | "quick-filters-retry"
        | "quick-filters-apply"
        | "sources-changed" => quick::handle(op, root, id, &input["Quick"]),
        _ => bail!("operación desconocida"),
    }
}
