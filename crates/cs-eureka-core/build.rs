use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use sha2::{Digest, Sha256};

/// Independent compile-time pinned digest for `assets/biosecurity_denylist.v1.toml`.
const PINNED_DENYLIST_SHA256: &str =
    "57fffca4a5d5717b72b640854c96aa2264507f835411a97e2dbc45cecc1c48c1";

fn main() -> ExitCode {
    println!("cargo:rerun-if-changed=assets/biosecurity_denylist.v1.toml");
    println!("cargo:rerun-if-changed=build.rs");

    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("cs-eureka-core build.rs error: missing CARGO_MANIFEST_DIR: {err}");
            return ExitCode::FAILURE;
        }
    };
    let asset_path = Path::new(&manifest_dir)
        .join("assets")
        .join("biosecurity_denylist.v1.toml");
    let raw = match fs::read(&asset_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!(
                "cs-eureka-core build.rs error: unable to read {}: {err}",
                asset_path.display()
            );
            return ExitCode::FAILURE;
        }
    };

    let digest = Sha256::digest(&raw);
    let mut actual_hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        if let Err(err) = write!(&mut actual_hex, "{byte:02x}") {
            eprintln!("cs-eureka-core build.rs hex error: {err}");
            return ExitCode::FAILURE;
        }
    }

    if actual_hex != PINNED_DENYLIST_SHA256 {
        eprintln!(
            "FAIL-CLOSED BUILD ABORT (Gate 0): assets/biosecurity_denylist.v1.toml SHA-256 mismatch: actual={actual_hex} != pinned={PINNED_DENYLIST_SHA256}"
        );
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
