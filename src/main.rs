// SPDX-License-Identifier: GPL-3.0-or-later
//! The VeilVoice IPS command line.
//!
//! What it can do today is the part that needs no service: measure a folder,
//! say which program a process came from, and make a confirmation code. The
//! service, the tray and the window are built on the same core and arrive in
//! that order; `ROADMAP.md` tracks them.
//!
//! # In plain words
//!
//! Run `veilvoice-ips --help` to see what it can do.

// A redundant second guard; the package forbids unsafe code already.
#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;
use veilvoice_ips::{code, lineage, status, tree};

/// VeilVoice IPS: the optional integrity protection service for VeilVoice.
#[derive(Parser)]
#[command(name = "veilvoice-ips", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Measure a folder: every file's SHA-256 and the folder's own hash.
    Hash {
        /// The folder to measure.
        folder: PathBuf,
    },
    /// Show a running process and every parent that started it.
    Lineage {
        /// The process id.
        pid: u32,
    },
    /// Make a confirmation code of 14 to 20 letters and digits.
    Code,
    /// Say whether the service is installed and running, and what it is set to.
    Status {
        /// Print the plain form VeilVoice reads, rather than sentences.
        #[arg(long)]
        plain: bool,
    },
}

/// The settings as they stand, as a label and a value each.
///
/// The service is not built yet, so these are the defaults it will start
/// with, and the status says it is neither installed nor running rather than
/// guessing.
fn settings() -> Vec<(String, String)> {
    [
        ("History kept for", "90 days"),
        ("Watch for keyboard and pointer recording", "on"),
        ("Stop and quarantine automatically", "off"),
        ("Check for updates", "on"),
        ("Show in the tray", "on"),
    ]
    .into_iter()
    .map(|(label, value)| (label.to_string(), value.to_string()))
    .collect()
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("veilvoice-ips: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<(), veilvoice_ips::Error> {
    match command {
        Command::Hash { folder } => {
            let measured = tree::Tree::of(&folder)?;
            println!(
                "{}  {} files  {}",
                measured.digest(),
                measured.len(),
                folder.display()
            );
        }
        Command::Lineage { pid } => println!("{}", lineage::describe(&lineage::of(pid))),
        Command::Code => println!("{}", code::generate()?),
        Command::Status { plain } => {
            let now = status::Status {
                installed: false,
                running: false,
                version: env!("CARGO_PKG_VERSION").to_string(),
                settings: settings(),
            };
            if plain {
                print!("{}", now.to_plain());
            } else {
                println!("VeilVoice IPS {}", now.version);
                println!(
                    "The service is {} and {}.",
                    if now.installed {
                        "installed"
                    } else {
                        "not installed"
                    },
                    if now.running {
                        "running"
                    } else {
                        "not running"
                    }
                );
                for (label, value) in &now.settings {
                    println!("  {label}: {value}");
                }
            }
        }
    }
    Ok(())
}
