// Copyright (C) 2024-2026 PDG Global Limited (Hong Kong)
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This file is part of Rook.
//
// Rook is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Rook is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with Rook.  If not, see <https://www.gnu.org/licenses/>.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use rookd::{config::Config, server};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "rookd", version, about = "Security-first HTTP reverse proxy")]
struct Cli {
    #[arg(short, long, default_value = "rookd.toml")]
    config: PathBuf,

    #[arg(long)]
    check: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let (config, config_bytes) = Config::load_with_bytes(&cli.config)?;
    let config_sha256: String = {
        use sha2::Digest;
        sha2::Sha256::digest(&config_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    if cli.check {
        server::validate_local(&config)?;
        println!("Configuration is valid: {}", cli.config.display());
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    server::run(config, cli.config, config_sha256).await
}
