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

pub mod access;
pub mod acme;
pub mod body;
pub mod certificates;
pub mod config;
pub mod dns;
pub mod framing;
pub mod health;
pub mod io;
pub mod limit;
pub mod metrics;
pub mod path;
pub mod proxy;
pub mod reload;
pub mod server;
pub mod static_files;
pub mod strike;
pub mod trust;
