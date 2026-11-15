// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The memory plugin's product tests, in one test binary so the shared `support` module is
//! compiled once and every helper in it is used by some suite.
mod conformance;
mod kernel_startup_kit;
mod loader_metadata;
mod loader_refusals;
mod loader_store_acceptance;
mod migration;
mod support;
