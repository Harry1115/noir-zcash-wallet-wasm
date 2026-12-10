// Portions derived from ChainSafe WebZjs.
// Copyright 2024 ChainSafe Systems
// Modified by NoirWallet; see THIRD_PARTY_NOTICES.md for licensing.

use std::sync::atomic::{AtomicBool, Ordering};

use tracing::{Level, Metadata, level_filters::LevelFilter, subscriber::Interest};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::{dynamic_filter_fn, filter_fn};
use tracing_subscriber::prelude::*;
use wasm_bindgen::prelude::*;

pub(crate) mod tree_merge_timing;

static SYNC_TIMING_ENABLED: AtomicBool = AtomicBool::new(false);

/// Controls sync timing logs for all wallets using this WASM instance. Disabled by default.
#[wasm_bindgen]
pub fn set_sync_timing_enabled(enabled: bool) {
    SYNC_TIMING_ENABLED.store(enabled, Ordering::Relaxed);
}

fn sync_timing_enabled() -> bool {
    SYNC_TIMING_ENABLED.load(Ordering::Relaxed)
}

fn is_sync_timing(metadata: &Metadata<'_>) -> bool {
    (metadata.target() == "zcash_sync_timing" && *metadata.level() >= Level::INFO) || tree_merge_timing::is_timing_span(metadata)
}

fn set_panic_hook() {
    console_error_panic_hook::set_once();
}

fn setup_tracing() {
    let subscriber = {
        use tracing_subscriber::fmt::format::Pretty;
        use tracing_web::{MakeWebConsoleWriter, performance_layer};

        let default_level = if cfg!(debug_assertions) { LevelFilter::INFO } else { LevelFilter::WARN };

        let filter_layer = tree_merge_timing::enable_timing(EnvFilter::default().add_directive(default_level.into()));

        #[cfg(debug_assertions)]
        let filter_layer = filter_layer
            .add_directive("zcash_client_memory=info".parse().unwrap())
            .add_directive("zcash_client_backend::scanning=debug".parse().unwrap())
            .add_directive("zcash_client_backend::sync=debug".parse().unwrap());

        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_ansi(false) // Only partially supported across browsers
            .without_time() // std::time is not available in browsers
            .with_writer(MakeWebConsoleWriter::new()); // write events to the console

        let perf_layer = performance_layer().with_details_from_fields(Pretty::default());
        let output_layers = fmt_layer
            .and_then(perf_layer)
            .with_filter(filter_fn(|metadata| !tree_merge_timing::is_timing_span(metadata)));
        let tree_merge_layer = tree_merge_timing::TreeMergeTimingLayer(|line| {
            if !sync_timing_enabled() {
                return;
            }
            #[cfg(target_arch = "wasm32")]
            web_sys::console::info_1(&line.into());
            #[cfg(not(target_arch = "wasm32"))]
            eprintln!("{line}");
        });

        // Re-check the switch at timing callsites while letting other callsites cache their interest.
        let timing_filter = dynamic_filter_fn(|metadata, _| !is_sync_timing(metadata) || sync_timing_enabled()).with_callsite_filter(|metadata| {
            if is_sync_timing(metadata) {
                Interest::sometimes()
            } else {
                Interest::always()
            }
        });

        tracing_subscriber::registry()
            .with(filter_layer)
            .with(output_layers)
            .with(tree_merge_layer)
            .with(timing_filter)
    };

    subscriber.init();
}

#[wasm_bindgen(start)]
pub fn start() {
    set_panic_hook();
    setup_tracing();
}
