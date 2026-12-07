use std::time::Duration;
use tracing::{
    Id, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Record},
};
use tracing_subscriber::{
    EnvFilter, Layer,
    layer::Context,
    registry::{LookupSpan, SpanRef},
};
use web_time::Instant;

const MERGE_SPAN: &str = "put_blocks_tree_merge";
// shardtree's instrumented methods provide the boundaries for the synchronous calls.
const INSERT_TREE_SPAN: &str = "insert_tree";
const PRUNE_SPAN: &str = "prune_excess_checkpoints";

pub(crate) fn enable_timing(filter: EnvFilter) -> EnvFilter {
    filter
        .add_directive("zcash_sync_timing=info".parse().expect("valid sync timing directive"))
        .add_directive("shardtree[insert_tree]=info".parse().expect("valid insert timing directive"))
        .add_directive("shardtree[prune_excess_checkpoints]=info".parse().expect("valid prune timing directive"))
}

fn is_tree_operation(metadata: &Metadata<'_>) -> bool {
    metadata.target() == "shardtree" && matches!(metadata.name(), INSERT_TREE_SPAN | PRUNE_SPAN)
}

pub(crate) fn is_timing_span(metadata: &Metadata<'_>) -> bool {
    metadata.is_span() && (is_tree_operation(metadata) || (metadata.target() == "zcash_sync_timing" && metadata.name() == MERGE_SPAN))
}

#[derive(Default)]
struct TreeMergeTiming {
    from_height: u64,
    end_height_exclusive: u64,
    complete: bool,
    inserts: usize,
    insert_time: Duration,
    prune_calls: usize,
    prune_time: Duration,
    prune_time_during_inserts: Duration,
}

impl Visit for TreeMergeTiming {
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}

    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "from_height" => self.from_height = value,
            "end_height_exclusive" => self.end_height_exclusive = value,
            _ => {}
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if field.name() == "complete" {
            self.complete = value;
        }
    }
}

struct OperationStart(Instant);

fn merge_scope<'a, S: LookupSpan<'a>>(span: &SpanRef<'a, S>) -> Option<SpanRef<'a, S>> {
    span.scope()
        .skip(1)
        .find(|parent| parent.name() == MERGE_SPAN && parent.metadata().target() == "zcash_sync_timing")
}

pub(crate) struct TreeMergeTimingLayer(pub(crate) fn(String));

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for TreeMergeTimingLayer {
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        if attrs.metadata().name() == MERGE_SPAN
            && let Some(span) = ctx.span(id)
        {
            let mut timing = TreeMergeTiming::default();
            attrs.record(&mut timing);
            span.extensions_mut().insert(timing);
        }
    }

    fn on_enter(&self, id: &Id, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id)
            && is_tree_operation(span.metadata())
            && merge_scope(&span).is_some()
        {
            span.extensions_mut().insert(OperationStart(Instant::now()));
        }
    }

    fn on_exit(&self, id: &Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id).filter(|span| is_tree_operation(span.metadata())) else {
            return;
        };
        let Some(started) = span.extensions_mut().remove::<OperationStart>() else {
            return;
        };
        let elapsed = started.0.elapsed();
        let Some(merge) = merge_scope(&span) else { return };
        let mut extensions = merge.extensions_mut();
        let Some(timing) = extensions.get_mut::<TreeMergeTiming>() else {
            return;
        };

        match span.name() {
            INSERT_TREE_SPAN => {
                timing.inserts += 1;
                timing.insert_time += elapsed;
            }
            PRUNE_SPAN => {
                timing.prune_calls += 1;
                timing.prune_time += elapsed;
                // Frontier insertion can prune independently of subtree insertion.
                if span.parent().is_some_and(|parent| parent.name() == INSERT_TREE_SPAN) {
                    timing.prune_time_during_inserts += elapsed;
                }
            }
            _ => {}
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(id)
            && span.name() == MERGE_SPAN
            && let Some(timing) = span.extensions_mut().get_mut::<TreeMergeTiming>()
        {
            values.record(timing);
        }
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        if let Some(span) = ctx.span(&id)
            && span.name() == MERGE_SPAN
            && let Some(timing) = span.extensions_mut().remove::<TreeMergeTiming>()
            && timing.complete
        {
            let merge = timing.insert_time.saturating_sub(timing.prune_time_during_inserts);
            (self.0)(format!(
                "[SYNC TREE MERGE TIMING] from_height={} end_height_exclusive={} subtree_merge_ms={:.3} subtree_merge_calls={} checkpoint_prune_ms={:.3} checkpoint_prune_calls={}",
                timing.from_height,
                timing.end_height_exclusive,
                merge.as_secs_f64() * 1_000.0,
                timing.inserts,
                timing.prune_time.as_secs_f64() * 1_000.0,
                timing.prune_calls,
            ));
        }
    }
}
