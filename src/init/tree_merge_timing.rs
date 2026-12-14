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
const READ_SHARD_SPAN: &str = "read_shard";
const MERGE_SHARD_SPAN: &str = "merge_shard";
const CHECK_SHARD_CAP_SPAN: &str = "check_shard_cap";
const WRITE_SHARD_SPAN: &str = "write_shard";

pub(crate) fn enable_timing(filter: EnvFilter) -> EnvFilter {
    filter
        .add_directive("zcash_sync_timing=info".parse().expect("valid sync timing directive"))
        .add_directive("shardtree[insert_tree]=info".parse().expect("valid insert timing directive"))
        .add_directive("shardtree[prune_excess_checkpoints]=info".parse().expect("valid prune timing directive"))
}

fn is_tree_operation(metadata: &Metadata<'_>) -> bool {
    metadata.target() == "shardtree"
        && matches!(
            metadata.name(),
            INSERT_TREE_SPAN | PRUNE_SPAN | READ_SHARD_SPAN | MERGE_SHARD_SPAN | CHECK_SHARD_CAP_SPAN | WRITE_SHARD_SPAN
        )
}

pub(crate) fn is_timing_span(metadata: &Metadata<'_>) -> bool {
    metadata.is_span() && (is_tree_operation(metadata) || (metadata.target() == "zcash_sync_timing" && metadata.name() == MERGE_SPAN))
}

#[derive(Default)]
struct TreeMergeTiming {
    from_height: u64,
    end_height_exclusive: u64,
    complete: bool,
    insert: OperationTiming,
    prune: OperationTiming,
    prune_time_during_inserts: Duration,
    shard_read: OperationTiming,
    shard_merge: OperationTiming,
    shard_cap_check: OperationTiming,
    shard_write: OperationTiming,
}

#[derive(Default)]
struct OperationTiming {
    calls: usize,
    elapsed: Duration,
}

impl OperationTiming {
    fn ms(&self) -> f64 {
        self.elapsed.as_secs_f64() * 1_000.0
    }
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

fn inside_insert<'a, S: LookupSpan<'a>>(span: &SpanRef<'a, S>) -> bool {
    span.parent()
        .is_some_and(|parent| parent.name() == INSERT_TREE_SPAN && parent.metadata().target() == "shardtree")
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
            // Count shard operations performed by insert_tree itself. Frontier
            // insertion and pruning can also read or write shards.
            && (matches!(span.name(), INSERT_TREE_SPAN | PRUNE_SPAN) || inside_insert(&span))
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

        let operation = match span.name() {
            INSERT_TREE_SPAN => &mut timing.insert,
            PRUNE_SPAN => {
                // Frontier insertion can prune independently of subtree insertion.
                if inside_insert(&span) {
                    timing.prune_time_during_inserts += elapsed;
                }
                &mut timing.prune
            }
            READ_SHARD_SPAN => &mut timing.shard_read,
            MERGE_SHARD_SPAN => &mut timing.shard_merge,
            CHECK_SHARD_CAP_SPAN => &mut timing.shard_cap_check,
            WRITE_SHARD_SPAN => &mut timing.shard_write,
            _ => return,
        };
        operation.calls += 1;
        operation.elapsed += elapsed;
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
            let merge = timing.insert.elapsed.saturating_sub(timing.prune_time_during_inserts);
            (self.0)(format!(
                concat!(
                    "[SYNC TREE MERGE TIMING] from_height={} end_height_exclusive={}",
                    " subtree_merge_ms={:.3} subtree_merge_calls={}",
                    " checkpoint_prune_ms={:.3} checkpoint_prune_calls={}",
                    " shard_read_ms={:.3} shard_read_calls={}",
                    " shard_merge_ms={:.3} shard_merge_calls={}",
                    " shard_cap_check_ms={:.3} shard_cap_check_calls={}",
                    " shard_write_ms={:.3} shard_write_calls={}",
                ),
                timing.from_height,
                timing.end_height_exclusive,
                merge.as_secs_f64() * 1_000.0,
                timing.insert.calls,
                timing.prune.ms(),
                timing.prune.calls,
                timing.shard_read.ms(),
                timing.shard_read.calls,
                timing.shard_merge.ms(),
                timing.shard_merge.calls,
                timing.shard_cap_check.ms(),
                timing.shard_cap_check.calls,
                timing.shard_write.ms(),
                timing.shard_write.calls,
            ));
        }
    }
}
