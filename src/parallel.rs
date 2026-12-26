use std::thread;

pub(crate) const MIN_SLICE_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn slice_count(size: usize, threshold: usize) -> usize {
    if size < threshold {
        return 1;
    }
    thread::available_parallelism()
        .map_or(1, usize::from)
        .min(8)
        .min(size / MIN_SLICE_BYTES)
}

// Workers drain a shared queue. If spawning fails, the caller and any
// workers already running finish the job. Scope exit joins every worker.
pub(crate) fn run_workers(count: usize, work: impl Fn() + Sync) {
    thread::scope(|scope| {
        for _ in 1..count {
            if thread::Builder::new().spawn_scoped(scope, &work).is_err() {
                break;
            }
        }
        work();
    });
}
