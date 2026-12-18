//! Data parallelism for the hot-reload handover's bulk work (`docs/design/hot-reload.md`): encoding and
//! decoding chunks of the blob, checking and recomputing shown views. Plain scoped threads; the result never depends
//! on how many there are.

/// Fewer items than this per thread are not worth a thread.
pub const ITEMS_PER_THREAD: usize = 256;
/// At most this many threads.
pub const MAX_THREADS: usize = 8;

/// `f` over `items`, in order. With at least `2 * min_per_thread` items, they are split over up to [`MAX_THREADS`]
/// scoped threads (striped: thread `t` takes items `t`, `t + threads`, ..., as costly items tend to be neighbours),
/// each with its own `init()` context. A panic in `f` is resumed on the calling thread.
pub fn map_with<T: Sync, C, R: Send>(
    items: &[T],
    min_per_thread: usize,
    init: impl Fn() -> C + Sync,
    f: impl Fn(&mut C, &T) -> R + Sync,
) -> Vec<R> {
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_THREADS)
        .min(items.len() / min_per_thread.max(1));
    if threads <= 1 {
        let mut context = init();
        return items.iter().map(|item| f(&mut context, item)).collect();
    }
    let (init, f) = (&init, &f);
    let mut parts: Vec<std::vec::IntoIter<R>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                scope.spawn(move || {
                    let mut context = init();
                    items
                        .iter()
                        .skip(t)
                        .step_by(threads)
                        .map(|item| f(&mut context, item))
                        .collect::<Vec<R>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                    .into_iter()
            })
            .collect()
    });
    (0..items.len())
        .filter_map(|i| parts[i % threads].next())
        .collect()
}

/// [`map_with`] without a context, [`ITEMS_PER_THREAD`] items per thread at least.
pub fn map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    map_with(items, ITEMS_PER_THREAD, || (), |(), item| f(item))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_order_with_any_number_of_threads() {
        for n in [
            0,
            1,
            5,
            ITEMS_PER_THREAD - 1,
            2 * ITEMS_PER_THREAD + 3,
            10_007,
        ] {
            let items: Vec<u64> = (0..n as u64).collect();
            let want: Vec<u64> = items.iter().map(|x| x * 3).collect();
            assert_eq!(map(&items, |x| x * 3), want, "n = {n}");
            assert_eq!(map_with(&items, 1, || 3u64, |k, x| x * *k), want, "n = {n}");
        }
    }

    #[test]
    #[should_panic(expected = "boom")]
    fn a_panic_reaches_the_caller() {
        let items: Vec<u64> = (0..1000).collect();
        map_with(&items, 1, || (), |(), x| assert!(*x != 999, "boom"));
    }
}
