#![no_main]

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::thread;

use ferron_http_ratelimit::fuzz::TokenBucketRegistry;

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);

    let threads = usize::from(u.arbitrary::<u8>().unwrap_or_default()) % 32 + 1;

    let num_keys = usize::from(u.arbitrary::<u8>().unwrap_or_default()) % 8 + 1;

    let num_ops = usize::from(u.arbitrary::<u16>().unwrap_or_default()) % 1000 + 1;

    let capacity = u64::from(u.arbitrary::<u16>().unwrap_or_default()) % 20 + 1;

    let refill_rate = 0.0_f64;
    let ttl_secs = 60u64;
    let max_buckets = std::cmp::max(10, num_keys * 2);

    let registry = TokenBucketRegistry::new(capacity, refill_rate, ttl_secs, max_buckets);

    let keys: Vec<String> = (0..num_keys).map(|i| format!("key-{}", i)).collect();
    let successes: Vec<AtomicUsize> = (0..num_keys).map(|_| AtomicUsize::new(0)).collect();

    let ops_per_thread = std::cmp::max(1, num_ops / threads);

    thread::scope(|scope| {
        for thread_id in 0..threads {
            let (registry, keys, successes) = (&registry, &keys, &successes);
            let start_op = thread_id * ops_per_thread;
            let end_op = if thread_id == threads - 1 {
                num_ops
            } else {
                std::cmp::min(start_op + ops_per_thread, num_ops)
            };

            scope.spawn(move || {
                for op_idx in start_op..end_op {
                    let key_idx = op_idx % num_keys;
                    let key = &keys[key_idx];
                    if let Some(bucket) = registry.get_or_create(key)
                        && futures_executor::block_on(bucket.try_consume(1))
                    {
                        successes[key_idx].fetch_add(1, Ordering::SeqCst);
                    }
                }
            });
        }
    });

    for (key_idx, key) in keys.iter().enumerate() {
        let total_successes = successes[key_idx].load(Ordering::SeqCst);
        assert!(
            total_successes <= capacity as usize,
            "key '{}': total successes {} exceeds capacity {}",
            key,
            total_successes,
            capacity
        );
    }
});
