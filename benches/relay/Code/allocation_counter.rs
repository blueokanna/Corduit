const WARMUP: usize = 32;
const RUNS: usize = 4096;

thread_local! {
    static TOTAL: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

fn record(size: usize) {
    // No allocation or unwinding inside GlobalAlloc, including during TLS teardown.
    let _ = TOTAL.try_with(|total| {
        let (calls, bytes) = total.get();
        total.set((calls.wrapping_add(1), bytes.wrapping_add(size)));
    });
}

#[global_allocator]
static HEAP: Counter = Counter;
struct Counter;

// SAFETY: System receives every pointer, layout and size unchanged. The counter
// never reads the allocation and never changes the result of an operation.
unsafe impl GlobalAlloc for Counter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(size);
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn measure(name: &str, mut operation: impl FnMut()) {
    for _ in 0..WARMUP {
        operation();
    }
    TOTAL.set((0, 0));
    for _ in 0..RUNS {
        operation();
    }
    let (calls, bytes) = TOTAL.get();
    println!("MEASURE {name} {RUNS} {calls} {bytes}");
}
