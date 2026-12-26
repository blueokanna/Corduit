use super::*;

fn leb(mut n: usize, out: &mut Vec<u8>) {
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

fn section(module: &mut Vec<u8>, id: u8, bytes: &[u8]) {
    module.push(id);
    leb(bytes.len(), module);
    module.extend_from_slice(bytes);
}

// f(i32) -> i32, one memory, a mutable global, two initialized table
// elements with different signatures and an empty slot. g() is the starter.
fn binary(body: &[u8]) -> Vec<u8> {
    with_table(body, &[1, FUNCREF, 0, 3], &[1, 0, 65, 0, 11, 2, 0, 1])
}

fn with_table(body: &[u8], table: &[u8], elements: &[u8]) -> Vec<u8> {
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    section(&mut bytes, 1, &[2, 96, 1, I32, 1, I32, 96, 0, 0]);
    section(&mut bytes, 3, &[2, 0, 1]);
    section(&mut bytes, 4, table);
    section(&mut bytes, 5, &[1, 1, 1, 2]);
    section(&mut bytes, 6, &[1, I32, 1, 65, 0, 11]);
    section(&mut bytes, 7, &[1, 1, b'f', 0, 0]);
    section(&mut bytes, 8, &[1]);
    section(&mut bytes, 9, elements);
    section(&mut bytes, 12, &[1]);
    let mut code = vec![2];
    leb(body.len() + 2, &mut code);
    code.push(0);
    code.extend_from_slice(body);
    code.extend([11, 6, 0, 65, 7, 36, 0, 11]);
    section(&mut bytes, 10, &code);
    section(&mut bytes, 11, &[1, 1, 4, 1, 2, 3, 4]);
    bytes
}

fn limited() -> Store<()> {
    let mut store = Store::new(());
    store.set_limits(2 * PAGE, 3, 50_000);
    store
}

fn call(body: &[u8], arg: u32) -> Option<u64> {
    let module = Module::decode(&binary(body)).expect("valid module");
    let linker = Linker::new();
    Instance::new(&module, &linker, limited())?.call("f", &[arg.into()])
}

#[test]
fn invalid_encodings_and_stack_signatures_fail_at_decode() {
    let valid = binary(&[32, 0]);
    for end in 9..valid.len() {
        // The final data section is mandatory because DataCount is nonzero.
        if let Some(module) = Module::decode(&valid[..end]) {
            assert!(!module.exports_func("f", &[I32], I32));
        }
    }
    for code in [
        &[65, 128, 128, 128, 128, 8][..], // invalid signed LEB32 terminal byte
        &[32, 128, 128, 128, 128, 16],    // overflows unsigned LEB32
        &[32, 1],
        &[66, 0],
        &[32, 0, 32, 0],
        &[65, 0, 40, 3, 0],
        &[2, 64, 12, 2, 11, 32, 0],
        &[32, 0, 4, I32, 32, 0, 11],
        &[0, 13, 0, 0x7c, 26, 65, 1], // br_if restores i32 even after unreachable
        // An untyped select in dead code can produce an unknown value. A
        // following typed select must still require two i32 inputs.
        &[0, 0x1b, 65, 0, 0x1c, 1, I32, 0x50],
        &[65, 0, 65, 0, 65, 0, 252, 8, 1, 0, 32, 0],
        &[0xfd, 0, 0, 0],
        &[5, 32, 0],
        &[32, 0, 11, 11],
    ] {
        assert!(Module::decode(&binary(code)).is_none(), "{code:?}");
    }
    let mut nested = [2, 64].repeat(MAX_NESTING);
    nested.extend(std::iter::repeat_n(11, MAX_NESTING));
    nested.extend([65, 0]);
    assert!(Module::decode(&binary(&nested)).is_none());
    assert!(Module::decode(&[valid.as_slice(), &[1, 1, 0]].concat()).is_none());
}

#[test]
fn function_references_use_declared_indices_and_typed_select() {
    let choose = [0xd2, 0, 0xd0, FUNCREF, 32, 0, 0x1c, 1, FUNCREF, 0xd1];
    assert_eq!(call(&choose, 0), Some(1));
    assert_eq!(call(&choose, 1), Some(0));
    assert_eq!(call(&[32, 0, 0x25, 0, 0xd1], 2), Some(1));
    assert_eq!(call(&[32, 0, 0x25, 0, 0xd1], 3), None);
    let table = [1, FUNCREF, 0, 3];
    let get = [0xd2, 1, 0xd1];
    // Being the start function alone does not declare a function reference.
    assert!(Module::decode(&with_table(&get, &table, &[0])).is_none());
    for declaration in [
        &[1, 3, 0, 1, 1][..],
        &[1, 7, FUNCREF, 1, 0xd2, 1, 11],
        &[1, 1, 0, 1, 1],
    ] {
        let module = Module::decode(&with_table(&get, &[0], declaration)).unwrap();
        let linker = Linker::new();
        let mut vm = Instance::new(&module, &linker, limited()).unwrap();
        assert_eq!(vm.call("f", &[0]), Some(0));
    }
    for invalid in [
        &[0xd0, FUNCREF, 0xd2, 0, 32, 0, 0x1b, 0xd1][..], // untyped select
        &[0xd0, FUNCREF, 0x45],                           // cannot use ref as i32
        &[65, 0, 0xd1],
        &[0xd2, 2, 0xd1],
        &[65, 0, 65, 1, 0x26, 0, 65, 0],
        &[65, 0, 0x25, 1, 0xd1],
        &[65, 0, 65, 0, 65, 0, 252, 12, 1, 0, 65, 0],
        &[65, 0, 65, 0, 65, 0, 252, 14, 0, 1, 65, 0],
        &[252, 13, 1, 65, 0],
        &[65, 0, 65, 1, 252, 15, 0],
        &[252, 16, 1],
        &[65, 0, 65, 1, 65, 1, 252, 17, 0, 65, 0],
    ] {
        assert!(Module::decode(&binary(invalid)).is_none(), "{invalid:?}");
    }
}

#[test]
fn passive_elements_are_per_instance_and_table_copies_overlap() {
    let table = [1, FUNCREF, 1, 3, 3];
    let body = [
        65, 0, 65, 0, 65, 2, 252, 12, 0, 0, // init [f, g, null]
        252, 13, 0, 252, 13, 0, // drop twice
        65, 1, 65, 0, 65, 2, 252, 14, 0, 0, // overlap [f, f, g]
        65, 0, 0xd0, FUNCREF, 65, 2, 252, 17, 0, // fill [null, null, g]
        65, 0, 65, 2, 0x25, 0, 0x26, 0, // get/set [g, null, g]
        65, 0, 17, 1, 0, // g() sets the global to 7
        65, 1, 0x25, 0, 0xd1, 35, 0, 106,
    ];
    for elements in [
        &[1, 1, 0, 2, 0, 1][..],
        &[1, 5, FUNCREF, 2, 0xd2, 0, 11, 0xd2, 1, 11],
    ] {
        let module = Module::decode(&with_table(&body, &table, elements)).unwrap();
        let linker = Linker::new();
        for _ in 0..2 {
            let mut vm = Instance::new(&module, &linker, limited()).unwrap();
            assert_eq!(vm.call("f", &[0]), Some(8));
            assert_eq!(vm.call("f", &[0]), None);
        }
    }
    for elements in [
        &[1, 0, 65, 0, 11, 2, 0, 1][..],
        &[1, 2, 0, 65, 0, 11, 0, 2, 0, 1],
        &[1, 3, 0, 2, 0, 1],
        &[1, 4, 65, 0, 11, 2, 0xd0, FUNCREF, 11, 0xd2, 1, 11],
        &[1, 6, 0, 65, 0, 11, FUNCREF, 2, 0xd2, 0, 11, 0xd2, 1, 11],
    ] {
        let module = Module::decode(&with_table(&body, &table, elements)).unwrap();
        let linker = Linker::new();
        let mut vm = Instance::new(&module, &linker, limited()).unwrap();
        assert_eq!(vm.call("f", &[0]), None, "active/declarative segment");
    }
}

#[test]
fn table_growth_bounds_and_bulk_metering() {
    let table = [1, FUNCREF, 1, 1, 65];
    let body = [0xd2, 0, 32, 0, 252, 15, 0];
    let module = Module::decode(&with_table(&body, &table, &[0])).unwrap();
    let linker = Linker::new();
    let mut vm = Instance::new(&module, &linker, limited()).unwrap();
    assert_eq!(vm.call("f", &[u32::MAX.into()]), Some(u32::MAX.into()));
    assert_eq!(vm.call("f", &[2]), Some(1));
    assert_eq!(vm.call("f", &[0]), Some(3));
    assert_eq!(vm.call("f", &[1]), None); // store budget
    let mut store = limited();
    store.set_limits(PAGE, 65, 5000);
    let mut vm = Instance::new(&module, &linker, store).unwrap();
    let before = vm.fuel();
    assert_eq!(vm.call("f", &[64]), Some(1));
    assert!(before - vm.fuel() >= 8);
    assert_eq!(vm.call("f", &[1]), Some(u32::MAX.into())); // declared maximum
    let body = [
        0xd2, 0, 65, 2, 252, 15, 0, 26, 65, 2, 0x25, 0, 0xd1, 252, 16, 0, 106,
    ];
    let module = Module::decode(&with_table(&body, &table, &[0])).unwrap();
    let mut vm = Instance::new(&module, &linker, limited()).unwrap();
    assert_eq!(vm.call("f", &[0]), Some(3));
    for suffix in [&[252, 12, 0, 0][..], &[252, 14, 0, 0]] {
        let code = [&[32, 0, 65, 0, 65, 0][..], suffix, &[65, 9]].concat();
        assert_eq!(call(&code, 3), Some(9));
        assert_eq!(call(&code, 4), None);
    }
}

#[test]
fn indirect_calls_check_type_and_return_to_the_right_frame() {
    // f(n) = n == 0 ? global[0] : 1 + table[0](n - 1)
    let body = [
        32, 0, 4, I32, 32, 0, 65, 1, 107, 65, 0, 17, 0, 0, 65, 1, 106, 5, 35, 0, 11,
    ];
    assert_eq!(call(&body, 14), Some(21));
    for slot in [1, 2, 3, u32::MAX] {
        assert_eq!(call(&[65, 0, 32, 0, 17, 0, 0], slot), None);
    }
    assert_eq!(call(&[32, 0, 16, 0], 0), None);
    assert_eq!(call(&[3, 64, 12, 0, 11, 65, 1], 0), None);
}

#[test]
fn loop_arguments_and_branch_table_keep_only_label_results() {
    let loop_body = [32, 0, 3, 0, 65, 1, 107, 34, 0, 32, 0, 13, 0, 11];
    assert_eq!(call(&loop_body, 100), Some(0));
    let table = [
        2, I32, 2, I32, 65, 23, 65, 5, 32, 0, 14, 1, 0, 1, 11, 65, 1, 106, 11,
    ];
    assert_eq!(call(&table, 0), Some(6));
    assert_eq!(call(&table, u32::MAX), Some(5));
}

#[test]
fn memory_init_drop_overlap_and_instance_isolation() {
    let body = [
        65, 0, 65, 0, 65, 4, 252, 8, 0, 0, 252, 9, 0, // init and drop
        65, 1, 65, 0, 65, 3, 252, 10, 0, 0, // overlapping copy
        65, 0, 40, 2, 0,
    ];
    let module = Module::decode(&binary(&body)).unwrap();
    let linker = Linker::new();
    for _ in 0..2 {
        let mut instance = Instance::new(&module, &linker, limited()).unwrap();
        assert_eq!(instance.call("f", &[0]), Some(0x03020101));
        assert_eq!(instance.call("f", &[0]), None);
    }
    assert_eq!(call(&[32, 0, 40, 2, 1], u32::MAX), None);
    assert_eq!(call(&[32, 0, 40, 2, 0], 65533), None);
    assert_eq!(call(&[32, 0, 64, 0], 1), Some(1));
    assert_eq!(call(&[32, 0, 64, 0], 2), Some(u32::MAX.into()));
}

#[test]
fn store_charges_startup_growth_and_bulk_operations() {
    let linker = Linker::new();
    let module = Module::decode(&binary(&[65, 1, 64, 0])).unwrap();
    for (bytes, slots, fuel) in [(PAGE - 1, 3, 2000), (PAGE, 2, 2000), (PAGE, 3, 1024)] {
        let mut store = limited();
        store.set_limits(bytes, slots, fuel);
        assert!(Instance::new(&module, &linker, store).is_none());
    }
    let mut store = limited();
    store.set_limits(PAGE, 3, 5000);
    let mut instance = Instance::new(&module, &linker, store).unwrap();
    assert_eq!(instance.call("f", &[0]), None);
    let module = Module::decode(&binary(&[65, 0, 65, 1, 32, 0, 252, 11, 0, 65, 0])).unwrap();
    let mut instance = Instance::new(&module, &linker, limited()).unwrap();
    let initial = instance.fuel();
    assert_eq!(instance.call("f", &[PAGE as u64]), Some(0));
    assert!(initial - instance.fuel() >= PAGE as u64 / 64);
    assert!(instance.memory.iter().all(|&b| b == 1));
}

#[test]
fn incremental_memory_growth_reuses_capacity_within_the_store_limit() {
    let mut module = Module::decode(&binary(&[32, 0, 64, 0])).unwrap();
    module.memory.as_mut().unwrap().max = 16;
    let mut store = limited();
    store.set_limits(7 * PAGE, 3, 50_000);
    let linker = Linker::new();
    let mut guest = Instance::new(&module, &linker, store).unwrap();
    guest.memory[0] = 0x5a;
    let mut capacity_changes = 0;
    for pages in 1..7 {
        let old_capacity = guest.memory.capacity();
        let fuel = guest.fuel();
        assert_eq!(guest.call("f", &[1]), Some(pages as u64));
        assert_eq!(guest.memory.len(), (pages + 1) * PAGE);
        assert!(guest.memory.capacity() <= 7 * PAGE);
        capacity_changes += usize::from(guest.memory.capacity() != old_capacity);
        assert_eq!(guest.memory[0], 0x5a);
        assert!(guest.memory[pages * PAGE..].iter().all(|&byte| byte == 0));
        assert!(fuel - guest.fuel() >= PAGE as u64 / 64);
    }
    assert!(capacity_changes <= 3);
    assert_eq!(guest.call("f", &[1]), None);
    assert_eq!(guest.memory.len(), 7 * PAGE);
}

#[test]
fn scalar_corner_cases_follow_wasm_traps_saturation_and_signed_zero() {
    use numeric::apply;
    assert_eq!(apply(0x6d, 0x80000000, 0xffffffff), None);
    assert_eq!(apply(0x6f, 0x80000000, 0xffffffff), Some(0));
    assert_eq!(apply(0x7e, u64::MAX, 2), Some(u64::MAX - 1));
    assert_eq!(apply(0x81, 1, 0), None);
    assert_eq!(apply(0x96, 0, 0x80000000), Some(0x80000000));
    assert_eq!(apply(0xa5, (-0.0f64).to_bits(), 0), Some(0));
    assert_eq!(apply(0xaa, f64::NAN.to_bits(), 0), None);
    assert_eq!(apply(258, f64::NAN.to_bits(), 0), Some(0));
    assert_eq!(apply(0xb1, (-0.5f64).to_bits(), 0), Some(0));
    assert_eq!(apply(0xb1, 18446744073709551616f64.to_bits(), 0), None);
    assert_eq!(apply(263, f64::INFINITY.to_bits(), 0), Some(u64::MAX));
}
