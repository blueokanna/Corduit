#![no_main]

//! Exercise the production decoder and executor without host callbacks. The
//! generated expression uses Rust wrapping operations as an independent oracle.
use corduit::engine::Config;
use corduit::engine::routing::{HttpContext, RouteRequest, Router};
use corduit::engine::script::ProfileScript;
use std::sync::{Arc, OnceLock};

const PROFILE: &str = "mixed-port: 7123\nrules: ['MATCH,DIRECT']";

fn length(mut n: usize, bytes: &mut Vec<u8>) {
    while n >= 128 {
        bytes.push(n as u8 | 128);
        n >>= 7;
    }
    bytes.push(n as u8);
}

fn transform(body: &[u8], table: bool) -> Vec<u8> {
    let mut module =
        b"\0asm\x01\0\0\0\x01\x0c\x02\x60\x01\x7f\x01\x7f\x60\x02\x7f\x7f\x01\x7e".to_vec();
    if table {
        module.extend([3, 4, 3, 0, 1, 0, 4, 5, 1, 0x70, 1, 4, 16]);
    } else {
        module.extend([3, 3, 2, 0, 1]);
    }
    module
        .extend(b"\x05\x03\x01\0\x01\x07\x1e\x03\x06memory\x02\0\x05alloc\0\0\x09transform\0\x01");
    if table {
        // One passive segment containing null, alloc and identity.
        module.extend([
            9, 13, 1, 5, 0x70, 3, 0xd0, 0x70, 11, 0xd2, 0, 11, 0xd2, 2, 11,
        ]);
    }
    let mut code = vec![if table { 3 } else { 2 }, 4, 0, 65, 0, 11];
    length(body.len() + 2, &mut code);
    code.push(0);
    code.extend_from_slice(body);
    code.push(11);
    if table {
        code.extend([4, 0, 32, 0, 11]);
    }
    module.push(10);
    length(code.len(), &mut module);
    module.extend(code);
    module
}

fn reference(code: &mut Vec<u8>, value: u8) {
    match value {
        0 => code.extend([0xd0, 0x70]),
        1 => code.extend([0xd2, 0]),
        _ => code.extend([0xd2, 2]),
    }
}

fn expect(code: &mut Vec<u8>, value: u8) {
    code.extend([65, value, 0x47, 4, 64, 0, 11]);
}

fn table(code: &mut Vec<u8>, data: &[u8]) {
    let mut slots = [0u8; 16];
    let mut size = 4;
    for item in data.chunks_exact(4).take(32) {
        let [op, a, b, c] = [item[0] % 5, item[1], item[2], item[3]];
        let value = b % 3;
        if op == 0 {
            let n = c & 15;
            reference(code, value);
            code.extend([65, n, 0xfc, 15, 0]);
            let new = size + usize::from(n);
            if new > slots.len() {
                expect(code, 0x7f); // -1
            } else {
                expect(code, size as u8);
                slots[size..new].fill(value);
                size = new;
            }
            continue;
        }
        let n = match op {
            1 => 1,
            2 => usize::from(c % 4),
            _ => usize::from(c) % (size + 1),
        };
        let dst = usize::from(a) % (size + 1 - n);
        code.extend([65, dst as u8]);
        match op {
            1 => {
                reference(code, value);
                code.extend([0x26, 0]);
                slots[dst] = value;
            }
            2 => {
                let src = usize::from(b) % (4 - n);
                code.extend([65, src as u8, 65, n as u8, 0xfc, 12, 0, 0]);
                slots[dst..dst + n].copy_from_slice(&[0, 1, 2][src..src + n]);
            }
            3 => {
                let src = usize::from(b) % (size + 1 - n);
                code.extend([65, src as u8, 65, n as u8, 0xfc, 14, 0, 0]);
                slots.copy_within(src..src + n, dst);
            }
            _ => {
                reference(code, value);
                code.extend([65, n as u8, 0xfc, 17, 0]);
                slots[dst..dst + n].fill(value);
            }
        }
    }
    code.extend([0xfc, 13, 0, 0xfc, 16, 0]);
    expect(code, size as u8);
    for (index, &slot) in slots[..size].iter().enumerate() {
        if slot == 0 {
            code.extend([65, index as u8, 0x25, 0, 0xd1]);
            expect(code, 1);
        } else {
            code.extend([65, 37, 65, index as u8, 17, 0, 0]);
            expect(code, if slot == 1 { 0 } else { 37 });
        }
    }
}

// Reserve 64 bytes at offset 16384, away from the input JSON at address 0.
fn pointer(code: &mut Vec<u8>, offset: usize) {
    code.extend([0x41, 0x80 | offset as u8, 0x80, 1]);
}

fn memory(code: &mut Vec<u8>, data: &[u8]) {
    let mut model = [0u8; 64];
    for item in data.chunks_exact(3).take(32) {
        let n = usize::from(item[2] & 63);
        let dst = usize::from(item[0] & 63) % (65 - n);
        let src = usize::from(item[1]) % (65 - n);
        pointer(code, dst);
        if item[0] < 128 {
            // Unsigned byte encoded as a positive signed LEB128 constant.
            code.extend([
                0x41,
                item[1] | 128,
                item[1] >> 7,
                0x41,
                n as u8,
                0xfc,
                11,
                0,
            ]);
            model[dst..dst + n].fill(item[1]);
        } else {
            pointer(code, src);
            code.extend([0x41, n as u8, 0xfc, 10, 0, 0]);
            model.copy_within(src..src + n, dst);
        }
    }
    // Cover unaligned loads and compare the entire scratch region, including
    // bytes just outside a destination. f64.const preserves arbitrary bits.
    for offset in (0..64).step_by(8).chain([1, 23, 55]) {
        pointer(code, offset);
        code.extend([0x29, 0, 0, 0x44]);
        code.extend(&model[offset..offset + 8]);
        code.extend([0xbd, 0x52, 4, 64, 0, 11]);
    }
}

// The predicate scans the JSON region at offset 16 for '@'. JSON escaping
// preserves this byte, so the expected answer follows from the raw input.
fn route(data: &[u8]) {
    static ROUTER: OnceLock<Router> = OnceLock::new();
    let router = ROUTER.get_or_init(|| {
        let module = concat!(
            "0061736d01000000010c0260017f017f60027f7f017f03030200010503010001",
            "072103066d656d6f7279020005616c6c6f6300000c6d6174636865735f6a736f6e0001",
            "0a3102040041100b2a00024003402001450d01200141016b2101200020016a2d0000",
            "41c00046044041010f0b0c000b0b41000b"
        );
        let yaml = format!(
            "mixed-port: 7123\nwasm-scripts: {{scan: '{module}'}}\nrules: ['NOT,((SCRIPT,scan)),DIRECT','MATCH,REJECT']"
        );
        let config = Config::import_yaml(&yaml).unwrap().config;
        Router::new(Arc::new(config.into())).unwrap()
    });
    let raw = &data[..data.len().min(512)];
    let text = String::from_utf8_lossy(raw);
    let http = HttpContext {
        method: "GET",
        url: (data[0] & 1 == 0).then_some(text.as_ref()),
        user_agent: (data[0] & 1 != 0).then_some(text.as_ref()),
    };
    let decision = router.route_http(&RouteRequest::default(), None, http);
    assert_eq!(decision.outbound == "REJECT", raw.contains(&b'@'));
}

fn exercise(data: &[u8]) {
    route(data);
    for bytes in [data, &transform(data, false)] {
        if let Ok(script) = ProfileScript::compile(bytes) {
            let _ = script.apply_with_limits(PROFILE, 2 << 16, 4096);
        }
    }
    let mut code = vec![65, 0];
    let mut value = 0u32;
    for &b in data.iter().take(256) {
        let operand = (b & 31) as u32;
        let (op, result) = match b >> 5 {
            0 => (0x6a, value.wrapping_add(operand)),
            1 => (0x6b, value.wrapping_sub(operand)),
            2 => (0x6c, value.wrapping_mul(operand)),
            3 => (0x73, value ^ operand),
            4 => (0x74, value.wrapping_shl(operand)),
            5 => (0x75, (value as i32 >> operand) as u32),
            6 => (0x77, value.rotate_left(operand)),
            _ => (0x78, value.rotate_right(operand)),
        };
        value = result;
        code.extend([65, operand as u8, op]);
    }
    // Compare raw bit patterns via f32.reinterpret. Only the matching branch
    // may return the original input. The other branch traps.
    code.push(0x43);
    code.extend(value.to_le_bytes());
    code.extend([0xbc, 0x47, 4, 64, 0, 11]);
    memory(&mut code, data);
    table(&mut code, data);
    code.extend([32, 1, 0xad]);
    let script = ProfileScript::compile(&transform(&code, true)).unwrap();
    let profile = script.apply_with_limits(PROFILE, 65536, 4096).unwrap();
    assert_eq!(profile.config.inbounds[0].port, 7123);
}

/// # Safety
/// LLVM supplies a readable buffer of `size` bytes for this invocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
    if (1..=4096).contains(&size) {
        // SAFETY: Only borrow the nonempty input inside the callback.
        exercise(unsafe { std::slice::from_raw_parts(data, size) });
    }
    0
}
