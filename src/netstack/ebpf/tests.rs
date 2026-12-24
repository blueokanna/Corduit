use super::*;

// Execute the emitted instruction subset against synthetic struct bpf_sock
// fields on every host. Native attachment has a separate privileged Linux test.
fn run(code: &[Insn], uid: u32, protocol: u32, mut mark: u32) -> u32 {
    let mut regs = [0u32; 11];
    let mut pc = 0;
    while let Some(insn) = code.get(pc) {
        pc += 1;
        let pair = if cfg!(target_endian = "little") {
            insn.regs
        } else {
            insn.regs.rotate_left(4)
        };
        let dst = usize::from(pair & 15);
        let src = usize::from(pair >> 4);
        match insn.code {
            0xbf => assert_eq!((dst, src), (6, 1)),
            0x61 => {
                assert_eq!(src, 6);
                regs[dst] = match insn.offset {
                    12 => protocol,
                    16 => mark,
                    field => panic!("unexpected socket field {field}"),
                };
            }
            0x63 => {
                assert_eq!((dst, insn.offset), (6, 16));
                mark = regs[src];
            }
            0x85 => {
                assert_eq!(insn.imm, 15);
                regs[0] = uid;
            }
            0x16 | 0x56 | 0x05 => {
                if insn.code == 5 || (regs[dst] == insn.imm) == (insn.code == 0x16) {
                    pc += usize::try_from(insn.offset).unwrap();
                }
            }
            0xb4 => regs[dst] = insn.imm,
            0x44 => regs[dst] |= insn.imm,
            0x95 => {
                assert_eq!(regs[0], 1);
                return mark;
            }
            op => panic!("unexpected opcode {op}"),
        }
    }
    panic!("jumped out of the program");
}

#[test]
fn marks_selected_tcp_udp_and_preserves_other_bits() {
    let ids = [10010, 10011, u32::MAX - 2];
    for include in [true, false] {
        let scope = if include {
            UidSelection::Only(&ids)
        } else {
            UidSelection::Except(&ids)
        };
        let code = program(1 << 31, scope, 10012).unwrap();
        for uid in [0, 10010, 10011, 10012, 10013, u32::MAX - 2] {
            for protocol in [0, 1, 6, 17, 58, 132] {
                let marked =
                    matches!(protocol, 6 | 17) && uid != 10012 && ids.contains(&uid) == include;
                let expected = if marked { 0x8000_0013 } else { 0x13 };
                assert_eq!(run(&code, uid, protocol, 0x13), expected);
            }
        }
    }
}

#[test]
fn validates_policy_and_longest_jump() {
    let ids: Vec<_> = (1..=257).collect();
    for invalid in [
        UidSelection::Only(&[]),
        UidSelection::Only(&[0]),
        UidSelection::Except(&ids),
    ] {
        assert!(program(1, invalid, 0).is_err());
    }
    for bit in [0, 3, u32::MAX] {
        assert!(program(bit, UidSelection::Except(&[]), 0).is_err());
    }
    let all = program(1, UidSelection::Except(&[]), 0).unwrap();
    assert_eq!(run(&all, 1234, 6, 2), 3);
    assert_eq!(run(&all, 0, 6, 2), 2);
    let code = program(1, UidSelection::Only(&ids[..256]), 0).unwrap();
    for uid in [0, 1, 255, 256, 257] {
        assert_eq!(run(&code, uid, 17, 0), u32::from((1..=256).contains(&uid)));
    }
}
