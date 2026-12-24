//! Opt-in cgroup v2 routing for Linux and rooted Android. The kernel marks
//! new TCP and UDP sockets before route lookup. Use `SocketMarkRoutes` to
//! install dual-stack policy routes or `SocketMarkLink` for host-owned routes.
//!
//! Use a dedicated cgroup and a free mark bit. Keep the link alive until the
//! host stops admitting flows. Closing it detaches only this program. Existing
//! sockets retain their marks. A later SO_MARK operation can change a mark.

use std::io;

#[cfg(any(
    target_os = "android",
    all(target_os = "linux", not(target_env = "ohos"))
))]
mod native;
#[cfg(any(
    target_os = "android",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub use native::SocketMarkLink;
#[cfg(any(
    target_os = "android",
    all(target_os = "linux", not(target_env = "ohos"))
))]
mod routes;
#[cfg(any(
    target_os = "android",
    all(target_os = "linux", not(target_env = "ohos"))
))]
pub use routes::SocketMarkRoutes;

/// The credential checked at socket creation is the real UID. The attaching
/// process's real UID always bypasses marking to avoid recapturing its dials.
#[derive(Clone, Copy, Debug)]
pub enum UidSelection<'a> {
    /// Mark the listed users only. An empty list is an error.
    Only(&'a [u32]),
    /// Mark other users in this cgroup. An empty list selects all non-owner users.
    Except(&'a [u32]),
}

// linux/uapi/linux/bpf.h, struct bpf_insn. The register nibbles are C bitfields.
#[derive(Clone, Copy)]
#[repr(C)]
struct Insn {
    code: u8,
    regs: u8,
    offset: i16,
    imm: u32,
}

const _: () = assert!(size_of::<Insn>() == 8);

impl Insn {
    const fn new(code: u8, dst: u8, src: u8, offset: i16, imm: u32) -> Self {
        let regs = if cfg!(target_endian = "little") {
            dst | src << 4
        } else {
            dst << 4 | src
        };
        Self {
            code,
            regs,
            offset,
            imm,
        }
    }
}

const LD_W: u8 = 0x61;
const ST_W: u8 = 0x63;
const MOV64_REG: u8 = 0xbf;
const MOV32_IMM: u8 = 0xb4;
const OR32_IMM: u8 = 0x44;
const JEQ32: u8 = 0x16;
const JNE32: u8 = 0x56;
const JMP: u8 = 0x05;
const CALL: u8 = 0x85;
const EXIT: u8 = 0x95;
const GET_CURRENT_UID_GID: u32 = 15;
const PROTOCOL: i16 = 12;
const MARK: i16 = 16;
const MAX_UIDS: usize = 256;

// The caller cannot supply bytecode, offsets or helper IDs. Branches only
// go forward. All paths return 1 (permit socket creation).
fn program(bit: u32, users: UidSelection<'_>, owner: u32) -> io::Result<Vec<Insn>> {
    let (only, ids) = match users {
        UidSelection::Only(ids) => (true, ids),
        UidSelection::Except(ids) => (false, ids),
    };
    if !bit.is_power_of_two()
        || ids.len() > MAX_UIDS
        || (only && (ids.is_empty() || ids.contains(&owner)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected one mark bit and at most 256 UIDs, with a nonempty owner-free allowlist",
        ));
    }
    // R6 survives the helper call, which returns gid:uid in R0. JMP32 compares
    // the low word directly, including UIDs with the high bit set.
    let mut code = Vec::with_capacity(ids.len() + 12);
    code.extend([
        Insn::new(MOV64_REG, 6, 1, 0, 0),
        Insn::new(LD_W, 2, 6, PROTOCOL, 0),
        Insn::new(JEQ32, 2, 0, 1, 6),
        Insn::new(JNE32, 2, 0, 0, 17),
        Insn::new(CALL, 0, 0, 0, GET_CURRENT_UID_GID),
        Insn::new(JEQ32, 0, 0, 0, owner),
    ]);
    let comparisons = code.len();
    for &uid in ids {
        code.push(Insn::new(JEQ32, 0, 0, 0, uid));
    }
    if only {
        code.push(Insn::new(JMP, 0, 0, 3, 0));
    }
    let mark = code.len();
    code.extend([
        Insn::new(LD_W, 2, 6, MARK, 0),
        Insn::new(OR32_IMM, 2, 0, 0, bit),
        Insn::new(ST_W, 6, 2, MARK, 0),
    ]);
    let allow = code.len();
    code.extend([
        Insn::new(MOV32_IMM, 0, 0, 0, 1),
        Insn::new(EXIT, 0, 0, 0, 0),
    ]);
    for i in [3, 5] {
        code[i].offset = (allow - i - 1) as i16;
    }
    let hit = if only { mark } else { allow };
    for (i, branch) in code[comparisons..comparisons + ids.len()]
        .iter_mut()
        .enumerate()
    {
        branch.offset = (hit - comparisons - i - 1) as i16;
    }
    Ok(code)
}

#[cfg(test)]
mod tests;
