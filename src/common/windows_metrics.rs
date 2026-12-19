//! Windows host metrics and the current process's working set, in bytes.
#![allow(unsafe_code)]

use crate::types::SystemInfo;
use crate::{CorduitError, Result};
use parking_lot::Mutex;
use std::mem::{offset_of, size_of_val};
use std::sync::LazyLock;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FILETIME};
use windows::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows::Win32::System::SystemInformation::{
    GROUP_AFFINITY, GetLogicalProcessorInformationEx, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    PROCESSOR_RELATIONSHIP, RelationProcessorCore, SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
};
use windows::Win32::System::Threading::{
    ALL_PROCESSOR_GROUPS, GetActiveProcessorCount, GetCurrentProcess, GetCurrentThread,
    GetSystemTimes, GetThreadGroupAffinity,
};
use windows::core::w;

pub(crate) fn resident_memory() -> Result<u64> {
    let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: size,
        ..Default::default()
    };
    // SAFETY: the current process pseudo-handle is borrowed. The writable
    // counters structure matches both size arguments and lives through the call.
    unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, size) }
        .ok()
        .map_err(|e| CorduitError::Internal(format!("K32GetProcessMemoryInfo: {e}")))?;
    Ok(counters.WorkingSetSize as u64)
}

pub(crate) fn system_info() -> Result<SystemInfo> {
    static NAME: LazyLock<String> =
        LazyLock::new(|| cpu_brand().unwrap_or_else(|| "Unknown CPU".into()));
    static CORES: LazyLock<Option<u32>> = LazyLock::new(physical_cores);

    let mut memory = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: dwLength describes the entire writable structure.
    unsafe { GlobalMemoryStatusEx(&mut memory) }
        .map_err(|e| CorduitError::Internal(format!("GlobalMemoryStatusEx: {e}")))?;
    // SAFETY: ALL_PROCESSOR_GROUPS requests the total across all active groups.
    let cpu_threads = match unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) } {
        0 => std::thread::available_parallelism().map_or(1, |n| n.get() as u32),
        count => count,
    };
    Ok(SystemInfo {
        platform: "Windows".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        memory_total: memory.ullTotalPhys,
        memory_used: resident_memory()?,
        cpu_cores: CORES.filter(|&n| n <= cpu_threads).unwrap_or(cpu_threads),
        cpu_threads,
        cpu_name: NAME.clone(),
        cpu_usage: cpu_usage(cpu_threads).unwrap_or_default(),
    })
}

fn cpu_brand() -> Option<String> {
    let mut name = [0u16; 256];
    let mut bytes = size_of_val(&name) as u32;
    // SAFETY: the predefined key is borrowed, both names are NUL terminated,
    // and the byte count limits the REG_SZ read to the fixed UTF-16 buffer.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"),
            w!("ProcessorNameString"),
            RRF_RT_REG_SZ,
            None,
            Some(name.as_mut_ptr().cast()),
            Some(&mut bytes),
        )
    };
    if status.is_err() {
        return None;
    }
    decode_brand(&name, bytes as usize)
}

fn decode_brand(name: &[u16], bytes: usize) -> Option<String> {
    if !bytes.is_multiple_of(2) {
        return None;
    }
    let words = name.get(..bytes / 2)?;
    let end = words.iter().position(|&word| word == 0)?;
    let brand = String::from_utf16(&words[..end]).ok()?;
    let brand = brand.trim();
    (!brand.is_empty()).then(|| brand.to_owned())
}

fn physical_cores() -> Option<u32> {
    let mut bytes = 0;
    // SAFETY: a null buffer and zero length request only the required byte count.
    let error =
        unsafe { GetLogicalProcessorInformationEx(RelationProcessorCore, None, &mut bytes) }
            .err()?;
    if error.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult() || !(1..=256 * 1024).contains(&bytes)
    {
        return None;
    }
    // One bounded allocation and one read. Fall back to the logical count if
    // the topology grows between calls. Only the parsed count is cached.
    let alignment = align_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>();
    let mut storage = vec![0u8; bytes as usize + alignment - 1];
    let offset = storage.as_ptr().align_offset(alignment);
    let buffer = storage.get_mut(offset..)?.get_mut(..bytes as usize)?;
    // SAFETY: the aligned slice covers the requested byte count. Only the
    // returned prefix is parsed, using byte reads after a successful call.
    unsafe {
        GetLogicalProcessorInformationEx(
            RelationProcessorCore,
            Some(buffer.as_mut_ptr().cast()),
            &mut bytes,
        )
    }
    .ok()?;
    count_cores(buffer.get(..bytes as usize)?)
}

// A core record contains the common header and one processor relationship.
// The full Win32 union can be larger than the actual record.
const MIN_CORE_SIZE: usize = offset_of!(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Anonymous)
    + size_of::<PROCESSOR_RELATIONSHIP>();

fn count_cores(mut records: &[u8]) -> Option<u32> {
    let mut cores = 0;
    while !records.is_empty() {
        let (relationship, rest) = records.split_first_chunk::<4>()?;
        let size = u32::from_ne_bytes(*rest.first_chunk()?) as usize;
        if i32::from_ne_bytes(*relationship) != RelationProcessorCore.0 || size < MIN_CORE_SIZE {
            return None;
        }
        records = records.get(size..)?;
        cores += 1;
    }
    (cores > 0).then_some(cores)
}

#[derive(Clone, Copy)]
struct CpuTimes {
    group: u16,
    idle: u64,
    kernel: u64,
    user: u64,
}

fn cpu_usage(threads: u32) -> Option<f64> {
    static PREVIOUS: Mutex<Option<CpuTimes>> = Mutex::new(None);
    let mut previous = PREVIOUS.lock();
    let mut affinity = GROUP_AFFINITY::default();
    // Above 64 logical processors GetSystemTimes covers the caller's primary group.
    if threads > 64
        // SAFETY: the borrowed thread pseudo-handle and output are valid for this call.
        && !unsafe { GetThreadGroupAffinity(GetCurrentThread(), &mut affinity) }.as_bool()
    {
        return None;
    }
    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: all three FILETIME outputs are distinct and writable for the call.
    unsafe { GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)) }.ok()?;
    let ticks =
        |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    let current = CpuTimes {
        group: affinity.Group,
        idle: ticks(idle),
        kernel: ticks(kernel),
        user: ticks(user),
    };
    update_usage(&mut previous, current)
}

fn update_usage(previous: &mut Option<CpuTimes>, current: CpuTimes) -> Option<f64> {
    // Establish a new baseline even on a group change or counter reset.
    let previous = previous
        .replace(current)
        .filter(|p| p.group == current.group)?;
    // Windows includes idle time in kernel time.
    let idle = current.idle.checked_sub(previous.idle)?;
    let kernel = current.kernel.checked_sub(previous.kernel)?;
    let user = current.user.checked_sub(previous.user)?;
    let total = kernel.checked_add(user)?;
    (total > 0).then(|| 100.0 * (total.saturating_sub(idle) as f64 / total as f64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_counts_idle_only_once_and_rejects_incomparable_samples() {
        let mut previous = None;
        let mut sample = |group, idle, kernel, user| {
            update_usage(
                &mut previous,
                CpuTimes {
                    group,
                    idle,
                    kernel,
                    user,
                },
            )
        };
        assert_eq!(sample(0, 5, 10, 20), None);
        assert_eq!(sample(0, 8, 14, 24), Some(62.5));
        assert_eq!(sample(0, 8, 14, 24), None);
        assert_eq!(sample(0, 9, 15, 24), Some(0.0));
        assert_eq!(sample(0, 8, 16, 25), None);
        assert_eq!(sample(0, 8, 16, 26), Some(100.0));
        assert_eq!(sample(1, 9, 17, 27), None);
    }

    #[test]
    fn brand_requires_a_bounded_nonempty_utf16_string() {
        let name: Vec<_> = "  CPU Ω  \0".encode_utf16().collect();
        let bytes = size_of_val(name.as_slice());
        assert_eq!(decode_brand(&name, bytes).as_deref(), Some("CPU Ω"));
        assert_eq!(decode_brand(&name, bytes - 2), None);
        assert_eq!(decode_brand(&name, bytes + 1), None);
        assert_eq!(decode_brand(&name, bytes + 2), None);
        assert_eq!(decode_brand(&[0xd800, 0], 4), None);
        assert_eq!(decode_brand(&[32, 0], 4), None);
    }

    #[test]
    fn core_records_use_reported_lengths_and_reject_truncation() {
        let mut records = Vec::new();
        for size in [MIN_CORE_SIZE, MIN_CORE_SIZE + 8] {
            records.extend_from_slice(&RelationProcessorCore.0.to_ne_bytes());
            records.extend_from_slice(&(size as u32).to_ne_bytes());
            records.resize(records.len() + size - 8, 0);
        }
        assert_eq!(count_cores(&records), Some(2));
        assert_eq!(count_cores(&records[..records.len() - 1]), None);
        assert_eq!(count_cores(&records[..MIN_CORE_SIZE + 3]), None);
        records[4..8].fill(0);
        assert_eq!(count_cores(&records), None);
    }

    #[test]
    fn windows_samples_describe_the_current_process_and_host() {
        assert!(resident_memory().unwrap() > 0);
        for _ in 0..2 {
            let info = system_info().unwrap();
            assert!(info.memory_total > 0 && info.memory_used > 0);
            assert!(info.cpu_cores > 0 && info.cpu_cores <= info.cpu_threads);
            assert!(!info.cpu_name.is_empty());
            assert!((0.0..=100.0).contains(&info.cpu_usage));
        }
    }
}
