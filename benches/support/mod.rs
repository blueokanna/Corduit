#[cfg(windows)]
pub fn peak_working_set() -> windows::core::Result<usize> {
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::GetCurrentProcess;
    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    let size = std::mem::size_of_val(&counters) as u32;
    // SAFETY: the pseudo-handle names this process and counters is writable
    // and sized for the version of PROCESS_MEMORY_COUNTERS passed here.
    unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, size) }?;
    Ok(counters.PeakWorkingSetSize)
}
