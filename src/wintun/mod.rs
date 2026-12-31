//! SPDX-License-Identifier: GPL-2.0-only
//! Rust user-mode implementation for the Wintun 0.14 ring ABI.
//! Based on Wintun, Copyright (C) 2018-2021 WireGuard LLC.
//!
//! Adapter creation and shared packet rings are compiled into the host.
//! The signed network driver is staged only when a new adapter requires it.

#![deny(unsafe_op_in_unsafe_fn)]

mod creation;
mod device;
mod driver;
#[rustfmt::skip]
mod embedded_resources;
mod logger;
mod session;
mod sys;
#[cfg(test)]
mod verification;
#[cfg(test)]
mod version;

pub(crate) use device::WintunAdapter as Adapter;
pub(crate) use session::{Packet, WintunSession as Session, ring_capacity};

pub(crate) fn check_platform() -> std::io::Result<()> {
    driver::check_native_architecture().map_err(os_error)
}

fn os_error(code: u32) -> std::io::Error {
    std::io::Error::from_raw_os_error(code as i32)
}
