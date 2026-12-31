//! The dedicated VpnService process serializes start, revoke and stop on its
//! worker. The service lends its ParcelFileDescriptor until nativeStopVpn returns.
use crate::api;
use jni::objects::{JByteArray, JObject};
use jni::{EnvUnowned, Outcome};
use std::panic::{AssertUnwindSafe, catch_unwind};

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blueokanna_corduit_CorduitVpnService_nativeStartVpn<'local>(
    mut env: EnvUnowned<'local>,
    _service: JObject<'local>,
    fd: i32,
    profile: JByteArray<'local>,
) -> i32 {
    let started = catch_unwind(AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<bool> {
            if fd < 0 || !crate::netstack::has_protect_callback() || api::get_android_vpn_fd() >= 0
            {
                return Ok(false);
            }
            let length = profile.len(env)?;
            if !(1..=crate::engine::Config::MAX_PROFILE_BYTES).contains(&length) {
                return Ok(false);
            }
            let bytes = zeroize::Zeroizing::new(env.convert_byte_array(&profile)?);
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return Ok(false);
            };
            api::set_android_vpn_fd(fd);
            if let Err(error) = api::start_packet_flow_proxy(text) {
                api::clear_android_vpn_fd();
                tracing::error!(%error, "VpnService engine startup failed");
                return Ok(false);
            }
            if !matches!(api::start_android_vpn(), Ok(true)) {
                let _ = api::stop_proxy();
                api::clear_android_vpn_fd();
                return Ok(false);
            }
            Ok(true)
        })
        .into_outcome()
    }));
    if matches!(started, Ok(Outcome::Ok(true))) {
        0
    } else {
        -1
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blueokanna_corduit_CorduitVpnService_nativeStopVpn(
    _env: EnvUnowned<'_>,
    _service: JObject<'_>,
) -> i32 {
    catch_unwind(|| {
        api::stop_proxy().map_or(-1, |()| {
            api::clear_android_vpn_fd();
            0
        })
    })
    .unwrap_or(-1)
}
