//! Resolve `VpnService.protect(int)` once per service instance. Android's
//! `jni.h` declares `jboolean` as `uint8_t`. On ARM64 the upper register
//! bits can be nonzero even for JNI_FALSE. With jni-sys 0.4's Rust `bool`,
//! an optimized ExceptionCheck can then report a nonexistent exception.
//! Use ExceptionOccurred for errors and the NDK byte ABI for the result.

use jni::Env;
use jni::errors::{Error, Result};
use jni::ids::JMethodID;
use jni::objects::{Global, JObject};
use jni::sys::{JNIEnv, jboolean, jmethodID, jobject, jvalue};

type CallBooleanMethodA<R> =
    unsafe extern "system" fn(*mut JNIEnv, jobject, jmethodID, *const jvalue) -> R;

pub(super) struct VpnService {
    // The strong reference keeps the defining class and method ID alive.
    object: Global<JObject<'static>>,
    method: JMethodID,
}

impl VpnService {
    pub(super) fn new(env: &mut Env, service: JObject) -> Result<Self> {
        let object = env.new_global_ref(service)?;
        if object.as_obj().is_null() || env.exception_occurred().is_some() {
            return Err(Error::JavaException);
        }
        let raw = env.get_raw();
        // SAFETY: The receiver is non-null. The native initialization frame
        // owns the local class reference until this method returns to Java.
        let class = unsafe { ((**raw).v1_1.GetObjectClass)(raw, object.as_obj().as_raw()) };
        if class.is_null() || env.exception_occurred().is_some() {
            return Err(Error::JavaException);
        }
        // SAFETY: `class` is a live local reference on this JNI thread. Both
        // strings are NUL-terminated ASCII and match VpnService.protect(int).
        let method = unsafe {
            ((**raw).v1_1.GetMethodID)(raw, class, c"protect".as_ptr(), c"(I)Z".as_ptr())
        };
        if env.exception_occurred().is_some() || method.is_null() {
            return Err(Error::JavaException);
        }
        Ok(Self {
            object,
            // SAFETY: GetMethodID succeeded for this exact receiver's class.
            method: unsafe { JMethodID::from_raw(method) },
        })
    }

    pub(super) fn protect(&self, env: &mut Env, fd: i32) -> Result<bool> {
        let args = [jvalue { i: fd }];
        let raw = env.get_raw();
        // SAFETY: The VM attachment supplies a clean local frame. The method
        // was resolved on this global receiver with signature (I)Z. Read the
        // function pointer with the NDK's return type, preserving all arguments.
        let protected = unsafe {
            let call = std::mem::transmute::<CallBooleanMethodA<jboolean>, CallBooleanMethodA<u8>>(
                (**raw).v1_1.CallBooleanMethodA,
            );
            call(
                raw,
                self.object.as_obj().as_raw(),
                self.method.into_raw(),
                args.as_ptr(),
            )
        };
        if env.exception_occurred().is_some() {
            env.exception_clear();
            return Err(Error::JavaException);
        }
        Ok(protected == 1)
    }
}
