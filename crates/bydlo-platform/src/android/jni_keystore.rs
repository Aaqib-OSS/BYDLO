//! JNI bridge to the activity: `getFilesDir()` and the Android Keystore wrap and unwrap
//! methods of `org.bydlo.preview.MainActivity`. The activity is reached through the global
//! reference that android-activity publishes in `ndk-context`; no class lookup is needed.
use super::{WRAPPED_KEY, Wrap, WrappedKey};
use crate::{KeyStore, KeyringUnavailable};
use jni::{
    Env, JavaVM, jni_sig, jni_str,
    objects::{JByteArray, JObject, JString, JValue},
    refs::Global,
    strings::JNIStr,
};
use std::{path::PathBuf, sync::OnceLock};
use zeroize::Zeroizing;

struct Activity {
    vm: JavaVM,
    object: Global<JObject<'static>>,
}

struct Context {
    files: PathBuf,
    activity: Activity,
}

static CONTEXT: OnceLock<Context> = OnceLock::new();

/// Reads the files directory and keeps a reference to the activity. Call once from
/// `android_main` before the runtime opens its store; later calls change nothing.
pub fn init() -> Result<(), KeyringUnavailable> {
    if CONTEXT.get().is_some() {
        return Ok(());
    }
    let context = ndk_context::android_context();
    if context.vm().is_null() || context.context().is_null() {
        return Err(KeyringUnavailable);
    }
    // SAFETY: android-activity initialises ndk-context with the process JavaVM before
    // `android_main` runs, and the pointer stays valid for the life of the process.
    #[allow(unsafe_code)]
    let vm = unsafe { JavaVM::from_raw(context.vm().cast()) };
    let (files, object) = vm
        .attach_current_thread(|env| -> jni::errors::Result<_> {
            // SAFETY: ndk-context holds a global reference to the activity for the life of
            // the process; it is valid on every thread.
            #[allow(unsafe_code)]
            let activity = unsafe { JObject::from_raw(env, context.context().cast()) };
            let files = env
                .call_method(
                    &activity,
                    jni_str!("getFilesDir"),
                    jni_sig!("()Ljava/io/File;"),
                    &[],
                )?
                .l()?;
            let path = env
                .call_method(
                    &files,
                    jni_str!("getAbsolutePath"),
                    jni_sig!("()Ljava/lang/String;"),
                    &[],
                )?
                .l()?;
            let path = env.cast_local::<JString>(path)?.try_to_string(env)?;
            Ok((PathBuf::from(path), env.new_global_ref(&activity)?))
        })
        .map_err(|_| KeyringUnavailable)?;
    let _ = CONTEXT.set(Context {
        files,
        activity: Activity { vm, object },
    });
    Ok(())
}

/// Call a `byte[] name(byte[])` method of the activity.
pub(super) fn call(method: &JNIStr, input: &[u8]) -> Result<Vec<u8>, KeyringUnavailable> {
    CONTEXT
        .get()
        .ok_or(KeyringUnavailable)?
        .activity
        .call(method, input)
}

pub(crate) fn files_directory() -> Option<PathBuf> {
    CONTEXT.get().map(|context| context.files.clone())
}

impl Activity {
    fn call(&self, method: &JNIStr, input: &[u8]) -> Result<Vec<u8>, KeyringUnavailable> {
        self.vm
            .attach_current_thread(|env: &mut Env| -> jni::errors::Result<Vec<u8>> {
                let input = env.byte_array_from_slice(input)?;
                let output = env
                    .call_method(
                        self.object.as_obj(),
                        method,
                        jni_sig!("([B)[B"),
                        &[JValue::Object(&input)],
                    )?
                    .l()?;
                let output = env.cast_local::<JByteArray>(output)?;
                let bytes = env.convert_byte_array(&output);
                // Either array may hold the plain key: clear both before the JVM frees them.
                for array in [&input, &output] {
                    let zeros = vec![0; array.len(env)?];
                    array.set_region(env, 0, &zeros)?;
                }
                bytes
            })
            // A Java exception (locked or invalidated key) is caught by the JNI layer.
            .map_err(|_| KeyringUnavailable)
    }
}

impl Wrap for &'static Activity {
    fn wrap(&self, key: &[u8]) -> Result<Vec<u8>, KeyringUnavailable> {
        self.call(jni_str!("wrapVaultKey"), key)
    }
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyringUnavailable> {
        self.call(jni_str!("unwrapVaultKey"), wrapped)
            .map(Zeroizing::new)
    }
}

/// The secret store key in Android Keystore. Unavailable until [`init`] succeeded.
#[derive(Debug)]
pub struct OsKeyring;

impl OsKeyring {
    fn store() -> Result<WrappedKey<&'static Activity>, KeyringUnavailable> {
        let context = CONTEXT.get().ok_or(KeyringUnavailable)?;
        Ok(WrappedKey::new(
            context.files.join(WRAPPED_KEY),
            &context.activity,
        ))
    }
}

impl KeyStore for OsKeyring {
    fn load(&self) -> Result<Option<Vec<u8>>, KeyringUnavailable> {
        Self::store()?.load()
    }
    fn save(&self, key: &[u8]) -> Result<(), KeyringUnavailable> {
        Self::store()?.save(key)
    }
}
