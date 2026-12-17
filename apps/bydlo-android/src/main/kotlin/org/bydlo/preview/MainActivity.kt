package org.bydlo.preview

import android.app.NativeActivity
import android.os.Bundle
import android.system.Os

class MainActivity : NativeActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        // NativeActivity loads Slint through JNI in super.onCreate.
        Os.setenv("BYDLO_SAFE_DEV", "1", true)
        Os.setenv("BYDLO_MOCK", "1", true)
        super.onCreate(savedInstanceState)
    }

    // Called from Rust through JNI (bydlo-platform, android/jni_keystore.rs).
    @Suppress("unused")
    fun wrapVaultKey(key: ByteArray): ByteArray = VaultKeystore.wrap(key)

    @Suppress("unused")
    fun unwrapVaultKey(wrapped: ByteArray): ByteArray = VaultKeystore.unwrap(wrapped)
}
