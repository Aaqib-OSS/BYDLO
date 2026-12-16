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
}
