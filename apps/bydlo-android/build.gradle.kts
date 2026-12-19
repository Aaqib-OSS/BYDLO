plugins {
    id("com.android.application") version "9.0.1"
}

val targets = mapOf("arm64-v8a" to "aarch64-linux-android", "x86_64" to "x86_64-linux-android")
val ndkRevision = "28.2.13676358"
val libraries = layout.buildDirectory.dir("generated/jniLibs").get().asFile

android {
    namespace = "org.bydlo.preview"
    compileSdk = 36
    ndkVersion = ndkRevision
    defaultConfig {
        applicationId = "org.bydlo.preview"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.9.0-mock"
        ndk { abiFilters += targets.keys }
    }
    sourceSets["main"].jniLibs.directories.add(libraries.absolutePath)
}

// The preview has no production entry point, signing configuration or real adapters.
androidComponents.beforeVariants(androidComponents.selector().withBuildType("release")) {
    it.enable = false
}

val workspace = rootDir.resolve("../..").canonicalFile
val sdk = androidComponents.sdkComponents.sdkDirectory
val cargoOutput = providers.environmentVariable("CARGO_TARGET_DIR")
    .map { workspace.resolve(it) }.getOrElse(workspace.resolve("target"))
val host = when {
    System.getProperty("os.name").startsWith("Windows") -> "windows-x86_64"
    System.getProperty("os.name").startsWith("Mac") -> "darwin-x86_64"
    else -> "linux-x86_64"
}

// Output of components/android-engines/build.py. The preview also builds without it.
val engines = providers.environmentVariable("BYDLO_ANDROID_ENGINES").map { workspace.resolve(it) }

val nativeBuilds = targets.map { (abi, target) ->
    tasks.register<Exec>("buildRust" + abi.replace("-", "_")) {
        workingDir(workspace)
        val ndk = sdk.get().asFile.resolve("ndk/$ndkRevision")
        val bin = ndk.resolve("toolchains/llvm/prebuilt/$host/bin")
        val clang = bin.resolve(if (host.startsWith("windows")) "clang.exe" else "clang")
        val key = "CARGO_TARGET_" + target.uppercase().replace("-", "_")
        environment("ANDROID_HOME", sdk.get().asFile.absolutePath)
        environment("ANDROID_NDK_HOME", ndk.absolutePath)
        environment("ANDROID_NDK", ndk.absolutePath)
        environment("BYDLO_SAFE_DEV", "1")
        environment("BYDLO_MOCK", "1")
        environment("${key}_LINKER", clang.absolutePath)
        val flags = System.getenv("${key}_RUSTFLAGS").orEmpty()
        environment("${key}_RUSTFLAGS", "$flags -C link-arg=--target=${target}26 -C link-arg=-Wl,-z,max-page-size=16384")
        environment("CC_" + target.replace("-", "_"), clang.absolutePath)
        environment("CFLAGS_" + target.replace("-", "_"), "--target=${target}26")
        environment("AR_" + target.replace("-", "_"), bin.resolve("llvm-ar").absolutePath)
        commandLine("cargo", "build", "--locked", "--target", target, "-p", "bydlo-android")
    }
}

val stageLibraries = tasks.register<Sync>("stageLibraries") {
    dependsOn(nativeBuilds)
    into(libraries)
    targets.forEach { (abi, target) ->
        from(cargoOutput.resolve("$target/debug/libbydlo_android.so")) { into(abi) }
    }
    if (engines.isPresent) {
        targets.keys.forEach { abi ->
            from(engines.get().resolve("$abi/libbydlo-engines.so")) { into(abi) }
        }
    }
}
tasks.named("preBuild") { dependsOn(stageLibraries) }
