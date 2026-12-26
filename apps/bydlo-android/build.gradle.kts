plugins {
    id("com.android.application") version "9.0.1"
}

val targets = mapOf("arm64-v8a" to "aarch64-linux-android", "x86_64" to "x86_64-linux-android")
val ndkRevision = "28.2.13676358"
// "debug" serves the debug and device variants with both architectures, "release" only arm64.
fun libraries(profile: String) = layout.buildDirectory.dir("generated/jniLibs/$profile").get().asFile

// Set from the release tag, as for the desktop app (bydlo-core, VERSION).
val releaseVersion = System.getenv("BYDLO_RELEASE_VERSION")
val appVersion = releaseVersion ?: "0.9.0-dev"

// 0.9.0-beta.rc1 is 90001 and 0.9.0 is 90099, so a stable version always updates its candidates.
fun codeOf(version: String): Int {
    val parts = Regex("""(\d+)\.(\d+)\.(\d+)(?:-beta\.rc([1-9]))?""").matchEntire(version)
        ?: throw GradleException("Unexpected version: $version")
    val (major, minor, patch, candidate) = parts.destructured
    val build = if (candidate.isEmpty()) 99 else candidate.toInt()
    return major.toInt() * 1_000_000 + minor.toInt() * 10_000 + patch.toInt() * 100 + build
}

// The maintainer's key comes only from the environment. Without it the release APK stays
// unsigned; it never falls back to the debug key.
val keystore = System.getenv("BYDLO_ANDROID_KEYSTORE").orEmpty()

android {
    namespace = "org.bydlo.preview"
    compileSdk = 36
    ndkVersion = ndkRevision
    defaultConfig {
        applicationId = "org.bydlo.preview"
        minSdk = 26
        targetSdk = 36
        versionCode = if (releaseVersion == null) 1 else codeOf(appVersion)
        versionName = appVersion
        ndk { abiFilters += targets.keys }
    }
    buildFeatures { buildConfig = true }
    signingConfigs {
        if (keystore.isNotEmpty()) {
            create("release") {
                storeFile = file(keystore)
                storePassword = System.getenv("BYDLO_ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("BYDLO_ANDROID_KEY_ALIAS")
                // PKCS12 has one password for the store and the key.
                keyPassword = System.getenv("BYDLO_ANDROID_KEYSTORE_PASSWORD")
            }
        }
    }
    buildTypes {
        // Mock Mode and the safety lock, without the INTERNET permission.
        debug {
            buildConfigField("boolean", "MOCK", "true")
            manifestPlaceholders["label"] = "BYDLO · MOCK"
        }
        // Real connections for the maintainer's manual test. Agents and CI only build it.
        create("device") {
            initWith(getByName("debug"))
            versionNameSuffix = "-device"
            buildConfigField("boolean", "MOCK", "false")
            manifestPlaceholders["label"] = "BYDLO · TEST"
        }
        release {
            buildConfigField("boolean", "MOCK", "false")
            manifestPlaceholders["label"] = "BYDLO"
            // Little Kotlin, and Rust finds its methods by name: shrinking only adds risk.
            isMinifyEnabled = false
            signingConfig = signingConfigs.findByName("release")
        }
    }
    for (variant in listOf("debug", "device")) {
        sourceSets[variant].jniLibs.directories.add(libraries("debug").absolutePath)
    }
    sourceSets["release"].jniLibs.directories.add(libraries("release").absolutePath)
}

// The test variants install next to the release under their own name.
androidComponents.onVariants(androidComponents.selector().withBuildType("release")) {
    it.applicationId.set("org.bydlo.android")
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

fun buildRust(profile: String, abi: String, target: String) =
    tasks.register<Exec>("buildRust_${profile}_" + abi.replace("-", "_")) {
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
        val mode = if (profile == "release") listOf("--release") else emptyList()
        commandLine(listOf("cargo", "build", "--locked", "--target", target, "-p", "bydlo-android") + mode)
    }

fun stageLibraries(profile: String, targets: Map<String, String>): TaskProvider<Sync> {
    // Gradle forbids registering a task while another one is being configured.
    val builds = targets.map { (abi, target) -> buildRust(profile, abi, target) }
    return tasks.register<Sync>("stageLibraries_$profile") {
        dependsOn(builds)
        into(libraries(profile))
        targets.forEach { (abi, target) ->
            from(cargoOutput.resolve("$target/$profile/libbydlo_android.so")) { into(abi) }
            if (engines.isPresent) {
                from(engines.get().resolve("$abi/libbydlo-engines.so")) { into(abi) }
            }
        }
    }
}

val debugLibraries = stageLibraries("debug", targets)
val releaseLibraries = stageLibraries("release", targets.filterKeys { it == "arm64-v8a" })
releaseLibraries.configure {
    val complete = engines.isPresent
    doFirst { if (!complete) throw GradleException("The release needs BYDLO_ANDROID_ENGINES") }
}
tasks.configureEach {
    when (name) {
        "preDebugBuild", "preDeviceBuild" -> dependsOn(debugLibraries)
        "preReleaseBuild" -> dependsOn(releaseLibraries)
    }
}
