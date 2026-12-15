pluginManagement {
    // The local Neton composite consumes IO KLIBs built with Kotlin 2.5.
    (gradle.parent?.extra?.properties?.get("netonstream.local.kotlin") as? String)?.let { version ->
        resolutionStrategy.eachPlugin {
            if (requested.id.id == "org.jetbrains.kotlin.multiplatform") useVersion(version)
        }
    }
    repositories { gradlePluginPortal(); mavenCentral() }
}
dependencyResolutionManagement {
    repositories {
        providers.gradleProperty("releaseRepositories").orNull?.split(",")?.forEach { path ->
            maven { url = uri(path) }
        }
        mavenCentral()
    }
}
rootProject.name = "tls-build"
include(":tls")
// HTTPS for com.netonstream:http and wss for com.netonstream:websocket on top of :tls.
include(":tls-http")
include(":tls-websocket")
// Unpublished benchmark executables (SPEC §5).
include(":tls-bench")
