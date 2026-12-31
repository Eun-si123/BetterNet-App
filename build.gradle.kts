// AGP 9.4 no longer brings Netty into the tested Gradle dependency graph.
// Do not reintroduce unrelated direct buildscript constraints just to mask
// old plugin transitive versions in GitHub's dependency graph.
// AGP 9.6.0-rc01 prefers built-in Kotlin 2.5.0, which CodeQL cannot yet
// extract (supports < 2.4.30). 2.4.21 is past the #49 fix (2.4.20-Beta1).
buildscript {
  dependencies { classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.21") }
}
plugins {
  id("com.android.application") version "9.6.0-rc01" apply false
}
