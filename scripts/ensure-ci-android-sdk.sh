#!/usr/bin/env bash
# Use the matching packages already installed on trusted GitHub-hosted images.
# Fall back to the existing sdkmanager install if the image differs.
set -euo pipefail

sdk=${ANDROID_HOME:?ANDROID_HOME must point to the Android SDK}
platform="$sdk/platforms/android-36"
tools="$sdk/build-tools/35.0.0"

sdk_files_present() {
  [[ -s "$platform/android.jar" && -x "$tools/aapt2" &&
     -x "$tools/d8" && -x "$tools/zipalign" && -x "$tools/apksigner" ]]
}

if sdk_files_present &&
   grep -qFx 'AndroidVersion.ApiLevel=36' "$platform/source.properties" &&
   grep -qFx 'Pkg.Revision=2' "$platform/source.properties" &&
   grep -qFx 'Pkg.Revision=35.0.0' "$tools/source.properties"; then
  echo "Using preinstalled Android SDK 36 (revision 2) and build-tools 35.0.0"
  exit 0
fi

for cli in "$sdk"/cmdline-tools/*/bin/sdkmanager; do
  if [[ -x "$cli" ]]; then
    "$cli" --install 'platforms;android-36' 'build-tools;35.0.0'
    if ! sdk_files_present; then
      echo "::error::Android SDK packages are incomplete after installation" >&2
      exit 1
    fi
    exit 0
  fi
done
echo "::error::Android SDK command-line tools were not found" >&2
exit 1
