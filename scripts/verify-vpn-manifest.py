#!/usr/bin/env python3
"""Verify VPN service and debug/release safety boundaries in AGP merged manifests."""
import argparse
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ANDROID = "{http://schemas.android.com/apk/res/android}"
SERVICE = "io.betternet.next.SelectedAppVpnService"
ALWAYS_ON = "android.net.VpnService.SUPPORTS_ALWAYS_ON"
VPN_ACTION = "android.net.VpnService"
BIND_VPN = "android.permission.BIND_VPN_SERVICE"
REQUIRED_PERMISSIONS = {
    "android.permission.INTERNET",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED",
}


def validate_manifest(manifest: Path, variant: str) -> list[str]:
    try:
        root = ET.parse(manifest).getroot()
    except (OSError, ET.ParseError):
        return ["unreadable or invalid XML"]
    if root.tag != "manifest" or variant not in ("debug", "release"):
        return ["invalid manifest root or variant"]
    apps = root.findall("application")
    if len(apps) != 1:
        return ["expected exactly one application"]
    app = apps[0]
    errors = []
    if app.get(ANDROID + "allowBackup") != "false":
        errors.append("application backup is not explicitly disabled")
    if variant == "release" and app.get(ANDROID + "debuggable", "false") != "false":
        errors.append("release application must not be debuggable")
    permissions = {p.get(ANDROID + "name") for p in root.findall("uses-permission")}
    if not REQUIRED_PERMISSIONS.issubset(permissions):
        errors.append("required gateway/foreground permissions missing")
    services = [s for s in app.findall("service")
                if s.get(ANDROID + "name") in (SERVICE, ".SelectedAppVpnService")]
    if len(services) != 1:
        return errors + ["expected exactly one restricted VPN service"]
    service = services[0]
    if service.get(ANDROID + "permission") != BIND_VPN:
        errors.append("VPN service lacks BIND_VPN_SERVICE protection")
    if service.get(ANDROID + "exported") != "true":
        errors.append("VPN service not discoverable by Android")
    if service.get(ANDROID + "foregroundServiceType") != "systemExempted":
        errors.append("unexpected VPN foreground service type")
    actions = [a.get(ANDROID + "name") for a in service.findall("intent-filter/action")]
    if actions != [VPN_ACTION]:
        errors.append("unexpected VPN service intent actions")
    always_on = [m.get(ANDROID + "value") for m in service.findall("meta-data")
                 if m.get(ANDROID + "name") == ALWAYS_ON]
    if always_on != ["false"]:
        errors.append("VPN always-on opt-out absent or ambiguous")
    return errors


def validate_variants(root: Path, require_release: bool) -> list[str]:
    errors = []
    for variant in ("debug", "release") if require_release else ("debug",):
        manifests = sorted(p for p in root.rglob("AndroidManifest.xml")
                           if any(part in ("merged_manifests", "merged_manifest") for part in p.parts)
                           and variant in p.relative_to(root).parts[:-1])
        if not manifests:
            errors.append(f"no {variant} merged manifest found")
        for manifest in manifests:
            errors.extend(f"{variant}: {manifest.relative_to(root)}: {e}"
                          for e in validate_manifest(manifest, variant))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("intermediates", type=Path)
    parser.add_argument("--require-release", action="store_true")
    args = parser.parse_args()
    errors = validate_variants(args.intermediates, args.require_release)
    for error in errors:
        print("FAIL: " + error, file=sys.stderr)
    if errors:
        return 1
    print("PASS: restricted VPN service and manifest safety boundaries (" +
          ("debug + release" if args.require_release else "debug") + ")")
    return 0


if __name__ == "__main__":
    sys.exit(main())
