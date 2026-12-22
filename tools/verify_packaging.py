"""Static verification checks for Kibo cross-OS packaging manifests and release workflow."""
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


def check() -> list[str]:
    errors: list[str] = []

    wxs_path = ROOT / "tools/packaging/windows.wxs"
    wxs = wxs_path.read_text(encoding="utf-8")
    try:
        ET.fromstring(wxs)
    except ET.ParseError as exc:
        errors.append(f"windows.wxs invalid XML: {exc}")
    if r"[%USERPROFILE]\kibo" in wxs:
        errors.append("windows.wxs still installs into [%USERPROFILE]\\kibo (collides with user data dir)")
    if "WixUILicenseRtf" not in wxs or "WixUI_Minimal" not in wxs:
        errors.append("windows.wxs missing WiX license/minimal UI elements")
    if 'Name="Programs"' not in wxs:
        errors.append("windows.wxs must install under LocalAppData\\Programs\\Kibo")

    wxs_arm_path = ROOT / "tools/packaging/windows-arm64.wxs"
    if not wxs_arm_path.exists():
        errors.append("tools/packaging/windows-arm64.wxs missing")
    else:
        wxs_arm = wxs_arm_path.read_text(encoding="utf-8")
        try:
            ET.fromstring(wxs_arm)
        except ET.ParseError as exc:
            errors.append(f"windows-arm64.wxs invalid XML: {exc}")
        if "http://wixtoolset.org/schemas/v4/wxs" not in wxs_arm:
            errors.append("windows-arm64.wxs must use WiX v4 schema for native ARM64")
        if 'Scope="perUser"' not in wxs_arm:
            errors.append("windows-arm64.wxs must install perUser")
        if 'Bitness="always64"' not in wxs_arm:
            errors.append("windows-arm64.wxs missing Bitness=\"always64\" on components")
        if "WixUI_Minimal" not in wxs_arm or "WixUILicenseRtf" not in wxs_arm:
            errors.append("windows-arm64.wxs missing WiX v4 minimal UI or license variable")
        if 'Name="Programs"' not in wxs_arm:
            errors.append("windows-arm64.wxs must install under LocalAppData\\Programs\\Kibo")

    spec = (ROOT / "tools/packaging/kibo.spec").read_text(encoding="utf-8")
    if "bubblewrap" not in spec:
        errors.append("kibo.spec missing bubblewrap runtime dependency")

    pkg = (ROOT / "tools/package.py").read_text(encoding="utf-8")
    for needle, msg in [
        ("bubblewrap", "package.py Debian control missing bubblewrap dependency"),
        ("windows-arm64.wxs", "package.py missing Windows ARM64 WiX v4 template"),
        ("WixToolset.UI.wixext", "package.py missing WiX v4 UI extension"),
        ("KIBO_WIN_CERT_PFX", "package.py missing conditional Windows Authenticode signing hook"),
        ("signtool", "package.py missing Windows signtool signing step"),
        ("notarytool", "package.py missing macOS notarization hook"),
    ]:
        if needle not in pkg:
            errors.append(msg)
    if "OPENSUITE_" in pkg:
        errors.append("package.py still references legacy OPENSUITE_* env vars")

    build_sh = (ROOT / "build-sandbox.sh").read_text(encoding="utf-8")
    if "OPENSUITE_" in build_sh:
        errors.append("build-sandbox.sh still references legacy OPENSUITE_* env vars")

    release_yml = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    for needle, msg in [
        ("ubuntu-26.04", "release.yml must pin Linux release builds to ubuntu-26.04"),
        ("windows-2025-vs2026", "release.yml missing Windows x64 runner"),
        ("windows-11-arm", "release.yml missing Windows ARM64 runner"),
        ("WixToolset.UI.wixext", "release.yml missing WiX v4 UI extension install for ARM64"),
        ("tools/package.py", "release.yml must invoke tools/package.py"),
        ("SHA256SUMS.txt", "release.yml must generate unified SHA256SUMS.txt"),
        ("softprops/action-gh-release@v3", "release.yml must publish via softprops/action-gh-release@v3"),
        ("contents: write", "release.yml release job must grant contents: write"),
        ("KIBO_WIN_CERT_B64", "release.yml missing conditional Windows signing secret hook"),
        ("KIBO_APPLE_CERT_P12_B64", "release.yml missing conditional macOS Developer ID secret hook"),
    ]:
        if needle not in release_yml:
            errors.append(msg)

    return errors


if __name__ == "__main__":
    issues = check()
    if issues:
        for issue in issues:
            print(f"FAIL: {issue}", file=sys.stderr)
        sys.exit(1)
    print("OK: all packaging checks passed.")
