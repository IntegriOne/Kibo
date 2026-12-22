"""Static verification checks for Kibo cross-OS packaging manifests."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def check() -> list[str]:
    errors: list[str] = []

    wxs = (ROOT / "tools/packaging/windows.wxs").read_text(encoding="utf-8")
    if r"[%USERPROFILE]\kibo" in wxs:
        errors.append("windows.wxs still installs into [%USERPROFILE]\\kibo (collides with user data dir)")
    if "WixUILicenseRtf" not in wxs or "WixUI_Minimal" not in wxs:
        errors.append("windows.wxs missing WiX license/minimal UI elements")
    if 'Name="Programs"' not in wxs:
        errors.append("windows.wxs must install under LocalAppData\\Programs\\Kibo")

    spec = (ROOT / "tools/packaging/kibo.spec").read_text(encoding="utf-8")
    if "bubblewrap" not in spec:
        errors.append("kibo.spec missing bubblewrap runtime dependency")

    pkg = (ROOT / "tools/package.py").read_text(encoding="utf-8")
    if "bubblewrap" not in pkg:
        errors.append("package.py Debian control missing bubblewrap dependency")
    if "OPENSUITE_" in pkg:
        errors.append("package.py still references legacy OPENSUITE_* env vars")
    if "notarytool" not in pkg:
        errors.append("package.py missing macOS notarization hook")

    build_sh = (ROOT / "build-sandbox.sh").read_text(encoding="utf-8")
    if "OPENSUITE_" in build_sh:
        errors.append("build-sandbox.sh still references legacy OPENSUITE_* env vars")

    return errors


if __name__ == "__main__":
    issues = check()
    if issues:
        for issue in issues:
            print(f"FAIL: {issue}", file=sys.stderr)
        sys.exit(1)
    print("OK: all packaging checks passed.")
