"""Build native installers from the locked workspace and one release binary."""
import hashlib
import json
import os
import platform
import plistlib
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
TEMPLATES = ROOT / "tools/packaging"
BIN = "kibo"


def run(*args):
    subprocess.run(args, check=True)


def windows(tmp, version, arch):
    if arch != "x86_64":
        raise SystemExit("Use a Windows x64 MSVC runner")
    run("cmd.exe", "/d", "/c", "build-rust.cmd")
    wix = Path(os.environ.get("WIX_BIN", "target/wix314"))
    rtf = tmp / "license.rtf"
    license_text = Path("LICENSE").read_text(encoding="ascii")
    escaped = license_text.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}")
    rtf.write_text(r"{\rtf1\ansi " + escaped.replace("\n", "\\par\n") + "}", encoding="ascii")
    obj = tmp / "desktop.wixobj"
    msi = tmp / f"kibo-{version}-x64.msi"
    product = uuid.uuid5(uuid.NAMESPACE_DNS, f"com.kibo.desktop.user.x64.{version}")
    run(wix / "candle.exe", "-nologo", "-arch", "x64", f"-dVersion={version}",
        f"-dProduct={str(product).upper()}", f"-dLicenseRtf={rtf}", "-out", obj, TEMPLATES / "windows.wxs")
    run(wix / "light.exe", "-nologo", "-ext", "WixUIExtension", "-out", msi, obj)
    return [msi]


def add_launcher(root, executable):
    launcher = root / "usr/local/bin/kibo"
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.symlink_to("/" + executable.relative_to(root).as_posix())


def linux(tmp, version, arch):
    deb_arch = {"x86_64": "amd64", "aarch64": "arm64"}[arch]
    run("sh", "build-sandbox.sh")
    root = tmp / "payload"
    app = root / "opt/kibo"
    run("install", "-Dm755", DIST / BIN, app / BIN)
    add_launcher(root, app / BIN)
    run("install", "-Dm644", "LICENSE", root / "usr/share/licenses/kibo/LICENSE")
    entry = root / "usr/share/applications/kibo.desktop"
    run("install", "-Dm644", TEMPLATES / entry.name, entry)
    run("desktop-file-validate", entry)
    run("install", "-Dm644", "assets/kibo_256.png",
        root / "usr/share/icons/hicolor/256x256/apps/kibo.png")
    # Compute the minimum libc from the actual ELF symbols of the desktop.
    (tmp / "debian").mkdir()
    (tmp / "debian/control").touch()
    deps = subprocess.check_output(
        ["dpkg-shlibdeps", "-O", app / BIN],
        cwd=tmp, text=True)
    depends = deps.strip().split("shlibs:Depends=", 1)[1]
    (root / "DEBIAN").mkdir()
    contact = os.environ.get("DEBEMAIL", "").strip()
    if not contact and os.environ.get("CI"):
        raise SystemExit("Set DEBEMAIL to a valid maintainer email address in CI")
    if not contact:
        contact = "maintainers@integrione.example"
    if (not contact.isascii() or not contact.isprintable() or contact.count("@") != 1
            or any(c.isspace() or c in "<>" for c in contact)):
        raise SystemExit("Set DEBEMAIL to a single maintainer email address")
    (root / "DEBIAN/control").write_text(f"""Package: kibo
Version: {version}-1
Architecture: {deb_arch}
Maintainer: Kibo <{contact}>
Section: devel
Priority: optional
Depends: {depends}, bubblewrap, libx11-6, libx11-xcb1, libxcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libwayland-egl1, libfontconfig1, fonts-liberation2
Recommends: xdg-desktop-portal, xdg-utils, mesa-vulkan-drivers
Description: Kibo desktop workspace for HTTP projects
""", encoding="ascii")
    deb = tmp / f"kibo_{version}-1_{deb_arch}.deb"
    run("dpkg-deb", "--build", "--root-owner-group", "-Zxz", "-z3", root, deb)
    run("dpkg-deb", "--info", deb)
    run("rpmbuild", "-bb", "--define", f"_topdir {tmp}", "--define", f"_sourcedir {root}",
        "--define", f"app_version {version}", TEMPLATES / "kibo.spec")
    rpm, = (tmp / "RPMS").glob(f"{arch}/kibo-*.rpm")
    run("rpm", "-K", rpm)
    return [deb, rpm]


def macos(tmp, version, arch):
    identity = os.environ.get("KIBO_SIGNING_IDENTITY", "-")
    installer = os.environ.get("KIBO_INSTALLER_IDENTITY")
    if (identity != "-") != bool(installer):
        raise SystemExit("Supply both Developer ID identities or leave both unset for a local build")
    run("sh", "build-sandbox.sh")
    root = tmp / "payload"
    app = root / "Applications/Kibo.app"
    exe = app / "Contents/MacOS"
    resources = app / "Contents/Resources"
    exe.mkdir(parents=True)
    resources.mkdir()
    shutil.copy2(DIST / BIN, exe / BIN)
    shutil.copy2("LICENSE", resources / "LICENSE")
    icons = tmp / "Kibo.iconset"
    icons.mkdir()
    for size in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            px = str(size * scale)
            suffix = "@2x" if scale == 2 else ""
            run("sips", "-z", px, px, "kibo.png", "--out",
                icons / f"icon_{size}x{size}{suffix}.png")
    run("iconutil", "-c", "icns", icons, "-o", resources / "Kibo.icns")
    info = dict(CFBundleName="Kibo", CFBundleIdentifier="com.kibo.desktop",
                CFBundleExecutable=BIN, CFBundleIconFile="Kibo.icns",
                CFBundlePackageType="APPL", CFBundleShortVersionString=version,
                CFBundleVersion=version, NSHighResolutionCapable=True)
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
    run(
        "codesign",
        "--force",
        "--options",
        "runtime",
        "--sign",
        identity,
        app,
    )
    run("codesign", "--verify", "--deep", "--strict", app)
    pkg = tmp / f"kibo-{version}-{arch}.pkg"
    signing = ["--sign", installer] if installer else []
    add_launcher(root, exe / BIN)
    components = tmp / "components.plist"
    run("pkgbuild", "--analyze", "--root", root, components)
    bundles = plistlib.loads(components.read_bytes())
    for bundle in bundles:
        bundle["BundleIsRelocatable"] = False
    components.write_bytes(plistlib.dumps(bundles))
    run("pkgbuild", "--root", root, "--component-plist", components, "--install-location", "/",
        "--identifier", "com.kibo.desktop", "--version", version, *signing, pkg)
    run("pkgutil", "--payload-files", pkg)
    if installer:
        run("pkgutil", "--check-signature", pkg)
        notary_profile = os.environ.get("KIBO_APPLE_NOTARY_PROFILE")
        if notary_profile:
            run("xcrun", "notarytool", "submit", pkg, "--keychain-profile", notary_profile, "--wait")
            run("xcrun", "stapler", "staple", pkg)
    return [pkg]


def main():
    os.chdir(ROOT)
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"]))
    version, = [p["version"] for p in metadata["packages"] if p["name"] == "kibo"]
    arch = platform.machine().lower()
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(arch, arch)
    build = {"Windows": windows, "Linux": linux, "Darwin": macos}[platform.system()]
    with tempfile.TemporaryDirectory(prefix="kibo-") as work:
        for package in build(Path(work), version, arch):
            target = DIST / package.name
            shutil.copyfile(package, target)
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            target.with_suffix(target.suffix + ".sha256").write_text(
                f"{digest}  {target.name}\n", encoding="ascii")
            print(target)


if __name__ == "__main__":
    main()
