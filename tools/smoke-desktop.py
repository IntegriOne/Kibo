"""Launch the packaged desktop in an isolated profile and verify presented frames."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

exe = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="kibo-ui-") as work:
    legacy = Path(work) / "opensuite" / "projects" / "existing.osrust"
    legacy.parent.mkdir(parents=True)
    legacy.write_bytes(b"keep")
    env = dict(os.environ, HOME=work, USERPROFILE=work, APPDATA=work,
               LOCALAPPDATA=work, XDG_CONFIG_HOME=work, XDG_CACHE_HOME=work,
               XDG_DATA_HOME=work)
    if "DISPLAY" in env:
        env.setdefault("XAUTHORITY", str(Path.home() / ".Xauthority"))
    subprocess.run([exe, "--frame-audit"], cwd=work, env=env, check=True, timeout=600)
    if legacy.read_bytes() != b"keep" or (Path(work) / "kibo/projects/existing.osrust").exists():
        raise SystemExit("Kibo must leave existing legacy projects in place")
    for name in ("projects", "reports", "intruder", "proxy", "repeater", "sequencer", "chat", "exports"):
        if not (Path(work) / "kibo" / name).is_dir():
            raise SystemExit(f"Missing output directory in temporary profile: {name}")
    report, = Path(work).glob("frame-audit-*.json")
    data = json.loads(report.read_bytes())
    pages = data["pages"]
    if not data.get("crawl_browser_frames") or not data.get("crawl_activity_frames"):
        raise SystemExit("Live crawl view did not present both the browser image and activity")
    print(f"Live crawl view: {data['crawl_browser_frames']} Browser and "
          f"{data['crawl_activity_frames']} Activity frames")
    if not any(p["tab"] == "Settings" for p in pages) or not any(
        p["resize_inspector"] for p in pages
    ) or any(len(p["intervals_ms"]) != data["intervals_per_page"] for p in pages):
        raise SystemExit("Incomplete frame audit")
    print(f"{data['backend']}: {len(pages)} pages rendered, Inspector resize observed")
