"""Static systemd parser check with no access to the live system manager."""
from pathlib import Path
import shutil
import subprocess
import tempfile

source = Path(__file__).resolve().parents[1] / "packaging" / "update"
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    units = root / "usr/lib/systemd/system"
    units.mkdir(parents=True)
    for unit in source.glob("nps-*@.*"):
        shutil.copyfile(unit, units / unit.name)
    # Stage only parser dependencies. No service is started.
    for target in ("basic", "sysinit", "shutdown", "network-online", "time-sync",
                   "timers", "sockets", "paths", "local-fs"):
        (units / f"{target}.target").write_text("[Unit]\nDefaultDependencies=no\n")
    cli = root / "usr/bin/nps-update"
    cli.parent.mkdir()
    cli.write_bytes(b"")
    cli.chmod(0o755)
    cmd = ["systemd-analyze", "--root=" + work, "--man=no", "--generators=no", "verify"]
    for part in ("plesk", "rules"):
        subprocess.run(cmd + [f"nps-update@{part}.timer", f"nps-update@{part}.service",
                              f"nps-fetch@{part}.service"], check=True)
    print("Both systemd unit sets parsed in temporary root")
