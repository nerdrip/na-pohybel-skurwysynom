"""Only exercise the record library through a synthetic directory tree."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    proc = root / "42"
    task = proc / "task" / "43" / "ns"
    task.mkdir(parents=True)
    (task / "net").symlink_to("net:[9001]")
    (proc / "stat").write_text("42 (test) with\nodd characters) S " + "0 " * 18 + "101 0 0\n")
    (root / "44").symlink_to("42", target_is_directory=True)
    (root / "45").mkdir()
    (root / "45" / "stat").symlink_to("../42/stat")
    result = subprocess.run([sys.argv[1]], check=True, cwd=work, text=True, capture_output=True)
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    expected = dict(v=1, at=1700000000, pid=42, start_ticks=101, port=22, cgroup=7001, netns=9001, lost=0)
    assert rows == [
        dict(expected, dst="192.0.2.1"),
        dict(expected, dst="2001:db8::4"),
        dict(v=1, at=1700000003, lost=7),
    ], rows
    print("TCP/22 fixture: IPv4, IPv6, loss, clock, PID reuse and symlink checks passed")
