import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from shrike.paths import real

# Starts a HostProcess whose child writes to a file for ever, then waits.
OWNER = """
import subprocess, sys, time
from pathlib import Path
from shrike.process import HostProcess
import os
beat = sys.argv[1]
code = f"import time\\nwhile True:\\n    open({beat!r}, 'a').write('x')\\n    time.sleep(0.05)"
with open(os.devnull, "wb") as out:
    HostProcess([sys.executable, "-c", code], stdin=subprocess.DEVNULL, stdout=out, stderr=out, cwd=Path.cwd(),
                env=dict(os.environ))
    time.sleep(60)
"""


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS offers no equivalent")
def test_tools_die_when_shrike_is_killed(tmp_path):
    beat = tmp_path / "beat"
    owner = subprocess.Popen([sys.executable, "-c", OWNER, str(beat)], cwd=Path(__file__).parent.parent)
    deadline = time.monotonic() + 30
    while not beat.exists() and owner.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    assert beat.exists()
    owner.kill()  # no chance to clean up
    owner.wait()
    time.sleep(1)
    size = beat.stat().st_size
    time.sleep(0.5)
    assert beat.stat().st_size == size


def test_real_is_stable_while_folders_appear(tmp_path):
    root, wrong = real(tmp_path), []

    def check(path):
        for _ in range(20):
            if not real(path).is_relative_to(root):
                wrong.append(path)

    for number in range(60):
        folder = tmp_path / f"d{number}"
        workers = [threading.Thread(target=check, args=(folder / "a" / "b",)) for _ in range(4)]
        for worker in workers:
            worker.start()
        (folder / "a").mkdir(parents=True)
        for worker in workers:
            worker.join()
    assert not wrong


@pytest.mark.skipif(sys.platform != "win32", reason="Windows path syntax")
def test_real_removes_the_extended_prefix(tmp_path):
    assert real(Path("\\\\?\\" + str(tmp_path))) == real(tmp_path)


def test_real_follows_parents(tmp_path):
    assert not real(tmp_path / ".." / "x").is_relative_to(real(tmp_path))
