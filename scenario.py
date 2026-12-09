"""Synthetic recorder readings and a killed backfill writer."""
from pathlib import Path
import select
import subprocess
import sys

from capture_store import Capture


def seed(path):
    store = Capture.initialize(path)
    with store.session(write=True) as editor:
        editor.record('probe', 100, b'AB')
        editor.record('probe', 104, b'EF')
    return store


def interrupted(path):
    with subprocess.Popen([sys.executable, '-B', str(Path(__file__)), str(path)],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        try:
            if not select.select([child.stdout], [], [], 5)[0] or child.stdout.readline() != b'staged\n':
                raise TimeoutError('backfill writer did not stage its update')
            visible = Capture(path).holes('probe', 100, 6)
        finally:
            child.kill()
            status = child.wait(timeout=5)
    return visible, status


if __name__ == '__main__':
    with Capture(sys.argv[1]).session(write=True) as editor:
        editor.record('probe', 102, b'CD')
        print('staged', flush=True)
        sys.stdin.buffer.read(1)
        raise SystemExit('fixture must end before the commit')
