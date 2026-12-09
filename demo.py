from pathlib import Path
from tempfile import TemporaryDirectory

from capture_store import Capture, SampleConflict, Window
from scenario import interrupted, seed

with TemporaryDirectory() as tmp:
    path = Path(tmp) / 'capture.sqlite'
    seed(path)
    old, status = interrupted(path)
    reopened = Capture(path)
    assert status == -9 and old == reopened.holes('probe', 100, 6) == ((102, 104),)
    print(f'Writer exit {status}; reopened missing interval {old}')
    with reopened.session(write=True) as edit:
        added = edit.record('probe', 101, b'BCDE')
    assert added == 2 and reopened.window('probe', 100, 6) == Window(((100, b'ABCDEF'),), ())
    print(f'Backfill inserted {added} samples and recovered {reopened.window("probe", 100, 6).runs}')
    try:
        with reopened.session(write=True) as edit:
            edit.record('probe', 103, b'X')
    except SampleConflict as exc:
        print(exc)
    else:
        raise AssertionError('conflicting overlap was accepted')
