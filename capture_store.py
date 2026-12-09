"""Transactional sample capture, sparse reads and idempotent backfill."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
import sqlite3

LIMIT = 65536
LAST_INDEX = (1 << 63) - 2


class CaptureError(ValueError):
    pass


class SampleConflict(CaptureError):
    def __init__(self, index):
        self.index = index
        super().__init__(f'sample {index} already has a different value')


@dataclass(frozen=True)
class Window:
    runs: tuple[tuple[int, bytes], ...]
    holes: tuple[tuple[int, int], ...]


def valid_channel(channel):
    if type(channel) is not str or not 1 <= len(channel) <= 64 or not channel.isascii() or not channel.isidentifier():
        raise CaptureError('invalid channel name')


def bounds(start, count):
    if type(start) is not int or type(count) is not int or start < 0 or not 1 <= count <= LIMIT or start + count > LAST_INDEX + 1:
        raise CaptureError('invalid sample interval')


class Reader:
    def __init__(self, conn):
        self.conn = conn

    def window(self, channel, start, count):
        valid_channel(channel)
        bounds(start, count)
        end = start + count
        rows = self.conn.execute('''
            SELECT idx, val FROM sample WHERE channel=? AND idx>=? AND idx<? ORDER BY idx
            ''', (channel, start, end))
        holes, runs = [], []
        cursor = run_start = start
        series = bytearray()
        for idx, value in rows:
            if idx != cursor:
                if series:
                    runs.append((run_start, bytes(series)))
                    series.clear()
                holes.append((cursor, idx))
                run_start = idx
            series.append(value)
            cursor = idx + 1
        if series:
            runs.append((run_start, bytes(series)))
        if cursor < end:
            holes.append((cursor, end))
        return Window(tuple(runs), tuple(holes))


class Editor:
    def __init__(self, conn):
        self.conn = conn

    def record(self, channel, start, data):
        valid_channel(channel)
        if type(data) is not bytes:
            raise CaptureError('samples must be bytes')
        bounds(start, len(data))
        existing = dict(self.conn.execute('''
            SELECT idx, val FROM sample WHERE channel=? AND idx>=? AND idx<?
            ''', (channel, start, start + len(data))))
        for idx, value in existing.items():
            if data[idx - start] != value:
                raise SampleConflict(idx)
        self.conn.executemany('INSERT INTO sample VALUES (?,?,?)',
                             ((channel, idx, value) for idx, value in enumerate(data, start) if idx not in existing))
        return len(data) - len(existing)


class Capture:
    def __init__(self, path):
        self.path = Path(path).absolute()

    def connect(self, create=False):
        mode = 'rwc' if create else 'rw'
        conn = sqlite3.connect(self.path.as_uri() + '?mode=' + mode, uri=True, timeout=5, isolation_level=None)
        try:
            conn.execute('PRAGMA synchronous=FULL')
        except sqlite3.Error:
            conn.close()
            raise
        return conn

    @classmethod
    def initialize(cls, path):
        store = cls(path)
        with closing(store.connect(create=True)) as conn:
            if conn.execute('PRAGMA journal_mode=WAL').fetchone() != ('wal',):
                raise CaptureError('SQLite WAL unavailable')
            conn.execute('''CREATE TABLE IF NOT EXISTS sample (
                channel TEXT, idx INTEGER, val INTEGER NOT NULL CHECK(val BETWEEN 0 AND 255),
                PRIMARY KEY(channel, idx)) WITHOUT ROWID''')
        return store

    @contextmanager
    def session(self, *, write=False):
        with closing(self.connect()) as conn, conn:
            conn.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            if write:
                yield Editor(conn)
            else:
                conn.execute('SELECT 1 FROM sample LIMIT 1').fetchone()
                yield Reader(conn)

    def window(self, channel, start, count):
        with self.session() as view:
            return view.window(channel, start, count)

    def holes(self, channel, start, count):
        return self.window(channel, start, count).holes
