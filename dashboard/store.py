"""Follows alert files as they grow and keeps the latest state of each alert."""
import json
import threading
from collections import OrderedDict
from pathlib import Path


class AlertStore:
    """`path` is one alerts.jsonl file, or a folder to search for them (such as runs/)."""

    def __init__(self, path, limit=5000):
        self.path, self.limit = Path(path), limit
        self.read = {}  # file -> (how far it has been read, the last line read)
        self.alerts = OrderedDict()  # id -> (sequence number, alert)
        self.sequence = 0
        self.lock = threading.Lock()

    def _files(self):
        return sorted(self.path.rglob("alerts.jsonl")) if self.path.is_dir() else [self.path]

    def _poll(self):
        for file in self._files():
            try:
                for line in self._new_lines(file):
                    self._add(line)
            except FileNotFoundError:
                continue

    def _new_lines(self, file):
        """Whole lines added since the last look. A file that was written again is read from the top."""
        offset, last = self.read.get(file, (0, b""))
        with open(file, "rb") as f:
            f.seek(offset - len(last))
            if f.read(len(last)) != last:
                offset, last = f.seek(0), b""
            data = f.read()
        whole = data[:data.rfind(b"\n") + 1]  # the sensor may be half way through a line
        self.read[file] = offset + len(whole), whole[whole.rfind(b"\n", 0, -1) + 1:] or last
        return whole.splitlines()

    def _add(self, line):
        try:
            alert = json.loads(line)
            json.dumps(alert, allow_nan=False)  # Python reads NaN, but one would stop the page reading anything
        except ValueError:
            return
        if not isinstance(alert, dict) or not isinstance(alert.get("id"), str):
            return
        self.sequence += 1
        self.alerts[alert["id"]] = (self.sequence, alert)
        while len(self.alerts) > self.limit:
            self.alerts.popitem(last=False)

    def since(self, sequence):
        """[(sequence number, alert)] for everything new or changed since then."""
        with self.lock:
            self._poll()
            return sorted((item for item in self.alerts.values() if item[0] > sequence), key=lambda item: item[0])

    def all(self):
        return [alert for _, alert in self.since(0)]

    def get(self, alert_id):
        with self.lock:
            self._poll()
            return self.alerts.get(alert_id, (0, None))[1]
