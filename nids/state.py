"""Sliding windows that forget old entries and never grow past a fixed size."""
from collections import OrderedDict


class Window:
    """Distinct items seen recently, each with an optional number attached."""

    def __init__(self):
        self.items = OrderedDict()  # item -> (time, value), oldest first
        self.total = 0.0
        self.last = 0.0

    def __len__(self):
        return len(self.items)

    def put(self, item, now, value):
        if item in self.items:
            self.total -= self.items.pop(item)[1]
        self.items[item] = (now, value)
        self.total += value
        self.last = now

    def drop_oldest(self):
        self.total -= self.items.popitem(last=False)[1][1]


class Windows:
    """One Window per key. `now` must never go backwards; the engine ensures that."""

    def __init__(self, seconds, max_keys, max_items):
        self.seconds, self.max_keys, self.max_items = seconds, max_keys, max_items
        self.by_key = OrderedDict()  # least recently active first

    def add(self, key, item, now, value=0.0):
        cutoff = now - self.seconds
        while self.by_key and next(iter(self.by_key.values())).last <= cutoff:
            self.by_key.popitem(last=False)
        window = self.by_key.setdefault(key, Window())
        self.by_key.move_to_end(key)
        window.put(item, now, value)
        while next(iter(window.items.values()))[0] <= cutoff or len(window) > self.max_items:
            window.drop_oldest()
        if len(self.by_key) > self.max_keys:
            self.by_key.popitem(last=False)
        return window
