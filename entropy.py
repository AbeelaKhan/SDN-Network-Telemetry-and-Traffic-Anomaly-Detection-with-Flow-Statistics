import math
from collections import Counter


class ScanDetector:
    def __init__(self, window=10.0, min_samples=20, threshold=4.0):
        self.window = window
        self.min_samples = min_samples
        self.threshold = threshold
        self.events = {}

    def record(self, src, dport, now):
        self.events.setdefault(src, []).append((now, dport))

    def check(self, src, now):
        keep = [(t, p) for (t, p) in self.events.get(src, []) if now - t <= self.window]
        self.events[src] = keep
        if len(keep) < self.min_samples:
            return 0.0, False
        counts = Counter(p for (t, p) in keep)
        total = len(keep)
        h = -sum((c / total) * math.log2(c / total) for c in counts.values())
        return h, h > self.threshold
