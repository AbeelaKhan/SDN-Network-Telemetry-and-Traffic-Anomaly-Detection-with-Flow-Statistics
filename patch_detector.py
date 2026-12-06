p = "detector.py"
s = open(p).read()

old1 = "def __init__(self, alpha=0.2, threshold=3.0, warmup=10):"
new1 = "def __init__(self, alpha=0.2, threshold=3.0, warmup=10, min_rate=30.0):"
old2 = "        self.warmup = warmup\n"
new2 = "        self.warmup = warmup\n        self.min_rate = min_rate\n"
old3 = "alert = self.count > self.warmup and z > self.threshold"
new3 = "alert = self.count > self.warmup and z > self.threshold and x >= self.min_rate"

for old, new in ((old1, new1), (old2, new2), (old3, new3)):
    assert s.count(old) == 1, "not found exactly once: " + old
    s = s.replace(old, new)
open(p, "w").write(s)
print("patched")
