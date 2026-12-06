p = "detector.py"
s = open(p).read()
if "min_rate" in s:
    print("detector.py: floor already there")
else:
    edits = [
        ("def __init__(self, alpha=0.2, threshold=3.0, warmup=10):",
         "def __init__(self, alpha=0.2, threshold=3.0, warmup=10, min_rate=30.0):"),
        ("        self.warmup = warmup\n",
         "        self.warmup = warmup\n        self.min_rate = min_rate\n"),
        ("alert = self.count > self.warmup and z > self.threshold",
         "alert = self.count > self.warmup and z > self.threshold and x >= self.min_rate"),
    ]
    for old, new in edits:
        assert s.count(old) == 1, "detector.py: not found exactly once: " + old
        s = s.replace(old, new)
    open(p, "w").write(s)
    print("detector.py: floor added")

p = "controller_final.py"
s = open(p).read()
if "knock_pairs" in s:
    print("controller_final.py: already fixed")
else:
    edits = [
        ("        self.flow_prev = {}\n",
         "        self.flow_prev = {}\n        self.knock_pairs = {}\n"),
        ("            self.scan.record(ip.src, dport, time.time())\n",
         "            self.scan.record(ip.src, dport, time.time())\n            self.knock_pairs[(ip.src, ip.dst)] = time.time()\n"),
        ("        attacker = pick_attacker(deltas)\n",
         "        recent = time.time() - 300\n        deltas = {k: v for k, v in deltas.items() if self.knock_pairs.get((k[0], k[1]), 0) > recent}\n        attacker = pick_attacker(deltas)\n"),
    ]
    for old, new in edits:
        assert s.count(old) == 1, "controller_final.py: not found exactly once: " + old
        s = s.replace(old, new)
    open(p, "w").write(s)
    print("controller_final.py: fixed")
