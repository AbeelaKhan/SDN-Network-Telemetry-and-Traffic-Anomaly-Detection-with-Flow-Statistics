p = "controller_scan.py"
s = open(p).read()
old = "            hub.sleep(2)\n"
new = "            self._scan_check()\n            hub.sleep(2)\n"
assert s.count(old) == 1, "hub.sleep(2) not found exactly once"
s = s.replace(old, new)
s += """
    def _scan_check(self):
        now = time.time()
        for src in list(self.scan.events.keys()):
            h, alert = self.scan.check(src, now)
            self.g_entropy.labels(src).set(h)
            self.g_scan.labels(src).set(1 if alert else 0)
            if alert:
                self.logger.warning('SCAN ALERT src=%s entropy=%.2f bits', src, h)
"""
open(p, "w").write(s)
print("patched")
