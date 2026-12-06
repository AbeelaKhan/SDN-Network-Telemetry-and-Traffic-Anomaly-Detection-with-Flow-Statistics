p = "controller_final.py"
s = open(p).read()

pairs = [
    ("            self.logger.warning('ALERT s%s rate=%.1f pkts/s z=%.1f', dpid, rate, z)\n",
     "            self._event('flood_alert', 's%s' % dpid)\n"),
    ("                self.logger.warning('SCAN ALERT src=%s entropy=%.2f bits', src, h)\n",
     "                self._event('scan_alert', src)\n"),
    ("        self.logger.warning('BLOCKED %s for %d seconds', src_ip, seconds)\n",
     "        self._event('blocked', src_ip)\n"),
]
for old, add in pairs:
    assert s.count(old) == 1, "line not found exactly once: " + old
    s = s.replace(old, old + add)

s += """
    def _event(self, kind, detail):
        with open("/home/vboxuser/CN_Project/events.csv", "a") as f:
            f.write("%.3f,%s,%s\\n" % (time.time(), kind, detail))
"""
open(p, "w").write(s)
print("patched")
