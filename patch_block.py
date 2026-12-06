p = "controller_block.py"
s = open(p).read()

old1 = "        self.scan = ScanDetector()\n"
new1 = "        self.scan = ScanDetector()\n        self.blocked = {}\n"
assert s.count(old1) == 1, "setup line not found exactly once"
s = s.replace(old1, new1)

old2 = "                self.logger.warning('SCAN ALERT src=%s entropy=%.2f bits', src, h)\n"
new2 = old2 + "                self.block_source(src)\n"
assert s.count(old2) == 1, "alert line not found exactly once"
s = s.replace(old2, new2)

s += """
    def block_source(self, src_ip, seconds=60):
        last = self.blocked.get(src_ip)
        if last is not None and time.time() - last < seconds:
            return
        self.blocked[src_ip] = time.time()
        for dp in list(self.datapaths.values()):
            parser = dp.ofproto_parser
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=src_ip)
            mod = parser.OFPFlowMod(datapath=dp, priority=100, match=match,
                                    instructions=[], hard_timeout=seconds)
            dp.send_msg(mod)
        self.logger.warning('BLOCKED %s for %d seconds', src_ip, seconds)
"""
open(p, "w").write(s)
print("patched")
