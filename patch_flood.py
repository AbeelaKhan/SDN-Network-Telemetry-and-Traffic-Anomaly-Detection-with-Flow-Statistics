p = "controller_flood.py"
s = open(p).read()

old1 = "from entropy import ScanDetector\n"
new1 = old1 + "from flood_logic import pick_attacker\n"
assert s.count(old1) == 1, "import line not found exactly once"
s = s.replace(old1, new1)

old2 = "        self.blocked = {}\n"
new2 = old2 + "        self.flow_prev = {}\n"
assert s.count(old2) == 1, "setup line not found exactly once"
s = s.replace(old2, new2)

old3 = "            self.logger.warning('ALERT s%s rate=%.1f pkts/s z=%.1f', dpid, rate, z)\n"
new3 = old3 + "            self._ask_flows(dpid)\n"
assert s.count(old3) == 1, "alert line not found exactly once"
s = s.replace(old3, new3)

s += """
    def _ask_flows(self, dpid):
        dp = self.datapaths.get(dpid)
        if dp is not None:
            dp.send_msg(dp.ofproto_parser.OFPFlowStatsRequest(dp))

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        deltas = {}
        for st in ev.msg.body:
            if st.priority != 1:
                continue
            m = st.match
            src = m.get('ipv4_src')
            dst = m.get('ipv4_dst')
            if src is None or dst is None:
                continue
            dport = m.get('tcp_dst', m.get('udp_dst'))
            key = (src, dst, dport)
            prev = self.flow_prev.get((dpid, key), 0)
            deltas[key] = deltas.get(key, 0) + max(st.packet_count - prev, 0)
            self.flow_prev[(dpid, key)] = st.packet_count
        attacker = pick_attacker(deltas)
        if attacker:
            self.logger.warning('FLOOD SOURCE s%s %s -> %s port %s', dpid, attacker[0], attacker[1], attacker[2])
            self.block_source(attacker[0])
"""
open(p, "w").write(s)
print("patched")
