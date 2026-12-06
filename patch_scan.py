p = "controller_scan.py"
s = open(p).read()
old = """        if out_port != ofp.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
            self.add_flow(dp, 1, match, actions, idle=30)
"""
new = """        ip = pkt.get_protocol(ipv4.ipv4)
        t = pkt.get_protocol(tcp.tcp)
        u = pkt.get_protocol(udp.udp)
        dport = t.dst_port if t else (u.dst_port if u else None)
        is_knock = bool(ip) and ((t is not None and (t.bits & 0x12) == 0x02) or u is not None)
        if is_knock:
            self.scan.record(ip.src, dport, time.time())

        if out_port != ofp.OFPP_FLOOD:
            if ip and t:
                match = parser.OFPMatch(in_port=in_port, eth_type=0x0800, ip_proto=6,
                                        ipv4_src=ip.src, ipv4_dst=ip.dst, tcp_dst=dport)
            elif ip and u:
                match = parser.OFPMatch(in_port=in_port, eth_type=0x0800, ip_proto=17,
                                        ipv4_src=ip.src, ipv4_dst=ip.dst, udp_dst=dport)
            elif ip:
                match = parser.OFPMatch(in_port=in_port, eth_type=0x0800, ip_proto=ip.proto,
                                        ipv4_src=ip.src, ipv4_dst=ip.dst)
            else:
                match = parser.OFPMatch(in_port=in_port, eth_type=eth.ethertype,
                                        eth_dst=dst, eth_src=src)
            self.add_flow(dp, 1, match, actions, idle=10)
"""
assert s.count(old) == 1, "old code not found exactly once"
open(p, "w").write(s.replace(old, new))
print("patched")
