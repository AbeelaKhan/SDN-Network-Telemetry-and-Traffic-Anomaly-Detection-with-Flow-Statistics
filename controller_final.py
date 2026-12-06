from operator import attrgetter
from ryu.lib import hub
import sys
sys.path.insert(0, "/home/vboxuser/CN_Project")
from detector import Detector
from entropy import ScanDetector
from flood_logic import pick_attacker
import time
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types, ipv4, tcp, udp
from prometheus_client import start_http_server, Gauge

import socketserver
from http.server import BaseHTTPRequestHandler, HTTPServer
from prometheus_client import generate_latest, CONTENT_TYPE_LATEST


class MetricsHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        data = generate_latest()
        self.send_response(200)
        self.send_header('Content-Type', CONTENT_TYPE_LATEST)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class MetricsServer(HTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = 'localhost'
        self.server_port = self.server_address[1]


def start_exporter(port):
    server = MetricsServer(('0.0.0.0', port), MetricsHandler)
    hub.spawn(server.serve_forever)


class Switch(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.g_rx_pkts = Gauge("switch_rx_packets", "Packets received", ["switch", "port"])
        self.g_rx_bytes = Gauge("switch_rx_bytes", "Bytes received", ["switch", "port"])
        self.g_tx_pkts = Gauge("switch_tx_packets", "Packets transmitted", ["switch", "port"])
        self.g_tx_bytes = Gauge("switch_tx_bytes", "Bytes transmitted", ["switch", "port"])
        start_exporter(8000)
        self.datapaths = {}
        self.detectors = {}
        self.scan = ScanDetector()
        self.blocked = {}
        self.flow_prev = {}
        self.knock_pairs = {}
        self.g_entropy = Gauge("src_port_entropy", "Entropy of destination ports per sender", ["src"])
        self.g_scan = Gauge("src_scan_alert", "1 if port scan suspected", ["src"])
        self.last_rx = {}
        self.g_rate = Gauge("switch_rx_rate", "Received packets per second", ["switch"])
        self.g_z = Gauge("switch_z_score", "Detector z-score", ["switch"])
        self.g_alert = Gauge("switch_alert", "1 if attack suspected", ["switch"])
        self.monitor_thread = hub.spawn(self._monitor)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, 0, match, actions)

    def add_flow(self, dp, priority, match, actions, idle=0, hard=0):
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=dp, priority=priority, match=match,
                                instructions=inst, idle_timeout=idle,
                                hard_timeout=hard)
        dp.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dst = eth.dst
        src = eth.src
        self.mac_to_port.setdefault(dp.id, {})
        self.mac_to_port[dp.id][src] = in_port

        if dst in self.mac_to_port[dp.id]:
            out_port = self.mac_to_port[dp.id][dst]
        else:
            out_port = ofp.OFPP_FLOOD
        actions = [parser.OFPActionOutput(out_port)]

        ip = pkt.get_protocol(ipv4.ipv4)
        t = pkt.get_protocol(tcp.tcp)
        u = pkt.get_protocol(udp.udp)
        dport = t.dst_port if t else (u.dst_port if u else None)
        is_knock = bool(ip) and ((t is not None and (t.bits & 0x12) == 0x02) or u is not None)
        if is_knock:
            self.scan.record(ip.src, dport, time.time())
            self.knock_pairs[(ip.src, ip.dst)] = time.time()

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

        data = None
        if msg.buffer_id == ofp.OFP_NO_BUFFER:
            data = msg.data
        out = parser.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        dp.send_msg(out)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change_handler(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)

    def _monitor(self):
        while True:
            for dp in list(self.datapaths.values()):
                parser = dp.ofproto_parser
                req = parser.OFPPortStatsRequest(dp, 0, dp.ofproto.OFPP_ANY)
                dp.send_msg(req)
            self._scan_check()
            hub.sleep(2)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        for stat in sorted(ev.msg.body, key=attrgetter('port_no')):
            if stat.port_no < 0xffffff00:
                self.logger.info('s%s port=%s rx_pkts=%d rx_bytes=%d tx_pkts=%d tx_bytes=%d',
                                 dpid, stat.port_no, stat.rx_packets, stat.rx_bytes,
                                 stat.tx_packets, stat.tx_bytes)
                self.g_rx_pkts.labels(str(dpid), str(stat.port_no)).set(stat.rx_packets)
                self.g_rx_bytes.labels(str(dpid), str(stat.port_no)).set(stat.rx_bytes)
                self.g_tx_pkts.labels(str(dpid), str(stat.port_no)).set(stat.tx_packets)
                self.g_tx_bytes.labels(str(dpid), str(stat.port_no)).set(stat.tx_bytes)
        self._detect(dpid, sum(s.rx_packets for s in ev.msg.body if s.port_no < 0xffffff00))

    def _detect(self, dpid, total_rx):
        import time
        now = time.time()
        last = self.last_rx.get(dpid)
        self.last_rx[dpid] = (now, total_rx)
        if last is None:
            return
        dt = now - last[0]
        if dt <= 0:
            return
        rate = (total_rx - last[1]) / dt
        det = self.detectors.setdefault(dpid, Detector())
        z, alert = det.update(rate)
        self.g_rate.labels(str(dpid)).set(rate)
        self.g_z.labels(str(dpid)).set(z)
        self.g_alert.labels(str(dpid)).set(1 if alert else 0)
        if alert:
            self.logger.warning('ALERT s%s rate=%.1f pkts/s z=%.1f', dpid, rate, z)
            self._event('flood_alert', 's%s' % dpid)
            self._ask_flows(dpid)

    def _scan_check(self):
        now = time.time()
        for src in list(self.scan.events.keys()):
            h, alert = self.scan.check(src, now)
            self.g_entropy.labels(src).set(h)
            self.g_scan.labels(src).set(1 if alert else 0)
            if alert:
                self.logger.warning('SCAN ALERT src=%s entropy=%.2f bits', src, h)
                self._event('scan_alert', src)
                self.block_source(src)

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
        self._event('blocked', src_ip)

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
        recent = time.time() - 300
        deltas = {k: v for k, v in deltas.items() if self.knock_pairs.get((k[0], k[1]), 0) > recent}
        attacker = pick_attacker(deltas)
        if attacker:
            self.logger.warning('FLOOD SOURCE s%s %s -> %s port %s', dpid, attacker[0], attacker[1], attacker[2])
            self.block_source(attacker[0])

    def _event(self, kind, detail):
        with open("/home/vboxuser/CN_Project/events.csv", "a") as f:
            f.write("%.3f,%s,%s\n" % (time.time(), kind, detail))
