from operator import attrgetter
from ryu.lib import hub
import sys
sys.path.insert(0, "/home/vboxuser/CN_Project")
from detector import Detector
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types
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

        if out_port != ofp.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
            self.add_flow(dp, 1, match, actions, idle=30)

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
