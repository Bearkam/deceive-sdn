from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types, ipv4, tcp, udp

FLOW_PRIO = 10               # prioritas flow hasil pembelajaran
IDLE = 20                    # idle_timeout bawaan (detik)


class L3Switch(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    L4_MATCH = False    # True = flow per 5-tuple

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}

    def add_flow(self, dp, prio, match, actions, idle=0, hard=0):
        p, o = dp.ofproto_parser, dp.ofproto
        inst = [p.OFPInstructionActions(o.OFPIT_APPLY_ACTIONS, actions)] if actions else []
        dp.send_msg(p.OFPFlowMod(datapath=dp, priority=prio, match=match, instructions=inst,
                                 idle_timeout=idle, hard_timeout=hard))   # actions=[] -> drop

    def idle_for(self, dpid, in_port):
        """Titik perluasan. Nilai None = flow tidak dipasang (packet-out saja)."""
        return IDLE

    def build_match(self, p, pkt, ip):
        f = dict(eth_type=ether_types.ETH_TYPE_IP, ipv4_src=ip.src, ipv4_dst=ip.dst,
                 ip_proto=ip.proto)
        t, u = pkt.get_protocol(tcp.tcp), pkt.get_protocol(udp.udp)
        if self.L4_MATCH and t:
            f.update(tcp_src=t.src_port, tcp_dst=t.dst_port)
        elif self.L4_MATCH and u:
            f.update(udp_src=u.src_port, udp_dst=u.dst_port)
        return p.OFPMatch(**f)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features(self, ev):
        dp = ev.msg.datapath
        p, o = dp.ofproto_parser, dp.ofproto
        self.add_flow(dp, 0, p.OFPMatch(),
                      [p.OFPActionOutput(o.OFPP_CONTROLLER, o.OFPCML_NO_BUFFER)])   # table-miss

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        p, o = dp.ofproto_parser, dp.ofproto
        in_port = msg.match['in_port']
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        table = self.mac_to_port.setdefault(dp.id, {})
        table[eth.src] = in_port
        out_port = table.get(eth.dst, o.OFPP_FLOOD)
        actions = [p.OFPActionOutput(out_port)]
        ip = pkt.get_protocol(ipv4.ipv4)
        idle = self.idle_for(dp.id, in_port)
        if ip and out_port != o.OFPP_FLOOD and idle:
            self.add_flow(dp, FLOW_PRIO, self.build_match(p, pkt, ip), actions, idle=idle)
        data = msg.data if msg.buffer_id == o.OFP_NO_BUFFER else None
        dp.send_msg(p.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id, in_port=in_port,
                                   actions=actions, data=data))
