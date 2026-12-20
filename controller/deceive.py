import math, os, random, time
from ryu.controller import ofp_event
from ryu.lib import hub
from ryu.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.lib.packet import packet, ethernet, arp, ipv4, icmp, tcp, udp, ether_types
from l3_switch import L3Switch
from scan_detect import ScanDetector
from topo_info import EDGES, HPE, loc, host_at

MODE = os.environ.get('MODE', 'full')
DECOYS = MODE in ('decoy', 'full')                     # decoy aktif
REDIRECT = MODE in ('redirect_only', 'full')           # penyerang tertandai dialihkan
N_DECOY = int(os.environ.get('N_DECOY', 100))
BFA_MAX = int(os.environ.get('BFA_MAX', 40))
DELAY_MED = float(os.environ.get('DECOY_DELAY_MS', 0)) / 1000.0
DELAY_SIGMA = float(os.environ.get('DECOY_DELAY_SIGMA', 0.9))
TRAP_LOG = os.environ.get('TRAP_LOG', '0') == '1'
DECOY_IPS = {f'10.0.0.{100 + i}' for i in range(N_DECOY)}
REAL = {f'10.0.0.{n}' for n in range(1, EDGES * HPE + 1)}
HP, FLAG_HOLD, TRAP_PORTS = 17, 600, {21, 22, 23}       # h17 = honeypot


def mac_of(ip):
    n = int(ip.split('.')[-1])
    return loc(n)[2] if ip in REAL else '02:de:c0:00:00:%02x' % n       # MAC asli atau MAC decoy


class Deceive(L3Switch):
    L4_MATCH = True                                     # forwarding normal per 5-tuple

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.dps, self.flagged, self.decoy_hits = {}, {}, {}
        self.scan = ScanDetector(window=10, max_targets=20, max_misses=10)
        self.bfa = ScanDetector(window=20, max_targets=BFA_MAX, max_misses=10 ** 9)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state(self, ev):
        if ev.state == MAIN_DISPATCHER:
            if not self.dps:                            # switch pertama sesi Mininet baru: reset status
                self.flagged.clear()                    # (FLAG_HOLD 600 s bila tidak, sesi berikutnya
                self.decoy_hits.clear()                 # mewarisi FLAG sesi sebelumnya dan mengacaukan
                self.scan.ev.clear()                    # waktu deteksi pada Tahap 9)
                self.bfa.ev.clear()
            self.dps[ev.datapath.id] = ev.datapath
        else:
            self.dps.pop(ev.datapath.id, None)

    def is_flagged(self, ip):
        return self.flagged.get(ip, 0) > time.time()

    def flag(self, ip, reason):
        if self.is_flagged(ip):
            return
        self.flagged[ip] = time.time() + FLAG_HOLD
        self.logger.warning('FLAG src=%s alasan=%s t=%.3f', ip, reason, time.time())
        if REDIRECT:                                    # putus flow lama: koneksi baru lewat kontroler
            for dp in list(self.dps.values()):
                p, o = dp.ofproto_parser, dp.ofproto
                dp.send_msg(p.OFPFlowMod(datapath=dp, command=o.OFPFC_DELETE, table_id=o.OFPTT_ALL,
                                         out_port=o.OFPP_ANY, out_group=o.OFPG_ANY,
                                         match=p.OFPMatch(eth_type=0x0800, ipv4_src=ip)))

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        msg, dp = ev.msg, ev.msg.datapath
        port = msg.match['in_port']
        if MODE == 'none' or host_at(dp.id, port) is None:
            return super().packet_in(ev)                # hanya paket dari port host yang diperiksa
        pkt = packet.Packet(msg.data)
        a = pkt.get_protocol(arp.arp)
        if a and a.opcode == arp.ARP_REQUEST and self.on_arp(dp, port, a):
            return
        ip = pkt.get_protocol(ipv4.ipv4)
        if ip and self.on_ip(dp, port, msg, pkt, ip):
            return
        super().packet_in(ev)

    # ---------- ARP ----------
    def on_arp(self, dp, port, a):
        src, tgt = a.src_ip, a.dst_ip
        self.logger.info('ARP src=%s tgt=%s t=%.3f', src, tgt, time.time())
        if self.scan.observe(src, tgt, miss=tgt not in REAL):
            self.flag(src, 'scan')
        is_decoy = DECOYS and tgt in DECOY_IPS
        if is_decoy:
            self.decoy_hits[src] = self.decoy_hits.get(src, 0) + 1
            if self.decoy_hits[src] >= 3:
                self.flag(src, 'decoy-arp')
        cloak = REDIRECT and self.is_flagged(src) and tgt.startswith('10.0.0.')
        if is_decoy or cloak:                           # cloak: bagi penyerang, semua alamat "hidup"
            self.send_raw(dp, port, ethernet.ethernet(ethertype=ether_types.ETH_TYPE_ARP,
                                                      dst=a.src_mac, src=mac_of(tgt)),
                          arp.arp(opcode=arp.ARP_REPLY, src_mac=mac_of(tgt), src_ip=tgt,
                                  dst_mac=a.src_mac, dst_ip=src),
                          delay=self.decoy_delay() if is_decoy else 0.0)
            return True
        return False                                    # ARP biasa: dibanjirkan oleh L3Switch

    # ---------- IP ----------
    def on_ip(self, dp, port, msg, pkt, ip):
        t, u = pkt.get_protocol(tcp.tcp), pkt.get_protocol(udp.udp)
        if t and t.dst_port in TRAP_PORTS:
            if TRAP_LOG:
                self.logger.info('TRAP src=%s dst=%s sport=%d t=%.3f', ip.src, ip.dst, t.src_port, time.time())
            if self.bfa.observe(ip.src, (ip.dst, t.src_port)):
                self.flag(ip.src, 'bruteforce')
        to_decoy = DECOYS and ip.dst in DECOY_IPS
        if to_decoy:
            self.flag(ip.src, 'decoy-ip')
        if not (to_decoy or (REDIRECT and self.is_flagged(ip.src))):
            return False                                # lalu lintas biasa
        if ip.proto == 1:                               # ICMP dijawab langsung oleh kontroler
            ic = pkt.get_protocol(icmp.icmp)
            if ic and ic.type == icmp.ICMP_ECHO_REQUEST:
                eth = pkt.get_protocol(ethernet.ethernet)
                self.send_raw(dp, port, ethernet.ethernet(ethertype=ether_types.ETH_TYPE_IP,
                                                          dst=eth.src, src=eth.dst),
                              ipv4.ipv4(dst=ip.src, src=ip.dst, proto=1, ttl=64),
                              icmp.icmp(type_=icmp.ICMP_ECHO_REPLY, code=icmp.ICMP_ECHO_REPLY_CODE,
                                        csum=0, data=ic.data),
                              delay=self.decoy_delay() if to_decoy else 0.0)
        elif t or u:
            self.redirect(dp, port, msg, ip, t, u)
        return True                                     # protokol lain dibuang diam-diam

    def redirect(self, dp, port, msg, ip, t, u):
        """NAT 5-tuple di edge penyerang: tujuan asli -> honeypot; balasan tampak dari tujuan asli."""
        p = dp.ofproto_parser
        e, hport, hmac, hip = loc(HP)
        orig, l4 = ip.dst, t or u
        out = hport if e == dp.id else 1                # 1 = uplink ke core
        k = 'tcp' if t else 'udp'
        fl4 = {f'{k}_src': l4.src_port, f'{k}_dst': l4.dst_port}
        rl4 = {f'{k}_src': l4.dst_port, f'{k}_dst': l4.src_port}
        fwd = p.OFPMatch(in_port=port, eth_type=0x0800, ipv4_src=ip.src, ipv4_dst=orig,
                         ip_proto=ip.proto, **fl4)
        fact = [p.OFPActionSetField(ipv4_dst=hip), p.OFPActionSetField(eth_dst=hmac),
                p.OFPActionOutput(out)]
        rev = p.OFPMatch(eth_type=0x0800, ipv4_src=hip, ipv4_dst=ip.src, ip_proto=ip.proto, **rl4)
        ract = [p.OFPActionSetField(ipv4_src=orig), p.OFPActionSetField(eth_src=mac_of(orig)),
                p.OFPActionOutput(port)]
        self.add_flow(dp, 100, rev, ract, idle=60)      # balasan dipasang lebih dulu
        self.add_flow(dp, 100, fwd, fact, idle=60)
        data = msg.data if msg.buffer_id == dp.ofproto.OFP_NO_BUFFER else None
        dp.send_msg(p.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id, in_port=port,
                                   actions=fact, data=data))
        self.logger.info('REDIRECT src=%s dst=%s dport=%d t=%.3f', ip.src, orig, l4.dst_port,
                         time.time())

    def decoy_delay(self):
        if DELAY_MED <= 0:
            return 0.0
        return max(0.0, random.lognormvariate(math.log(DELAY_MED), DELAY_SIGMA) - 0.002)

    def later(self, delay, dp, msg):
        hub.sleep(delay)
        dp.send_msg(msg)

    def send_raw(self, dp, port, *protocols, delay=0.0):
        r = packet.Packet()
        for proto in protocols:
            r.add_protocol(proto)
        r.serialize()
        p, o = dp.ofproto_parser, dp.ofproto
        msg = p.OFPPacketOut(datapath=dp, buffer_id=o.OFP_NO_BUFFER, in_port=o.OFPP_CONTROLLER,
                             actions=[p.OFPActionOutput(port)], data=r.data)
        if delay > 0:
            hub.spawn(self.later, delay, dp, msg)
        else:
            dp.send_msg(msg)
