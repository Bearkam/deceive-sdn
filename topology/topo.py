import argparse
from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel


class StarTreeTopo(Topo):
    """1 switch core (s1) + N switch edge. Port 1 pada setiap edge = uplink ke core."""
    def build(self, edges=6, hosts=3):
        core = self.addSwitch('s1', protocols='OpenFlow13')
        n = 1
        for i in range(edges):
            sw = self.addSwitch(f's{i + 2}', protocols='OpenFlow13')
            self.addLink(sw, core, bw=100)                  # link pertama -> port 1
            for _ in range(hosts):
                self.addHost(f'h{n}', ip=f'10.0.0.{n}/24', mac=f'00:00:00:00:00:{n:02x}')
                self.addLink(f'h{n}', sw, bw=10)
                n += 1


def build_net(edges=6, hosts=3, static_arp=False):
    net = Mininet(topo=StarTreeTopo(edges=edges, hosts=hosts), switch=OVSKernelSwitch,
                  link=TCLink, controller=None, autoStaticArp=static_arp)
    net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6653)
    return net


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--edges', type=int, default=6)
    ap.add_argument('--hosts', type=int, default=3)
    ap.add_argument('--static-arp', action='store_true')
    a = ap.parse_args()
    setLogLevel('info')
    net = build_net(a.edges, a.hosts, a.static_arp)
    net.start()
    CLI(net)
    net.stop()
