import argparse, csv, json, os, random, sys, time
sys.path.insert(0, '../topology')
from topo import build_net

SERVER, EDGES = 'h18', 6
ATTACKERS = {'dos': ['h1'], 'ddos': ['h1', 'h4', 'h7'], 'probe': ['h4'], 'bfa': ['h7']}
LABEL = {'dos': 'DoS', 'ddos': 'DDoS', 'probe': 'Probe', 'bfa': 'BFA'}
ATTACK_HOSTS = {'h1', 'h4', 'h7'}
CICFM = f"/home/{os.environ.get('SUDO_USER', 'user')}/ml-env/bin/cicflowmeter"


def attack_cmd(kind, dst):
    return {'dos': f'timeout 30 hping3 -S -p 80 -i u500 {dst}',
            'ddos': f'timeout 30 hping3 -S -p 80 -i u1000 {dst}',
            'probe': 'nmap -sS -p 1-1000 -T4 --max-retries 1 10.0.0.0/27',
            'bfa': f'hydra -l admin -P /tmp/pass.txt -t 4 -I ftp://{dst}'}[kind]


def write_json(path, obj):
    with open(path, 'w') as f:
        json.dump(obj, f)


def services(net):
    srv = net.get(SERVER)
    srv.cmd('mkdir -p /tmp/www /tmp/ftp && cd /tmp/www && head -c 5M /dev/urandom > big.bin')
    srv.cmd('python3 -m http.server 80 >/dev/null 2>&1 &')
    srv.cmd('python3 -m pyftpdlib -p 21 -u admin -P Rahasia2026 -d /tmp/ftp >/dev/null 2>&1 &')


def normal_traffic(net, rnd):
    srv = net.get(SERVER).IP()
    clients = [h for h in net.hosts if h.name not in ATTACK_HOSTS | {SERVER, 'ids'}]
    for h in clients:
        r, gap = rnd.random(), rnd.uniform(0.5, 3)
        if r < 0.4:
            job = f'curl -s -o /dev/null -m 2 http://{srv}/'
        elif r < 0.6:
            job = f'curl -s -m 3 ftp://admin:Rahasia2026@{srv}/'
        elif r < 0.8:
            job = f'curl -s -o /dev/null -m 5 http://{srv}/big.bin'
        else:
            job = f'ping -c 5 {rnd.choice(clients).IP()}'
        h.cmd(f"bash -c 'while true; do {job} >/dev/null 2>&1; sleep {gap:.1f}; done' &")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--kind', default='none', help='none | dos | ddos | probe | bfa | daftar,koma')
    ap.add_argument('--dur', type=int, default=120)
    ap.add_argument('--pre', type=int, default=120)
    ap.add_argument('--gap', type=int, default=60)
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--ids', action='store_true', help='tambah host IDS + port mirror (Judul 3)')
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    write_json('/tmp/attack.json', {})
    net = build_net(EDGES, 3)
    if a.ids:
        net.addLink(net.addHost('ids', ip='10.0.0.250/24'), net.get('s1'))
    net.start()
    time.sleep(5)
    if a.ids:
        net.get('s1').cmd(f'ovs-vsctl -- --id=@p get port s1-eth{EDGES + 1} -- --id=@m create '
                          'mirror name=m0 select-all=true output-port=@p -- set bridge s1 mirrors=@m')
        net.get('ids').cmd(f'{CICFM} -i ids-eth0 -c /tmp/live_flows.csv >/tmp/cicfm.log 2>&1 &')
    session = f'{a.kind}-{a.seed}-{int(time.time())}'
    with open('/tmp/session', 'w') as f:
        f.write(session)
    services(net)
    normal_traffic(net, rnd)
    time.sleep(a.pre)
    rows = []
    for kind in [k for k in a.kind.split(',') if k != 'none']:
        hosts = ATTACKERS[kind]
        ips = {net.get(h).IP(): LABEL[kind] for h in hosts}
        cmd = attack_cmd(kind, net.get(SERVER).IP())
        if kind == 'bfa':
            net.get(hosts[0]).cmd('seq -f "pass%04g" 1 5000 > /tmp/pass.txt')
        write_json('/tmp/attack.json', ips)
        t0 = time.time()
        for h in hosts:
            net.get(h).cmd(f"timeout {a.dur} bash -c 'while true; do {cmd}; done' >/dev/null 2>&1 &")
        time.sleep(a.dur)
        os.system('pkill -f "hping3|nmap|hydra"')
        write_json('/tmp/attack.json', {})
        rows.append([session, LABEL[kind], ' '.join(ips), t0, time.time()])
        time.sleep(a.gap)
    with open('../experiments/attack_log_b.csv', 'a', newline='') as f:
        csv.writer(f).writerows(rows or [[session, 'Normal', '', '', time.time()]])
    net.stop()
