import argparse, csv, os, random, time
import attacks_b
from attacks_b import build_net, normal_traffic

attacks_b.ATTACK_HOSTS = {'h1', 'h4', 'h7', 'h17'}
HYDRA16 = 'timeout 180 hydra -l admin -P /tmp/pass.txt -t 16 -I ftp://10.0.0.18 > /tmp/hydra.txt 2>&1'
HYDRA = 'timeout 180 hydra -l admin -P /tmp/pass.txt -t 4 -I ftp://10.0.0.18 > /tmp/hydra.txt 2>&1'
TC = 'for i in $(seq 20); do curl -s -o /dev/null -m 2 -w "%{time_connect}\\n" http://10.0.0.18/; done'
RAND = "shuf -i 0-255 | sed 's/^/10.0.0./' | xargs -P 16 -I{} nmap -sn -n {} -oG - | grep 'Status: Up' > /tmp/scan_sn.txt"
SCEN = {
    'scan':      [('h1', 'nmap -sn -n 10.0.0.0/24 -oG /tmp/scan_sn.txt')],
    'scan_rand': [('h1', RAND)],
    'bfa':       [('h7', HYDRA)],
    'bfa_fast':  [('h7', HYDRA16)],
    'chain':     [('h1', RAND + '; nmap -sS -n -p 21,80 --open 10.0.0.18 -oG /tmp/scan_ss.txt; ' + HYDRA)],
    'stealth':   [('h4', f'{TC} > /tmp/tc_before.txt; '
                         'ping -c 30 -i 0.2 10.0.0.18 > /tmp/rtt_real.txt; '
                         'ping -c 30 -i 0.2 10.0.0.150 > /tmp/rtt_decoy.txt; '
                         f'{TC} > /tmp/tc_after.txt')],
}
ap = argparse.ArgumentParser()
ap.add_argument('--tag', required=True)
ap.add_argument('--scenario', default='none', choices=['none'] + list(SCEN))
ap.add_argument('--pre', type=int, default=60)
ap.add_argument('--seed', type=int, default=1)
a = ap.parse_args()
os.system('rm -f /tmp/hp_events.jsonl /tmp/scan_*.txt /tmp/real_*.log /tmp/hydra.txt '
          '/tmp/rtt_* /tmp/tc_*')
net = build_net(6, 3)
net.start()
time.sleep(5)
srv, hp = net.get('h18'), net.get('h17')
srv.cmd('mkdir -p /tmp/www /tmp/ftp && cd /tmp/www && head -c 2M /dev/urandom > big.bin')
srv.cmd('python3 -m http.server 80 > /tmp/real_http.log 2>&1 &')
srv.cmd('python3 -m pyftpdlib -p 21 -u admin -P Rahasia2026 -d /tmp/ftp > /tmp/real_ftp.log 2>&1 &')
for h in net.hosts:
    if h is not hp:
        hp.cmd(f'ip neigh replace {h.IP()} lladdr {h.MAC()} dev {hp.defaultIntf()} nud permanent')
hp.cmd('mkdir -p /tmp/hp_www && cp -r /tmp/www/. /tmp/hp_www/ && '
       'python3 ../honeypot/honeypot.py > /tmp/hp_stderr.log 2>&1 &')
normal_traffic(net, random.Random(a.seed))
net.get('h10').cmd("bash -c 'while true; do echo $(date +%s.%N) $(curl -s -o /dev/null -m 3 "
                   "-w %{time_total} http://10.0.0.18/); sleep 0.5; done' > /tmp/svc.log 2>&1 &")
net.get('h7').cmd('seq -f "pass%04g" 1 5000 > /tmp/pass.txt')
time.sleep(a.pre)
t0 = time.time()
for host, cmd in SCEN.get(a.scenario, []):
    net.get(host).cmd(cmd)
t1 = time.time()
time.sleep(20)
out = f'../experiments/{a.tag}/{a.scenario}_s{a.seed:02d}'
os.makedirs(out, exist_ok=True)
os.system(f'cp /tmp/scan_*.txt /tmp/real_ftp.log /tmp/hp_events.jsonl /tmp/hydra.txt /tmp/rtt_* '
          f'/tmp/tc_* /tmp/svc.log {out}/ 2>/dev/null')
with open('../experiments/runs.csv', 'a', newline='') as f:
    csv.writer(f).writerow([a.tag, a.scenario, a.seed, t0, t1])
net.stop()
