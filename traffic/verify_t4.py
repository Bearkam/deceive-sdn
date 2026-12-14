#!/usr/bin/env python3
# traffic/verify_t4.py — uji otomatis Tahap 4 (pengalihan transparan NAT 5-tuple).
# Jalankan SETELAH kontroler hidup dengan MODE=full:
#   cd ~/deceive-sdn/controller && MODE=full PYTHONPATH=.:../common ryu-manager --ofp-tcp-listen-port 6653 deceive.py
#   cd ~/deceive-sdn/traffic && sudo python3 verify_t4.py
# Tidak butuh attacks_b.py (Dok. 2): memakai topo.py (Dok. 1) langsung.
import os, subprocess, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'topology'))
from mininet.log import setLogLevel
from topo import build_net

SRV_IP, SRV_MAC = '10.0.0.18', '00:00:00:00:00:12'      # h18 (lihat topo_info.loc)
HP_IP = '10.0.0.17'
results = []


def check(name, ok, info=''):
    ok = bool(ok)
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f'  -> {info}' if info else ''))


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


setLogLevel('warning')
if not sh('ss -ltn | grep -E ":6653\\b"').strip():
    print('Kontroler belum mendengarkan di port 6653. Jalankan dulu ryu-manager (MODE=full) di terminal lain.')
    sys.exit(2)
os.system('rm -f /tmp/hp_events.jsonl /tmp/real_http.log /tmp/hdr_*.txt /tmp/t4.pcap')
net = build_net(6, 3)
net.start()
time.sleep(5)
h1, h10, srv, hp = net.get('h1'), net.get('h10'), net.get('h18'), net.get('h17')
try:
    srv.cmd('mkdir -p /tmp/www && cd /tmp/www && echo REAL > index.html')
    srv.cmd('python3 -m http.server 80 > /tmp/real_http.log 2>&1 &')
    for h in net.hosts:                                  # honeypot tidak pernah mengirim ARP
        if h is not hp:
            hp.cmd(f'ip neigh replace {h.IP()} lladdr {h.MAC()} dev {hp.defaultIntf()} nud permanent')
    hp.cmd('mkdir -p /tmp/hp_www && echo HONEY > /tmp/hp_www/index.html && '
           'python3 ../honeypot/honeypot.py > /tmp/hp_stderr.log 2>&1 &')
    time.sleep(3)

    # 1. sebelum ditandai: h1 dilayani server asli
    h1.cmd(f'curl -s -m 3 -o /tmp/body_before.txt http://{SRV_IP}/')
    body = sh('cat /tmp/body_before.txt').strip()
    check('sebelum FLAG: h1 dilayani server asli', body == 'REAL', f'body={body!r}')

    # 2. klien sah (h10) dilayani server asli
    h10.cmd(f'curl -s -m 3 -o /tmp/body_h10.txt http://{SRV_IP}/')
    body = sh('cat /tmp/body_h10.txt').strip()
    check('klien sah h10 dilayani server asli', body == 'REAL', f'body={body!r}')

    # 3. tandai h1 lewat sentuhan decoy, lalu tangkap trafik di h1
    h1.cmd('ping -c 4 -W 1 10.0.0.150 > /dev/null')
    time.sleep(1)
    if not sh('which tshark').strip():
        print('tshark tidak ditemukan: pasang dengan `sudo apt install tshark`')
        sys.exit(2)
    h1.cmd('tshark -i h1-eth0 -f "tcp port 80" -w /tmp/t4.pcap > /tmp/tshark.log 2>&1 &')
    time.sleep(3)
    h1.cmd(f'curl -s -m 5 -D /tmp/hdr_after.txt -o /tmp/body_after.txt http://{SRV_IP}/')
    time.sleep(2)
    h1.cmd('pkill tshark')
    time.sleep(1)

    body = sh('cat /tmp/body_after.txt').strip()
    check('setelah FLAG: h1 menerima balasan HTTP', body != '', f'body={body!r}')
    check('setelah FLAG: isi berasal dari honeypot, bukan server asli', body == 'HONEY')

    # 4. honeypot mencatat h1
    ev = sh('cat /tmp/hp_events.jsonl')
    check('hp_events.jsonl mencatat GET dari 10.0.0.1', '"ip": "10.0.0.1"' in ev and 'GET' in ev)

    # 5. transparan: sumber balasan tetap server asli (IP dan MAC)
    rows = sh("tshark -r /tmp/t4.pcap -Y 'tcp.srcport==80' -T fields -e ip.src -e eth.src").split('\n')
    rows = {tuple(r.split('\t')) for r in rows if r.strip()}
    check('tshark: ada balasan dari port 80', bool(rows), str(rows))
    check('tshark: IP sumber balasan = 10.0.0.18 saja', rows and all(r[0] == SRV_IP for r in rows))
    check('tshark: MAC sumber balasan = MAC server asli', rows and all(r[1] == SRV_MAC for r in rows))
    check('tshark: IP honeypot tidak pernah terlihat', HP_IP not in sh('tshark -r /tmp/t4.pcap -T fields -e ip.src -e ip.dst'))

    # 6. permintaan h1 setelah FLAG tidak sampai server asli; h10 tetap sampai
    h10.cmd(f'curl -s -m 3 -o /dev/null http://{SRV_IP}/')
    real = sh('cat /tmp/real_http.log')
    lines_h1 = [l for l in real.split('\n') if l.startswith('10.0.0.1 ')]
    check('real_http.log: hanya 1 permintaan h1 (sebelum FLAG)', len(lines_h1) == 1, f'{len(lines_h1)} baris')
    check('real_http.log: h10 tetap dilayani', any(l.startswith('10.0.0.10 ') for l in real.split('\n')))
finally:
    net.stop()
print(f'\n{sum(results)}/{len(results)} lolos')
sys.exit(0 if all(results) else 1)
