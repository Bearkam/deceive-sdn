#!/bin/bash
HASIL=~/hasil_tahap8.txt
exec > >(tee "$HASIL") 2>&1

echo "=== mulai: $(date) ==="
cd ~/deceive-sdn || { echo "folder ~/deceive-sdn tidak ada"; exit 1; }
if [ ! -f ~/ryu-env/bin/activate ]; then echo "virtualenv ~/ryu-env tidak ada"; exit 1; fi
source ~/ryu-env/bin/activate

for f in analysis/fingerprint.py analysis/fingerprint_stats.py analysis/check_runs.py analysis/rate_window.py analysis/cost.py traffic/deception_run.py controller/deceive.py; do
  [ -f "$f" ] || { echo "FILE HILANG: $f (buat dulu dari pesan sebelumnya)"; exit 1; }
done

sudo -v || exit 1
( while true; do sudo -n true; sleep 50; kill -0 $$ 2>/dev/null || exit 0; done ) &
KEEPALIVE=$!
trap 'kill $KEEPALIVE 2>/dev/null' EXIT

if pgrep -f "deception_run.py|mnexec" > /dev/null; then
  echo "ADA SESI MININET LAIN YANG BERJALAN. Hentikan dulu (Ctrl+C di terminalnya), lalu ulangi."
  exit 1
fi
pkill -f "[r]yu-manager" 2>/dev/null
sudo mn -c > /dev/null 2>&1

echo
echo "=== [1] Traceback pada sesi redirect_only/bfa_fast_s01 ==="
LOG1=~/deceive-sdn/experiments/redirect_only/bfa_fast_s01/ryu.log
if [ -f "$LOG1" ]; then
  echo "jumlah Traceback: $(grep -c -i traceback "$LOG1")"
  grep -i -B2 -A8 traceback "$LOG1" | head -30
else
  echo "file tidak ada: $LOG1"
fi

echo
echo "=== [2] patch kontroler ==="
cat > analysis/patch_traplog.py << 'EOF'
import sys

path = sys.argv[1] if len(sys.argv) > 1 else 'deceive.py'
s = open(path).read()

edits = [
    ("N_DECOY = int(os.environ.get('N_DECOY', 100))\n",
     "N_DECOY = int(os.environ.get('N_DECOY', 100))\n"
     "TRAP_LOG = os.environ.get('TRAP_LOG', '0') == '1'\n"),
    ("        if t and t.dst_port in TRAP_PORTS and self.bfa.observe(ip.src, (ip.dst, t.src_port)):\n"
     "            self.flag(ip.src, 'bruteforce')\n",
     "        if t and t.dst_port in TRAP_PORTS:\n"
     "            if TRAP_LOG:\n"
     "                self.logger.info('TRAP src=%s dst=%s sport=%d t=%.3f', ip.src, ip.dst, t.src_port, time.time())\n"
     "            if self.bfa.observe(ip.src, (ip.dst, t.src_port)):\n"
     "                self.flag(ip.src, 'bruteforce')\n"),
]
for old, new in edits:
    n = s.count(old)
    if n != 1:
        sys.exit(f'GAGAL: potongan kode ditemukan {n} kali (harus 1):\n{old}')
    s = s.replace(old, new, 1)
open(path, 'w').write(s)
print('patch diterapkan:', len(edits), 'perubahan')
EOF
cat > analysis/patch_delay.py << 'EOF'
import sys

path = sys.argv[1] if len(sys.argv) > 1 else 'deceive.py'
s = open(path).read()

edits = [
    ("import os, time\n",
     "import math, os, random, time\n"),
    ("from ryu.controller import ofp_event\n",
     "from ryu.controller import ofp_event\nfrom ryu.lib import hub\n"),
    ("N_DECOY = int(os.environ.get('N_DECOY', 100))\n",
     "N_DECOY = int(os.environ.get('N_DECOY', 100))\n"
     "DELAY_MED = float(os.environ.get('DECOY_DELAY_MS', 0)) / 1000.0\n"
     "DELAY_SIGMA = float(os.environ.get('DECOY_DELAY_SIGMA', 0.9))\n"),
    ("                                  dst_mac=a.src_mac, dst_ip=src))\n",
     "                                  dst_mac=a.src_mac, dst_ip=src),\n"
     "                          delay=self.decoy_delay() if is_decoy else 0.0)\n"),
    ("                                        csum=0, data=ic.data))\n",
     "                                        csum=0, data=ic.data),\n"
     "                              delay=self.decoy_delay() if to_decoy else 0.0)\n"),
    ("    def send_raw(self, dp, port, *protocols):\n",
     "    def decoy_delay(self):\n"
     "        if DELAY_MED <= 0:\n"
     "            return 0.0\n"
     "        return max(0.0, random.lognormvariate(math.log(DELAY_MED), DELAY_SIGMA) - 0.002)\n"
     "\n"
     "    def later(self, delay, dp, msg):\n"
     "        hub.sleep(delay)\n"
     "        dp.send_msg(msg)\n"
     "\n"
     "    def send_raw(self, dp, port, *protocols, delay=0.0):\n"),
    ("        dp.send_msg(p.OFPPacketOut(datapath=dp, buffer_id=o.OFP_NO_BUFFER, in_port=o.OFPP_CONTROLLER,\n"
     "                                   actions=[p.OFPActionOutput(port)], data=r.data))\n",
     "        msg = p.OFPPacketOut(datapath=dp, buffer_id=o.OFP_NO_BUFFER, in_port=o.OFPP_CONTROLLER,\n"
     "                             actions=[p.OFPActionOutput(port)], data=r.data)\n"
     "        if delay > 0:\n"
     "            hub.spawn(self.later, delay, dp, msg)\n"
     "        else:\n"
     "            dp.send_msg(msg)\n"),
]
for old, new in edits:
    n = s.count(old)
    if n != 1:
        sys.exit(f'GAGAL: potongan kode ditemukan {n} kali (harus 1):\n{old}')
    s = s.replace(old, new, 1)
open(path, 'w').write(s)
print('patch diterapkan:', len(edits), 'perubahan')
EOF
cd controller
[ -f ~/deceive.py.sebelum_semua ] || cp deceive.py ~/deceive.py.sebelum_semua
for P in traplog:TRAP_LOG delay:DECOY_DELAY_MS; do
  nama=${P%%:*}; kunci=${P##*:}
  if grep -q "$kunci" deceive.py; then
    echo "patch $nama: sudah ada"
  else
    python3 ../analysis/patch_$nama.py deceive.py || { cp ~/deceive.py.sebelum_semua deceive.py; echo "DIBATALKAN: patch $nama gagal, deceive.py dikembalikan"; exit 1; }
  fi
done
python3 -m py_compile deceive.py || { cp ~/deceive.py.sebelum_semua deceive.py; echo "DIBATALKAN: kompilasi gagal, deceive.py dikembalikan"; exit 1; }
echo "deceive.py: kompilasi OK"
cd ..

python3 - << 'PY'
import os
p = os.path.expanduser('~/deceive-sdn/analysis/fingerprint_stats.py')
s = open(p).read()
old = "none, full = per_session('none'), per_session('full_d100')\n"
new = ("none = per_session(sys.argv[1] if len(sys.argv) > 1 else 'none')\n"
       "full = per_session(sys.argv[2] if len(sys.argv) > 2 else 'full_d100')\n")
if 'sys.argv[2]' in s:
    print('fingerprint_stats.py: sudah menerima argumen')
elif s.count(old) == 1:
    open(p, 'w').write(s.replace(old, new, 1))
    print('fingerprint_stats.py: diperbarui')
else:
    print('PERINGATAN: baris target tidak ditemukan di fingerprint_stats.py')
PY

run_session() {
  local tag=$1 mode=$2 nd=$3 delay=$4 trap=$5 sc=$6 seed=$7 pre=$8
  local ss out
  ss=$(printf %02d "$seed")
  out=~/deceive-sdn/experiments/$tag/${sc}_s$ss
  if [ -d "$out" ]; then echo "lewati (sudah ada): $tag/${sc}_s$ss"; return 0; fi
  mkdir -p ~/deceive-sdn/experiments/$tag
  echo "--- sesi: $tag / $sc / seed $seed ($(date +%H:%M:%S)) ---"
  ( cd ~/deceive-sdn/controller && MODE=$mode N_DECOY=$nd DECOY_DELAY_MS=$delay TRAP_LOG=$trap PYTHONPATH=.:../common ryu-manager --ofp-tcp-listen-port 6653 deceive.py > /tmp/ryu_run.txt 2>&1 & )
  sleep 3
  ( cd ~/deceive-sdn/traffic && sudo python3 deception_run.py --tag "$tag" --scenario "$sc" --seed "$seed" --pre "$pre" 2>&1 | grep -v sch_htb )
  pkill -f "[r]yu-manager"; sleep 1
  if [ -d "$out" ]; then
    sudo mv /tmp/ryu_run.txt "$out/ryu.log"
  else
    echo "PERINGATAN: folder hasil tidak terbentuk: $out"
  fi
  sudo mn -c > /dev/null 2>&1
  sudo rm -f ~/deceive-sdn/traffic/hydra.restore
}

echo
echo "=== [3] diagnosis detektor bfa: satu sesi bfa_fast dengan TRAP_LOG ==="
run_session diag_trap redirect_only 0 0 1 bfa_fast 1 20
DG=~/deceive-sdn/experiments/diag_trap/bfa_fast_s01
if [ -d "$DG" ]; then
  echo -n "koneksi 10.0.0.7 di server asli: "; grep -c "10.0.0.7:.*FTP session opened" "$DG/real_ftp.log"
  python3 - "$DG/ryu.log" << 'PY'
import re, sys
pat = re.compile(r'^TRAP src=(\S+) dst=\S+ sport=(\d+) t=([\d.]+)')
ev = {}
for line in open(sys.argv[1]):
    m = pat.match(line)
    if m:
        ev.setdefault(m.group(1), []).append((float(m.group(3)), int(m.group(2))))
if not ev:
    print('tidak ada baris TRAP di log')
for ip, rows in ev.items():
    rows.sort()
    best, j = 0, 0
    for i in range(len(rows)):
        while rows[i][0] - rows[j][0] > 20:
            j += 1
        best = max(best, len({p for _, p in rows[j:i + 1]}))
    print(f'{ip}: baris TRAP = {len(rows)}, port unik = {len({p for _, p in rows})}, maks port unik per 20 detik = {best}')
PY
  echo "baris FLAG di log kontroler:"
  grep FLAG "$DG/ryu.log" || echo "(tidak ada FLAG)"
  python3 analysis/rate_window.py "$DG/real_ftp.log"
fi

echo
echo "=== [4] mitigasi RTT decoy (DECOY_DELAY_MS=18): sesi stealth ==="
TAG=full_d100_delay
run_session $TAG full 100 18 0 stealth 1 10
MED=$(python3 -c "
import re, statistics, sys
try:
    v = [float(x) for x in re.findall(r'time=([\d.]+) ms', open(sys.argv[1]).read())]
    print(round(statistics.median(v), 2) if v else 0)
except OSError:
    print(0)
" "$HOME/deceive-sdn/experiments/$TAG/stealth_s01/rtt_decoy.txt")
echo "median RTT decoy pada sesi uji: $MED ms (sebelum mitigasi sekitar 1.9 ms)"
if python3 -c "import sys; sys.exit(0 if float('$MED') >= 5 else 1)"; then
  for s in 2 3 4 5 6 7 8 9 10; do
    run_session $TAG full 100 18 0 stealth $s 10
  done
else
  echo "PERINGATAN: penundaan tampak tidak bekerja (median < 5 ms); sembilan sesi sisanya DILEWATI"
fi

echo
echo "=== [5] analisis ==="
cd ~/deceive-sdn/analysis
echo "--- fingerprint.py none full_d100 full_d100_delay ---"
python3 fingerprint.py none full_d100 full_d100_delay
echo "--- fingerprint_stats.py: none vs full_d100 (tanpa mitigasi) ---"
python3 fingerprint_stats.py none full_d100
echo "--- fingerprint_stats.py: none vs full_d100_delay (dengan mitigasi) ---"
python3 fingerprint_stats.py none full_d100_delay
echo "--- check_runs.py ---"
python3 check_runs.py
echo "--- cost.py ---"
python3 cost.py

echo
echo "=== [6] simpan ke git ==="
cd ~/deceive-sdn
sudo chown -R $USER:$USER .
git add -A
git commit -m "Tahap 8: diagnosis detektor bfa (TRAP_LOG), mitigasi DECOY_DELAY_MS, hasil sesi"
git push
git status -sb | head -3

echo
echo "=== selesai: $(date) ==="
echo "Kirim isi file: $HASIL"
sleep 1
