#!/bin/bash
HASIL=~/hasil_tahap8c.txt
exec > >(tee "$HASIL") 2>&1

echo "=== mulai: $(date) ==="
cd ~/deceive-sdn || { echo "folder ~/deceive-sdn tidak ada"; exit 1; }
if [ ! -f ~/ryu-env/bin/activate ]; then echo "virtualenv ~/ryu-env tidak ada"; exit 1; fi
source ~/ryu-env/bin/activate

for f in analysis/check_runs.py traffic/deception_run.py controller/deceive.py; do
  [ -f "$f" ] || { echo "FILE HILANG: $f"; exit 1; }
done
grep -q "BFA_MAX" controller/deceive.py || { echo "patch BFA_MAX belum ada; jalankan tahap8b.sh dulu"; exit 1; }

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

[ -f ~/hasil_tahap8b.txt ] && cp ~/hasil_tahap8b.txt experiments/hasil_tahap8b.txt

echo
echo "=== [1] uji penjelasan selisih 47 vs 32: gerombolan koneksi + resolusi 1 detik ==="
DG=~/deceive-sdn/experiments/diag_trap/bfa_fast_s01/ryu.log
if [ -f "$DG" ]; then
  python3 - "$DG" << 'PY'
import collections, math, re, sys
t = []
for line in open(sys.argv[1]):
    m = re.match(r'^TRAP src=10\.0\.0\.7 dst=\S+ sport=\d+ t=([\d.]+)', line)
    if m:
        t.append(float(m.group(1)))
t.sort()
def window(vals, span):
    best, j = 0, 0
    for i in range(len(vals)):
        while vals[i] - vals[j] > span:
            j += 1
        best = max(best, i - j + 1)
    return best
detik = [math.floor(x) for x in t]
print(f'koneksi dari 10.0.0.7: {len(t)}')
print(f'puncak per 20 detik, waktu asli (seperti detektor):          {window(t, 20)}')
print(f'puncak per 20 detik, dibulatkan ke detik (seperti log server): {window(detik, 20)}')
print('ukuran gerombolan terbesar (koneksi dalam 1 detik):', sorted(collections.Counter(detik).values(), reverse=True)[:5])
PY
else
  echo "data diag_trap tidak ada"
fi

echo
echo "=== [2] sesi bfa_s01 yang melambat (61% dari median) dipindahkan ke _anomali ==="
if [ -d experiments/full_d100_bfa25/bfa_s01 ]; then
  mkdir -p experiments/_anomali
  sudo mv experiments/full_d100_bfa25/bfa_s01 experiments/_anomali/full_d100_bfa25_bfa_s01
  sudo sed -i '/^full_d100_bfa25,bfa,/d' experiments/runs.csv
  echo "dipindahkan"
else
  echo "tidak ada atau sudah dipindahkan"
fi

run_session() {
  local tag=$1 mode=$2 nd=$3 delay=$4 trap=$5 sc=$6 seed=$7 pre=$8 bfa=$9
  local ss out
  ss=$(printf %02d "$seed")
  out=~/deceive-sdn/experiments/$tag/${sc}_s$ss
  if [ -d "$out" ]; then echo "lewati (sudah ada): $tag/${sc}_s$ss"; return 0; fi
  mkdir -p ~/deceive-sdn/experiments/$tag
  echo "--- sesi: $tag / $sc / seed $seed ($(date +%H:%M:%S)) ---"
  ( cd ~/deceive-sdn/controller && MODE=$mode N_DECOY=$nd DECOY_DELAY_MS=$delay TRAP_LOG=$trap BFA_MAX=${bfa:-40} PYTHONPATH=.:../common ryu-manager --ofp-tcp-listen-port 6653 deceive.py > /tmp/ryu_run.txt 2>&1 & )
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
echo "=== [3] sesi ==="
echo "(a) ulang bfa (-t 4) dengan ambang 25; klien sah terburuk (seed 5 dan 14) dengan ambang 25"
run_session full_d100_bfa25 full 100 0 1 bfa 1 20 25
run_session full_d100_bfa25 full 100 0 1 none 5 120 25
run_session full_d100_bfa25 full 100 0 1 none 14 120 25
echo "(b) hydra -t 16 tanpa pemicu (ambang 1000), untuk mengukur puncaknya"
for s in 4 5 6 7 8; do
  run_session full_d100_bfaoff full 100 0 1 bfa_fast $s 20 1000
done

echo
echo "=== [4] hasil ==="
for f in ~/deceive-sdn/experiments/full_d100_bfa25/bfa_s01 ~/deceive-sdn/experiments/full_d100_bfa25/none_s05 ~/deceive-sdn/experiments/full_d100_bfa25/none_s14; do
  [ -f "$f/ryu.log" ] || continue
  echo "--- full_d100_bfa25/$(basename $f) ---"
  grep FLAG "$f/ryu.log" || echo "(tidak ada FLAG)"
  python3 - "$f/ryu.log" << 'PY'
import re, sys
pat = re.compile(r'^TRAP src=(\S+) dst=\S+ sport=(\d+) t=([\d.]+)')
ev = {}
for line in open(sys.argv[1]):
    m = pat.match(line)
    if m:
        ev.setdefault(m.group(1), []).append((float(m.group(3)), int(m.group(2))))
out = []
for ip, rows in ev.items():
    rows.sort()
    best, j = 0, 0
    for i in range(len(rows)):
        while rows[i][0] - rows[j][0] > 20:
            j += 1
        best = max(best, len({p for _, p in rows[j:i + 1]}))
    out.append((best, ip, len(rows)))
for best, ip, n in sorted(out, reverse=True)[:4]:
    print(f'   {ip:12s} koneksi ke port 21/22/23 = {n:4d}, maks port unik per 20 detik = {best}')
PY
done
echo "--- ringkasan: ambang yang memisahkan hydra -t 16 dari klien sah ---"
python3 - << 'PY'
import glob, os, re
pat = re.compile(r'^TRAP src=(\S+) dst=\S+ sport=(\d+) t=([\d.]+)')
root = os.path.expanduser('~/deceive-sdn/experiments')

def peaks(path):
    ev = {}
    for line in open(path):
        m = pat.match(line)
        if m:
            ev.setdefault(m.group(1), []).append((float(m.group(3)), int(m.group(2))))
    out = {}
    for ip, rows in ev.items():
        rows.sort()
        best, j = 0, 0
        for i in range(len(rows)):
            while rows[i][0] - rows[j][0] > 20:
                j += 1
            best = max(best, len({p for _, p in rows[j:i + 1]}))
        out[ip] = best
    return out

hydra, legit = [], []
for f in sorted(glob.glob(root + '/full_d100_bfaoff/bfa_fast_s*/ryu.log')):
    name = os.path.basename(os.path.dirname(f))
    p = peaks(f)
    hydra.append((name, p.get('10.0.0.7', 0)))
    legit += [(v, 'full_d100_bfaoff/' + name, ip) for ip, v in p.items() if ip != '10.0.0.7']
for tag in ['full_d100_bfa25', 'diag_trap']:
    for f in sorted(glob.glob(f'{root}/{tag}/*_s*/ryu.log')):
        name = tag + '/' + os.path.basename(os.path.dirname(f))
        legit += [(v, name, ip) for ip, v in peaks(f).items() if ip != '10.0.0.7']
if hydra:
    print('puncak hydra -t 16 tanpa FLAG (dilihat kontroler):', ', '.join(f'{n}={v}' for n, v in hydra))
if legit:
    v, n, ip = max(legit)
    print(f'puncak klien sah tertinggi: {v} ({ip} pada {n})')
if hydra and legit:
    lo, hi = max(legit)[0], min(v for _, v in hydra)
    if hi > lo:
        print(f'ambang yang memisahkan (FLAG bila jumlah >= ambang): dari {lo + 1} sampai {hi}')
    else:
        print(f'TIDAK ada ambang yang memisahkan pada data ini (klien sah {lo} >= hydra {hi})')
PY
echo "--- check_runs.py ---"
(cd analysis && python3 check_runs.py)

echo
echo "=== [5] simpan ke git ==="
cd ~/deceive-sdn
sudo chown -R $USER:$USER .
git add -A
git commit -m "Tahap 7: uji burst, klien sah terburuk, puncak hydra -t 16 tanpa pemicu"
git push
git status -sb | head -3

echo
echo "=== selesai: $(date) ==="
echo "Kirim isi file: $HASIL"
sleep 1
