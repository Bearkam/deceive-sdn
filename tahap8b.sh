#!/bin/bash
HASIL=~/hasil_tahap8b.txt
exec > >(tee "$HASIL") 2>&1

echo "=== mulai: $(date) ==="
cd ~/deceive-sdn || { echo "folder ~/deceive-sdn tidak ada"; exit 1; }
if [ ! -f ~/ryu-env/bin/activate ]; then echo "virtualenv ~/ryu-env tidak ada"; exit 1; fi
source ~/ryu-env/bin/activate

for f in analysis/check_runs.py analysis/rate_window.py traffic/deception_run.py controller/deceive.py; do
  [ -f "$f" ] || { echo "FILE HILANG: $f"; exit 1; }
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

[ -f ~/hasil_tahap8.txt ] && cp ~/hasil_tahap8.txt experiments/hasil_tahap8_run1.txt

echo
echo "=== [1] patch ambang brute-force (BFA_MAX, bawaan tetap 40) ==="
cat > analysis/patch_bfa.py << 'EOF'
import sys

path = sys.argv[1] if len(sys.argv) > 1 else 'deceive.py'
s = open(path).read()

edits = [
    ("N_DECOY = int(os.environ.get('N_DECOY', 100))\n",
     "N_DECOY = int(os.environ.get('N_DECOY', 100))\n"
     "BFA_MAX = int(os.environ.get('BFA_MAX', 40))\n"),
    ("self.bfa = ScanDetector(window=20, max_targets=40, max_misses=10 ** 9)",
     "self.bfa = ScanDetector(window=20, max_targets=BFA_MAX, max_misses=10 ** 9)"),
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
[ -f ~/deceive.py.sebelum_bfa ] || cp deceive.py ~/deceive.py.sebelum_bfa
if grep -q "BFA_MAX" deceive.py; then
  echo "patch bfa: sudah ada"
else
  python3 ../analysis/patch_bfa.py deceive.py || { cp ~/deceive.py.sebelum_bfa deceive.py; echo "DIBATALKAN: patch gagal, deceive.py dikembalikan"; exit 1; }
fi
python3 -m py_compile deceive.py || { cp ~/deceive.py.sebelum_bfa deceive.py; echo "DIBATALKAN: kompilasi gagal, deceive.py dikembalikan"; exit 1; }
echo "deceive.py: kompilasi OK"
cd ..

echo
echo "=== [2] sebaran RTT decoy vs host nyata, sebelum dan sesudah mitigasi ==="
cat > analysis/rtt_dist.py << 'EOF'
import glob, os, re, sys
from scipy.stats import ks_2samp, mannwhitneyu

PAT = r'time=([\d.]+) ms'
TAGS = sys.argv[1:] or ['full_d100', 'full_d100_delay']


def pooled(tag, fname):
    out = []
    for r in sorted(glob.glob(f'../experiments/{tag}/stealth_s*')):
        p = os.path.join(r, fname)
        if os.path.exists(p):
            out += [float(x) for x in re.findall(PAT, open(p).read())]
    return out


def best_balanced(real, decoy):
    best = (0.0, 0.0, '')
    for t in sorted(set(real + decoy)):
        a1 = (sum(x < t for x in decoy) / len(decoy) + sum(x >= t for x in real) / len(real)) / 2
        a2 = (sum(x >= t for x in decoy) / len(decoy) + sum(x < t for x in real) / len(real)) / 2
        for acc, arah in ((a1, 'RTT < ambang = decoy'), (a2, 'RTT >= ambang = decoy')):
            if acc > best[0]:
                best = (acc, t, arah)
    return best


for tag in TAGS:
    real, decoy = pooled(tag, 'rtt_real.txt'), pooled(tag, 'rtt_decoy.txt')
    print(f'== {tag}: host nyata n={len(real)}, decoy n={len(decoy)}')
    if not real or not decoy:
        print('   data tidak lengkap')
        continue
    ks = ks_2samp(decoy, real)
    u = mannwhitneyu(decoy, real, alternative='two-sided')
    peluang = u.statistic / (len(decoy) * len(real))
    acc, t, arah = best_balanced(real, decoy)
    print(f'   Kolmogorov-Smirnov: D={ks.statistic:.3f}, p={ks.pvalue:.4g}')
    print(f'   peluang RTT decoy > RTT host nyata = {peluang:.3f} (0,5 = tak terbedakan)')
    print(f'   penebak satu ambang (dua arah): akurasi seimbang = {acc:.3f}, ambang = {t:.2f} ms, aturan: {arah}')
EOF
(cd analysis && python3 rtt_dist.py)

echo
echo "=== [3] mengapa log server (47) beda dari yang dilihat kontroler (32)? ==="
DG=~/deceive-sdn/experiments/diag_trap/bfa_fast_s01
if [ -f "$DG/real_ftp.log" ] && [ -f "$DG/ryu.log" ]; then
  python3 - "$DG/real_ftp.log" "$DG/ryu.log" << 'PY'
import re, sys, time
srv, trap = {}, {}
pat = re.compile(r'\[I (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})\] 10\.0\.0\.7:(\d+)-\[\] FTP session opened')
for line in open(sys.argv[1]):
    m = pat.search(line)
    if m:
        srv[int(m.group(3))] = time.mktime(time.strptime(m.group(1) + ' ' + m.group(2), '%Y-%m-%d %H:%M:%S'))
for line in open(sys.argv[2]):
    m = re.match(r'^TRAP src=10\.0\.0\.7 dst=\S+ sport=(\d+) t=([\d.]+)', line)
    if m:
        trap[int(m.group(1))] = float(m.group(2))
lag = sorted(srv[p] - trap[p] for p in srv if p in trap)
if not lag:
    print('tidak ada pasangan koneksi yang cocok')
else:
    q = lambda f: lag[min(len(lag) - 1, int(f * len(lag)))]
    print(f'pasangan cocok: {len(lag)} | selisih waktu (server - kontroler), detik: min={lag[0]:.1f} median={q(.5):.1f} p90={q(.9):.1f} maks={lag[-1]:.1f}')
PY
else
  echo "data diag_trap tidak lengkap"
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
echo "=== [4] sesi dengan ambang brute-force 25 (BFA_MAX=25), mode full, 100 decoy ==="
TAG=full_d100_bfa25
for s in 1 2 3; do
  run_session $TAG full 100 0 1 bfa_fast $s 20 25
done
run_session $TAG full 100 0 1 bfa 1 20 25
run_session $TAG full 100 0 1 none 1 600 25

echo
echo "=== [5] hasil sesi BFA_MAX=25 ==="
for f in ~/deceive-sdn/experiments/$TAG/*_s*; do
  [ -f "$f/ryu.log" ] || continue
  echo "--- $(basename $f) ---"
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
echo "--- check_runs.py ---"
(cd analysis && python3 check_runs.py)

echo
echo "=== [6] simpan ke git ==="
cd ~/deceive-sdn
sudo chown -R $USER:$USER .
git add -A
git commit -m "Tahap 7/8: BFA_MAX, sebaran RTT, diagnosis selisih waktu, sesi ambang 25"
git push
git status -sb | head -3

echo
echo "=== selesai: $(date) ==="
echo "Kirim isi file: $HASIL"
sleep 1
