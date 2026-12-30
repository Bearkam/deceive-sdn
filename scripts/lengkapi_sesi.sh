#!/usr/bin/env bash
# Menjalankan sesi yang masih kurang (D1 scan, D2 bfa, D3, D5). Sesi yang sudah ada dilewati.
# Jalankan di VM dari folder mana pun:  bash scripts/lengkapi_sesi.sh
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
source ~/ryu-env/bin/activate || exit 1
export TZ=Asia/Jakarta
pip freeze > "$ROOT/requirements-lock.txt"
sudo -v || exit 1
( while true; do sudo -n true; sleep 50; kill -0 $$ 2>/dev/null || exit 0; done ) & KEEP=$!
trap 'kill $KEEP 2>/dev/null; pkill -f "[r]yu-manager"' EXIT
pgrep -f "deception_run.py" >/dev/null && { echo "Masih ada sesi berjalan."; exit 1; }
HZ=$(getconf CLK_TCK)

run() {  # tag mode n_decoy skenario seed pre
  local out; out="$ROOT/experiments/$1/$4_s$(printf %02d "$5")"
  [ -d "$out" ] && { echo "lewati: $out"; return; }
  echo "--- $1 / $4 / seed $5 ($(date +%T))"
  pkill -f "[r]yu-manager"; sudo mn -c >/dev/null 2>&1
  cd "$ROOT/controller"
  MODE=$2 N_DECOY=$3 PYTHONPATH=.:../common ryu-manager --ofp-tcp-listen-port 6653 deceive.py >/tmp/ryu_run.txt 2>&1 &
  local pid=$! t0; t0=$(date +%s.%N); sleep 3
  ( cd "$ROOT/traffic" && sudo TZ=$TZ python3 deception_run.py --tag "$1" --scenario "$4" --seed "$5" --pre "$6" )
  local cpu; cpu=$(awk -v hz="$HZ" '{print ($14+$15)/hz}' /proc/$pid/stat 2>/dev/null)
  local wall; wall=$(echo "$(date +%s.%N) - $t0" | bc)
  kill $pid; wait $pid 2>/dev/null
  if [ -d "$out" ]; then
    sudo cp /tmp/ryu_run.txt "$out/ryu.log"
    echo "$wall $cpu" | sudo tee "$out/cpu.txt" >/dev/null
  else
    echo "GAGAL: $1/$4 seed $5" | tee -a "$ROOT/experiments/gagal.log"
  fi
  sudo rm -f "$ROOT/traffic/hydra.restore"
}

for d in 25 50 100 200; do for s in $(seq 4 10); do run full_d$d full $d scan $s 30; done; done
for m in none decoy redirect_only full; do for s in $(seq 1 10); do run d2_$m $m 100 bfa $s 20; done; done
for m in none decoy redirect_only full; do for s in 9 10; do run d3_$m $m 100 none $s 600; done; done
for d in 50 100 200; do for s in $(seq 6 10); do run d5_d$d full $d chain $s 20; done; done
sudo chown -R "$USER" "$ROOT"
cd "$ROOT/analysis" && python3 parse_runs.py && python3 gambar_b.py
