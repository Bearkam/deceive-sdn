# deceive-sdn: Deception Dinamis Berbasis SDN (Judul 8, Kelas D Kelompok 2)

Decoy ARP/ICMP, deteksi multi-sinyal, dan NAT 5-tuple ke honeypot pada kontroler Ryu.
Topologi: 1 core + 6 edge, 18 host; h17 honeypot, h18 server asli.

## Struktur
`common/` topologi dan detektor · `controller/` Ryu · `honeypot/` · `topology/` Mininet ·
`traffic/` skenario · `analysis/` parser dan model · `experiments/` log mentah · `paper/` naskah dan gambar

## Persiapan (Ubuntu 22.04, di VM terisolasi)
1. Jalankan `setup.sh` (Dok. 1, 1.10) dan `setup_b.sh` (Dok. 2, 1.2).
2. `source ~/ryu-env/bin/activate && pip install -r requirements.txt`

## Menjalankan satu sesi
Terminal 1:

    cd controller && MODE=full N_DECOY=100 PYTHONPATH=.:../common ryu-manager --ofp-tcp-listen-port 6653 deceive.py 2>&1 | tee /tmp/ryu_run.txt

Terminal 2:

    cd traffic && sudo python3 deception_run.py --tag coba --scenario chain --seed 1; sudo mn -c

`MODE`: none, decoy, redirect_only, full. Skenario: none, scan, scan_rand, bfa, bfa_fast, chain, stealth.

## Melengkapi eksperimen dan analisis
    bash scripts/lengkapi_sesi.sh
    cd analysis && python3 parse_runs.py && python3 gambar_b.py

Cap waktu log dibaca sebagai UTC+7 (ubah dengan `LOG_TZ`).

## Catatan metode dan keterbatasan
- `scan_rand` memakai `shuf` + `xargs -P 16 nmap`, bukan `nmap --randomize-hosts`.
- `N_DECOY=200` hanya menghasilkan 156 alamat decoy yang valid (.100-.255).
- `bfa` (`hydra -t 4`) pada sesi tunggal yang ada tidak terdeteksi (ambang 40 koneksi/20 s).
- Honeypot berinteraksi rendah. Jangan dihubungkan ke jaringan nyata.
