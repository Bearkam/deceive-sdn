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
