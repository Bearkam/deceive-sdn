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
