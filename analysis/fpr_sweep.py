import glob, re
PAT = re.compile(r'^TRAP src=(\S+) dst=(\S+) sport=(\d+) t=([\d.]+)')
ATTACK = {'10.0.0.1', '10.0.0.4', '10.0.0.7', '10.0.0.17'}

def max_per_window(path, W=20.0):
    ev = {}
    for ln in open(path, errors='ignore'):
        m = PAT.match(ln)
        if m:
            ev.setdefault(m.group(1), []).append((float(m.group(4)), (m.group(2), int(m.group(3)))))
    out = {}
    for ip, rows in ev.items():
        rows.sort()
        best, j = 0, 0
        for i in range(len(rows)):
            while rows[i][0] - rows[j][0] > W:
                j += 1
            best = max(best, len({k for _, k in rows[j:i + 1]}))
        out[ip] = best
    return out

legit, atk = [], []
for f in sorted(glob.glob('../experiments/fpr_legit/none_s*/ryu.log')):
    m = max_per_window(f)
    top = max(((v, ip) for ip, v in m.items() if ip not in ATTACK), default=(0, '-'))
    legit.append((f.split('/')[-2], top[0], top[1]))
for f in sorted(glob.glob('../experiments/*/bfa_fast_s*/ryu.log')):
    m = max_per_window(f)
    if '10.0.0.7' in m:
        atk.append((f.split('/')[-3] + '/' + f.split('/')[-2], m['10.0.0.7']))
print('trafik sah (maks koneksi baru per 20 s):')
for n, v, ip in legit:
    print(f'   {n:12s} {v:3d}  ({ip})')
print('penyerang bfa_fast (h7):', sorted(v for _, v in atk) or 'tidak ada')
print('\nambang  FPR_sesi (sah >= ambang)  TPR (bfa_fast >= ambang)')
for T in range(15, 51, 5):
    fp = sum(v >= T for _, v, _ in legit)
    tp = sum(v >= T for _, v in atk)
    print(f'{T:6d}  {fp:2d}/{len(legit):<2d} = {fp / max(1, len(legit)):.2f}        '
          f'{tp:2d}/{len(atk):<2d} = {tp / max(1, len(atk)):.2f}')
