import os, statistics

TAGS = ['none', 'decoy_d100', 'redirect_only', 'full_d100']
for tag in TAGS:
    d = f'../experiments/{tag}/none_s01'
    if not os.path.isdir(d):
        continue
    svc = os.path.join(d, 'svc.log')
    if not os.path.exists(svc):
        continue
    v = []
    for line in open(svc):
        p = line.split()
        if len(p) == 2:
            try:
                v.append(float(p[1]))
            except ValueError:
                pass
    cpu = '-'
    cpu_file = os.path.join(d, 'cpu.txt')
    if os.path.exists(cpu_file):
        p = open(cpu_file).read().split()
        if len(p) == 2 and float(p[0]) > 0:
            cpu = f'{100 * float(p[1]) / float(p[0]):.1f}%'
    flags = 0
    ryu_file = os.path.join(d, 'ryu.log')
    if os.path.exists(ryu_file):
        flags = sum(1 for line in open(ryu_file) if line.startswith('FLAG'))
    if v:
        v.sort()
        p95 = v[max(0, int(0.95 * len(v)) - 1)]
        print(f'{tag:14s} permintaan={len(v):4d}  rata={statistics.mean(v):.4f} s  p95={p95:.4f} s  '
              f'lambat(>1 s)={sum(x > 1 for x in v):3d}  CPU kontroler={cpu:>6s}  FLAG={flags}')
