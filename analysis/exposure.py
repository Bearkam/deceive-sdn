import glob, os, re, statistics

ROOT = '../experiments'
ARP = re.compile(r'^ARP src=10\.0\.0\.1 tgt=10\.0\.0\.(\d+) ')


def rate(folder):
    path = os.path.join(folder, 'svc.log')
    if not os.path.exists(path):
        return None
    ts = []
    for line in open(path):
        p = line.split()
        if len(p) == 2:
            try:
                ts.append(float(p[0]))
            except ValueError:
                pass
    if len(ts) > 5 and ts[-1] > ts[0]:
        return len(ts) / (ts[-1] - ts[0])
    return None


def exposed(folder):
    path = os.path.join(folder, 'ryu.log')
    if not os.path.exists(path):
        return None
    seen = set()
    for line in open(path):
        if line.startswith('FLAG src='):
            break
        m = ARP.match(line)
        if m and 2 <= int(m.group(1)) <= 18:
            seen.add(int(m.group(1)))
    return len(seen)


rates = [r for r in (rate(os.path.dirname(p)) for p in glob.glob(f'{ROOT}/*/*_s*/svc.log')) if r]
cut = 0.7 * statistics.median(rates)
print(f'ambang eksklusi: laju svc.log < {cut:.2f} permintaan/detik (70% dari median {cut / 0.7:.2f})')


def stats(v):
    if not v:
        return 'tidak ada data'
    sd = statistics.stdev(v) if len(v) > 1 else 0.0
    return f'rata-rata={statistics.mean(v):.2f}  SD={sd:.2f}  n={len(v)}'


for tag in sorted(glob.glob(f'{ROOT}/full_d*'), key=lambda x: int(x.rsplit('_d', 1)[1])):
    allv, keep, drop = [], [], []
    for f in sorted(glob.glob(f'{tag}/scan_rand_s*')):
        e, r = exposed(f), rate(f)
        if e is None:
            continue
        allv.append(e)
        if r is not None and r < cut:
            drop.append(os.path.basename(f))
        else:
            keep.append(e)
    print(f'{os.path.basename(tag):10s} semua : {stats(allv)}')
    print(f'{"":10s} tanpa sesi bermasalah: {stats(keep)}  dikeluarkan={drop or "-"}')
