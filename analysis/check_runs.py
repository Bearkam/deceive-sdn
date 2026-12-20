import glob, os, statistics

rows = []
for svc in sorted(glob.glob('../experiments/*/*_s*/svc.log')):
    ts = []
    for line in open(svc):
        p = line.split()
        if len(p) == 2:
            try:
                ts.append(float(p[0]))
            except ValueError:
                pass
    if len(ts) > 5 and ts[-1] > ts[0]:
        name = os.path.relpath(os.path.dirname(svc), '../experiments')
        rows.append((name, len(ts), len(ts) / (ts[-1] - ts[0])))
if not rows:
    print('tidak ada svc.log yang bisa dibaca')
else:
    med = statistics.median(r[2] for r in rows)
    print(f'{len(rows)} sesi dengan svc.log, laju median = {med:.2f} permintaan/detik')
    bad = [r for r in rows if r[2] < 0.7 * med]
    for name, n, rate in bad:
        print(f'   CURIGA: {name:40s} permintaan={n:5d} laju={rate:.2f}/s ({100 * rate / med:.0f}% dari median)')
    if not bad:
        print('   semua sesi di atas 70% dari median')
