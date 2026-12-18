import re, sys, collections

ev = collections.defaultdict(list)
pat = re.compile(r'\[I [\d-]+ (\d+):(\d+):(\d+)\] ([\d.]+):\d+-\[\] FTP session opened')
for line in open(sys.argv[1]):
    m = pat.search(line)
    if m:
        h, mi, s, ip = m.groups()
        ev[ip].append(int(h) * 3600 + int(mi) * 60 + int(s))
rows = []
for ip, ts in ev.items():
    ts.sort()
    best, j = 0, 0
    for i in range(len(ts)):
        while ts[i] - ts[j] > 20:
            j += 1
        best = max(best, i - j + 1)
    rows.append((best, ip, len(ts)))
for best, ip, total in sorted(rows, reverse=True):
    print(f'{ip:12s} maks/20s = {best:3d}  total koneksi = {total}')
