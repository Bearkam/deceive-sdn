import glob, os, re, statistics, sys

TAGS = sys.argv[1:] or ['none', 'full_d100']
ROWS = [
    ('waktu koneksi sebelum FLAG (ms)', 'tc_before.txt', None, 1000),
    ('waktu koneksi sesudah (ms)', 'tc_after.txt', None, 1000),
    ('RTT host nyata (ms)', 'rtt_real.txt', r'time=([\d.]+) ms', 1),
    ('RTT decoy (ms)', 'rtt_decoy.txt', r'time=([\d.]+) ms', 1),
]


def values(path, pattern):
    if not os.path.exists(path):
        return []
    text = open(path).read()
    if pattern:
        return [float(x) for x in re.findall(pattern, text)]
    return [float(x) for x in text.split() if re.fullmatch(r'[0-9.]+', x) and float(x) > 0]


def summary(v):
    if not v:
        return 'tidak ada data'
    sd = statistics.pstdev(v) if len(v) > 1 else 0.0
    return f'median={statistics.median(v):7.3f}  rata={statistics.mean(v):7.3f}  SD={sd:6.3f}  n={len(v)}'


for tag in TAGS:
    runs = sorted(glob.glob(f'../experiments/{tag}/stealth_s*'))
    print(f'== {tag}: {len(runs)} sesi')
    for name, fname, pattern, scale in ROWS:
        pooled = []
        for r in runs:
            pooled += [x * scale for x in values(os.path.join(r, fname), pattern)]
        print(f'   {name:34s} {summary(pooled)}')
