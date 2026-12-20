import glob, os, re, statistics, sys
from scipy.stats import mannwhitneyu, wilcoxon

PAT = r'time=([\d.]+) ms'


def values(path, pattern=None):
    if not os.path.exists(path):
        return []
    text = open(path).read()
    if pattern:
        return [float(x) for x in re.findall(pattern, text)]
    return [float(x) for x in text.split() if re.fullmatch(r'[0-9.]+', x) and float(x) > 0]


def per_session(tag):
    rows = []
    for r in sorted(glob.glob(f'../experiments/{tag}/stealth_s*')):
        tb = values(os.path.join(r, 'tc_before.txt'))
        ta = values(os.path.join(r, 'tc_after.txt'))
        rr = values(os.path.join(r, 'rtt_real.txt'), PAT)
        rd = values(os.path.join(r, 'rtt_decoy.txt'), PAT)
        if tb and ta:
            rows.append({
                'delta': (statistics.median(ta) - statistics.median(tb)) * 1000,
                'real': statistics.median(rr) if rr else None,
                'decoy': statistics.median(rd) if rd else None,
                'real_all': rr,
                'decoy_all': rd,
            })
    return rows


def best_threshold(real, decoy):
    best = (0, 0)
    for t in sorted(set(real + decoy)):
        acc = (sum(x < t for x in decoy) / len(decoy) + sum(x >= t for x in real) / len(real)) / 2
        if acc > best[0]:
            best = (acc, t)
    return best


none = per_session(sys.argv[1] if len(sys.argv) > 1 else 'none')
full = per_session(sys.argv[2] if len(sys.argv) > 2 else 'full_d100')
print(f'sesi: none={len(none)}, full_d100={len(full)}')
dn, df = [r['delta'] for r in none], [r['delta'] for r in full]
print(f'selisih waktu koneksi (sesudah - sebelum), median per sesi (ms): none={statistics.median(dn):.2f}  full={statistics.median(df):.2f}')
if len(dn) > 1 and len(df) > 1:
    u = mannwhitneyu(df, dn, alternative='two-sided')
    print(f'   Mann-Whitney full vs none: U={u.statistic:.1f}, p={u.pvalue:.4f}')
pairs = [(r['real'], r['decoy']) for r in full if r['real'] is not None and r['decoy'] is not None]
if len(pairs) > 1:
    a, b = zip(*pairs)
    w = wilcoxon(a, b)
    print(f'RTT per sesi (mode full): host nyata median={statistics.median(a):.2f} ms, decoy median={statistics.median(b):.2f} ms')
    print(f'   Wilcoxon berpasangan: W={w.statistic:.1f}, p={w.pvalue:.4f}')
real_all = [x for r in full for x in r['real_all']] + [x for r in none for x in r['real_all']]
decoy_all = [x for r in full for x in r['decoy_all']]
if real_all and decoy_all:
    acc, t = best_threshold(real_all, decoy_all)
    below = sum(x < t for x in real_all) / len(real_all)
    print(f'penebak satu ambang RTT: ambang terbaik = {t:.2f} ms, akurasi seimbang = {acc:.3f}')
    print(f'   host nyata yang RTT-nya di bawah ambang itu: {100 * below:.1f}%')
