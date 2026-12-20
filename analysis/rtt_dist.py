import glob, os, re, sys
from scipy.stats import ks_2samp, mannwhitneyu

PAT = r'time=([\d.]+) ms'
TAGS = sys.argv[1:] or ['full_d100', 'full_d100_delay']


def pooled(tag, fname):
    out = []
    for r in sorted(glob.glob(f'../experiments/{tag}/stealth_s*')):
        p = os.path.join(r, fname)
        if os.path.exists(p):
            out += [float(x) for x in re.findall(PAT, open(p).read())]
    return out


def best_balanced(real, decoy):
    best = (0.0, 0.0, '')
    for t in sorted(set(real + decoy)):
        a1 = (sum(x < t for x in decoy) / len(decoy) + sum(x >= t for x in real) / len(real)) / 2
        a2 = (sum(x >= t for x in decoy) / len(decoy) + sum(x < t for x in real) / len(real)) / 2
        for acc, arah in ((a1, 'RTT < ambang = decoy'), (a2, 'RTT >= ambang = decoy')):
            if acc > best[0]:
                best = (acc, t, arah)
    return best


for tag in TAGS:
    real, decoy = pooled(tag, 'rtt_real.txt'), pooled(tag, 'rtt_decoy.txt')
    print(f'== {tag}: host nyata n={len(real)}, decoy n={len(decoy)}')
    if not real or not decoy:
        print('   data tidak lengkap')
        continue
    ks = ks_2samp(decoy, real)
    u = mannwhitneyu(decoy, real, alternative='two-sided')
    peluang = u.statistic / (len(decoy) * len(real))
    acc, t, arah = best_balanced(real, decoy)
    print(f'   Kolmogorov-Smirnov: D={ks.statistic:.3f}, p={ks.pvalue:.4g}')
    print(f'   peluang RTT decoy > RTT host nyata = {peluang:.3f} (0,5 = tak terbedakan)')
    print(f'   penebak satu ambang (dua arah): akurasi seimbang = {acc:.3f}, ambang = {t:.2f} ms, aturan: {arah}')
