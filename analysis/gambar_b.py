"""Tahap 10 bagian B: (1) tabel model vs emulasi, (2) gambar sidik jari, (3) garis waktu satu sesi chain.
Pemakaian (dari analysis/):
  python3 gambar_b.py [tag_full=d2_full] [tag_none=d2_none] [seed=1]
Keluaran: ../experiments/tabel_model_vs_emulasi.csv, ../paper/fig/fig4_rtt.png, fig5_waktu_koneksi.png, fig6_garis_waktu.png"""
import csv, glob, json, math, os, re, statistics, sys, time
import numpy as np
from scipy import stats as st
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from decoy_model import simulate
from parse_runs import session, load_runs, ci

ROOT, FIG = '../experiments', '../paper/fig'
TAG_FULL = sys.argv[1] if len(sys.argv) > 1 else 'd2_full'
TAG_NONE = sys.argv[2] if len(sys.argv) > 2 else 'd2_none'
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 1
os.makedirs(FIG, exist_ok=True)
R, K = 17, 3          # host nyata selain penyerang (h1); k = kontak decoy pemicu pada model
ARP1 = re.compile(r'^ARP src=10\.0\.0\.1 tgt=10\.0\.0\.(\d+) ')


def first_arp_decoy(folder):
    for ln in open(os.path.join(folder, 'ryu.log'), errors='ignore'):
        m = ARP1.match(ln)
        if m:
            return int(m.group(1)) >= 100
    return None


# ---------- 1. tabel model vs emulasi (scan acak) ----------
runs = load_runs()
rows = []
print('=== Model vs emulasi (scan acak, penyerang h1, R=17 host nyata) ===')
print(f'{"D":>4} | {"P(1 kontak=decoy)":^28} | {"host nyata terekspos":^44} | k_eff')
print(f'{"":>4} | {"emulasi":>8} {"MC":>6} {"rumus":>6} {"|sel|":>5} | {"emulasi (CI95)":>16} {"MC":>6} {"rumus":>6} {"|sel|":>5} |')
for D in (25, 50, 100, 200):
    fl = sorted(glob.glob(f'{ROOT}/full_d{D}/scan_rand_s*'))
    sess = [session(f, runs) for f in fl]
    ex = [s['terekspos'] for s in sess if s['terekspos'] is not None]
    fd = [first_arp_decoy(f) for f in fl]
    fd = [x for x in fd if x is not None]
    if not ex:
        continue
    pe = sum(fd) / len(fd) if fd else float('nan')
    De = min(D, 156)          # alamat decoy berhenti di .255
    pm, em = simulate(R, De, K, 'random', runs=20000)
    pf, ef = De / (De + R), K * R / (De + 1)
    c = ci(ex)
    keff = c[0] * (De + 1) / R
    print(f'{D:4d} | {pe:8.3f} {pm:6.3f} {pf:6.3f} {abs(pe - pm):5.3f} | {c[0]:6.2f} +- {c[1]:5.2f} (n={c[2]:2d}) {em:6.2f} {ef:6.2f} {abs(c[0] - em):5.2f} | {keff:.2f}')
    rows.append(dict(D=D, n=len(ex), P_emulasi=pe, P_MC=pm, P_rumus=pf, exposed_emulasi=c[0], exposed_CI95=c[1],
                     exposed_MC=em, exposed_rumus=ef, k_efektif=keff))
with open(f'{ROOT}/tabel_model_vs_emulasi.csv', 'w', newline='') as fh:
    if rows:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)
print('k_eff = k yang menjelaskan hasil emulasi (k=3 pada model; k_eff < 3 berarti detektor pemindaian memicu lebih awal dari decoy ke-3).')
seq = [session(f, runs)['terekspos'] for D in (25, 50, 100, 200) for f in sorted(glob.glob(f'{ROOT}/full_d{D}/scan_s*'))]
seq = [x for x in seq if x is not None]
if seq:
    print(f'Pemindaian berurutan (emulasi, semua D): terekspos {statistics.mean(seq):.1f} dari {R} (model memperkirakan {R}).')


# ---------- 2. sidik jari ----------
PAT = r'time=([\d.]+) ms'


def nums(path, pat=None):
    if not os.path.exists(path):
        return []
    t = open(path).read()
    return [float(x) for x in re.findall(pat, t)] if pat else [float(x) for x in t.split() if re.fullmatch(r'[0-9.]+', x) and float(x) > 0]


def pooled(tag, fn, pat=None):
    out = []
    for r in sorted(glob.glob(f'{ROOT}/{tag}/stealth_s*')):
        out += nums(os.path.join(r, fn), pat)
    return out


def delta(tag):
    d = []
    for r in sorted(glob.glob(f'{ROOT}/{tag}/stealth_s*')):
        b, a = nums(os.path.join(r, 'tc_before.txt')), nums(os.path.join(r, 'tc_after.txt'))
        if b and a:
            d.append((statistics.median(a) - statistics.median(b)) * 1000)
    return d


cfg = [('none', 'tanpa deception'), ('full_d100', 'deception'), ('full_d100_delay', 'deception + mitigasi')]
cfg = [(t, l) for t, l in cfg if glob.glob(f'{ROOT}/{t}/stealth_s*')]
real = pooled('full_d100', 'rtt_real.txt', PAT) + pooled('none', 'rtt_real.txt', PAT)
series = [('host nyata', real)]
for t, l in cfg[1:]:
    series.append((f'decoy ({l})', pooled(t, 'rtt_decoy.txt', PAT)))
series = [(n, v) for n, v in series if v]
if len(series) > 1:
    fig, ax = plt.subplots(figsize=(5.6, 3.6))
    for n, v in series:
        x = np.sort(v)
        ax.step(x, np.arange(1, len(x) + 1) / len(x), where='post', label=f'{n} (n={len(v)})')
    ax.set_xscale('log'); ax.set_xlabel('RTT ICMP (ms)'); ax.set_ylabel('CDF'); ax.grid(alpha=.3, which='both'); ax.legend(fontsize=7)
    fig.tight_layout(); fig.savefig(f'{FIG}/fig4_rtt.png', dpi=200); plt.close(fig)
    print('\n=== RTT ICMP (median ms) ===')
    for n, v in series:
        print(f'   {n:34s} median={statistics.median(v):.3f}  p95={np.percentile(v, 95):.3f}')
    base = dict(series)['host nyata']
    for n, v in series[1:]:
        ks = st.ks_2samp(v, base)
        print(f'   KS {n} vs host nyata: D={ks.statistic:.3f}, p={ks.pvalue:.3g}')
dl = [(l, delta(t)) for t, l in cfg]
dl = [(l, d) for l, d in dl if d]
if dl:
    fig, ax = plt.subplots(figsize=(5.0, 3.4))
    ax.boxplot([d for _, d in dl], tick_labels=[l for l, _ in dl])
    ax.axhline(0, color='gray', lw=.8); ax.set_ylabel('selisih waktu koneksi TCP (ms)'); ax.grid(alpha=.3, axis='y')
    plt.setp(ax.get_xticklabels(), fontsize=8)
    fig.tight_layout(); fig.savefig(f'{FIG}/fig5_waktu_koneksi.png', dpi=200); plt.close(fig)
    print('\n=== Selisih waktu koneksi sesudah-sebelum ditandai (median ms per sesi) ===')
    for l, d in dl:
        print(f'   {l:24s} median={statistics.median(d):.2f}  (n sesi={len(d)})')


# ---------- 3. garis waktu satu sesi chain ----------
def events(tag):
    f = f'{ROOT}/{tag}/chain_s{SEED:02d}'
    if not os.path.isdir(f):
        return None
    t0, t1 = runs.get((tag, 'chain', SEED), (None, None))
    ev = dict(flag=None, redirect=None, arp=[], hp=[], real=[], t0=t0, t1=t1)
    for ln in open(os.path.join(f, 'ryu.log'), errors='ignore'):
        m = re.match(r'^FLAG src=10\.0\.0\.1 \S+ t=([\d.]+)', ln)
        if m and ev['flag'] is None:
            ev['flag'] = float(m.group(1))
        m = re.match(r'^REDIRECT src=10\.0\.0\.1 .* t=([\d.]+)', ln)
        if m and ev['redirect'] is None:
            ev['redirect'] = float(m.group(1))
    p = os.path.join(f, 'hp_events.jsonl')
    if os.path.exists(p):
        for ln in open(p):
            try:
                e = json.loads(ln)
                if e.get('ip') == '10.0.0.1' and e.get('svc') == 'ftp':
                    ev['hp'].append(e['t'])
            except ValueError:
                pass
    p = os.path.join(f, 'real_ftp.log')
    if os.path.exists(p):
        for ln in open(p, errors='ignore'):
            m = re.search(r'\[I (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})\] 10\.0\.0\.1:\d+-\[\S*\] FTP session opened', ln)
            if m:
                ev['real'].append(time.mktime(time.strptime(m.group(1) + ' ' + m.group(2), '%Y-%m-%d %H:%M:%S')))
    if ev['real'] and ev['t0']:      # log server beresolusi detik & berzona waktu lokal: koreksi selisih zona (kelipatan 30 menit)
        off = float(np.median(ev['real'])) - ev['t0']
        if abs(off) > 1800:
            ev['real'] = [x - round(off / 1800) * 1800 for x in ev['real']]
    return ev


ef, en = events(TAG_FULL), events(TAG_NONE)
if ef and ef['t0'] and en and en['t0']:
    fig, axs = plt.subplots(2, 1, figsize=(6.4, 4.6), sharex=True)
    for ax, ev, ttl in ((axs[0], en, f'tanpa deception ({TAG_NONE})'), (axs[1], ef, f'dengan deception ({TAG_FULL})')):
        t0 = ev['t0']
        if ev['real']:
            x = np.sort(np.array(ev['real']) - t0)
            ax.step(x, np.arange(1, len(x) + 1), where='post', color='tab:red', label='sesi FTP ke server asli (kumulatif)')
        if ev['hp']:
            x = np.sort(np.array(ev['hp']) - t0)
            ax.step(x, np.arange(1, len(x) + 1), where='post', color='tab:green', label='kredensial tercatat di honeypot (kumulatif)')
        if ev['flag']:
            ax.axvline(ev['flag'] - t0, color='k', ls='--', lw=1, label=f'FLAG (t={ev["flag"] - t0:.2f} s)')
        if ev['redirect']:
            ax.axvline(ev['redirect'] - t0, color='tab:orange', ls=':', lw=1.2, label='pengalihan pertama')
        ax.set_title(ttl, fontsize=9); ax.set_ylabel('jumlah'); ax.grid(alpha=.3); ax.legend(fontsize=6.5, loc='upper left')
    axs[1].set_xlabel('waktu sejak skenario chain dimulai (s)')
    fig.tight_layout(); fig.savefig(f'{FIG}/fig6_garis_waktu.png', dpi=200); plt.close(fig)
    print(f'\ngaris waktu: {TAG_FULL}/chain_s{SEED:02d} vs {TAG_NONE}/chain_s{SEED:02d} -> fig6_garis_waktu.png')
else:
    print(f'\n(garis waktu dilewati: sesi chain_s{SEED:02d} untuk {TAG_FULL}/{TAG_NONE} tidak lengkap)')
print(f'\ngambar di {FIG}/')
