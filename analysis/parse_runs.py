"""Tahap 10 - parser seluruh sesi eksperimen -> metrik per sesi, ringkasan (rerata +- CI95), uji statistik, gambar.
Jalankan dari folder analysis/:  python3 parse_runs.py   (hasil: ../experiments/ringkasan_sesi.csv, ../paper/fig/*.png)"""
import csv, glob, json, math, os, re, statistics, sys, time
from collections import defaultdict
from scipy import stats as st

# real_ftp.log memakai waktu lokal mesin eksperimen (UTC+7)
os.environ['TZ'] = os.environ.get('LOG_TZ', 'Asia/Jakarta')
time.tzset()
ROOT = '../experiments'
FIG = '../paper/fig'
ATT = {'scan': 1, 'scan_rand': 1, 'chain': 1, 'stealth': 4, 'bfa': 7, 'bfa_fast': 7}
ARP = re.compile(r'^ARP src=(\S+) tgt=10\.0\.0\.(\d+) ')
FLAGL = re.compile(r'^FLAG src=(\S+) alasan=(\S+) t=([\d.]+)')
OPEN = re.compile(r'\[I (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})\] (10\.0\.0\.\d+):\d+-\[\S*\] FTP session opened')
R_HOSTS = set(range(1, 19))


def load_runs():
    runs = {}
    p = os.path.join(ROOT, 'runs.csv')
    if os.path.exists(p):
        for r in csv.reader(open(p)):
            if len(r) >= 5:
                try:
                    runs[(r[0], r[1], int(r[2]))] = (float(r[3]), float(r[4]))
                except ValueError:
                    pass
    return runs


def lines(path):
    return open(path, errors='ignore').read().splitlines() if os.path.exists(path) else []


def session(folder, runs):
    tag = os.path.basename(os.path.dirname(folder))
    name = os.path.basename(folder)
    sc, seed = name.rsplit('_s', 1)
    seed = int(seed)
    att = ATT.get(sc)
    row = dict(tag=tag, scenario=sc, seed=seed)
    t0 = runs.get((tag, sc, seed), (None, None))[0]
    ryu = lines(os.path.join(folder, 'ryu.log'))
    attip = f'10.0.0.{att}' if att else None
    flag_t = None
    flags = []
    seen = set()
    for ln in ryu:
        m = FLAGL.match(ln)
        if m:
            flags.append((m.group(1), m.group(2), float(m.group(3))))
            if m.group(1) == attip and flag_t is None:
                flag_t = float(m.group(3))
            continue
        m = ARP.match(ln)
        if m and m.group(1) == attip and flag_t is None and int(m.group(2)) in R_HOSTS - {att}:
            seen.add(int(m.group(2)))
    row['n_flag'] = len(flags)
    row['salah_flag'] = sum(1 for ip, _, _ in flags if ip not in {'10.0.0.1', '10.0.0.4', '10.0.0.7', '10.0.0.17'})
    row['t_deteksi'] = (flag_t - t0) if (flag_t and t0) else None
    row['alasan'] = next((a for ip, a, _ in flags if ip == attip), '')
    row['terekspos'] = len(seen) if sc in ('scan', 'scan_rand', 'chain') and ryu else None
    # percobaan ke server asli
    n_all = n_post = 0
    for ln in lines(os.path.join(folder, 'real_ftp.log')):
        m = OPEN.search(ln)
        if m and attip and m.group(3) == attip:
            n_all += 1
            ts = time.mktime(time.strptime(m.group(1) + ' ' + m.group(2), '%Y-%m-%d %H:%M:%S'))
            if flag_t is not None and ts >= int(flag_t):
                n_post += 1
    row['sesi_asli'] = n_all if attip else None
    row['sesi_asli_pasca_flag'] = n_post if attip else None
    # honeypot
    ev = []
    for ln in lines(os.path.join(folder, 'hp_events.jsonl')):
        try:
            e = json.loads(ln)
            if attip and e.get('ip') == attip:
                ev.append(e)
        except ValueError:
            pass
    row['kredensial_hp'] = sum(1 for e in ev if e.get('svc') == 'ftp') if attip else None
    row['lama_keterlibatan'] = (max(e['t'] for e in ev) - min(e['t'] for e in ev)) if len(ev) > 1 else None
    # kemurnian hasil pindai
    up = []
    for ln in lines(os.path.join(folder, 'scan_sn.txt')):
        m = re.search(r'Host: 10\.0\.0\.(\d+) .*Status: Up', ln)
        if m:
            up.append(int(m.group(1)))
    up = set(up)
    row['host_hidup'] = len(up) if up else None
    row['kemurnian'] = (len(up & R_HOSTS) / len(up)) if up else None
    # biaya (svc.log, cpu.txt)
    v, ts = [], []
    for ln in lines(os.path.join(folder, 'svc.log')):
        p = ln.split()
        if len(p) == 2:
            try:
                ts.append(float(p[0])); v.append(float(p[1]))
            except ValueError:
                pass
    if len(v) > 5:
        s = sorted(v)
        row['svc_rata_ms'] = 1000 * statistics.mean(v)
        row['svc_p95_ms'] = 1000 * s[max(0, int(0.95 * len(s)) - 1)]
        row['svc_lambat'] = sum(x > 1 for x in v)
        row['svc_laju'] = len(v) / (ts[-1] - ts[0]) if ts[-1] > ts[0] else None
    cpu = os.path.join(folder, 'cpu.txt')
    if os.path.exists(cpu):
        p = open(cpu).read().split()
        if len(p) == 2 and float(p[0]) > 0:
            row['cpu_pct'] = 100 * float(p[1]) / float(p[0])
    return row


def ci(v):
    v = [x for x in v if x is not None and not (isinstance(x, float) and math.isnan(x))]
    if not v:
        return None
    m = statistics.mean(v)
    if len(v) < 2:
        return m, 0.0, len(v)
    h = st.t.ppf(0.975, len(v) - 1) * statistics.stdev(v) / math.sqrt(len(v))
    return m, h, len(v)


def fmt(c):
    return '-' if c is None else f'{c[0]:.2f} +- {c[1]:.2f} (n={c[2]})'


def main():
    runs = load_runs()
    rows = []
    for f in sorted(glob.glob(f'{ROOT}/*/*_s[0-9]*')):
        if not os.path.isdir(f) or os.path.basename(os.path.dirname(f)).startswith('_'):
            continue
        rows.append(session(f, runs))
    cols = ['tag', 'scenario', 'seed', 't_deteksi', 'alasan', 'terekspos', 'n_flag', 'salah_flag', 'sesi_asli',
            'sesi_asli_pasca_flag', 'kredensial_hp', 'lama_keterlibatan', 'host_hidup', 'kemurnian',
            'svc_rata_ms', 'svc_p95_ms', 'svc_lambat', 'svc_laju', 'cpu_pct']
    with open(f'{ROOT}/ringkasan_sesi.csv', 'w', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction='ignore')
        w.writeheader()
        w.writerows(rows)
    print(f'{len(rows)} sesi dibaca -> experiments/ringkasan_sesi.csv')

    g = defaultdict(list)
    for r in rows:
        g[(r['tag'], r['scenario'])].append(r)
    metrics = ['t_deteksi', 'terekspos', 'sesi_asli', 'sesi_asli_pasca_flag', 'kredensial_hp', 'lama_keterlibatan',
               'kemurnian', 'svc_rata_ms', 'svc_p95_ms', 'cpu_pct', 'salah_flag']
    print('\n=== Ringkasan per (konfigurasi, skenario): rerata +- CI95 ===')
    for key in sorted(g):
        if key[1] == 'stealth':
            continue
        print(f'-- {key[0]} / {key[1]} (n sesi={len(g[key])})')
        for m in metrics:
            c = ci([r.get(m) for r in g[key]])
            if c:
                print(f'   {m:22s} {fmt(c)}')

    print('\n=== D2: uji Mann-Whitney vs d2_full (skenario chain dan bfa_fast) ===')
    for sc in ('chain', 'bfa', 'bfa_fast'):
        base = [r['sesi_asli_pasca_flag'] for r in g.get(('d2_full', sc), []) if r['sesi_asli_pasca_flag'] is not None]
        base_all = [r['sesi_asli'] for r in g.get(('d2_full', sc), []) if r['sesi_asli'] is not None]
        for tag in ('d2_none', 'd2_decoy', 'd2_redirect_only'):
            oth = [r['sesi_asli'] for r in g.get((tag, sc), []) if r['sesi_asli'] is not None]
            if len(oth) >= 3 and len(base_all) >= 3:
                try:
                    u = st.mannwhitneyu(oth, base_all, alternative='two-sided')
                    print(f'   {sc:9s} {tag:17s} vs d2_full: sesi ke server asli median {statistics.median(oth):.0f} vs '
                          f'{statistics.median(base_all):.0f}, U={u.statistic:.1f}, p={u.pvalue:.4g}')
                except ValueError as e:
                    print(f'   {sc} {tag}: {e}')
        if base:
            print(f'   {sc:9s} d2_full: sesi asli pasca-FLAG = {base} (hipotesis RQ2: semuanya 0)')

    print('\n=== D3: biaya (10 menit trafik sah) ===')
    for tag in ('d3_none', 'd3_decoy', 'd3_redirect_only', 'd3_full'):
        rs = g.get((tag, 'none'), [])
        if rs:
            print(f'   {tag:17s} rata={fmt(ci([r.get("svc_rata_ms") for r in rs]))} ms | '
                  f'p95={fmt(ci([r.get("svc_p95_ms") for r in rs]))} ms | cpu={fmt(ci([r.get("cpu_pct") for r in rs]))} % | '
                  f'FLAG salah total={sum(r["salah_flag"] for r in rs)} dari {sum(r["n_flag"] for r in rs)} FLAG')
    base = [r['svc_rata_ms'] for r in g.get(('d3_none', 'none'), []) if r.get('svc_rata_ms')]
    full = [r['svc_rata_ms'] for r in g.get(('d3_full', 'none'), []) if r.get('svc_rata_ms')]
    if len(base) >= 3 and len(full) >= 3:
        u = st.mannwhitneyu(base, full, alternative='two-sided')
        print(f'   waktu respons none vs full: U={u.statistic:.1f}, p={u.pvalue:.4g}')

    print('\n=== D5: overhead kontroler vs jumlah decoy (skenario chain) ===')
    for nd, tag in ((50, 'd5_d50'), (100, 'd5_d100'), (200, 'd5_d200')):
        rs = g.get((tag, 'chain'), [])
        if rs:
            print(f'   D={nd:3d} ({tag}): cpu={fmt(ci([r.get("cpu_pct") for r in rs]))} % | '
                  f't_deteksi={fmt(ci([r.get("t_deteksi") for r in rs]))} s | '
                  f'svc p95={fmt(ci([r.get("svc_p95_ms") for r in rs]))} ms')

    # ---------- gambar ----------
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
        from decoy_model import simulate
    except Exception as e:
        print('\n(gambar dilewati:', e, ')')
        return
    os.makedirs(FIG, exist_ok=True)
    # Gbr 1: host nyata terekspos vs D
    pts = []
    for key in g:
        m = re.fullmatch(r'full_d(\d+)', key[0])
        if m and key[1] == 'scan_rand':
            c = ci([r['terekspos'] for r in g[key]])
            if c:
                pts.append((int(m.group(1)), c))
    pts.sort()
    if pts:
        Ds = [p[0] for p in pts]
        fig, ax = plt.subplots(figsize=(5.2, 3.6))
        ax.errorbar(Ds, [p[1][0] for p in pts], yerr=[p[1][1] for p in pts], fmt='o-', capsize=3, label='emulasi (rerata, CI95)')
        Dm = [d for d in Ds if d > 0]
        ax.plot(Dm, [simulate(18, min(d, 156), 3, 'random', runs=3000)[1] for d in Dm], 's--', label='Monte Carlo (k=3)')
        xs = sorted(set(Dm + [25, 50, 100, 200]))
        ax.plot(xs, [3 * 18 / (min(d, 156) + 1) for d in xs], ':', label='rumus 3R/(D+1)')
        sq = [(int(k[0][6:]), ci([r['terekspos'] for r in v])) for k, v in g.items()
              if re.fullmatch(r'full_d\d+', k[0]) and k[1] == 'scan']
        sq = sorted((d, c) for d, c in sq if c)
        if sq:
            ax.errorbar([d for d, _ in sq], [c[0] for _, c in sq], yerr=[c[1] for _, c in sq], fmt='^-', capsize=3,
                        label='emulasi, berurutan')
        ax.set_xlabel('jumlah decoy D (D=200: efektif 156)'); ax.set_ylabel('host nyata terekspos'); ax.legend(); ax.grid(alpha=.3)
        fig.tight_layout(); fig.savefig(f'{FIG}/fig1_terekspos_vs_D.png', dpi=200); plt.close(fig)
    # Gbr 2: waktu deteksi per konfigurasi (chain)
    labs, data = [], []
    for tag in ('d2_decoy', 'd2_redirect_only', 'd2_full'):
        v = [r['t_deteksi'] for r in g.get((tag, 'chain'), []) if r['t_deteksi'] is not None]
        if v:
            labs.append(tag[3:]); data.append(v)
    if data:
        fig, ax = plt.subplots(figsize=(4.8, 3.4))
        ax.boxplot(data, tick_labels=labs); ax.set_ylabel('waktu deteksi (s)'); ax.grid(alpha=.3)
        fig.tight_layout(); fig.savefig(f'{FIG}/fig2_waktu_deteksi.png', dpi=200); plt.close(fig)
    # Gbr 3: sesi ke server asli vs kredensial di honeypot
    tags = [t for t in ('d2_none', 'd2_decoy', 'd2_redirect_only', 'd2_full') if g.get((t, 'chain'))]
    if tags:
        fig, ax = plt.subplots(figsize=(5.4, 3.6))
        x = range(len(tags))
        a = [ci([r['sesi_asli'] for r in g[(t, 'chain')]]) for t in tags]
        b = [ci([r['kredensial_hp'] for r in g[(t, 'chain')]]) for t in tags]
        ax.bar([i - .2 for i in x], [c[0] if c else 0 for c in a], .4, yerr=[c[1] if c else 0 for c in a], label='sesi ke server asli')
        ax.bar([i + .2 for i in x], [c[0] if c else 0 for c in b], .4, yerr=[c[1] if c else 0 for c in b], label='kredensial di honeypot')
        ax.set_xticks(list(x)); ax.set_xticklabels([t[3:] for t in tags]); ax.legend(); ax.grid(alpha=.3, axis='y')
        fig.tight_layout(); fig.savefig(f'{FIG}/fig3_asli_vs_honeypot.png', dpi=200); plt.close(fig)
    print(f'\ngambar tersimpan di {FIG}/')


if __name__ == '__main__':
    main()
