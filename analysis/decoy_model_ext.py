import numpy as np

REAL = set(range(2, 19))
ADDRS = [a for a in range(256) if a != 1]


def simulate(D, k=3, m=10, T=20, runs=20000, seed=0):
    rng = np.random.default_rng(seed)
    decoys = set(range(100, min(256, 100 + D)))
    exposed, trig = [], {'decoy': 0, 'kosong': 0, 'target': 0}
    for _ in range(runs):
        r = d = miss = n = 0
        why = None
        for a in rng.permutation(ADDRS):
            n += 1
            if a in REAL:
                r += 1
            else:
                miss += 1
                d += a in decoys
            if d >= k:
                why = 'decoy'
            elif miss >= m:
                why = 'kosong'
            elif n >= T:
                why = 'target'
            if why:
                break
        exposed.append(r)
        trig[why] += 1
    return float(np.mean(exposed)), {x: v / runs for x, v in trig.items()}


if __name__ == '__main__':
    for D in [0, 25, 50, 100, 200]:
        ex, trig = simulate(D)
        efektif = len(set(range(100, min(256, 100 + D))))
        pemicu = ' '.join(f'{x}={v:.2f}' for x, v in trig.items())
        print(f'D={D:3d} (efektif {efektif:3d}): host nyata terekspos={ex:.2f}  pemicu: {pemicu}')
