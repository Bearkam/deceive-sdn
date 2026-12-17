import numpy as np


def simulate(R=18, D=100, k=3, order='random', runs=20000, seed=0):
    rng = np.random.default_rng(seed)
    first, exposed = 0, []
    for _ in range(runs):
        seq = rng.permutation(R + D) if order == 'random' else np.arange(R + D)
        decoy = seq >= R
        first += decoy[0]
        exposed.append((~decoy[:np.flatnonzero(decoy)[k - 1]]).sum())
    return first / runs, float(np.mean(exposed))


if __name__ == '__main__':
    R, k = 18, 3
    for D in [25, 50, 100, 200]:
        pf, ex = simulate(R, D, k)
        print(f'D={D:3d}: P(kontak pertama decoy)={pf:.3f} (rumus {D / (D + R):.3f}), '
              f'host nyata terekspos={ex:.2f} (rumus {k * R / (D + 1):.2f}), '
              f'urut={simulate(R, D, k, "sequential", runs=1)[1]:.0f}')
