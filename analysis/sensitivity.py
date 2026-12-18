import numpy as np
from decoy_model_ext import simulate, REAL

SEQ = [a for a in range(2, 256)]


def sequential(D, k=3, m=10, T=20):
    decoys = set(range(100, min(256, 100 + D)))
    r = d = miss = n = 0
    for a in SEQ:
        n += 1
        if a in REAL:
            r += 1
        else:
            miss += 1
            d += a in decoys
        if d >= k or miss >= m or n >= T:
            break
    return r


if __name__ == '__main__':
    Ds = [0, 25, 50, 100, 200]
    print('A. Acak: host nyata terekspos (rata-rata), variasi k dan m, T=20')
    print('   k  m | ' + ' '.join(f'D={D:<4d}' for D in Ds))
    for k in [1, 2, 3, 5]:
        for m in [5, 10, 20]:
            row = [simulate(D, k=k, m=m, T=20, runs=5000)[0] for D in Ds]
            print(f'   {k}  {m:2d} | ' + ' '.join(f'{x:6.2f}' for x in row))
    print()
    print('B. Berurutan: host nyata terekspos, variasi T (m=10, k=3), D=100')
    for T in [5, 10, 15, 20, 30, 40]:
        print(f'   T={T:2d}: {sequential(100, T=T)}')
    print()
    print('C. Berurutan: variasi m (T=40, k=3), D=100')
    for m in [3, 5, 10, 20]:
        print(f'   m={m:2d}: {sequential(100, m=m, T=40)}')
