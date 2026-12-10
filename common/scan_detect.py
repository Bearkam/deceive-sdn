import time
from collections import defaultdict, deque


class ScanDetector:
    """Menandai sumber yang, dalam jendela W detik, menghubungi >= max_targets tujuan berbeda
    atau >= max_misses alamat yang tidak berpenghuni."""
    def __init__(self, window=10.0, max_targets=20, max_misses=10):
        self.W, self.max_targets, self.max_misses = window, max_targets, max_misses
        self.ev = defaultdict(deque)                     # sumber -> deque (waktu, tujuan, meleset)

    def observe(self, src, target, miss=False, now=None):
        now = time.time() if now is None else now
        q = self.ev[src]
        q.append((now, target, bool(miss)))
        while q and q[0][0] < now - self.W:
            q.popleft()
        targets = {t for _, t, _ in q}
        misses = sum(m for _, _, m in q)
        return len(targets) >= self.max_targets or misses >= self.max_misses
