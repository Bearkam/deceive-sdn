from topo_info import loc, host_at
from scan_detect import ScanDetector

assert all(host_at(*loc(n)[:2]) == n for n in range(1, 19))     # loc dan host_at saling invers
d = ScanDetector(window=10, max_targets=20, max_misses=10)
print([d.observe('10.0.0.1', f'10.1.0.{i}', miss=True, now=i * 0.1) for i in range(12)][8:11])
