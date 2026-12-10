EDGES, HPE, CORE = 6, 3, 1
def loc(n):
	"""Host n -> (dpid switch edge, port, MAC, IP asli). Sesuai penamaan di topo.py."""
	return (n-1) // HPE + 2, (n - 1) % HPE + 2, f'00:00:00:00:00:{n:02x}', f'10.0.0.{n}'

def host_at(dpid, port):
    """(dpid edge, port) -> nomor host, atau None jika bukan port host (uplink/core)."""
    if 2 <= dpid <= EDGES + 1 and 2 <= port <= HPE + 1:
        return (dpid - 2) * HPE + (port - 1)
    return None


def core_port(dpid_edge):
    """Port s1 yang menuju switch edge tertentu (link edge ditambahkan berurutan ke s1)."""
    return dpid_edge - 1
