import sys

path = sys.argv[1] if len(sys.argv) > 1 else 'deceive.py'
s = open(path).read()

edits = [
    ("import os, time\n",
     "import math, os, random, time\n"),
    ("from ryu.controller import ofp_event\n",
     "from ryu.controller import ofp_event\nfrom ryu.lib import hub\n"),
    ("N_DECOY = int(os.environ.get('N_DECOY', 100))\n",
     "N_DECOY = int(os.environ.get('N_DECOY', 100))\n"
     "DELAY_MED = float(os.environ.get('DECOY_DELAY_MS', 0)) / 1000.0\n"
     "DELAY_SIGMA = float(os.environ.get('DECOY_DELAY_SIGMA', 0.9))\n"),
    ("                                  dst_mac=a.src_mac, dst_ip=src))\n",
     "                                  dst_mac=a.src_mac, dst_ip=src),\n"
     "                          delay=self.decoy_delay() if is_decoy else 0.0)\n"),
    ("                                        csum=0, data=ic.data))\n",
     "                                        csum=0, data=ic.data),\n"
     "                              delay=self.decoy_delay() if to_decoy else 0.0)\n"),
    ("    def send_raw(self, dp, port, *protocols):\n",
     "    def decoy_delay(self):\n"
     "        if DELAY_MED <= 0:\n"
     "            return 0.0\n"
     "        return max(0.0, random.lognormvariate(math.log(DELAY_MED), DELAY_SIGMA) - 0.002)\n"
     "\n"
     "    def later(self, delay, dp, msg):\n"
     "        hub.sleep(delay)\n"
     "        dp.send_msg(msg)\n"
     "\n"
     "    def send_raw(self, dp, port, *protocols, delay=0.0):\n"),
    ("        dp.send_msg(p.OFPPacketOut(datapath=dp, buffer_id=o.OFP_NO_BUFFER, in_port=o.OFPP_CONTROLLER,\n"
     "                                   actions=[p.OFPActionOutput(port)], data=r.data))\n",
     "        msg = p.OFPPacketOut(datapath=dp, buffer_id=o.OFP_NO_BUFFER, in_port=o.OFPP_CONTROLLER,\n"
     "                             actions=[p.OFPActionOutput(port)], data=r.data)\n"
     "        if delay > 0:\n"
     "            hub.spawn(self.later, delay, dp, msg)\n"
     "        else:\n"
     "            dp.send_msg(msg)\n"),
]
for old, new in edits:
    n = s.count(old)
    if n != 1:
        sys.exit(f'GAGAL: potongan kode ditemukan {n} kali (harus 1):\n{old}')
    s = s.replace(old, new, 1)
open(path, 'w').write(s)
print('patch diterapkan:', len(edits), 'perubahan')
