# An SDN-Enabled Dynamic Deception System with Automated Attacker Traffic Redirection to Honeypots

> WORKING DRAFT. Numbers come from the current logs; update after the missing sessions are run.
> [TODO] items must be completed by the authors. Verify every reference before citing.

## Abstract
We implement controller-orchestrated deception in SDN: decoy addresses answered by the controller,
multi-signal detection, and transparent 5-tuple NAT to a low-interaction honeypot. In a Mininet
testbed with 18 hosts, chained reconnaissance and brute-force attacks produced no FTP session on the
real server in 10 of 10 runs with the full system, against a mean of 71.9 sessions without defence.
A faster brute-force (16 threads) was flagged after about 10.6 s, so some sessions still reached the
real server. The 4-thread brute-force evaded detection in the single run available. No legitimate
host was flagged in the 10-minute cost sessions.

## 1. Introduction
[TODO: motivation and gap, with citations.]

Contributions: (1) SDN orchestration of decoys, ARP cloaking and transparent NAT; (2) multi-signal
detection with automated redirection; (3) a decoy-density model compared with emulation;
(4) evaluation of protection, cost and fingerprinting.

## 2. Related Work
[TODO: comparison table of at least 10 studies from 2021-2026.]

## 3. Threat Model and Design
The attacker is an internal host that scans and then brute-forces discovered services. It controls
neither controller nor switches. Legitimate users are assumed never to contact decoy addresses.
Flags come from: three decoy ARP contacts or one IP packet to a decoy; 20 distinct targets or 10
unused addresses in 10 s; or 40 new connections to ports 21/22/23 in 20 s. A flag lasts 600 s.
Flagged traffic is redirected with priority-100 rules; replies carry the original IP and MAC.

## 4. Analytical Model
With R real hosts, D decoys and random contact order: P_first = D/(D+R), and the expected number of
real hosts contacted before the k-th decoy is kR/(D+1). The model omits the scan detector.

## 5. Evaluation
Testbed: Mininet, Open vSwitch (OpenFlow 1.3), Ryu 4.34; star topology, 1 core and 6 edge switches.

Chained attack, 100 decoys, 10 runs per mode:

| Mode | FTP sessions on real server (mean) | Credentials captured (mean) |
|---|---|---|
| none | 71.9 | 0 |
| decoy (detect only) | 71.9 | 0 |
| redirect_only | 0 | 215.7 |
| full | 0 | 205.7 |

Fast brute-force, 10 runs: full mode allowed a mean of 18.2 sessions in total (2.1 timestamped after
the flag), against 287.2 without defence. redirect_only gave 17.4.

Model versus emulation (15 random scans per D): the first contact was a decoy in 0.40-0.60 of runs,
below the predicted 0.60-0.92. The unused-address detector often fires before the third decoy.

Cost (10 min legitimate traffic, 8 runs): mean response 67.3 ms (none) and 65.8 ms (full);
Mann-Whitney p = 1.

Fingerprinting (10 runs): median ping RTT was 18.1 ms for real hosts and 1.9 ms for decoys; a single
threshold separated them with 0.88 balanced accuracy. With an added random reply delay the balanced
accuracy fell to 0.61.

## 6. Discussion and Conclusion
Redirection alone protected the server as well as the full system in these scenarios. The current
data therefore show no clear added protection from decoys, which the authors should discuss openly.
Limitations: low-rate brute-force evasion, uniform low-interaction decoys,
timing fingerprint, dropped pre-flag connections, emulation only, 156 effective decoys at D=200.

## Data Availability
[TODO: repository URL and Zenodo DOI.]

## References (from the course module, not yet verified)
1. L. Spitzner, Honeypots: Tracking Hackers. Addison-Wesley, 2002.
2. N. Provos, "A virtual honeypot framework," USENIX Security, 2004.
3. C. Wang and Z. Lu, "Cyber deception: Overview and the road ahead," IEEE Security & Privacy, 2018.
4. J. Pawlick, E. Colbert, and Q. Zhu, "A game-theoretic taxonomy and survey of defensive deception," ACM Computing Surveys, 2019.
5. S. Achleitner et al., "Cyber deception: Virtual networks to defend insider reconnaissance," MIST, 2016.
6. W. Han et al., "HoneyMix: Toward SDN-based intelligent honeynet," SDN-NFV Security, 2016.
7. B. E. Strom et al., "MITRE ATT&CK: Design and philosophy," MITRE, 2018.
8. J. H. Jafarian, E. Al-Shaer, and Q. Duan, "OpenFlow random host mutation," HotSDN, 2012.
[TODO: at least 27 more, mostly 2021-2026.]
