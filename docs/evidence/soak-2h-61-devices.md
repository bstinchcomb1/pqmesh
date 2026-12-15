# pqmesh soak report

2.00 h of soak after start-up. Devices: control + 10 servers + 56 appliances enrolled over the run (5G emulated, carrier NAT). Key rotation accelerated (see soak.log).

## Traffic checks

| Check | Total | Counted | Passed | Pass rate | Excluded (inside a failure window) |
|---|---|---|---|---|---|
| admin | 1591 | 1515 | 1515 | 100.00% | 76 (of which passed: 61) |
| og-out | 1591 | 1269 | 1269 | 100.00% | 322 (of which passed: 215) |
| srv | 1591 | 1506 | 1506 | 100.00% | 85 (of which passed: 78) |
| ctl | 1591 | 1534 | 1534 | 100.00% | 57 (of which passed: 37) |
| **all** | 6364 | 5824 | 5824 | **100.000%** | |

## Injected failures and recovery

| Failure | Count | Recovered | Median s | p95 s | Max s | Not recovered |
|---|---|---|---|---|---|---|
| acl | 24 | - | - | - | - | 0 |
| churn | 6 | - | - | - | - | 0 |
| control-restart | 1 | 1 | 1 | 1 | 1 | 0 |
| crash-agent | 6 | 6 | 0 | 0 | 0 | 0 |
| crash-charon | 6 | 6 | 0 | 2 | 2 | 0 |
| enrol | 6 | 6 | 2 | 7 | 7 | 0 |
| fwreload | 5 | 5 | 1 | 3 | 3 | 0 |
| outage | 25 | 25 | 15 | 35 | 43 | 0 |
| reattach | 7 | 7 | 2 | 3 | 3 | 0 |
| renew | 10 | - | - | - | - | 0 |

Recovery is timed from the end of the failure (outage, re-attach) or from the injection (crashes, enrolment), until a ping through the tunnel answers. Outages last 60-120 s and the carrier NAT mapping is deleted 35 s in, so every outage ends with a NAT re-mapping.

## Memory, file handles, threads (leak check)

| Process | Instances judged | Median RSS change | Max RSS change | Max fd change |
|---|---|---|---|---|
| charon | 58 | +0.67 MB | +2.08 MB | +0 |
| pqmesh-control | 1 | -3.66 MB | -3.66 MB | +0 |
| pqmeshd | 58 | +0.11 MB | +0.37 MB | +0 |

Compared: median of the first hour against the median of the last 15 minutes, per process that ran the whole time. Flagged as a possible leak: RSS up more than 8 MB and 25%, or more than 20 extra file handles.

Possible leaks: none

Container restarts: 13 (injected crashes: 13; devices removed by churn also count once).

IKE SAs established on the control node: 13-65 during the run.

## Compliance at the end

61 of 61 devices COMPLIANT (pqverify).

## 5G data per appliance

Median 1.8 MB/hour, max 13.9 MB/hour, including the checks' own pings and 24x faster key rotation, so this is far above a real idle appliance (see the simulator's measured budget).

## Verdict

**PASS**: pass rate 100.000% (needs 99.5%), 0 failures not recovered within 150 s, 0 possible leaks, 0 non-compliant devices.
