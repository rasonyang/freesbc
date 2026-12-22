# Performance

Capacity numbers for FreeSBC from the formal three-host run of issue #109 (2026-10-18, with the 8 hour soak ending 2026-10-19), with the method and harness in [`test/perf/`](../test/perf/README.md) so anyone can repeat it. The run reports are the [day report](https://github.com/rasonyang/freesbc/issues/109#issuecomment-6249040280) and the [soak report](https://github.com/rasonyang/freesbc/issues/109#issuecomment-6256238968) on #109.

All figures were measured on the rig below; anything derived is marked so. A figure is either a **knee** (the first step that failed the pass criteria) or a **lower bound**: the ladder ended because the load generator, the switch or the prescribed range ran out before FreeSBC did. The tables say which. Nothing here is a promise.

## Summary

FreeSBC on one cloud VM (4 vCPU = 2 physical cores + HT, 7.4 GiB usable), real NICs, SIPp generators and switch on separate hosts.

| What | Result | Kind | Limit that ended the ladder |
|---|---|---|---|
| Concurrent G.711 calls, media anchored on both legs | **5000** (CPU 310 of 400, 500.6k pps / 668 Mbit/s each way, RSS 373 MB) | knee at the 80% CPU line (320) | 5500: CPU 337 and the generator at 94% of a core |
| Soak, 8 h at 3500 concurrent (70% of 5000) | **PASS**: 432000 calls, 0 failed, no growth | measured | none |
| Call setup, client to switch (no media, 2 s calls) | **2250 CPS** | lower bound (one generator source IP) | 2500: `503 early_cap`, 64 unanswered INVITEs per public source |
| Call setup, carrier to switch | **3500 CPS** loss-free | knee for loss-free; failures only at 5000 | kernel receive drops on both UDP SIP sockets from 3750 CPS: GC mark phases keep each socket's one read loop off the CPU |
| Call setup, switch to carrier | **3250 CPS** | knee | 3500: carrier-leg timeouts (0.204% failed) |
| Registrations held / refresh rate | **19000** held (binding cap 20000); refresh **20000 REGISTER/s or more** at 13% of the CPU | lower bound (range top) | none; the ladder ended at 20000/s |
| WebRTC (ICE-Lite + DTLS-SRTP over ws/wss) | **100 DTLS handshakes/s or more**, **600 concurrent SRTP calls or more** | lower bound (generator-limited) | one `webrtcload` process at 100% (150/s) and 126% (800 calls) of a core |
| FreeSWITCH 1.10.0 as the switch | **3000 concurrent calls or more** (CPU 211); **1500 CPS or more**; 5000 registrations | lower bound (range top, switch-limited) | 3000 is the top of the range; at 1500 CPS FreeSWITCH used 6.6 of its 8 vCPU |
| Latency added by FreeSBC (1000 concurrent) | **below 1 ms** | measured | below the resolution of SIPp's mean (3.0 ms both ways) |

* **Competitor scenario** (1000 concurrent G.711 calls held 600 s, 50 CPS, SIPp switch): PASS on all four vCPU, on two and on one. 0 of 2000 calls failed in each. Process CPU 64 / 52 / 40 (100 = one vCPU), RSS about 120 MB (the competitor's published figure is 1730 MB), RTP tx/rx 1.0000, probe loss 0.000%, jitter mean 0.47 ms (p99 1.72 ms). One vCPU of this box carries that test.
* The CPS knees are with sipgo v1.6.0 and 4 MiB UDP SIP socket buffers; the request is now 8 MiB, not yet measured on these hosts. The signaling knees are not CPU limits: FreeSBC was at 33 to 48% average CPU at all three.
* Media is cheap in memory and linear in CPU: about 1600 concurrent calls per vCPU. The media path is syscall-bound (about 70% of CPU flat in `sendto`/`recvfrom`); there is one socket per leg, so batching would cut few syscalls.

## Sizing guide

Figures marked (derived) are arithmetic on the measurements. The rig's CPU convention is 100 = one vCPU, and the pass line is 80% of the cores (320 of 400).

| Dimension | Planning figure | Basis |
|---|---|---|
| Concurrent calls with media | about 1600 per vCPU, 5000 on 4 vCPU at 80% (derived: about 0.062 vCPU per 100 calls) | M02; CPU grows linearly from 250 calls (20) to 5000 (310) |
| Call setup rate | about 2250 CPS (client, lower bound) / 3500 (carrier in) / 3250 (carrier out) on 4 vCPU, with the average CPU at 33 to 48% | M01 |
| Memory per sustained CPS | **about 1.25 MB** and about 44 goroutines per CPS (2 s calls, measured 1000 to 3500 CPS; flat across the range) | M07 |
| Memory per concurrent media call | about 0.07 MB (derived: 373 MB RSS at 5023 calls, includes the baseline) | M02 |
| Memory per held registration | about 7.4 KB of RSS | M04 |
| Registrations | 19000 held; the cap is 20000 | M04 |
| CPU on the signaling path | about half in sipgo's transaction layer, 15 to 25% GC | M07 profiles |
| RTP ports and sessions | the default `rtp: 20000-29999` is 5000 port pairs per plane, and `shield.max_sessions` defaults to that pair count, so a default config admits about 5000 calls; widen `rtp` (and `max_sessions` with it) above that | config; the rig used `rtp: 10000-59999` and `max_sessions: 25000`, so neither was the limit |

* **RAM** (derived): `RSS ≈ 1.25 MB x CPS + 0.07 MB x concurrent calls + about 50 MB`. The CPS term dominates: at 3500 CPS carrier-in RSS was 4.6 GB, while 5000 concurrent calls held in steady state used 373 MB. The 1.25 MB was measured before the `drainAcks` 2xx bound (see below), so treat it as an upper figure. At the 5000 CPS step carrier-in RSS reached **5.8 GB** (5832 MB) on this 7.4 GiB host, so a CPS-driven box needs about **1.2 GB of RAM per 1000 CPS** plus headroom.
* **Calls per second are not calls held.** A call that lasts 2 s and one that lasts 240 s cost the same per call setup; the 32 s the state outlives the call is what sets the memory (see below).
* **A lower bound is not a ceiling.** Client call setup (one source IP), registrations, WebRTC and the FreeSWITCH figures are where the rig stopped, not FreeSBC. Plan with them as floors.
* The CPS figures are for UDP signaling and one carrier or client source per run. A carrier source is exempt from the 64-unanswered cap; a client source is not.

### Memory, CPS and GOMEMLIMIT

Memory at a sustained call rate is set by state that outlives each call by a fixed time, not by concurrent calls. sipgo keeps every UDP server transaction for up to 64*T1 = 32 s after its final response (RFC 3261 Timer J for non-INVITE, Timer L after an INVITE 2xx, Timer H otherwise); stream transports (tcp, tls, ws, wss) end theirs at once. The edge's `drainAcks` adds one small goroutine per INVITE: for 8 s after a 2xx (`ack2xxDrainWait`), otherwise until the transaction ends.

Measured on the three hosts, before `drainAcks` was bounded at 8 s: about 1.25 MB of RSS per sustained CPS (1.22 to 1.31 carrier-in, 1.30 to 1.61 client) and about 44 goroutines, 31.7 of them `drainAcks`.

* It is per-call state held for a fixed time, not a leak: goroutines return to about 33 after each run. At 2025 CPS 1168 MB of heap was in use, mostly sipgo's retained messages.
* The 8 s bound cut goroutines from 32.1 to 8.1 and stacks from 72.5 to 25.4 KiB per CPS in a local before/after run (200 CPS, clients and switch in the same process, so only the ratio counts); heap was unchanged. It is not yet measured on the three hosts.

**GOMEMLIMIT.** The rig ran with `GOMEMLIMIT=6GiB` on the 7.4 GiB host (about 80%). Without a limit the Go runtime lets the heap grow to about twice the live heap (GOGC=100) before collecting; a limit makes the GC collect harder near it, trading CPU for memory. Signaling at these rates was not CPU-bound, so that trade is cheap.

- Set it to about 80 to 90% of the memory the process may use: the container or cgroup limit (`MemoryMax=`, `--memory`), or the host's RAM minus what else runs there. Leave GOGC at its default.
- Measured: an 8 GiB-class host (7.4 GiB usable) with `GOMEMLIMIT=6GiB` reached 5.8 GB RSS at 5000 CPS carrier-in without being killed, and 4.58 GB at 3500 CPS with `gcAssistAlloc` visible. Size RAM for the CPS you expect with that curve, not for concurrent calls.
- It is a soft limit. It counts goroutine stacks, which the GC cannot reclaim, and the live heap cannot be freed either. When live heap plus stacks approach the limit, the GC runs nearly continuously, and past it the process keeps growing and the OOM killer still ends it. Keep at least 30 to 50% headroom over the expected live heap.
- Watch `process_resident_memory_bytes`, `go_memstats_heap_inuse_bytes`, `go_goroutines` and the GC CPU share (`go_gc_*` series) on `/metrics` under load.
- systemd: `Environment=GOMEMLIMIT=3600MiB` next to `MemoryMax=4G` (commented example in `packaging/freesbc.service`). Docker: `--memory 8g -e GOMEMLIMIT=7GiB`.

## Method and topology (three-host run)

Three separate cloud VMs with real NICs on two subnets of one private network (public side and private side), all Ubuntu 24.04, kernel 6.8.

| Role | CPU and memory |
|---|---|
| FreeSBC | Intel Xeon 6982P-C, 4 vCPU = 2 cores + HT, 7.4 GiB usable |
| Load generator (SIPp UAC, `webrtcload`) | AMD EPYC 9T24, 8 vCPU, 15 GiB |
| Switch (SIPp UAS with `-rtp_echo`, or FreeSWITCH for M06) | Intel Xeon 6982P-C, 8 vCPU, 15 GiB |

* FreeSBC: v0.5.0, measured at commit `c7f2d3c` (product code is identical to the v0.5.0 tag; the tag adds only the harness changes of #236 and docs), Go 1.27.2, sipgo v1.6.0, `GOMAXPROCS` at the default (the core-count rounds for M03 restrict the cores instead), `GOMEMLIMIT=6GiB`. `net.core.rmem_max` and `rmem_default` are 8 MiB on all three hosts, so the 4 MiB request of that version is granted in full. SIPp 3.6.1 with `rtp_stream` (a thread pool; `play_pcap_audio` spawns a thread and socket per call and collapses the generator). FreeSWITCH 1.10.0 for M06.
* The switch is a SIPp UAS that answers instantly and echoes RTP, so no switch is the bottleneck, except in M06, where FreeSWITCH is the switch.
* Signaling is UDP, except the wss variant of M05. Media is G.711 (PCMU) 20 ms, both directions, both legs anchored by FreeSBC.
* Pass criteria for every quoted figure: under 0.1% failed calls, no aborted SIPp, FreeSBC CPU under 80% of its cores (320 of 400), RTP tx/rx at least 0.999 with kernel receive-buffer errors 0, no `invite_rejects` or `admission_drops`, and `rigcheck` (generator and switch under 90% of a core, under 80% of the host) OK. The CPS ladders step every 40 s (60 s where noted) and stop at the first failing step; each knee has a 90% confirm run of 120 s.
* FreeSBC was restarted before each ladder value. Sampling and the run kit are in [`test/perf/hosts/MEASURE.md`](../test/perf/hosts/MEASURE.md).

## Results (three-host run)

### M03 competitor scenario

1000 concurrent G.711 calls, 600 s hold, 50 CPS offered (`m03.sh`, 2000 calls), SIPp switch, plateau about 1180 s.

| Cores of FreeSBC | Concurrent (avg / peak) | Failed | CPU (100 = one vCPU) | RSS max | RTP tx/rx | Verdict |
|---|---|---|---|---|---|---|
| all 4 vCPU | 1006 / 1020 | 0 of 2000 | 64 avg / 70 peak | 120 MB | 1.0000 | PASS |
| 2 | 1006 / 1020 | 0 of 2000 | 52 / 57 | 117 MB | 1.0000 | PASS |
| 1 | 1006 / 1020 | 0 of 2000 | 40 / 44 | 115 MB | 1.0000 | PASS |

* Plateau RTP 100.6k pps / 134.4 Mbit/s each way. Probes (`webrtcload`, 3 x 20 calls, 120 s): 359989 sent and echoed, loss 0.000%, sequence gaps 0, jitter mean 0.47 ms (p99 1.72 ms), RTT p50 0.4 ms. INVITE to 200 mean 3.0 ms (4.0 on 2 cores, 5.0 on 1), p95 bucket under 10 ms.
* Process CPU is lower on one core (40) than on four (64) for the same load: with `GOMAXPROCS` 1 the Go runtime has no spinning Ps, so the multi-core figures include runtime spin time.
* The competitor ran 1000 concurrent calls on an X5670 6C/12T (8 GB, Debian 10) with 1730 MB used and "CPU Load 26%" (definition not stated). Here the whole host used at most 855 MB and 15.9% of its vCPUs on average.

### M01 call setup rate (no media, 2 s calls)

All three ladders on all four vCPU, 40 s steps from 250 CPS. A and C stayed below 30% of a core in every step.

| Scenario | Knee | First failing step | CPU avg at the knee (of 400) | RSS at the knee | What failed first |
|---|---|---|---|---|---|
| client to switch | **2250 CPS** | 2500: 0.248% | 132 (33%) | 2518 MB | `503 early_cap`: 64 unanswered INVITEs per public source IP |
| carrier to switch | **3500 CPS** | 5000: 0.101% | 190 (48%) | 4296 MB | kernel drops on both UDP SIP sockets from 3750 |
| switch to carrier | **3250 CPS** | 3500: 0.204% | 192 (48%) | 3960 MB | carrier leg did not answer within 10 s |

* **Client to switch is a lower bound.** The generator has one source IP, and `maxEarlyPerSource` (`internal/edge/invite.go`; 64) is per public source. At 2500 CPS FreeSBC was at 148 CPU average (37%), all 248 failures were `early_cap`, and retransmissions were 0. More source IPs were not tried.
* **Carrier to switch.** Failures stay tiny through 4750 CPS (0.047%) and the first failing step is 5000 (0.101%), but `udp_rcvbuf_errors` is 0 only through 3500 and grows from 3750 (1378 drops, 6514 at 4000, 76009 at 5000) while FreeSBC's CPU is 209 to 265 of 400. The loss-free knee is 3500. This is a FreeSBC receive-path limit, not the CPU limit and not the generator. Retransmissions recover the calls up to 4750.
* **Why carrier-in drops.** GC mark phases keep each UDP SIP socket's one read loop waiting for a CPU. In a local re-run (one 4-CPU aarch64 VM, onset 4250 to 4750 CPS) average CPU had headroom, but mark phases of 0.5 to 1.6 s took 14 to 24% of wall time over a live heap of 2.3 to 3.1 GB. 90% of the reader's waits over 2 ms fell inside them, and the longest gap without a read was 164 ms, which with the backlog behind it uses up the roughly 250 ms the 4 MiB socket buffer holds at that rate.
* **What does not fix it.** Unsetting `GOMEMLIMIT` changed nothing. `GOGC=200` moved the onset to 5000 CPS but peak RSS reached 7.8 GB. 6 CPUs moved it to 5500. `SO_REUSEPORT` cannot spread the load, because each socket's traffic is one source 4-tuple, and more than one read loop per socket would break per-dialog wire order.
* **Since then** the receive request is 8 MiB (see [edge.md](edge.md#udp-socket-buffers)) and a call allocates about a third less; neither is measured on the three hosts yet. To name the dropping socket, watch `freesbc_udp_socket_drops_total{socket}` and `freesbc_udp_socket_rx_queue_bytes{socket}` (Linux).
* **Switch to carrier.** 2500 to 3000 had a handful of failures (0.001 to 0.002%, under the line); 3500 failed on carrier-leg receive timeouts, with `udp_rcvbuf_errors` 0 throughout.
* Confirm runs at 90%, 120 s: client 2025 CPS (243000 of 243000 ok, CPU 124 / 217, RSS 2535 MB), carrier-in 3150 CPS (378000 of 378000, CPU 171 / 322, RSS 3976 MB), carrier-out 2925 CPS (351000 of 351000, CPU 171 / 294, RSS 3619 MB). All with `udp_rcvbuf_errors` 0. INVITE to 200 p95 under 5 ms at the knees.
* The step table for carrier-in, to show how it scales (40 s steps, 100 = one vCPU):

| CPS | CPU avg / peak | RSS | goroutines | rcvbuf drops |
|---:|---:|---:|---:|---:|
| 1000 | 64 / 105 | 1122 MB | 43971 | 0 |
| 2000 | 120 / 191 | 2228 MB | 87534 | 0 |
| 3000 | 173 / 296 | 3397 MB | 131206 | 0 |
| 3500 | 190 / 339 | 4296 MB | 163419 | 0 |
| 4000 | 213 / 358 | 4850 MB | 184853 | 6514 |
| 5000 | 265 / 422 | 5832 MB | 275673 | 76009 |

### M02 concurrent calls with media

G.711 on both legs, anchored; 60 s ramp then two 60 s holds; `tx_over_rx` 1.0000, 0 failed calls, `invite_rejects`, `admission_drops`, `port_alloc_failures` and `udp_rcvbuf_errors` all 0 at every passing value.

| N requested | plateau calls | CPU avg / peak (of 400) | RSS | goroutines | RTP pps each way |
|---:|---:|---:|---:|---:|---:|
| 250 | 283 | 20 / 21 | 42 MB | 1902 | 28350 |
| 1000 | 1015 | 67 / 71 | 93 MB | 6705 | 101891 |
| 2000 | 2029 | 130 / 138 | 165 MB | 13368 | 203132 |
| 3000 | 2987 | 189 / 203 | 231 MB | 19636 | 298568 |
| 4000 | 3999 | 251 / 271 | 304 MB | 26306 | 400209 |
| **5000** | **5023** | **310 / 338** | **373 MB** | **32977** | **500588** |
| 5500 | 5497 | 337 / 369 | 409 MB | 36116 | 548485 |

* **Maximum 5000** (80% line is 320). 5500 is over the CPU line and its rig check is invalid: the generator's single SIPp process was at 94% of a core (86% at 5000). So quote it as "5000 or slightly more, generator-bound above".
* At 5000: 668 Mbit/s each way, ports in use 10086 (`max_sessions` 25000 not reached), INVITE to 200 mean 8.0 ms (p95 under 20 ms).
* **Latency added (M02c, 1000 concurrent):** via FreeSBC INVITE to 200 mean 3.0 ms (p95 under 10 ms); directly to the switch 3.0 ms (p95 under 5 ms). The difference is below the 1 ms resolution of SIPp's mean and one p95 bucket.
* The soak load is **N70 = 0.7 x 5000 = 3500** concurrent calls.

### M04 registrations

* **Held:** 19000 of 19000 REGISTERs ok, 0 failed, `freesbc_active_registrations` 19000 (cap 20000). RSS 17.9 to 158.2 MB, about **7.4 KB per binding**.
* **Refresh:** every step from 1000 to 20000 REGISTER/s passed with 0.000% failed. At 20000/s: CPU 51 average / 142 peak (13% / 36% of 4 vCPU), RSS 1.44 GB (flat from 15000/s), `udp_rcvbuf_errors` 0, no rejects or drops. **At least 20000 REGISTER/s**: that is the top of the prescribed range, not a limit.

### M05 WebRTC (ICE-Lite + DTLS-SRTP)

Client side over WebSocket (`-W 200` connections; 256 per source IP is the cap), switch side plain RTP echo. Both ladders stopped at the first value where the generator, not FreeSBC, was the limit: one `webrtcload` process.

| Test | Maximum (valid) | FreeSBC at that point | First rig-limited value |
|---|---|---|---|
| DTLS handshakes/s | **100 per second or more** | CPU 64 (16%); 3000 of 3000 calls ok, DTLS p95 1.5 ms, setup p95 2.6 ms | 150/s: `webrtcload` at 100% of a core, FreeSBC at 92 |
| concurrent SRTP calls | **600 or more** | CPU 71 average (18%); 1500 of 1500 calls ok, RSS 299 MB, goroutines 12922, fds 4448 | 800: `webrtcload` at 126% of a core, FreeSBC at 106 (the 800 run itself was clean) |

* Media loss and jitter at 600 calls: 4499968 sent, 4499968 echoed, sequence gaps 0, jitter mean 0.63 ms (p99 1.45 ms), RTT p50 1.4 ms.
* **ws and wss are the same**: `wss://:443` at 100/s and at 600 calls gave 99.35 handshakes/s, 3000 of 3000 and 1500 of 1500 ok, gaps 0, jitter 0.16/0.50 and 0.62/1.48 ms, CPU 62 and 73. No measurable TLS cost at these loads. These are lower bounds: the generator ended both ladders.

### M06 FreeSWITCH as the switch

FreeSWITCH 1.10.0 in Docker on the switch host (8 vCPU), `echo` on extension 2000, FreeSBC on all 4 vCPU. No WARN or ERROR in FreeSWITCH's log during the runs.

| Test | Result | Reading |
|---|---|---|
| CPS, no media (50 to 1500, 30 s steps) | all steps pass, 0.000% failed; FreeSBC CPU 103 at 1500 (26%) | **1500 CPS or more**, switch-limited: FreeSWITCH used 6.6 of 8 vCPU (C at 83%), so the run is invalid as a FreeSBC figure. No `early_cap`: FreeSWITCH answers fast enough for one client source |
| Concurrent calls with media | **3000** (plateau 2987), all values 250 to 3000 pass | top of the prescribed range: FreeSBC CPU 211 (53%), RSS 238 MB, 298450 pps each way, tx/rx 1.0000; FreeSWITCH 2.8 cores (36% of its host). Neither was at its limit |
| Registrations | 5000 held | `show registrations` on FreeSWITCH = 5000, 10000 of 10000 REGISTERs ok |

At 3000 calls FreeSBC's CPU is 211 with FreeSWITCH, against 189 with the SIPp switch at 3000 (M02).

### M07 profiles

30 s CPU profiles at the confirm runs and at 5000 calls:

* **Signaling (2025 CPS client, 3150 carrier-in, 2925 carrier-out):** about 50% of CPU in sipgo's transaction layer (`handleRequest`, `serverTxRequest`), the edge handlers (`onInvite`, `inviteToUpstream`) about 25%, GC 20 to 23% (`mallocgc` 12 to 20% cumulative; `copystack` about 8%). Timers are not a CPU cost.
* **Media (5000 calls, 312% CPU):** `media.(*Session).forward` 85% cumulative, about 66 to 70% flat in `Syscall6` (`sendto` 44%, `recvfrom` 33%). GC is not among the top entries.
* **Goroutines at 2025 CPS (88404):** 64254 `drainAcks` timers, 16080 media readers (2 per live session), 4020 `dialog.confirm` waiters, 4020 `media.watchdog`. At 5000 calls: 32957 total, of which 20160 media readers and 2686 `drainAcks`.
* **Heap at 5000 calls:** 123 MB in use, mostly media buffers; at 2025 CPS 1168 MB in use, per-transaction SIP messages (see the memory section).
* **RSS and goroutines per CPS** (60 s steps, `GOMEMLIMIT` 6 GiB, carrier-in): 1.23 MB and 44.0 per CPS at 1000, 1.24 and 44.0 at 2500, 1.31 and 46.5 at 3500 (RSS 4576 MB). Client calls: 1.61, 1.38, 1.30 MB per CPS at 1000, 1500, 2000 CPS (2500 stops on `early_cap`).

### M08 soak (8 hours)

`run.sh -i 30 -c 3500 -H 240 -t 28800 -u 3500 call`: 3500 concurrent G.711 calls (70% of the M02 maximum), 15 new calls per second, 240 s hold, 17:21 on 10-18 to 01:26 on 10-19 (8 h 05 m; plateau 7 h 57 m). No host was reclaimed or rebooted.

| Result | Value |
|---|---|
| Calls | 432000 created, 432000 ok, **0 failed**; 0 retransmissions; INVITE to 200 mean 7.0 ms, p95 under 20 ms |
| CPU | 235 average / 245 peak (73% of the CPU at the M02 maximum; 58 to 61% of 4 vCPU) |
| Plateau RSS / goroutines / fds / ports (max) | 240 MB / 22122 / 14418 / 7202 |
| Growth, first quarter to last quarter | goroutines +0.0%, RSS -0.3%, open fds +0.0%, ports in use +0.0% (limit 5%) |
| End of run | 33 goroutines, 13 fds, 0 media ports, RSS 170 MB while draining |
| RTP | 10.37 G packets each way, 356k pps average (490 Mbit/s), tx/rx 1.0000 |
| Endings and drops | 432000 of 432000 `bye_caller`; `rtp_silence`, `ack_timeout`, `media_fault`, `invite_rejects`, `admission_drops`, `udp_rcvbuf_errors` all 0; no WARN or ERROR lines from FreeSBC during the soak |

The generator's busiest SIPp was at 63% of a core and the switch's at 44%; neither limited it. **PASS.**

## Micro-benchmarks

`go test -run '^$' -bench . -benchtime 1s -benchmem ./internal/...`, native darwin/arm64 on the M3 Max (16 threads), not in the container. They are for spotting regressions and hot spots, not for sizing a server.

| Benchmark | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `media.Session.forward` (one packet, one hop, real loopback sockets) | 16293 | 0 | 0 |
| `media.Session.forward`, parallel | 6026 | 1 | 0 |
| SRTP protect RTP, AES-CM-HMAC-SHA1-80 | 387 | 0 | 0 |
| SRTP unprotect RTP, AES-CM-HMAC-SHA1-80 | 430 | 0 | 0 |
| SRTP protect RTP, AEAD-AES-GCM | 146 | 0 | 0 |
| SRTP unprotect RTP, AEAD-AES-GCM | 171 | 0 | 0 |
| SRTP protect RTCP | 181 | 0 | 0 |
| WebRTC demux classify | 0.39 | 0 | 0 |
| WebRTC demux RTP (one packet through the mux) | 18153 | 0 | 0 |
| `dialogTable` begin+end | 425 | 952 | 3 |
| `dialogTable` begin+end, parallel | 986 | 952 | 3 |
| `dialogTable` lookup | 29 | 0 | 0 |
| `dialogTable` lookup, parallel | 212 | 0 | 0 |
| shield `AllowRate`, 1 source / 10000 sources | 95 / 115 | 0 | 0 |
| shield `AllowRate`, parallel | 415 | 0 | 0 |
| shield ban, scanner and rate check, 1 source / 10000 sources | 265 / 292 | 16 | 1 |
| shield ban, scanner and rate check, parallel / parallel one source | 655 / 518 | 16 | 1 |
| port pool allocate+release, 0% / 50% / 99% occupied | 47825 / 65535 / 172470 | 768 | 17 |
| port pool, exhausted | 2578 | 132 | 5 |
| `sdp.Parse` plain / sdes / webrtc | 2619 / 3204 / 5476 | 2225 / 2802 / 4677 | 29 / 36 / 39 |
| `sdp.Build`+marshal plain / sdes / webrtc | 359 / 446 / 662 | 352 / 480 / 704 | 1 / 1 / 1 |
| `sdp.Negotiate` plain / webrtc | 357 / 485 | 112 / 176 | 1 / 1 |

Reading them: the parallel variants are slower per operation than the serial ones for `dialogTable.begin`, `lookup` and the shield (one global mutex each), but at 0.2 to 1 microsecond per call they did not appear among the top entries of either profile. SRTP is cheap next to the syscalls around it. Port allocation costs 48 to 172 microseconds near exhaustion, which is paid once per call leg.

**Full call.** `BenchmarkEdgeCall` (`internal/edge/callbench_test.go`) runs one whole client call per iteration through a real edge over UDP loopback, with raw-socket client and switch peers that allocate almost nothing, so allocs/op is the edge's and sipgo's cost per call. `BenchmarkEdgeCallParallel` runs calls from every CPU at once and `BenchmarkEdgeCallPhases` splits the count by message. ns/op is loopback round trips and says little.

| Benchmark | allocs/op | B/op |
|---|---:|---:|
| `BenchmarkEdgeCall` | 777 | 58853 |
| `BenchmarkEdgeCallParallel` | 795 | 58863 |
| INVITE (client to edge to switch) | 246 | 17234 |
| 180 | 90 | 6594 |
| 200 with SDP | 160 | 16968 |
| ACK | 96 | 5800 |
| BYE | 114 | 7530 |
| 200 to the BYE | 67 | 3957 |

## Limits a load test hits first

The harness configs raise or work around each.

| Limit | Where | Observed here |
|---|---|---|
| `shield.rate_limit` default `20/s per_ip`, counts every public datagram | `withDefaults` (`internal/config/schema.go`) | one source gets about 6 CPS before silent drops; `perf-defaults.yaml` shows it (passes 8/s, fails at 14/s) |
| `shield.carrier_rate_limit` default `200/s per_ip` | `withDefaults` (`internal/config/schema.go`) | same for carrier sources |
| Admission: a public INVITE needs a live registration at its exact transport address, or a carrier source | `admission.go` | generator pre-registers from the same IP:port |
| 64 unanswered calls per public IP (`maxEarlyPerSource`); carriers exempt | `maxEarlyPerSource` (`internal/edge/invite.go`) | `early_cap` rejects at 2500 CPS from one client IP (248 of 100000) |
| RTP range `20000-29999` = 5000 pairs per plane, about 5000 calls; exhaustion is 503 | config | `perf-wide.yaml` widens it to 25000 |
| Registration caps: 20000 bindings, 10 per AoR | `defaultMaxBindings` (`internal/edge/location.go`), `defaultMaxPerAOR` (`internal/edge/location.go`) | 19000 held |
| UDP SIP socket receive buffer, 8 MiB requested and capped by `net.core.rmem_max` (see [edge.md](edge.md#udp-socket-buffers)) | `internal/edge/sockbuf.go` | with the earlier 4 MiB: no drops through 3500 CPS carrier-in, drops on both SIP sockets from 3750 |
| 5 min silence watchdog | `rtpSilenceTimeout` | pcap covers the hold |

## How to rerun

The three-host run uses the kit in [`test/perf/hosts/`](../test/perf/hosts/MEASURE.md) (`MEASURE.md` defines each step M01 to M08, its ladder and its pass criteria) with `TOPOLOGY=hosts`; the setup is in "Three real hosts" of the [harness README](../test/perf/README.md). The single-host Docker scenarios still work for a quick check on a laptop:

```sh
FREESBC_CONFIG=perf-wide.yaml test/perf/run.sh up      # build + start; SBC_CPUS=0-1 LOADGEN_CPUS=2-4 SWITCH_CPUS=5-7 SBC_MEM=8g
test/perf/run.sh -n -u 5000 -s 500:2000:100:40 -H 2 call           # client CPS
test/perf/run.sh -n -s 1000:3500:500:60 -H 2 carrier-in            # carrier-in CPS (60 s steps; watch memory)
test/perf/run.sh -n -s 500:2500:250:40 -H 2 carrier-out            # carrier-out CPS
test/perf/run.sh -c 450 -H 30 -t 90 -u 450 call                    # concurrent calls; read the plateau block
test/perf/run.sh -i 5 -u 500 -r 200 -t 10 register                 # REGISTER bursts
test/perf/run.sh -u 19000 -r 6000 -t 9 register                    # registrations
test/perf/run.sh -n -r 400 -t 20 -H 5 webrtc                       # DTLS handshakes/s
test/perf/run.sh -c 800 -t 60 -H 30 webrtc                         # concurrent SRTP calls
test/perf/run.sh down
go test -run '^$' -bench . -benchtime 1s -benchmem ./internal/...  # micro-benchmarks
```

Restart FreeSBC between runs (`docker restart freesbc-perf-freesbc-1`) so RSS and registrations start clean. Profiles: see "Profiling under load" in [test/perf/README.md](../test/perf/README.md). Set `SBC_CPUS`, `LOADGEN_CPUS`, `SWITCH_CPUS` for a VM with a different CPU count, and check `colima list` first. Against a real FreeSWITCH use `SWITCH=freeswitch` (see [test/perf/README.md](../test/perf/README.md#load-through-a-real-freeswitch)).

## Pending

Changed since the run and not re-measured on the three hosts: the 8 MiB receive request, the 8 s bound on `drainAcks`, and the lower allocation count per call (see Micro-benchmarks). They should move the carrier-in knee and the memory per CPS.

Not measured, or only a lower bound:

1. **Call setup with more than one source IP.** The 2250 CPS client figure is bounded by `maxEarlyPerSource` (64) at one generator IP.
2. **WebRTC beyond one `webrtcload` process.** 100 handshakes/s and 600 concurrent SRTP calls are the generator's limit; spreading the load over several processes or hosts would find FreeSBC's.
3. **FreeSWITCH beyond the switch's capacity.** 1500 CPS saturated the switch host (6.6 of 8 vCPU) and 3000 concurrent calls and 20000 REGISTER/s are range tops. A larger switch is needed to find FreeSBC's knee with a real switch.
4. **More than 5000 concurrent calls**, which needs more than one SIPp process on the generator (it was at 94% of a core at 5500).
5. **TCP and TLS SIP signaling load**, **SDES-SRTP**, and **switch-to-client calls**. The M05 runs did cover wss with DTLS-SRTP; a tls carrier leg was not loaded.
6. **A soak with FreeSWITCH or WebRTC calls**, and soaks longer than 8 hours or above 70% of the maximum. The soak used UDP, the SIPp switch and 3500 plain calls.
7. **Other host sizes.** Only 4 vCPU (2 cores + HT) was measured; the one-, two- and four-vCPU rounds are M03 at 1000 calls only. Per-vCPU figures above are derived from the 4 vCPU runs.
