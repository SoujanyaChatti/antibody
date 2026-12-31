# Antibody

**When a bug crashes a server in a virtual machine, Antibody brings the server back with every confirmed
write, except any that caused the corruption, which it names. Then it makes every other server running that build
immune.**

## The design

```
clients ──► proxy (order, log, block rules) ──► server in a virtual machine
                    │                                  │ point every N seconds
                    └── on a crash: forks of points ◄──┘
                        recover · trace · prove · immunise · cleanse
```

A *point* is a snapshot of the running machine, memory included. A *fork* is a new machine started from one.

1. **Record.** Log each request before the server sees it, and each reply before the client sees it. Take points while
   the server runs, dense for recent minutes and sparser further back. A point is taken only when no request is open,
   and new requests wait until it is ready.
2. **Recover.** Hold client connections open, start a machine from the latest point that survives, and replay what came
   after it in the original order, without the unanswered trigger. If several are unanswered, find the trigger in forks.
   If none is, stop and alert. Block the trigger at once. Confirmed replies must match, except for fields the adapter
   marks as variable. Otherwise, stop and alert.
3. **Trace.** In a fork, find where the bad value was read from, watch that address, and replay. The last write before
   the crash gives the instruction and the request. If the trail goes cold, remove requests across forks until the
   smallest set that still crashes is left.
4. **Prove.** Fork with the suspect request and without it, five times each. The first must crash all five times, the
   second never.
5. **Immunise.** Try variations of the suspect in forks to find the edge between harmless and fatal. Turn that into a
   rule at the proxy, check it, and give it to every other server running the same build. A guard at the faulty
   instruction is a stretch goal.
6. **Cleanse.** Fork from before the corruption, replay everything but the cause, catch up with live traffic, and switch
   clients over. Report any confirmed write that was removed.

**Servers:** `notes`, a small C server of our own with a planted bug, and Redis, crashed by its own `DEBUG SEGFAULT`.
More planted bugs in `notes` and memcached with one worker thread are stretch goals.

## What runs today

Record, Recover, Trace and Prove, in virtual machines or as processes on one computer. Immunise and Cleanse are not built.

```sh
python3 antibody.py --port 7000          # Redis as a process; needs redis-server and Python 3.11+
redis-cli -p 7000 set k v
redis-cli -p 7000 debug segfault         # crashes Redis for real
redis-cli -p 7000 get k                  # still there

ulimit -n 8192
python3 test_antibody.py                 # ten checks against Redis
python3 test_points.py                   # points, stepping back and the planted bug, against notes
python3 test_trace.py                    # Trace and Prove; the watchpoint needs x86-64 Linux and gdb
```

`--machines --every 10` runs the server in virtual machines and takes a point every 10 seconds. That needs a cluster:
[`machines.yml`](.github/workflows/machines.yml) makes one on a GitHub runner and runs
[`test_machines.py`](test_machines.py) there. As processes, a point is only the list of requests so far, so recovery gets
slower as the log grows. With `--no-block` it recovers but blocks nothing: the control.

`--trace` looks for the cause of each crash in the background, while the recovered server goes on serving:

1. Does the trigger alone crash a clean server? Then it is itself the cause, and no earlier one is looked for.
2. Fork A replays up to the crash. gdb gives the instruction that loaded the bad pointer, and the address it read.
3. Fork B gets the same requests in the same batches, with a hardware watchpoint on that address. The last request to
   write there is the suspect. If none did since that point, both forks are made again from an older one, and the address
   is found anew. A long replay goes in batches first, then one by one inside the batch with the last write.
4. If that trail goes cold, requests are left out until the smallest set that still crashes is left. The report says why
   and which way gave the answer. Copied values are not followed.
5. Prove runs 15 forks: five with the suspect, five without it, and five with another random request left out instead.
   Only 5, 0 and 5 crashes count as proof. Otherwise the suspect is reported as unproven.

**The planted bug** in [`notes.c`](notes.c): `NOTE key text` copies its text into 24 bytes without checking the length. A
longer text replaces a pointer, and nothing shows until a later `SUM key` follows it and kills the server.

## Measured on virtual machines

[`spikes/m1.py`](spikes/m1.py) checks what the next stages rest on, with a small test server in a machine of 512 MiB.
From [`results/m1.json`](results/m1.json), which links to its run; two more runs beside it agree.

- Two machines started from one snapshot hold the same bytes at the same heap address, and give the same requests the
  same addresses. A second start of the program, the control, has other bytes at another address.
- A hardware watchpoint fires in such a machine and names the function and line that wrote.
- A snapshot is ready after 0.06 s, and a server started from one answers after 0.20 s (medians of ten). The longest
  the running server was silent around a snapshot was 0.04 s (median), against 0.003 s without one.

### Recovery

One run, on GitHub runners with 4 CPUs. Each file in [`results/m2`](results/m2) links to it.

| 100 clients writing without a pause, 20 crashes | `notes` | Redis |
|---|---|---|
| Confirmed writes checked, wrong, connections dropped | 1,352,820, 0, 0 | 1,598,600, 0, 0 |
| Recovery, median and worst | 1.10 s, 1.83 s | 1.57 s, 2.54 s |
| Requests replayed, median and most | 87,953, 211,802 | 91,600, 175,000 |
| Pause for a point, median and worst | 0.18 s, 0.19 s | 0.07 s, 0.08 s |

- **Holding requests until a point is ready is needed.** A counter was compared with the log in forks of 60 points, taken
  while 20 clients wrote. It matched in all 60. When requests were let on as soon as the capture call returned, the
  control, it was off in 59 of 60.
- **Corruption inside the latest point.** The trigger is blocked, every confirmed write is kept, and recovery says that
  the server may still be corrupted. It is: a reworded trigger crashes it again. Only Cleanse will change that.
- **Damaged points.** Recovery steps back over three. At a fourth it stops, says that it needs Trace, and keeps the points.
- **Nothing is written to disk**, under load, around points or in a crash, by the count of the machine's own kernel.

Requests per second, 100 clients that each wait for their answer:

| | `notes` | Redis |
|---|---|---|
| Processes on one computer, without Antibody | 59,115 | 51,312 |
| The same, with Antibody | 24,472 | 25,099 |
| In a machine, clients in a second machine, without Antibody | 8,667 | 14,763 |
| In a machine, with Antibody and a point every 10 s | 14,030 | 21,221 |

The proxy itself costs about half of the throughput. In machines it comes out ahead only because it sends many clients'
requests together over one connection, which spares the virtual network. The clients also run elsewhere there, so those two
rows do not compare the proxy alone.

### Trace and Prove

From one run; each file in [`results/m3`](results/m3) links to it. The same run repeated the recovery tests above, and
they passed again.

- **20 of 20 random runs** named the right request and line: 200 requests each, the bad note at a random place and the
  crash at a random later one, with harmless notes of exactly 24 bytes and overwritten keys among them. 12 needed an older
  point than the latest. Each was proven with 5, 0 and 5 crashes. A trace took 5.7 s (median), 9.0 s at worst.
- **A replay of 91,497 requests** took 0.7 to 1.1 s, also under the watchpoint, and the whole trace 20.4 s. Clients went on
  meanwhile and got no wrong answer, but at 7,034 requests per second instead of 13,320, and the slowest answer took
  1.25 s instead of 0.004 s.
- **"Does this request write to the address?"** No for a note of 24 bytes; yes for 25, 26 and 27. In that run 25 and 26 gave
  a wrong sum and 27 crashed. In [an earlier run](results/m3/trace-edges-earlier-run.json) 26 crashed
  too: it depends on where the machine's memory starts.
- **Controls:** `kill -9` during a request ends in "no cause found". For `DEBUG SEGFAULT` the request itself is named. With
  the symbols stripped from `notes`, the trace says that the trail went cold and finds the request by leaving others out.
- **A note of 200 bytes** also damages its neighbours in memory. Of three such crashes one was traced to its request. The
  other two were only narrowed down, to 5 and 6 requests with the guilty one among them.

## Limits

- Trace knows one shape of crash: a bad pointer that was loaded straight from memory. For anything else it leaves requests
  out, which gives no source line and may end in a set of requests. A server that hangs does not count as crashed.
- The watchpoint does not see a write that leaves the same bytes, or one made by the kernel.
- A trace slows clients down while it runs, since its forks share the computer with the server.
- For Redis, the test crash is its own `DEBUG SEGFAULT` command. It kills the process for real, but it is not a bug, and it
  corrupts nothing beforehand.
- The block matches the exact request, so a reworded one crashes the server once more before it is blocked too.
- Refused for now: transactions, blocking reads, pub/sub, `SELECT`, scripts, relative expiry times and random writes.
- The log is written without `fsync`, so it survives a crash of Redis but not a power cut. Antibody itself can't
  restart from its log yet.
- One server at a time, all clients over one connection.
- Every recovery reports that the server may still be corrupted, also when it is not. A trace says so afterwards.
- The whole log is kept in memory. Disk use of points over hours has not been measured.
