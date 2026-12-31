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

Record and Recover, for `notes` and Redis, in virtual machines or as processes on one computer. Trace, Prove, Immunise
and Cleanse are not built.

```sh
python3 antibody.py --port 7000          # Redis as a process; needs redis-server and Python 3.11+
redis-cli -p 7000 set k v
redis-cli -p 7000 debug segfault         # crashes Redis for real
redis-cli -p 7000 get k                  # still there

ulimit -n 8192
python3 test_antibody.py                 # ten checks against Redis
python3 test_points.py                   # points, stepping back and the planted bug, against notes
```

`--machines --every 10` runs the server in virtual machines and takes a point every 10 seconds. That needs a cluster:
[`machines.yml`](.github/workflows/machines.yml) makes one on a GitHub runner and runs
[`test_machines.py`](test_machines.py) there. As processes, a point is only the list of requests so far, so recovery gets
slower as the log grows. With `--no-block` it recovers but blocks nothing: the control.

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

## Limits

- For Redis, the test crash is its own `DEBUG SEGFAULT` command. It kills the process for real, but it is not a bug, and it
  corrupts nothing beforehand.
- The block matches the exact request, so a reworded one crashes the server once more before it is blocked too.
- Refused for now: transactions, blocking reads, pub/sub, `SELECT`, scripts, relative expiry times and random writes.
- The log is written without `fsync`, so it survives a crash of Redis but not a power cut. Antibody itself can't
  restart from its log yet.
- One server at a time, all clients over one connection.
- Every recovery reports that the server may still be corrupted, also when it is not: only Trace can tell.
- The whole log is kept in memory. Disk use of points over hours has not been measured.
