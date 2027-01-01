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
5. **Immunise.** Try variations of the suspect in forks to find the edge between harmless and harmful. Turn that into a
   rule at the proxy, check it, and give it to every other server running the same build. A guard at the faulty
   instruction is a stretch goal.
6. **Cleanse.** Fork from before the corruption, replay everything but the cause, catch up with live traffic, and switch
   clients over. Report any confirmed write that was removed.

**Servers:** `notes`, a small C server of our own with a planted bug, and Redis, crashed by its own `DEBUG SEGFAULT`.
More planted bugs in `notes` and memcached with one worker thread are stretch goals.

## What runs today

All six, in virtual machines or as processes on one computer.

```sh
python3 antibody.py --port 7000          # Redis as a process; needs redis-server and Python 3.11+
redis-cli -p 7000 set k v
redis-cli -p 7000 debug segfault         # crashes Redis for real
redis-cli -p 7000 get k                  # still there

ulimit -n 8192
python3 test_antibody.py                 # ten checks against Redis
python3 test_points.py                   # points, stepping back and the planted bug, against notes
python3 test_trace.py                    # Trace and Prove; the watchpoint needs x86-64 Linux and gdb
python3 test_immunise.py                 # the search for a rule; its forks need x86-64 Linux and gdb
python3 test_cleanse.py                  # the switch to a server without the cause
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

`--rules DIRECTORY` takes rules from a directory that several proxies share. With `--trace`, a proven cause also leads to a
new rule there:

1. **Harmful** means any of three: the faulty line touches the address that the bad pointer was read from, the server
   crashes, or a later request gets another reply than in the log. A crash alone would not do: a note of 25 or 26 bytes
   can give a wrong sum and no crash.
2. One thing is varied at a time, each in forks of a point just before the cause: the case of the command, and the length
   and the content of each argument. The code is not told which matters. If it is anything but one length, there is no rule.
3. Bisection finds the limit. Both sides of it are then tried with three contents, and so are 200, 4,096 and 65,536 bytes.
   If one variation does not fit the limit, there is no rule, and the report says which.
4. Every confirmed request in the log is held against the rule. What it would refuse is tried in a fork, and if that is
   harmless, there is no rule.
5. The rule names the build by the hash of its program. A proxy takes it only for a server of that build.

`--cleanse` takes the cause out. A fork of the last point before it is given every confirmed request but that one, while
clients go on. When it is nearly level, clients are held for the rest, and it takes over. If any other confirmed reply would
be different, there is no switch, and those requests are listed. Points that hold the damage are dropped, and a new one is
taken. The block on the trigger is lifted once a fork of that has answered it.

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

### Immunise

Three runs of one test; each file in [`results/m4`](results/m4) links to them. One server crashes. Three others of its build,
which never crashed, are running already, and so is one of a fixed build.

- **The rule** was the same each time: `NOTE` with more than 24 bytes in argument 2. It took 47 or 48 variations in 68 to 70
  forks. 32 variations were harmful, 4 or 5 of them without a crash.
- **From the first crash to the three others being protected:** 28.7, 30.5 and 42.4 s. The cause was known after 6 to 7 s.
- **Each of the three others** refused 100 of 100 reworded attacks and answered 1,000 of 1,000 normal requests right, among
  them notes of exactly 24 bytes, long `SET` values and long keys. Every sum was right, from the same process as before.
- **Without the rule**, 100 of the same attacks, each on a fresh server: 92 to 98 crashed it, 1 to 7 gave a wrong answer, and
  1 or 2 did no harm that showed.
- **Controls:** the fixed build does not take the rule. A rule one byte too strict is turned down, since it would refuse a
  harmless request in the log. With crashes as the only harm, the search ends at 26 bytes, which is wrong.

### Cleanse

Each file in [`results/m5`](results/m5) links to its run. 100 clients write throughout, past the bad note, the crash, the
switch, a second crash and its recovery.

- **Four of four runs:** 437,100 to 605,400 confirmed writes checked, none wrong, no connection dropped. Three of them made a
  rule first. The one write that was removed is named.
- **The switch held clients for 4 to 6 ms**, for the last 100 to 500 of up to 743,200 replayed requests.
- **The `SUM` that had crashed the server** then gives the right answer, also after the server is killed and recovers.
- **Controls:** when a client had read the bad note, there was no switch, and that `GET` was listed. Without Cleanse, five
  reworded requests crashed the server five times.
- **The program itself**, beside a second one: back after 0.28 s, cause after 5.9 s, the other server protected after 31.5 s,
  cause taken out after 31.5 s.

## Limits

- A rule can only say how long one argument may be. Bugs that depend on content, or on several requests together, get none.
- A rule needs a cause that was found by its write, and it is only as good as the variations tried.
- The hash covers the server's program, not the libraries it loads.
- Proxies share rules through a directory, and trust what is in it. Whoever can write there can have requests refused.
- Cleanse removes one request. A reply that a client was given because of it stands in the way, and then a person decides.
- Until the switch the server stays corrupted, and clients can read wrong values from it.

- Trace knows one shape of crash: a bad pointer that was loaded straight from memory. For anything else it leaves requests
  out, which gives no source line and may end in a set of requests. A server that hangs does not count as crashed.
- The watchpoint does not see a write that leaves the same bytes, or one made by the kernel.
- A trace slows clients down while it runs, since its forks share the computer with the server.
- For Redis, the test crash is its own `DEBUG SEGFAULT` command. It kills the process for real, but it is not a bug, and it
  corrupts nothing beforehand.
- The first block matches the exact request, so until Cleanse is done a reworded one crashes the server once more.
- Refused for now: transactions, blocking reads, pub/sub, `SELECT`, scripts, relative expiry times and random writes.
- The log is written without `fsync`, so it survives a crash of Redis but not a power cut. Antibody itself can't
  restart from its log yet.
- One server for each proxy, all clients over one connection.
- Every recovery reports that the server may still be corrupted, also when it is not. Trace and Cleanse say so afterwards.
- The whole log is kept in memory. Disk use of points over hours has not been measured.
