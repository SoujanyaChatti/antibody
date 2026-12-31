# Antibody

**When a bug crashes a server in a virtual machine, Antibody brings the server back with every confirmed
write, except any that caused the corruption, which it names. Then it makes every other server running that build
immune.**

## The design

1. **Record.** Take snapshots of the live machine, dense for recent minutes and sparse further back. Log each request
   before the server sees it, and each reply before the client sees it. Keep the request log and the replay log back to
   the oldest snapshot.
2. **Recover.** Hold client connections open and return to the latest snapshot that survives. Replay requests in their
   original order, without the unanswered trigger. If several are unanswered, test them in forks to find the trigger.
   If none of them is, stop and alert. Block the trigger at the adapter straight away. Confirmed replies must match,
   except for fields the adapter marks as variable. Otherwise, stop and alert.
3. **Trace.** In a replay fork, follow the bad value back to the instruction and request that first wrote it. If the
   trail goes cold, remove requests across forks until the smallest set that causes the crash is found.
4. **Prove.** Run it with and without that request, several times each. The first must crash every time, the second
   never.
5. **Cleanse.** Rebuild a clean copy from before the corruption, catch up with live traffic, and switch clients over.
   Report any confirmed write that was removed. If other replies differ, keep the recovered server running with its
   blocks in place.
6. **Immunise.** Place a guard just before the corrupting write. When it fires, rewind and replay without that request,
   then disconnect repeat offenders. Share the guard only after it stops every fatal variation tested and passes normal
   traffic.

**Demo:** Redis, memcached with one worker thread and a custom C server, each with a different kind of bug: an
out-of-bounds write, a use-after-free and a bad length field. Planted bugs are labelled as planted.

## What runs today

Record and Recover, for Redis, without machine snapshots. An empty Redis plus a replay of the whole log stands in for
a snapshot, so recovery gets slower as the log grows. Trace, Prove, Cleanse and Immunise are not built.

```sh
python3 antibody.py --port 7000          # starts its own Redis on 7001; needs redis-server and Python 3.11+
redis-cli -p 7000 set k v
redis-cli -p 7000 debug segfault         # crashes Redis for real
redis-cli -p 7000 get k                  # still there
python3 test_antibody.py                 # ten checks, about 40 s; run `ulimit -n 8192` first
```

With `--no-block` it recovers but blocks nothing: the control.

## Measured on virtual machines

[`spikes/m1.py`](spikes/m1.py) checks what the next stages rest on, with a small test server in a machine of 512 MiB.
From [`results/m1.json`](results/m1.json), which links to its run; two more runs beside it agree.

- Two machines started from one snapshot hold the same bytes at the same heap address, and give the same requests the
  same addresses. A second start of the program, the control, has other bytes at another address.
- A hardware watchpoint fires in such a machine and names the function and line that wrote.
- A snapshot is ready after 0.06 s, and a server started from one answers after 0.20 s (medians of ten). The longest
  the running server was silent around a snapshot was 0.04 s (median), against 0.003 s without one.

## Limits

- The test crash is Redis's own `DEBUG SEGFAULT` command. It kills the process for real, but it is not a bug, and it
  corrupts nothing beforehand.
- The block matches the exact request, so a reworded one crashes the server once more before it is blocked too.
- Refused for now: transactions, blocking reads, pub/sub, `SELECT`, scripts, relative expiry times and random writes.
- The log is written without `fsync`, so it survives a crash of Redis but not a power cut. Antibody itself can't
  restart from its log yet.
- One machine, one Redis, all clients over one connection. Recovery itself has not run on virtual machines yet.
