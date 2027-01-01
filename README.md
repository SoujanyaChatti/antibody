# Antibody

**When a bug crashes a server in a [Virtax](https://virtax.dev) machine, Antibody brings the server back with every confirmed
write, except any that caused the corruption, which it names. Then it makes every other server running that build immune.**

An entry for the Virtax Holiday Hackathon, 21 December 2026 to 2 January 2027.

It is shown first on a **real bug**, already fixed: [CVE-2023-22458](https://github.com/redis/redis/security/advisories/GHSA-r8w2-2m53-gprj),
in the official, unchanged image of Redis 7.0.7. Redis's own regression test for it stops the server. Antibody brings Redis back,
names that request as the cause and proves it, finds the limit of the count by itself, and three other servers of 7.0.7 refuse
reworded attacks from then on. Redis 7.0.8, which has the fix, does not take the rule.

That bug stops Redis at once, so it leaves no damage in memory behind. What Trace and Cleanse do about such damage is shown on a
bug **planted** on purpose in [`notes.c`](notes.c), a small server of our own.

<!-- summary -->
|  | Measured |
| --- | --- |
| **Recover:** 20 crashes, 100 clients writing | `notes`: back in 1.56 s (median), 2.40 s at worst; Redis: 1.27 s and 2.66 s |
| Confirmed writes checked, wrong, connections dropped | 2,393,020, 0, 0 |
| **Trace:** random runs with the right request and line | 20 of 20, in 8.5 s (median) |
| **Prove:** crashes of 5 with the request, without it, without another | 5, 0, 5 in each of them |
| **Immunise:** attacks refused by servers that never crashed | 900 of 900; normal requests answered right: 9,000 of 9,000 |
| The same attacks without the rule, of 100 | 96 to 97 crash the server, 1 to 2 give a wrong answer |
| First crash until the other servers are protected | 27 to 45 s |
| **Cleanse:** clients wait for the switch | 1.1 to 5.6 ms, with 356,700 to 841,200 confirmed writes checked and 0 wrong |
<!-- /summary -->

<!-- source -->
Every number here comes from [one run](https://github.com/SoujanyaChatti/antibody/actions/runs/53095717472) of commit `ffdf0fe`, on GitHub runners with 4 processors and Virtax 0.1.28. Its files are in [`results`](results).
<!-- /source -->

## Run it

**On a Virtax cluster**, from any computer with Python 3.11 or later and `make`:

```sh
export VIRTAX_API=...  VIRTAX_API_KEY=...
make demo
```

One real run, with its times: first the real bug in Redis 7.0.7, then the planted one in `notes`. It is made to end within five
minutes, and removes what it made. The cluster needs x86-64 processors and a way out to fetch `redis:7.0.7`, `redis:7.0.8`,
`debian:13` and packages, and room for a few machines of 512 MiB. For a
cluster of another release than 0.1.28, name the client that goes with it: `make demo VIRTAX=...`.
<!-- demo -->
In the run the numbers below come from, it took 76 s: back after 0.38 s, cause after 12.4 s, second server protected after 43.9 s, cause taken out after 44.5 s.
<!-- /demo -->

**Without a cluster:** fork this repository, and start the workflow [`demo`](.github/workflows/demo.yml) under *Actions*. It makes
a cluster on the GitHub runner first. [`machines`](.github/workflows/machines.yml) runs every test in the same way, and its
summary has the tables of this page.

**With no gdb in the machines:** `make demo-outside` traces the planted bug with a watchpoint that the cluster's VMM sets
from outside the machine. It needs a cluster whose `virtax-vmm` has Antibody's patch, and gdb on the computer it runs on: see
[Trace from outside the machine](#trace-from-outside-the-machine).

**Without Virtax:** `make test` runs the checks on processes, where a list of requests stands in for a point. It needs
`redis-server` and a C compiler. What needs gdb runs on x86-64 Linux, and says elsewhere that it is not tested.

## What is new

Each part has been done before. **Sweeper** (2007) already went from a checkpoint to the cause of an attack, to "antibodies" for
other hosts and to recovery, for one process; see [Credits](#credits). Antibody does this for a whole machine, with the server
unchanged and its clients connected:

- **From a crash to a source line.** The crash shows a bad pointer. Forks of one point repeat addresses, so a second fork can
  watch the very address that the crash read, and names the request and the line that wrote it, however long before. 15 more
  forks then prove it: with the request, without it, and without some other one instead.
- **Recovery with clients connected.** The server comes back from a point and a replay. Clients wait and are not disconnected, and
  every confirmed reply is checked.
- **Protection for servers that never crashed.** The limit comes out of forks, one thing varied at a time: a length, or the
  value of a number, found by bisection. A request that stops the server by itself is varied in forks of a point just before
  it, with the data it needs in place. "Harmful" includes the
  wrong answers of a server that lives on. A rule that does not fit every variation, or that would refuse a harmless request in
  the log, is not made.
- **Damage removed while clients write.** The server is replaced by one that never had the request, if every other confirmed
  reply stays the same.

## How it uses Virtax

- **Points of a running machine, memory included.** `notes` and Redis here write nothing to disk, so all they know is in
  memory. A point brings that back without replaying the whole log. It also keeps the state from before the damage, which is
  what Trace and Cleanse start from.
- **Forks.** Recovery tries requests in them that may kill the server. Trace needs two that hold the same bytes at the same
  addresses: a process that is started anew does not have that. Prove and Immunise need dozens of equal starts, and each ends in a
  crash or is thrown away. Cleanse needs one that goes on as the new server.
- **Networks without a way out.** Forks are given requests that real clients sent, and some are attacks. Whatever a server does
  with them, it must not reach anything twice, or at all. Every net is made with `egress=False`, and the server is reached through
  the machine's own channel, `inside.tunnel`. One machine has a way out: the workshop, which fetches gdb and a compiler, and
  never serves anyone.
- **Commands inside.** `inside.exec` runs gdb beside the server in a fork, and hashes the program to know its build.

## Found about Virtax

<!-- virtax -->
- **A request can slip into a point after the capture call has returned.** With requests let on as soon as `machine.capture` returns, 60 of 60 points held requests that came later. Held until `point.ready` returns, it was 0 of 60. The call returns after 3 ms and the point is ready after 109 ms (medians of ten). Whoever needs to know what is in a point has to wait for `ready`.
- **Starting from a point takes 0.13 s**, and 0.15 s until the server in it answers. The longest silence of the running server around a capture was 25 ms (median of ten), against 7 ms without one.
- **Two forks hold the same bytes at the same addresses**, and give the same requests the same new addresses. A second start of the program, the control, does neither.
- **But not always.** In 6 searches for a rule, an address was another one than in the fork before 2 times. We think that a batch of requests reached the server in one piece in one fork and in two in the other. We have not shown that.
- **Hardware watchpoints work in a fork**, and name the function and line that wrote.
- **A fork can have less reach than its source.** The source could reach the outside; its forks, made with `egress=False`, could not.
- **Points cost room in the pool:** 128 MiB (median) for a nearly idle machine of 512 MiB. All captures together took 2,112 MiB. 1,728 MiB of it was given back within 5 s after they were removed, and 1,728 MiB in all after 20 s.
<!-- /virtax -->

## Built during the hackathon

All of this repository. Its first commit, of 31 December 2026, holds the first version of Record and Recover, for Redis as a
process, and the spike that traces a planted overflow. Everything on Virtax came after it: points and forks, Trace, Prove, Immunise,
Cleanse, `notes` and the demo. Not ours: Virtax and its Python client, Redis, gdb, and the Debian and Redis images, each under its
own license.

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

**Servers:** Redis 7.0.7 from its official image, with a real bug; `notes`, a small C server of our own with a planted bug; and
Redis 8.0, crashed by its own `DEBUG SEGFAULT` command, which kills the process for real but is no bug.

## Details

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


Everything is off unless it is asked for:

```sh
python3 antibody.py --machines --server notes --every 10 --trace --cleanse --rules rules   # clients connect to port 7000
```

## All measurements

One run; each file in [`results`](results) links to it. Results of earlier runs are in [`results/earlier`](results/earlier).

### The real bug

Redis 7.0.7 from its official image, as it is. `HRANDFIELD` with a count far below zero and `WITHVALUES` makes it stop, by an
assertion as the advisory says: [CVE-2023-22458](https://github.com/redis/redis/security/advisories/GHSA-r8w2-2m53-gprj), fixed in 7.0.8. The attack is
the request of Redis's own regression test, `HRANDFIELD myhash -9223372036854770000 WITHVALUES`. Three runs of one test. One
server stops. Three others of 7.0.7, which never did, are running already, and so is one of 7.0.8.

<!-- real -->
<!-- /real -->

### Recover

<!-- recover -->
| 100 clients writing without a pause, 20 crashes | `notes` | Redis |
| --- | --- | --- |
| Confirmed writes checked, wrong, connections dropped | 1,590,820, 0, 0 | 802,200, 0, 0 |
| Recovery, median and worst | 1.56 s, 2.40 s | 1.27 s, 2.66 s |
| Requests replayed, median and most | 80,302, 213,002 | 44,650, 116,400 |
| Pause for a point, median and worst | 0.06 s, 0.07 s | 0.07 s, 0.08 s |

- **Points and the log agree:** in 0 of 60 points a counter differed from the log. In the control, which lets requests on as soon as the capture call returns, it was 60 of 60.
- **Written to disk**, under load, around points and in a crash: 0 sectors, by the count of the machine's own kernel.

| Requests per second, 100 clients that each wait for their answer | `notes` | Redis |
| --- | --- | --- |
| Processes on one computer, without Antibody | 58,368 | 74,988 |
| The same, with Antibody | 39,505 | 38,283 |
| In a machine, clients in a second machine, without Antibody | 14,886 | 16,346 |
| In a machine, with Antibody and a point every 10 s | 20,974 | 18,875 |
<!-- /recover -->

The proxy itself costs throughput, as the two rows for one computer show. In machines it sends many clients' requests together over
one connection, which spares the virtual network. The clients also run elsewhere there, so those two rows do not compare the proxy
alone.

- **Corruption inside the latest point.** The trigger is blocked, every confirmed write is kept, and recovery says that the server
  may still be corrupted. It is, until Cleanse: a reworded trigger crashes it again.
- **Damaged points.** Recovery steps back over three. At a fourth it stops, keeps the points, and hands over to Trace.

### Trace and Prove

<!-- trace -->
- **20 random runs**, 200 requests each, the bad note at a random place and the crash at a random later one: all named right, 12 from an older point than the latest. A trace took 8.5 s (median), 12.5 s at worst.
- **A long replay:** 90,988 requests in 0.7 to 1.0 s, and the whole trace in 19.1 s. Meanwhile clients got 0 wrong answers, but 7,610 requests per second instead of 13,159, and the slowest answer took 1.00 s.
- **Does a note of this many bytes write to the address, and what does `SUM` do then?** 24: no, right; 25: yes, wrong sum; 26: yes, wrong sum; 27: yes, crash.
- **Controls:** `kill -9` during a request ends in "no cause found". For `DEBUG SEGFAULT` the request itself is named. Without symbols in `notes`, the trace says that the trail went cold, and finds the request by leaving others out.
- **A note of 200 bytes** also damages its neighbours in memory. 3 such crashes ended in: one request (watchpoint); 5 requests with the guilty one among them; no proven cause.
<!-- /trace -->

### Immunise

Three runs of one test. One server crashes. Three others of its build, which never crashed, are running already, and so is one of a
fixed build.

<!-- immunise -->
- **The rule**, NOTE with more than 24 bytes in argument 2, came out of 3 of 3 runs, from 47 to 48 variations in 70 to 72 forks. 31 to 33 were harmful, 4 to 5 of them without a crash.
- **From the first crash to the three others being protected:** 26.6, 45.0, 32.1 s. The cause was known after 6.2, 9.3, 6.9 s.
- **Each of the three others** refused 100 of 100 reworded attacks and answered 1,000 of 1,000 normal requests right, among them notes of exactly 24 bytes, long `SET` values and long keys. Every sum was right, from the same process as before.
- **Without the rule**, 100 of the same attacks, each on a fresh server: 96 to 97 crashed it, 1 to 2 gave a wrong answer, 2 did no harm that showed.
- **Controls:** a fixed build of `notes` does not take the rule. A rule one byte too strict is turned down, since it would refuse a harmless request in the log. With crashes as the only harm the search ends with: NOTE with more than 26 bytes in argument 2. When the forks do not see the cause's own write at the traced line, there is no rule.
<!-- /immunise -->

### Cleanse

<!-- cleanse -->
- **4 of 4 runs** with 100 clients writing past the bad note, the crash, the switch, a second crash and its recovery: 356,700 to 841,200 confirmed writes checked, 0 wrong, 0 connections dropped. 3 of them made a rule first.
- **The switch held clients for 1.1 to 5.6 ms**, for the last 100 to 500 of up to 1,035,400 replayed requests.
- **The `SUM` that had crashed the server** then gives the right answer, also after the server is killed and recovers.
- **Controls:** when a client had read the bad note, there was no switch, and that `GET` was listed. Without Cleanse: 5 reworded requests, 5 crashes.
- **The program itself**, beside a second one: back after 0.29 s, cause after 6.6 s, the other server protected after 37.1 s, cause taken out after 37.2 s.
<!-- /cleanse -->

### Under load

<!-- load -->
<!-- /load -->

### Trace from outside the machine

Optional. gdb in the machine is the default, and stays it: this backend is used only with `trace={"outside": True}`, and
`make demo-outside`. It uses no debugger in the machine: fork A's crash is read on the host from a core file that the fork's
kernel writes, and the hardware breakpoints, one before the load that crashed and one on writes to the address it read, are set
by the VMM, through KVM guest debugging, before the fork's processors run. A write in code without source lines, such as the C
library's `memcpy`, is named by the first word on top of the guest's stack that returns into a line of the program.

That needs a change to Virtax's VMM: [`virtax/patches/vmm-watch.patch`](virtax/patches/vmm-watch.patch), against
`virtax-vmm` at tag v0.1.28, commit `bb0563d86d3d49b924a08c09c78677dde611eddb`. It is a noncommercial hackathon change to
Virtax's core, under Virtax's own licence, PolyForm Noncommercial 1.0.0 with the Virtax Small Company Exception: see
[`virtax/NOTICE`](virtax/NOTICE). Virtax has not reviewed it. The runs below build it from the repository with
[`patched-vmm`](.github/actions/patched-vmm/action.yml). Antibody has to run on the cluster's host, and may run `sudo`.
Tested only with machines of one and of two processors, and only on the planted bug in `notes`: see [Limits](#limits).
<!-- outside -->
<!-- /outside -->

## Limits

- **Trace from outside the machine is optional, and little tested.** It has been run only on the planted bug in `notes`, only in
  machines of one and of two processors, and only on a one-node cluster whose VMM was built with the patch in `virtax/`. It watches a guest
  linear address, in whatever process runs; it does not see the value written, nor writes by devices; and it names the caller of
  a write in code without lines only when the return address is on top of the stack. gdb in the machine is the default.
- All runs on Virtax were on one-node clusters that a workflow made on a GitHub runner. `make demo` has not been tried on any other
  cluster, or from another computer than the cluster's own.
- A rule can say how long one argument may be, or how low or high a number in it may be, and which words have to be
  there. Bugs that depend on content, or on several requests together, get none.
- A rule needs a cause that was found by its write, and it is only as good as the variations tried.
- The hash covers the server's program, not the libraries it loads.
- Proxies share rules through a directory, or over HTTP from another proxy, signed with a shared key. Whoever has the key can
  have requests refused.
- Cleanse removes one request. A reply that a client was given because of it stands in the way, and then a person decides.
- Until the switch the server stays corrupted, and clients can read wrong values from it.
- Trace knows one shape of crash: a bad pointer that was loaded straight from memory. For anything else it leaves requests
  out, which gives no source line and may end in a set of requests. A server that hangs does not count as crashed.
- The watchpoint does not see a write that leaves the same bytes, or one made by the kernel.
- A trace slows clients down while it runs, since its forks share the computer with the server.
- The real bug stops Redis at once. A real bug that damages memory and stops the server later was not found in time, so
  the source line and Cleanse are shown on a planted one only.
- The rule for the real bug stops at about -2.6·10⁷, where counts start to ask for a reply larger than a machine of 512 MiB,
  and not at the edge of the assertion. On a machine of another size the limit would be another one.
- After a Cleanse the clean points are those before the cause, so a later trace replays from there: the more clients write
  meanwhile, the longer it takes.
- The first block matches the exact request, so until Cleanse is done a reworded one crashes the server once more.
- Refused for now: transactions, blocking reads, pub/sub, `SELECT`, scripts, relative expiry times and random writes.
- The log is written without `fsync`, so it survives a crash of Redis but not a power cut. Antibody itself can't
  restart from its log yet.
- One server for each proxy, all clients over one connection.
- Every recovery reports that the server may still be corrupted, also when it is not. Trace and Cleanse say so afterwards.
- In machines, points older than `--keep` (300 s) go, and so does the log in memory before the oldest: a cause older than
  that is out of Trace's reach. The log file on disk loses the same beginning, once that is at least as long as
  the rest (and 16 MiB), by copying the rest to a new file: so it holds up to about twice the requests kept.

## Credits

- **Rx** (Qin and others, SOSP 2005) rolls a program back after a failure and runs it again in a changed environment.
- **Sweeper** (Tucek and others, EuroSys 2007) keeps light checkpoints of a server, analyses a suspicious request in replays from
  them, makes antibodies against the same vulnerability, and recovers by running again. It is the closest earlier work, and did this
  in far less time than we do. Antibody works with machines in place of processes, and is made for damage that shows only many
  requests later, and for confirmed writes that must not be lost.
- **rr** made it common to go back from a bad value to its write with a hardware watchpoint. Antibody does the same without a
  recording of the execution, by starting again from a point.
- **Delta debugging** (Zeller and Hildebrandt, 2002): `ddmin`, for when the trail goes cold.
- [`AryanMashalkar/vx-karpenter`](https://github.com/AryanMashalkar/vx-karpenter) showed how to make a GitHub runner a cluster.
