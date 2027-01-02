# Antibody

**When a bug crashes a server in a [Virtax](https://virtax.dev) machine, Antibody brings the server back with every confirmed
write, except any that caused the corruption, which it names. Then it makes every other server running that build immune.**

An entry for the Virtax Holiday Hackathon, 21 December 2026 to 2 January 2027. Its page: https://soujanyachatti.github.io/antibody/

It is shown first on a **real bug**, already fixed: [CVE-2023-22458](https://github.com/redis/redis/security/advisories/GHSA-r8w2-2m53-gprj),
in the official, unchanged image of Redis 7.0.7. Redis's own regression test for it stops the server. Antibody brings Redis back,
names that request as the cause and proves it, finds the limit of the count by itself, and three other servers of 7.0.7 refuse
reworded attacks from then on. Redis 7.0.8, which has the fix, does not take the rule.

That bug stops Redis at once, so it leaves no damage in memory behind. What Trace and Cleanse do about such damage is shown on a
bug **planted** on purpose in [`notes.c`](notes.c), a small server of our own.

We also added a call to Virtax: [`vx machine watch`](#what-we-added-to-virtax) sets hardware watchpoints on a machine from
outside it, with no debugger inside, and Antibody's trace from outside the machine uses it.

<!-- summary -->
|  | Measured |
| --- | --- |
| **A real bug**, CVE-2023-22458 in the official `redis:7.0.7`, stopped by Redis's own regression test | back in 0.34 to 0.45 s; the cause proven 5, 0, 5 after 3.4 to 4.6 s, in 3 of 3 runs |
| Its rule, on 3 other servers of 7.0.7 that never stopped | 900 of 900 reworded attacks refused; 9,000 of 9,000 normal requests answered right; made 71 to 127 s after the stop |
| 20 of its stops, 100 clients writing | back in 1.80 s (median); 1,692,620 confirmed writes checked, 0 wrong |
| **The planted bug**, in `notes` | for what Trace and Cleanse do about damage in memory, below |
| **Recover:** 20 crashes, 100 clients writing | `notes`: back in 1.69 s (median), 2.71 s at worst; Redis: 1.60 s and 2.61 s |
| Confirmed writes checked, wrong, connections dropped | 2,519,420, 0, 0 |
| **Trace:** random runs with the right request and line | 20 of 20, in 6.5 s (median) |
| **Prove:** crashes of 5 with the request, without it, without another | 5, 0, 5 in each of them |
| **Immunise:** attacks refused by servers that never crashed | 900 of 900; normal requests answered right: 9,000 of 9,000 |
| The same attacks without the rule, of 100 | 94 to 96 crash the server, 3 to 5 give a wrong answer |
| First crash until the other servers are protected | 29 to 44 s |
| **Cleanse:** clients wait for the switch | 1.7 to 4.5 ms, with 431,400 to 797,400 confirmed writes checked and 0 wrong |
<!-- /summary -->

<!-- source -->
Every number here comes from [one run](https://github.com/SoujanyaChatti/antibody/actions/runs/53254870882) of commit `df600d9`, on GitHub runners with 4 processors and Virtax 0.1.28. Its files are in [`results`](results).
<!-- /source -->

All six parts of Antibody are built: Record, Recover, Trace, Prove, Immunise and Cleanse. Each is measured in that run, in
[All measurements](#all-measurements).

## What we added to Virtax

**`vx machine watch`**: a hardware watchpoint on a running machine, or on a fork before it runs, set from outside it, with no
debugger or agent in the machine and nothing but the API's address and key for the caller. The same call is
`machine.watchpoint` in the Python SDK. Virtax 0.1.28 has no such call; ours is a change to it, in [`virtax/`](virtax).

```sh
vx machine watch MACHINE --write ADDRESS[:LENGTH] --execute ADDRESS [--address-space CR3]
```

It streams one line for each hit: the processor, the instruction pointer, the registers, the top of the stack, the value before
and after a write, and the address space (CR3) that wrote. Trace from outside the machine now uses it, through the API.

<!-- watch -->
<!-- /watch -->

**How it works.** The call goes the way Virtax's other calls on a running machine go: the control API checks the key and the
machine and asks its worker, and the worker asks the VMM that holds the machine, on that VMM's own socket. The VMM holds each
processor still through its existing pause gate, sets the debug registers with `KVM_SET_GUEST_DEBUG`, and lets it go on. A debug
exit becomes a record: the VMM reads the stack and the value by walking the guest's page tables, and lets an instruction
breakpoint run past once. The watch ends when the caller disconnects.

| | Virtax 0.1.28 | With our change |
| --- | --- | --- |
| Watch a write or an instruction in a machine | gdb or another debugger inside it, through `inside.exec` | `vx machine watch`, `machine.watchpoint`, from outside |
| What the caller needs | exec in the machine; a debugger in its image | the API's address and key |
| A fork, before it runs | the debugger attaches after it starts | armed first, so the first instruction is already watched |
| Which process wrote | the debugger's own process | CR3, and a filter by address space |
| Build | released packages | [`virtax/build.sh`](virtax/build.sh): the tag, [two patches](virtax/patches/series), one command |

Try it with one click: the workflow [`watch-demo`](.github/workflows/watch-demo.yml) builds Virtax with the change and runs
`vx machine watch` on the official Redis image.

**Its limits.** x86-64 only: arm64 is refused, and was not tested. At most 4 points on a machine, as the processor has 4 debug
registers, and one caller at a time. A debug exception the guest raises itself, such as a debugger single-stepping inside the machine, is handed back to it and
not reported. A machine whose guest uses its own debug registers is refused; that refusal, hibernating
and moving a watched machine (the stream ends with the VMM that held it) have not been tested. It sees writes by the
processor to that address only: not writes by devices, nor through another mapping of the same memory. A hit's "before"
is the last value the watch saw at that point in that address space: unknown at the first hit unless an address space was
given, and blind to writes the watch cannot see. A busy point gives more
hits than a caller can take: beyond 1,024 waiting, hits are dropped and counted, and the machine never waits. It is a
noncommercial hackathon change under Virtax's own licences, not part of Virtax: see [`virtax/NOTICE`](virtax/NOTICE).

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
In the run the numbers below come from, it took 188 s. Redis 7.0.7: back after 0.35 s, cause after 2.6 s, the rule and the second server protected after 110.0 s. `notes`: back after 0.31 s, cause after 10.8 s, second server protected after 35.1 s, cause taken out after 35.7 s.
<!-- /demo -->

**Without a cluster:** fork this repository, and start the workflow [`demo`](.github/workflows/demo.yml) under *Actions*. It makes
a cluster on the GitHub runner first. [`machines`](.github/workflows/machines.yml) runs every test in the same way, and its
summary has the tables of this page.

**With no gdb in the machines:** `make demo-outside` traces the planted bug with `machine.watchpoint`, from outside the machine. It
needs a cluster built with [our change to Virtax](#what-we-added-to-virtax), and gdb on the computer it runs on, to read the
core file: see [Trace from outside the machine](#trace-from-outside-the-machine).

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
- **A request can slip into a point after the capture call has returned.** With requests let on as soon as `machine.capture` returns, 59 of 60 points held requests that came later. Held until `point.ready` returns, it was 0 of 60. The call returns after 3 ms and the point is ready after 114 ms (medians of ten). Whoever needs to know what is in a point has to wait for `ready`. We asked in [boxd-sh/virtax#3329](https://github.com/boxd-sh/virtax/issues/3329): it is intended, and Virtax answered that it is adding a line on it to `machine.capture` in each SDK and in the docs.
- **Starting from a point takes 0.18 s**, and 0.20 s until the server in it answers. The longest silence of the running server around a capture was 30 ms (median of ten), against 3 ms without one.
- **Forks of one point hold the same bytes as the source.** 20 of 20 forks, compared byte for byte with the source in every writable mapping of the server process except `[vvar]` and `[vdso]` (the clock), were identical. Whole guest memory was not compared.
- **Given the same requests the same way, they stay the same.** After 2,000 requests more, in batches as Trace sends them: 9 of 9 forks identical to the first; one at a time: 9 of 9; five forks at a time: 10 of 10 identical to the first batched fork.
- **The same requests in other pieces are placed elsewhere.** With each batch written in two pieces, 0 of 10 forks matched the batched one, and 9 of 9 matched each other: the server's buffers grow by what one read brings, which moves what it allocates next. This is the server, not Virtax. It is probably why, in 6 searches for a rule, an address was another one than in the fork before 0 times: we think because the fork that watches runs under gdb the whole time and so reads its batches in more pieces; that part we have not shown. The search then watches the new address too.
- **Hardware watchpoints work in a fork**, and name the function and line that wrote.
- **A fork can have less reach than its source.** The source could reach the outside; its forks, made with `egress=False`, could not.
- **Points cost room in the pool:** 128 MiB (median) for a nearly idle machine of 512 MiB. All captures together took 2,176 MiB. 1,728 MiB of it was given back within 5 s after they were removed, and 1,728 MiB in all after 20 s.
- **KVM guest debugging works on a fork, from outside it.** With a patch of about 200 lines to virtax-vmm 0.1.28 ([virtax/patches](virtax/patches/vmm-watch.patch)), hardware breakpoints set through `KVM_SET_GUEST_DEBUG` before a fork's processors run catch writes and stop before an instruction, with no debugger in the machine. What they cannot see: which process wrote (they watch a guest linear address, whatever runs), the value written (Trace takes the value at the crash, from a core file), writes by devices, and the caller of a write in code without lines when the return address is not on top of the stack. `KVM_TRANSLATE` answered that the guest's stack was not mapped, so the patch walks the guest's page tables itself.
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
- **Redis's own regression test** stopped the official image `redis:7.0.7` in 3 of 3 runs. Antibody had it back after 0.34 to 0.45 s.
- **The cause** was named after 3.4 to 4.6 s: the crashing request itself, with the data before it in place. Proof, crashes of 5 with it, with `HRANDFIELD myhash 1 WITHVALUES` instead, and without another request: 5, 0, 5.
- **The rule:** HRANDFIELD with argument 2 below -25732527. It came from 50 to 62 variations, 16 to 23 of them harmful, 71 to 127 s after the stop. Nobody told the code the number.
- **Each of three other servers of 7.0.7**, in each run, refused 100 of 100 reworded attacks and answered 1,000 of 1,000 normal requests right, among them 300 normal `HRANDFIELD`, 62 to 84 with a negative count. None of them stopped.
- **Controls:** 7.0.8 does not take the rule, and answers the regression test with `-ERR value is out of range`. Without the rule, 100 of 100 of the attacks stopped 7.0.7.
- **Not covered, and each still stops 7.0.7:** without WITHVALUES, below the limit; without WITHVALUES, at -2**63; ZRANDMEMBER with WITHSCORES; ZRANDMEMBER without WITHSCORES, at -2**63. On 7.0.8, of 30 attacks of the kind the rule refuses, 18 to 20 stopped it and 10 to 12 were answered "out of range": far below zero, but above -2^62, the count asks for a reply larger than the machine's memory, in 7.0.8 as well: the kernel killed it for that in a [spike](https://github.com/SoujanyaChatti/antibody/actions/runs/53107907439) ([its file](results/spike-counts.json)).
- **20 of these stops in a row** with 100 clients writing: back in 1.80 s (median), 5.10 s at worst; 1,692,620 confirmed writes checked, 0 wrong, 0 connections dropped.
<!-- /real -->

### Recover

<!-- recover -->
| 100 clients writing without a pause, 20 crashes | `notes` | Redis |
| --- | --- | --- |
| Confirmed writes checked, wrong, connections dropped | 1,099,820, 0, 0 | 1,419,600, 0, 0 |
| Recovery, median and worst | 1.69 s, 2.71 s | 1.60 s, 2.61 s |
| Requests replayed, median and most | 76,452, 146,002 | 115,550, 192,200 |
| Pause for a point, median and worst | 0.18 s, 0.30 s | 0.06 s, 0.09 s |

- **Points and the log agree:** in 0 of 60 points a counter differed from the log. In the control, which lets requests on as soon as the capture call returns, it was 59 of 60.
- **Written to disk**, under load, around points and in a crash: 0 sectors, by the count of the machine's own kernel.

| Requests per second, 100 clients that each wait for their answer | `notes` | Redis |
| --- | --- | --- |
| Processes on one computer, without Antibody | 77,777 | 55,089 |
| The same, with Antibody | 37,887 | 39,116 |
| In a machine, clients in a second machine, without Antibody | 14,863 | 14,631 |
| In a machine, with Antibody and a point every 10 s | 17,074 | 16,173 |
<!-- /recover -->

The proxy itself costs throughput, as the two rows for one computer show. In machines it sends many clients' requests together over
one connection, which spares the virtual network. The clients also run elsewhere there, so those two rows do not compare the proxy
alone.

- **Corruption inside the latest point.** The trigger is blocked, every confirmed write is kept, and recovery says that the server
  may still be corrupted. It is, until Cleanse: a reworded trigger crashes it again.
- **Damaged points.** Recovery steps back over three. At a fourth it stops, keeps the points, and hands over to Trace.

### Trace and Prove

<!-- trace -->
- **20 random runs**, 200 requests each, the bad note at a random place and the crash at a random later one: all named right, 10 from an older point than the latest. A trace took 6.5 s (median), 10.7 s at worst.
- **A long replay:** 79,698 requests in 0.9 to 1.5 s, and the whole trace in 24.5 s. Meanwhile clients got 0 wrong answers, but 5,304 requests per second instead of 9,385, and the slowest answer took 1.22 s.
- **Does a note of this many bytes write to the address, and what does `SUM` do then?** 24: no, right; 25: yes, wrong sum; 26: yes, wrong sum; 27: yes, crash.
- **Controls:** `kill -9` during a request ends in "no cause found". For `DEBUG SEGFAULT` the request itself is named. Without symbols in `notes`, the trace says that the trail went cold, and finds the request by leaving others out.
- **A note of 200 bytes** also damages its neighbours in memory. 3 such crashes ended in: one request (watchpoint); 5 requests with the guilty one among them; 6 requests with the guilty one among them.
<!-- /trace -->

### Immunise

Three runs of one test. One server crashes. Three others of its build, which never crashed, are running already, and so is one of a
fixed build.

<!-- immunise -->
- **The rule**, NOTE with more than 24 bytes in argument 2, came out of 3 of 3 runs, from 50 variations in 73 to 75 forks. 33 to 36 were harmful, 4 to 5 of them without a crash.
- **From the first crash to the three others being protected:** 44.4, 28.6, 33.6 s. The cause was known after 6.7, 6.3, 7.0 s.
- **Each of the three others** refused 100 of 100 reworded attacks and answered 1,000 of 1,000 normal requests right, among them notes of exactly 24 bytes, long `SET` values and long keys. Every sum was right, from the same process as before.
- **Without the rule**, 100 of the same attacks, each on a fresh server: 94 to 96 crashed it, 3 to 5 gave a wrong answer, 0 to 1 did no harm that showed.
- **Controls:** a fixed build of `notes` does not take the rule. A rule one byte too strict is turned down, since it would refuse a harmless request in the log. With crashes as the only harm the search ends with: NOTE with more than 26 bytes in argument 2. When the forks do not see the cause's own write at the traced line, there is no rule.
<!-- /immunise -->

### Cleanse

<!-- cleanse -->
- **4 of 4 runs** with 100 clients writing past the bad note, the crash, the switch, a second crash and its recovery: 431,400 to 797,400 confirmed writes checked, 0 wrong, 0 connections dropped. 3 of them made a rule first.
- **The switch held clients for 1.7 to 4.5 ms**, for the last 100 to 200 of up to 965,800 replayed requests.
- **The `SUM` that had crashed the server** then gives the right answer, also after the server is killed and recovers.
- **Controls:** when a client had read the bad note, there was no switch, and that `GET` was listed. Without Cleanse: 5 reworded requests, 5 crashes.
- **The program itself**, beside a second one: back after 0.42 s, cause after 7.9 s, the other server protected after 44.8 s, cause taken out after 45.0 s.
<!-- /cleanse -->

### Under load

<!-- load -->
- **20 different requests that stop Redis 7.0.7**, one after another, with Trace, rules and Cleanse on and 100 clients writing: 20 causes found, back in 1.58 s (median), 2.92 s at worst. Rules: HRANDFIELD with argument 2 below -20535250, when argument 3 is WITHVALUES; ZRANDMEMBER with argument 2 below -11874097, when argument 3 is WITHSCORES; HRANDFIELD with argument 2 below -37758737; SRANDMEMBER with argument 2 below -38025518. No rule: only words that have to be as they are matter (SEGFAULT), which gives no limit; there is one already that refuses this request. 2,605,900 confirmed `INCR` went into counters that were all right, and the last 10,000 `SET` were read back one by one: 0 wrong, 0 connections dropped.
- **Three bad notes in the log at once**, each found after the one before was taken out: `alpha`: found by watchpoint, line 82, in 29 s from 58,704 requests back, taken out; `beta`: found by watchpoint, line 82, in 221 s from 1,109,707 requests back, taken out; `gamma`: found by watchpoint, line 82, in 844 s from 4,461,706 requests back, not taken out: the copy did not catch up with the clients in 120 s. Each trace replays more than the one before, since after a Cleanse the clean points are those before the first cause. 0 wrong answers, 0 connections dropped.
- **Rules between two machines**, over the network and signed: the other machine had the rule 0.41 s after it was made. Turned down, each with its reason: an unsigned rule ("it is not signed") and one signed with another key ("its signature is not that of the shared key").
- **An hour of 100 clients writing without a pause**, a point every 10 s: 50,577,301 requests, 0 wrong answers. In memory, the log kept 1,988,900 to 4,182,500 requests after the first 5 minutes, and the proxy with its clients used 260 MiB after one minute and 888 MiB after the hour. The pool held 1,600 to 5,376 MiB, with 8 points at most. The longest pause for a point was 0.07 s, and the slowest answer 0.25 s. The log file on disk was at most 267 MiB, and 201 MiB at the end. A crash after the hour: back in 1.82 s.
<!-- /load -->

### Trace from outside the machine

Optional. gdb in the machine is the default, and stays it: this backend is used only with `trace={"outside": True}`, and
`make demo-outside`. It uses no debugger in the machine: fork A's crash is read from a core file that the fork's kernel writes,
and the watchpoints, one before the load that crashed and one on writes to the address it read, are set with `machine.watchpoint`
through Virtax's API, before the fork's processors run. It needs no `sudo`, and does not have to run on the cluster's host. A
write in code without source lines, such as the C library's `memcpy`, is named by the first word on top of the guest's stack
that returns into a line of the program. It needs Virtax built with [our change](#what-we-added-to-virtax). Tested only with
machines of one and of two processors, and only on the planted bug in `notes`: see [Limits](#limits).
<!-- outside -->
- **The spike.** A probe in a machine with no gdb says where its cell is; a point is taken, and a fork is started while the VMM's watch names the cell. Each write to the cell is one hit (1 and 1), at `write_cell`, probe.c line 13. A write to another cell and a read: none. A fork of the same point started without the watch, and the machine it came from: none.
- **Trace, 3 random runs of the planted bug, no gdb in any machine:** each found by the watchpoint that the VMM set, at notes.c line 82, in 5.3 to 7.8 s, and proven 5/0/5, 5/0/5, 5/0/5. Control, the VMM not told of the address: "the watch was set by 0 machines, not one: is the VMM the patched one?", and Trace left requests out instead (`leaving requests out`).
- **The same in machines of two processors:** 3 runs, each found by the VMM's watchpoint at notes.c line 82; the last write was caught on processor 0, 0, 0.
- **`make demo-outside`:** back after 0.526 s, cause after 22.5 s, at `take_note`, notes.c line 82; 44,734 writes checked, 0 wrong. It took 51 s.
<!-- /outside -->

## Limits

- **Trace from outside the machine is optional.** It has been run only on the planted bug in `notes`, only in machines of one
  and of two processors, and only on one-node clusters built with the change in `virtax/`. It does not see writes by devices, and
  it names the caller of a write in code without lines only when the return address is on top of the stack. gdb in the machine
  is the default. For the limits of `vx machine watch` itself, see [What we added to Virtax](#what-we-added-to-virtax).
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
