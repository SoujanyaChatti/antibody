# virtax/: what Antibody adds to Virtax

`vx machine watch` and `machine.watchpoint` in the Python SDK: hardware watchpoints on a Virtax machine, set from outside it
with no debugger or agent in the machine, and no sudo or host access for the caller. It is a change to Virtax v0.1.28
(commit `bb0563d86d3d49b924a08c09c78677dde611eddb`), in two patches applied in the order of [`patches/series`](patches/series).

    virtax/build.sh [DIRECTORY]      # clone the tag, apply the series, build control, worker, VMM, vx and the SDK

What is built and installed in a cluster, and how: [`virtax-from-source`](../.github/actions/virtax-from-source/action.yml).
One click that builds it and runs `vx machine watch` on the official Redis image: the workflow
[`watch-demo`](../.github/workflows/watch-demo.yml).

## The two patches

- [`0001-vmm-watch-order.patch`](patches/0001-vmm-watch-order.patch): virtax-vmm. A new order on the VMM's own socket,
  `Watch`, beside `Holding`, `Install` and the rest. It checks the points, holds each processor still through the VMM's
  pause gate while it sets them with `KVM_SET_GUEST_DEBUG`, lets it go on, and streams a record for each debug exit.
  New file `worker/vmm/src/vm/watch.rs`; small changes in `vcpu.rs`, `mod.rs`, `memory.rs`, `orders.rs`, `vmm.proto`.
- [`0002-watch-api-cli-sdk.patch`](patches/0002-watch-api-cli-sdk.patch): the same call through the worker
  (`Reach.Watch`), the control API (`Machine.Watch`, with the API's key and its check of the machine), `vx machine watch`
  and the Python SDK (`machine.watchpoint`, `WatchPoint`, `WatchArmed`, `WatchHit`). Virtax's own
  `machine.watch`, which follows a machine's placement, is unchanged.

## What it does

- Up to 4 points on a machine: a write of 1, 2, 4 or 8 bytes, aligned to its length, or the execution of an instruction.
- Each hit: the processor, the instruction pointer, the general registers and flags, 8 words from the top of the stack,
  the value before and after a write, and CR3, the address space that wrote. "Before" is the last value the watch saw at
  that point in that address space (at most 64 pairs are kept): unknown at the first hit unless an address space was
  given, and blind to writes the watch cannot see. Values and the stack are read by walking
  the guest's page tables; what cannot be read is said in `unread`.
- An optional address-space filter: only hits whose CR3 is that one, with the PCID (bits 0-11) and the bit that tells
  page-table isolation's user and kernel tables apart (bit 12) taken off, so one process matches on every processor.
  Hits from other address spaces are counted in `filtered`.
- One caller for each machine at a time; a second is refused. The watch belongs to that machine's VMM and ends when the
  caller disconnects. Nothing global, no file on the host.
- A hot loop: at most 1,024 hits wait for the caller. The machine never waits for it: hits beyond that are dropped and
  counted, and the count is in the next hit that is sent.
- Refused with a reason: a bad address, length or alignment, more than 4 points, an unknown machine, a machine whose guest
  uses its own debug registers, and any processor but x86-64.

## What happens when

| Case | What happens | Tested |
|---|---|---|
| Arming a running machine | each processor held still through the pause gate, set, let go | yes (watch-vmm, 1, 2 and 4 processors) |
| The caller disconnects | the points are taken off every processor | yes (watch-vmm, watch-api) |
| Capture while watched | the point holds the guest's own debug registers, not the watch | yes (watch-vmm) |
| A fork of that point | starts with no watch; it can be watched before it runs, or afresh | yes (watch-vmm, trace-outside) |
| Hibernate, move | the VMM holding the machine stops, and the stream ends with it; watch again after | not tested |
| A guest that uses its own debug registers | refused when arming (failed precondition); a hit says if the guest set them since | not tested |
| A hot loop | capped and counted, the machine goes on | yes (watch-vmm) |
| The guest's own debug exception (a debugger single-stepping inside) | KVM gives every #DB to the VMM while it watches; one that is not the watch's goes back to the guest, with its DR6, and is no hit | yes (watch-vmm) |
| One write that hits two points | the record gives the first point's values; every point hit is read for its next "before" | yes (watch-vmm) |
| arm64 | refused (unimplemented) | not tested: no arm64 runner |

## Licence

Each file keeps the licence Virtax gives it: PolyForm Noncommercial 1.0.0 with the Virtax Small Company Exception for
the core (worker, control), Apache-2.0 for vx, the SDK and the API's messages. The change is a noncommercial hackathon
modification, under those same terms; it is not part of Virtax and Azin Tech has not reviewed it. See [NOTICE](NOTICE)
and [LICENSES](LICENSES), which has Virtax's own NOTICE unchanged.
