# virtax/: Antibody's change to Virtax's VMM

`patches/vmm-watch.patch` changes `virtax-vmm` at tag v0.1.28, commit
`bb0563d86d3d49b924a08c09c78677dde611eddb`, in two files:

- `worker/vmm/src/vm/vcpu.rs`: when a machine's processors start, reads `/run/virtax-watch` on the host. `w ADDRESS` is a
  hardware breakpoint on 8 bytes of writes (DR0), `x ADDRESS` one before an instruction runs (DR1), both through
  `KVM_SET_GUEST_DEBUG`. Each stop is appended to `/run/virtax-watch.hits`: the VMM's process id, the instruction, the
  general registers, and the eight words on top of the guest's stack, read by walking the guest's page tables. After a
  stop before an instruction, the resume flag lets that instruction run.
- `worker/vmm/src/vm/memory.rs`: remembers where the machine's RAM is mapped, for that walk.

It is a noncommercial hackathon change, under Virtax's own licence: see [NOTICE](NOTICE) and [LICENSES](LICENSES).
Antibody uses it only when asked (`trace={"outside": True}`); gdb in the machine is the default. The workflow builds it
with [`patched-vmm`](../.github/actions/patched-vmm/action.yml). Only machines started while `/run/virtax-watch` exists
get breakpoints; without that file the patched VMM does what the released one does, but for one file read per
processor start.
