#!/bin/sh
# Makes the VMM's messages into Python in DIRECTORY, from the Virtax source in SOURCE, for the tests that talk to a
# VMM on its socket. virtax.machine is renamed vx.machine on the way (the wire does not carry names), so that it is
# not taken for the SDK's own copy of it in one process; the VMM's service keeps its name, virtax.vmm.Vmm.
#   spikes/vmm_proto.sh SOURCE DIRECTORY
set -eu
source=$1 out=$2
work=$(mktemp -d)
mkdir -p "$work/vx/vmm" "$work/vx/machine" "$out"
cp "$source"/worker/vmm/proto/virtax/vmm/*.proto "$work/vx/vmm/"
cp "$source/machine/proto/virtax/machine/machine.proto" "$work/vx/machine/"
sed -i 's#import "virtax/#import "vx/#; s/^package virtax\.machine;/package vx.machine;/; s/virtax\.machine\./vx.machine./g' \
    "$work"/vx/*/*.proto
# protoc takes "Seen" in "rpc Seen(...) returns (Seen)" for the method; Virtax's build (protox) for the message.
sed -i 's/returns (Seen)/returns (.virtax.vmm.Seen)/' "$work/vx/vmm/vmm.proto"
"$source/target/python/venv/bin/python" -m grpc_tools.protoc -I "$work" --python_out="$out" --grpc_python_out="$out" \
    "$work"/vx/vmm/*.proto "$work/vx/machine/machine.proto"
rm -rf "$work"
ls -R "$out" | head
