#!/usr/bin/env bash
# One command: Virtax v0.1.28 from source with Antibody's change (patches/series) applied, on x86-64 Linux.
#
#     virtax/build.sh [DIRECTORY]          (default: ./virtax-watch)
#
# Clones the tag, checks that it is commit bb0563d, applies the series in order, installs Virtax's own toolchain with
# its ./setup --release, and builds virtax-control, virtax-worker, virtax-vmm, vx and the Python SDK's wheel. It prints
# where they are. It installs nothing in the system: put them in place of a cluster's as
# ../.github/actions/virtax-from-source/action.yml does.
#
# Virtax is Copyright (c) 2026 Azin Tech Operating Company B.V. The change and what is built with it are under Virtax's
# own licences: see NOTICE and LICENSES/ here.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:-virtax-watch}
tag=v0.1.28
commit=bb0563d86d3d49b924a08c09c78677dde611eddb
release=0.1.28

git clone -q --depth 1 --branch "$tag" https://github.com/boxd-sh/virtax.git "$dir"
cd "$dir"
test "$(git rev-parse HEAD)" = "$commit" || { echo "$tag is not $commit" >&2; exit 1; }
while read -r patch; do
  case "$patch" in ''|'#'*) continue ;; esac
  echo "applying $patch"
  git apply --whitespace=nowarn "$here/patches/$patch"
done < "$here/patches/series"

./setup --release
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
VIRTAX_RELEASE=$release VIRTAX_COMMIT=$commit cargo build --release --locked \
  --package virtax-control --package virtax-worker --package virtax-vmm --package virtax-cli
target=${CARGO_TARGET_DIR:-$PWD/target}
(cd sdk/python && sed -i "s/^__version__ = .*/__version__ = \"$release\"/" src/virtax/_version.py && ./generate &&
  uv build --wheel -o "$target/wheel")

echo "built from $tag ($commit) with $(grep -cv '^#' "$here/patches/series") patches:"
ls -1 "$target"/release/{virtax-control,virtax-worker,virtax-vmm,vx} "$target"/wheel/*.whl
"$target/release/vx" --version
