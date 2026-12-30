#!/bin/bash
# Normal OpenWrt buildbot user inside the public immutable native amd64 image.
set -Eeuo pipefail
umask 022
export PYTHONDONTWRITEBYTECODE=1 GIT_TERMINAL_PROMPT=0
D=/forge-input/official-main-pcs
export W17_RESULT_DIR=/forge-result W17_SOURCE_ROOT=/work/openwrt
finish() {
  local rc=$?
  trap - EXIT
  if [[ ! -s "$W17_RESULT_DIR/proof/RAW-EXPORT.json" ]]; then
    python3 "$D/proof-main.py" export "$rc" || { [[ "$rc" != 0 ]] || rc=1; }
  fi
  exit "$rc"
}
trap finish EXIT
cd /work
python3 "$D/proof-main.py" phase source
# Retain commit history for normal OpenWrt revision calculation; omit historical blobs.
# Verify the public branch pointer separately, then check out only the literal pinned commit.
[[ "$(git ls-remote --heads https://github.com/zalatnaicsongor/OpenW1700k.git refs/heads/dot/w1700k-pcs-rx0-main-20261230)" == $'1647d9f986bbbcbee5d2350e18e4e27913267fe2\trefs/heads/dot/w1700k-pcs-rx0-main-20261230' ]]
git clone --filter=blob:none --no-checkout --single-branch --branch dot/w1700k-pcs-rx0-main-20261230 https://github.com/zalatnaicsongor/OpenW1700k.git openwrt
cd openwrt
[[ "$(git rev-parse refs/remotes/origin/dot/w1700k-pcs-rx0-main-20261230)" == 1647d9f986bbbcbee5d2350e18e4e27913267fe2 ]]
git checkout --detach 1647d9f986bbbcbee5d2350e18e4e27913267fe2
python3 "$D/proof-main.py" source
python3 "$D/proof-main.py" phase tools
# Exact official CI prebuilt tool preparation, not a substitute SDK.
mkdir -p staging_dir build_dir
ln -s /prebuilt_tools/staging_dir/host staging_dir/host
ln -s /prebuilt_tools/build_dir/host build_dir/host
./scripts/ext-tools.sh --refresh
# Locked public feeds; no latest feed substitutions.
cp "$D/FEEDS-LOCK.conf" feeds.conf
./scripts/feeds update -a
./scripts/feeds install -a
python3 "$D/proof-main.py" feeds
python3 "$D/proof-main.py" phase configuration
shopt -s nullglob
tc=(/external-toolchain/openwrt-toolchain*/toolchain-*)
[[ ${#tc[@]} == 1 && -d "${tc[0]}" ]]
export TOOLCHAIN_DIR="${tc[0]}"
python3 "$D/proof-main.py" compiler
# Exact upstream CI external-container path. Then select only the target profile.
# The helper itself inflates .config via make defconfig. Select the sole W1700K
# before that first solve, not the default EVB whose explicit package n values
# would otherwise survive the subsequent profile change.
cp "$D/PROFILE-SEED.config" .config
printf 'CONFIG_AUTOREMOVE=y\nCONFIG_BPF_TOOLCHAIN_HOST_PATH="%s"\n' /prebuilt_tools/staging_dir/host/llvm-bpf >> .config
./scripts/ext-toolchain.sh --toolchain "$TOOLCHAIN_DIR" --overwrite-config --config airoha/an7581
python3 "$D/proof-main.py" select-profile
make defconfig
python3 "$D/proof-main.py" config
python3 "$D/proof-main.py" phase download
make -j4 download BUILD_LOG=1 BUILD_LOG_DIR="$W17_RESULT_DIR/proof/build-logs" ARTIFACTS=
python3 "$D/proof-main.py" downloaded
python3 "$D/proof-main.py" phase world
make -j4 BUILD_LOG=1 BUILD_LOG_DIR="$W17_RESULT_DIR/proof/build-logs" ARTIFACTS=
# Export-first: preserve original emitted firmware, metadata and directly written normal build logs before any verifier.
python3 "$D/proof-main.py" export 0
python3 "$D/proof-main.py" phase qualification
python3 "$D/proof-main.py" final
