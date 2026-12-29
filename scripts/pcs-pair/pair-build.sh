#!/usr/bin/env bash
# One standard public hosted ARM64 job owns both ordinary worlds and their evidence.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1 GIT_TERMINAL_PROMPT=0
cd /bld/openwrt
umask 022
export TAR_OPTIONS="--no-same-permissions" FORCE_UNSAFE_CONFIGURE=1
export CCACHE_NOHASHDIR=true CCACHE_COMPILERCHECK=content CCACHE_NODIRECT=1 CCACHE_SLOPPINESS= CCACHE_MAXSIZE=2G CCACHE_DIR=/ghcache CCACHE_COMPRESSLEVEL=9
S=/tmp/pcs-pair-src
R=/tmp/pcs-pair-run
O=/tmp/pcs-pair-out
B=00c19b461335f074e895fbfb4f183d831d07a6b2
BT=ae2d2339faa8a646faa1b3e3d05c9c0f52f71e94
C=40b82d22e755a2bea87974cf979baeef17a34f6e
CT=50cacdfdae5f57aa0bb0afeaeed67ffd2a2e6532
PATCH=target/linux/airoha/patches-6.18/747-net-pcs-airoha-quiesce-w1700k-ethernet-before-setup.patch
export SOURCE_DATE_EPOCH=1798473442
test "$(uname -m)" = aarch64
test "$(git rev-parse HEAD)" = "$B"
test "$(git rev-parse 'HEAD^{tree}')" = "$BT"
test -z "$(git status --porcelain --untracked-files=no)"
test "$BASE_PINNED" = ghcr.io/w1700k/fastbuild_base@sha256:ceaf332cfa0161fe809049fd69c9f521d14079c150161e1f4667db39dab921a0
test "$SEED_PINNED" = ghcr.io/w1700k/fastbuild_base@sha256:0d9d6be0c49d719cde6423baab4332c5e1ec1eba61565fd4a7561da563656de1
mkdir "$R" "$O"
cp .config "$R/config.before"
cp feeds.conf "$R/feeds.before"
# Same normal source tree after one initial clean by shared source step. No
# target package/stamp reuse from a completed result, no second clean/key reset.
git fetch --no-tags origin "$C"
test "$(git rev-parse FETCH_HEAD)" = "$C"
test "$(git rev-parse "$C^{tree}")" = "$CT"
test "$(git rev-list --parents -n1 "$C")" = "$C $B"
test "$(git diff --name-status "$B" "$C")" = "$(printf 'A\t%s' "$PATCH")"
test "$(git show "$C:$PATCH" | sha256sum | cut -d' ' -f1)" = 46f3ce8905dc0e1441f635f3f9f4b7eb33fb56aa1b76013d2bcbffd3a1bef958
python3 "$S/proof.py" preflight
jobs=$(($(nproc)+1))
# Log to ephemeral storage and emit only compact qualified CC evidence. One
# actual build per role, no fallback make/retry. Monitor disk in an OS worker.
build_once() {
    local role=$1 revision=$2 pid watcher rc=0
    echo "NORMAL_WORLD_START $role"
    export REVISION="$revision" VERSION_CODE="$revision"
    # Same normal world arguments as existing fastbuild, with V=s and EPOCH.
    make -j"$jobs" V=s "REVISION=$REVISION" "VERSION_CODE=$VERSION_CODE" "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" ARTIFACTS= world >"$R/$role.log" 2>&1 &
    pid=$!
    (
      while kill -0 "$pid" 2>/dev/null; do
        # The host output, staging and container layer must each have space.
        for where in /bld/openwrt /bld/openwrt_bin /stcache /tmp; do
          free=$(df -PB1 "$where" | awk 'NR==2 {print $4}') || free=unknown
          if [[ ! "$free" =~ ^[0-9]+$ ]] || (( free < 5368709120 )); then
            echo "STOP_LOW_DISK $role" >&2
            kill -TERM "$pid" 2>/dev/null || true
            exit 1
          fi
        done
        sleep 20
      done
    ) &
    watcher=$!
    wait "$pid" || rc=$?
    kill "$watcher" 2>/dev/null || true
    wait "$watcher" 2>/dev/null || true
    if (( rc != 0 )); then
      # Durable public Actions step log: typed error categories and verified
      # public source locations only; no raw transcript/message text.
      printf 'STOP_NORMAL_WORLD_FAILED role=%s exit=%s log_sha256=%s\n' "$role" "$rc" "$(sha256sum "$R/$role.log"|cut -d' ' -f1)" >&2
      python3 -B "$S/failure_context.py" "$role" "$rc" 2>/dev/null || echo 'PUBLIC_BUILD_FAILURE_CONTEXT_UNAVAILABLE' >&2
      exit 1
    fi
    python3 "$S/proof.py" capture "$role"
}
download_rc=0
time make -j8 download ARTIFACTS= >"$R/download.log" 2>&1 || download_rc=$?
if (( download_rc != 0 )); then
  printf 'STOP_NORMAL_DOWNLOAD_FAILED exit=%s log_sha256=%s\n' "$download_rc" "$(sha256sum "$R/download.log"|cut -d' ' -f1)" >&2
  python3 -B "$S/failure_context.py" download "$download_rc" 2>/dev/null || echo 'PUBLIC_BUILD_FAILURE_CONTEXT_UNAVAILABLE' >&2
  exit 1
fi
build_once baseline git-00c19b461335
git checkout --detach "$C"
test "$(git rev-parse HEAD)" = "$C"
test "$(git rev-parse 'HEAD^{tree}')" = "$CT"
test -z "$(git status --porcelain --untracked-files=no)"
cmp feeds.conf "$R/feeds.before"
make defconfig >"$R/candidate-defconfig.log" 2>&1
python3 "$S/proof.py" transition
build_once candidate git-40b82d22e755
python3 "$S/proof.py" compare
