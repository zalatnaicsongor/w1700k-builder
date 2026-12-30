#!/usr/bin/env bash
# Build-only evidence capture for the exact standalone AFC draft. Never touches a device.
set -euo pipefail
[[ "${AFC_MODE:-}" == on || "${AFC_MODE:-}" == off ]]
case "${1:-}" in
  capture)
    # Copy raw linked packages and FIT before any qualification checks can fail.
    mkdir -p raw-afc-proof/packages
    cp "$RUNNER_TEMP/resolved.config" "$RUNNER_TEMP/feeds-lock.json" raw-afc-proof/
    printf 'source=%s\ntree=%s\nmode=%s\nbase=%s\nseed=%s\n' \
      "$SOURCE_SHA" "$SOURCE_TREE" "$AFC_MODE" "$BASE_PINNED" "$SEED_PINNED" > raw-afc-proof/build-inputs.txt
    while IFS= read -r -d '' f; do
      cp --parents -- "$f" raw-afc-proof/packages/
    done < <(find openwrt_bin -type f \( -name 'kmod-cfg80211-*.apk' -o -name 'kmod-mac80211-*.apk' \
      -o -name 'kmod-mt7996e-*.apk' -o -name 'hostapd-common-*.apk' -o -name 'wpad-openssl-*.apk' \
      -o -name 'afcd-*.apk' -o -name '*gemtek_w1700k-ubi-squashfs-sysupgrade.itb' \) -print0)
    # Record actual prepared sources, module files and compiler command records.
    docker exec -i -u 0 DK bash -euo pipefail <<'DKR'
cd /bld/openwrt
o=/tmp/w1700k-afc-raw-proof
mkdir -p "$o"
for pat in '*/backports-7.2/include/net/cfg80211.h' '*/backports-7.2/net/wireless/nl80211.c' \
  '*/backports-7.2/net/wireless/.nl80211.o.cmd' '*/backports-7.2/net/wireless/cfg80211.ko' \
  '*/backports-7.2/net/mac80211/mac80211.ko' '*/mt76-*/mt7996/init.c' \
  '*/mt76-*/mt7996/.init.o.cmd' '*/mt76-*/mt7996/mt7996e.ko' \
  '*/linux-airoha_an7581/linux-*/Module.symvers' '*/linux-airoha_an7581/linux-*/.config'; do
  while IFS= read -r -d '' f; do cp --parents -- "$f" "$o/"; done \
    < <(find build_dir/target-* -type f -path "$pat" -print0)
done
git rev-parse HEAD HEAD^{tree} > "$o/source.txt"
DKR
    docker cp DK:/tmp/w1700k-afc-raw-proof raw-afc-proof/prepared
    (cd raw-afc-proof && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
    ;;
  verify)
    mkdir -p afc-qualification
    (cd raw-afc-proof && sha256sum -c SHA256SUMS) > afc-qualification/raw-sha256.log
    for name in 'kmod-cfg80211-*.apk' 'kmod-mac80211-*.apk' 'kmod-mt7996e-*.apk'         'hostapd-common-*.apk' 'wpad-openssl-*.apk' '*gemtek_w1700k-ubi-squashfs-sysupgrade.itb'; do
      test "$(find raw-afc-proof/packages -type f -name "$name" | wc -l)" -eq 1
    done
    # Artifact archive already uploaded. Any failure here remains unqualified.
    docker exec -i -u 0 -e AFC_MODE DK bash -euo pipefail <<'DKR' 2>&1 | tee afc-qualification/verify.log
cd /bld/openwrt
o=/tmp/w1700k-afc-qualifier
mkdir -p "$o"
one() {
  local -a rows
  mapfile -t rows < <(find build_dir/target-* -type f -path "$1" | sort)
  [[ ${#rows[@]} == 1 && -s "${rows[0]}" ]] || { printf 'ambiguous/missing prepared artifact: %s (%s)\n' "$1" "${#rows[@]}" >&2; return 1; }
  printf '%s\n' "${rows[0]}"
}
apk_one() {
  local -a rows
  mapfile -t rows < <(find -H bin -type f -name "$1-*.apk" | sort)
  [[ ${#rows[@]} == 1 && -s "${rows[0]}" ]] || { printf 'ambiguous/missing APK: %s (%s)\n' "$1" "${#rows[@]}" >&2; return 1; }
  printf '%s\n' "${rows[0]}"
}
kernel_config="$(one '*/linux-airoha_an7581/linux-*/.config')"
kernel_symvers="$(one '*/linux-airoha_an7581/linux-*/Module.symvers')"
nl="$(one '*/backports-7.2/net/wireless/nl80211.c')"
cfg="$(one '*/backports-7.2/include/net/cfg80211.h')"
init="$(one '*/mt76-*/mt7996/init.c')"
cmd="$(one '*/mt76-*/mt7996/.init.o.cmd')"
nlcmd="$(one '*/backports-7.2/net/wireless/.nl80211.o.cmd')"
grep -Fq 'WIPHY_FLAG_NO_6GHZ_SP_AP' "$cfg"
grep -Fq 'nl80211_check_6ghz_ap_power' "$nl"
grep -Fq 'WIPHY_FLAG_NO_6GHZ_SP_AP' "$init"
grep -Fq -- '-DCONFIG_MT7996_NPU' "$cmd"
grep -Fq 'nl80211.c' "$nlcmd"
sha256sum "$kernel_config" "$kernel_symvers" "$nl" "$cfg" "$init" "$cmd" "$nlcmd" > "$o/prepared-sha256.txt"
test -x staging_dir/host/bin/apk
a=staging_dir/host/bin/apk
readelfs=(staging_dir/toolchain-*/bin/aarch64-openwrt-linux-musl-readelf)
[[ ${#readelfs[@]} == 1 && -x "${readelfs[0]}" ]]
re="${readelfs[0]}"
for spec in 'kmod-cfg80211:cfg80211:*/backports-7.2/net/wireless/cfg80211.ko' \
  'kmod-mac80211:mac80211:*/backports-7.2/net/mac80211/mac80211.ko' \
  'kmod-mt7996e:mt7996e:*/mt76-*/mt7996/mt7996e.ko'; do
  IFS=: read -r pkg mod pattern <<< "$spec"
  p="$(apk_one "$pkg")"
  built="$(one "$pattern")"
  "$a" adbdump "$p" > "$o/$pkg-adb.txt"
  mkdir -p "$o/$pkg-extracted"
  "$a" --allow-untrusted extract --destination "$o/$pkg-extracted" "$p" >/dev/null
  mapfile -t extracted < <(find "$o/$pkg-extracted" -type f -name "$mod.ko")
  [[ ${#extracted[@]} == 1 && -s "${extracted[0]}" ]]
  "$re" -h "${extracted[0]}" > "$o/$mod-elf.txt"
  grep -Eq 'Machine:.*AArch64' "$o/$mod-elf.txt"
  "$re" -p .modinfo "$built" > "$o/$mod-built-modinfo.txt"
  "$re" -p .modinfo "${extracted[0]}" > "$o/$mod-apk-modinfo.txt"
  x="$(grep -F 'vermagic=' "$o/$mod-built-modinfo.txt" | sed 's/^.*vermagic=/vermagic=/')"
  y="$(grep -F 'vermagic=' "$o/$mod-apk-modinfo.txt" | sed 's/^.*vermagic=/vermagic=/')"
  [[ -n "$x" && "$x" == "$y" ]]
  printf '%s\n' "$y" > "$o/$mod-vermagic.txt"
  if [[ "$mod" == cfg80211 ]]; then grep -aFq 'Unsupported 6 GHz AP power type' "${extracted[0]}"; fi
  sha256sum "$p" "$built" "${extracted[0]}" > "$o/$mod-sha256.txt"
done
cmp "$o/cfg80211-vermagic.txt" "$o/mac80211-vermagic.txt"
cmp "$o/cfg80211-vermagic.txt" "$o/mt7996e-vermagic.txt"
w="$(apk_one wpad-openssl)"
c="$(apk_one hostapd-common)"
"$a" adbdump "$w" > "$o/wpad-apk-adb.txt"
"$a" adbdump "$c" > "$o/hostapd-common-apk-adb.txt"
mkdir -p "$o/wpad-extracted"
"$a" --allow-untrusted extract --destination "$o/wpad-extracted" "$w" >/dev/null
grep -aFq 'Unsupported 6 GHz power type' "$o/wpad-extracted/usr/sbin/wpad"
if [[ "$AFC_MODE" == on ]]; then
  p="$(apk_one afcd)"
  "$a" adbdump "$p" > "$o/afcd-apk-adb.txt"
  mkdir -p "$o/afcd-extracted"
  "$a" --allow-untrusted extract --destination "$o/afcd-extracted" "$p" >/dev/null
  test -s "$o/afcd-extracted/usr/sbin/afcd"
  "$re" -d "$o/afcd-extracted/usr/sbin/afcd" > "$o/afcd-linked.txt"
  grep -Eq 'NEEDED.*libcurl\.so\.4' "$o/afcd-linked.txt"
else
  [[ -z "$(find -H bin -type f -name 'afcd-*.apk' -print -quit)" ]]
fi
printf 'MATCHING_AFC_PACKAGE_COMPILE_LINK_PASS mode=%s; no radio or grant qualification\n' "$AFC_MODE"
DKR
    docker cp DK:/tmp/w1700k-afc-qualifier afc-qualification/linked
    (cd afc-qualification && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
    ;;
  *) exit 2 ;;
esac
