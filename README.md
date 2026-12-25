# Personal W1700K UBI fastbuild

Build a **sysupgrade ITB for an existing, compatible Gemtek W1700K UBI installation**. This is not a stock-to-OpenWrt installer or a recovery image. The ARM fastbuild uses the upstream base and caches, but compiles the source from [zalatnaicsongor/OpenW1700k](https://github.com/zalatnaicsongor/OpenW1700k). It does not publish releases, containers, Pages or package feeds.

### Build a patch branch

1. Leave `ubi2` as the clean upstream mirror. Branch from it in the source fork and commit your changes there. For kernel patches use the matching `target/linux/airoha` or `target/linux/generic` patch series. For mt76 change the recipe/patches under `package/kernel/mt76`. If you change the separate mt76-firmware repo, update the source pin (and source hash where applicable) in that recipe, or the build will still use the old revision.
2. Open **Actions → Build W1700K UBI sysupgrade (fastbuild) → Run workflow**. Keep the **builder** branch on `main`; enter your **source** branch in the separate input. `ubi2` builds the unmodified mirror. This is a source build, not ImageBuilder repacking precompiled packages.
3. Download both artifacts from the same successful run. Retention is **30 days**; keep each known-good pair in its own local directory, especially if you rebuild the same source commit with different feeds or a newer builder.

| Actions artifact | Contents |
| --- | --- |
| `w1700k-ubi-<12-char-source-SHA>-sysupgrade.itb` | Raw firmware. No ZIP to flash. |
| `w1700k-build-record-<full-source-SHA>` | ZIP with `SHA256SUMS`, `packages.manifest` (installed package versions), `fwtool.json` (allowlisted metadata from this ITB), and `build.json` (source/builder commits, source branch, OCI digests, feed Git HEADs before local overlays, normalized config hash, mt76 recipe/pin and patch-tree identity, kernel package version/vermagic when available). |

Extract the build-record ZIP **beside** the ITB, open a terminal in that directory and run:

```sh
shasum -a 256 -c SHA256SUMS
```

Look for the ITB filename followed by `OK`. This checks the downloaded bytes against the record, not authenticity or device compatibility. The workflow checks the FIT, fwtool board ID and target, and refuses a missing or ambiguous package manifest. A green run is **not** a hardware test. Keep a backup and a previously tested image separately.

The record is for traceability, not a fully reproducible build recipe. Feed commits can move between runs; a feed without a Git checkout or an unavailable kernel field is recorded as `null`. The builder commit identifies the extra feed patches applied here. No full configuration, package binaries, signing material or feed URLs are uploaded. Actions artifacts on a public repository are not private storage. For custom kernels, bake required kmods into the image; don't assume another build's kmods are ABI-compatible.

Fastbuild adapted from [openwrt-fastbuild-actions](https://github.com/tete1030/openwrt-fastbuild-actions).
