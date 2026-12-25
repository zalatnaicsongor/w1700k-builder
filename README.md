# Personal W1700K UBI fastbuild

Build a **sysupgrade ITB for an existing, compatible Gemtek W1700K UBI installation**. This is not a stock-to-OpenWrt installer or a recovery image. The ARM fastbuild uses the upstream base and caches, but compiles the source from [zalatnaicsongor/OpenW1700k](https://github.com/zalatnaicsongor/OpenW1700k). It does not publish releases, containers, Pages or package feeds.

### Build a patch branch

1. Leave `ubi2` as the clean upstream mirror. Branch from it in the source fork and commit your changes there. For kernel patches use the matching `target/linux/airoha` or `target/linux/generic` patch series. For mt76 change the recipe/patches under `package/kernel/mt76`. If you change the separate mt76-firmware repo, update the source pin (and source hash where applicable) in that recipe, or the build will still use the old revision.
2. Open **Actions → Build W1700K UBI sysupgrade (fastbuild) → Run workflow**. Keep the **builder** branch on `main`. Supply the source branch label, full commit SHA (`git rev-parse HEAD`) and tree SHA (`git rev-parse HEAD^{tree}`) from the reviewed checkout. Select its validation profile: `stock` for the unmodified `ubi2` mirror, `l2-vlan`, `rebased` or `diagnostics` for the corresponding experimental source series. If replaying a prior build, paste its `feed_commits` JSON object into optional `feeds_lock`; otherwise the current feed heads are resolved and locked once before build/cache lookup. This is a source build, not ImageBuilder repacking precompiled packages.
3. Download both artifacts from the same successful run. Retention is **30 days**; keep each known-good pair in its own local directory, especially if you rebuild the same source commit with different feeds or a newer builder.

| Actions artifact | Contents |
| --- | --- |
| `w1700k-ubi-<12-char-source-SHA>-sysupgrade.itb` | Raw firmware. No ZIP to flash. |
| `w1700k-build-record-<full-source-SHA>` | ZIP with `SHA256SUMS`, `packages.manifest` (installed package versions), `fwtool.json` (allowlisted metadata from this ITB), `build.json` (source/builder commits, OCI digests, locked feeds, config hash, mt76 recipe/pin and patch-tree identity, kernel package version/vermagic when available), `verified-result.json` (exact input seal and original compilation run), and `invocation.json` (current invocation, including exact-result cache hits). |

Extract the build-record ZIP **beside** the ITB, open a terminal in that directory and run:

```sh
shasum -a 256 -c SHA256SUMS
```

Look for the ITB filename followed by `OK`. This checks the downloaded bytes against the record, not authenticity or device compatibility. The workflow checks the FIT, fwtool board ID and target, and refuses a missing or ambiguous package manifest. A green run is **not** a hardware test. Keep a backup and a previously tested image separately.

The record is for traceability, not a fully reproducible build recipe. Feed updates are pinned for a run; use its recorded feed commits to replay them. A completed result is reused only when source/tree, locked feeds, resolved config, active recipe/profile, validation profile and OCI base/seed are identical and its image/record checksums match. Otherwise the target builds fresh, using only compatible native host/toolchain staging, content-checked compiler cache and downloaded sources. No target package install stamps are restored. An unavailable kernel field is recorded as `null`. The original builder commit identifies the feed patches applied to the compiled image. No full configuration, package binaries, signing material or feed URLs are uploaded. Actions artifacts on a public repository are not private storage. For custom kernels, bake required kmods into the image; don't assume another build's kmods are ABI-compatible.

Fastbuild adapted from [openwrt-fastbuild-actions](https://github.com/tete1030/openwrt-fastbuild-actions).
