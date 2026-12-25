#!/usr/bin/env python3
"""Create only the four files needed to identify a personal W1700K build."""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

DEVICE = "gemtek_w1700k-ubi"
BOARD = "gemtek,w1700k-ubi"
TARGET = "airoha/an7581"
SUFFIX = "-" + DEVICE + "-squashfs-sysupgrade.itb"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def rev(path, ref):
    value = subprocess.check_output(
        ["git", "-c", "safe.directory=" + str(path.resolve()), "-C", str(path),
         "rev-parse", "--verify", ref], text=True).strip()
    require(re.fullmatch(r"[a-f0-9]{40}", value), "invalid git object ID")
    return value


def manifest(tree, image, config):
    if "CONFIG_TARGET_PER_DEVICE_ROOTFS=y" in config:
        # A global manifest describes root.orig, not the final device packages.
        # This is a single-device build with a fresh build_dir. Require one
        # actual squashfs and take its +pkg ID, never a package feed manifest.
        enabled = [s for s in config if re.match(r"^CONFIG_TARGET_airoha_an7581_DEVICE_.+=y$", s)]
        require(enabled == ["CONFIG_TARGET_airoha_an7581_DEVICE_" + DEVICE + "=y"],
                "cannot attribute a per-device rootfs in a multi-device build")
        roots = list(tree.glob("build_dir/target-*/linux-airoha_an7581/root.squashfs+*pkg=*"))
        require(len(roots) == 1, "expected exactly one per-device squashfs")
        match = re.search(r"\+pkg=([a-f0-9]{8})$", roots[0].name)
        require(match, "unexpected per-device package ID")
        paths = [roots[0].with_name("target-dir-" + match[1] + ".manifest")]
    else:
        prefix = image.name[:-len(SUFFIX)]
        profile = next((s.split("=", 1)[1].strip('"') for s in config
                        if s.startswith("CONFIG_TARGET_PROFILE=")), "")
        # Image/Manifest uses IMG_PREFIX plus optional PROFILE_SANITIZED.
        names = {prefix + ".manifest", prefix + "-" + DEVICE + ".manifest"}
        if re.fullmatch(r"[a-zA-Z0-9_ -]+", profile):
            names.add(prefix + "-" + profile.replace("DEVICE_", "").replace(" ", "-").lower() + ".manifest")
        paths = [image.parent / n for n in names if (image.parent / n).exists()]
    require(len(paths) == 1 and paths[0].is_file() and not paths[0].is_symlink(),
            "missing or ambiguous manifest for W1700K image")
    require(0 < paths[0].stat().st_size <= 4 * 1024 * 1024, "invalid manifest size")
    packages = {}
    for line in paths[0].read_text().splitlines():
        m = re.fullmatch(r"([A-Za-z0-9_.+-]+) - ([A-Za-z0-9_.+:~-]+)", line)
        require(m and m[1] not in packages, "invalid or duplicate package in manifest")
        packages[m[1]] = m[2]
    require("base-files" in packages, "manifest does not describe an installed rootfs")
    return paths[0], packages


def collect(tree, image, fwjson, out):
    e = os.environ
    source = rev(tree, "HEAD")
    require(source == e["SOURCE_SHA"], "source checkout changed")
    require(re.fullmatch(r"[0-9a-f]{40}", e["BUILDER_SHA"]), "invalid builder commit")
    for key in ("BASE_PINNED", "SEED_PINNED"):
        require(re.fullmatch(r"ghcr\.io/w1700k/fastbuild_base@sha256:[0-9a-f]{64}", e[key]),
                "missing or unexpected OCI digest")
    require(image.name.endswith(SUFFIX) and image.is_file() and not image.is_symlink(),
            "expected the W1700K sysupgrade ITB")
    fw = json.loads(fwjson.read_text())
    devices = fw.get("new_supported_devices", fw.get("supported_devices"))
    require(isinstance(devices, list) and BOARD in devices, "wrong device in fwtool metadata")
    require(fw["version"]["target"] == TARGET, "wrong target in fwtool metadata")
    # Keep only known metadata fields. Never copy raw feed URLs/configs or arbitrary custom metadata.
    key = "new_supported_devices" if "new_supported_devices" in fw else "supported_devices"
    safe_fw = {key: [BOARD], "version": {}}
    for k in ("metadata_version", "compat_version"):
        if k in fw:
            require(re.fullmatch(r"[0-9.]+", fw[k]), "invalid firmware metadata version")
            safe_fw[k] = fw[k]
    for k in ("dist", "version", "revision", "target", "board", "release", "date"):
        v = fw["version"].get(k)
        if isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9. /,_+:-]{1,120}", v):
            safe_fw["version"][k] = v

    conf = tree / ".config"
    path, packages = manifest(tree, image, conf.read_text().splitlines())
    mt = "package/kernel/mt76"
    recipe = (tree / mt / "Makefile").read_text()
    def field(name, pattern):
        m = re.search(r"^" + name + r"[ \t]*[:?]?=[ \t]*(" + pattern + r")[ \t]*$", recipe, re.M)
        return m[1] if m else None

    feed_heads = {}
    for line in (tree / "feeds.conf").read_text().splitlines():
        m = re.match(r"^\s*src-\S+\s+([A-Za-z0-9_-]+)(?:\s|$)", line)
        if m:
            feed = tree / "feeds" / m[1]
            feed_heads[m[1]] = rev(feed, "HEAD") if (feed / ".git").exists() else None
    vermagics = list(tree.glob("build_dir/target-*/linux-airoha_an7581/linux-*/.vermagic"))
    vermagic = vermagics[0].read_text().strip() if len(vermagics) == 1 else ""
    record = {
        "schema": 1, "source_repository": "zalatnaicsongor/OpenW1700k",
        "source_branch": e["SOURCE_BRANCH"], "source_commit": source,
        "builder_repository": "zalatnaicsongor/w1700k-builder", "builder_commit": e["BUILDER_SHA"],
        "fastbuild": {"base": e["BASE_PINNED"], "seed": e["SEED_PINNED"],
                      "seed_copied_this_run": e["SEED_USED"] == "true"},
        "target": TARGET, "device": DEVICE, "config_sha256": sha256(conf),
        "feed_commits": feed_heads,
        "source_tree_ids": {p: rev(tree, "HEAD:" + p) for p in (mt, "target/linux/airoha", "target/linux/generic")},
        "mt76": {"recipe_sha256": sha256(tree / mt / "Makefile"),
                 "source_version": field("PKG_SOURCE_VERSION", r"[a-f0-9]{7,64}"),
                 "source_date": field("PKG_SOURCE_DATE", r"[0-9]{4}-[0-9]{2}-[0-9]{2}"),
                 "package_release": field("PKG_RELEASE", r"[0-9.]+")},
        "kernel_package_version": packages.get("kernel"),
        "kernel_vermagic": vermagic if re.fullmatch(r"[0-9a-f]{32,64}", vermagic) else None,
        "package_count": len(packages), "manifest_source": path.name, "image_bytes": image.stat().st_size
    }
    name = "w1700k-ubi-" + source[:12] + "-sysupgrade.itb"
    out.mkdir(exist_ok=False)
    (out / "SHA256SUMS").write_text(sha256(image) + "  " + name + "\n")
    (out / "packages.manifest").write_bytes(path.read_bytes())
    for fname, data in (("build.json", record), ("fwtool.json", safe_fw)):
        (out / fname).write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    collect(*map(Path, sys.argv[1:]))
