#!/usr/bin/env python3
"""Create only the four files needed to identify a personal W1700K build."""
import hashlib
import json
import os
import re
import subprocess
import struct
import zlib
import shutil
import tempfile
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


def fit_contents(fit):
    # Same standard FDT structure as kernel_link.fit_blob_kernel and ordinary
    # release verifier. Check every referenced payload and FIT checksum.
    data=fit.read_bytes();require(40<=len(data)<=32*1024**2,'FIT artifact over budget')
    magic,total,off,strings,_,ver,_,_,ssize,sz=struct.unpack_from('>10I',data)
    require(magic==0xd00dfeed and ver==17 and total<=len(data) and off+sz<=total and strings+ssize<=total,'FIT header bounds')
    i,nodes,stack=off,{},[]
    while i<off+sz:
        tag=struct.unpack_from('>I',data,i)[0];i+=4
        if tag==1:
            end=data.index(b'\0',i,off+sz);stack.append(data[i:end].decode());i=(end+4)&~3
            key='/'.join(stack);require(key not in nodes,'duplicate FIT node');nodes[key]={}
        elif tag==2:require(stack,'invalid FIT close');stack.pop()
        elif tag==3:
            require(i+8<=off+sz and stack,'FIT property bounds');length,n=struct.unpack_from('>II',data,i);i+=8
            require(n<ssize and i+length<=off+sz,'FIT property length bounds')
            name=data[strings+n:data.index(b'\0',strings+n,strings+ssize)].decode()
            props=nodes['/'.join(stack)];require(name not in props,'duplicate FIT property');props[name]=data[i:i+length];i=(i+length+3)&~3
        elif tag==4:continue
        elif tag==9:break
        else: raise RuntimeError('invalid FIT token')
    payload,records,ranges={},{},[]
    for name in ('kernel-1','fdt-1','rootfs-1'):
        ns='/images/'+name;props=nodes[ns]
        pos=int.from_bytes(props['data-position'],'big');length=int.from_bytes(props['data-size'],'big')
        require(pos>=total and 0<length<=len(data)-pos and not any(max(pos,x)<min(pos+length,y) for x,y in ranges),'FIT external payload bounds/overlap')
        ranges.append((pos,pos+length));p=data[pos:pos+length];h=set()
        for path,fields in nodes.items():
            if path.startswith(ns+'/hash-'):
                alg=fields['algo'].rstrip(b'\0').decode()
                require(alg in ('crc32','sha1','sha256','sha384','sha512'),'unknown FIT hash algorithm')
                calc=(zlib.crc32(p)&0xffffffff).to_bytes(4,'big') if alg=='crc32' else hashlib.new(alg,p).digest()
                require(calc==fields['value'],'actual FIT payload checksum differs');h.add(alg)
        require({'crc32','sha1'}<=h,'missing expected FIT checksum')
        payload[name]=p;records[name]={'sha256':hashlib.sha256(p).hexdigest(),'bytes':length,'fit_hashes':sorted(h)}
    cfg=nodes['/configurations/config-1']
    require(nodes['/configurations']['default'].rstrip(b'\0')==b'config-1' and cfg['kernel'].rstrip(b'\0')==b'kernel-1' and cfg['fdt'].rstrip(b'\0')==b'fdt-1' and cfg['loadables'].rstrip(b'\0')==b'rootfs-1','invalid actual board FIT configuration')
    return payload,records

def downstream_optin_record(tree, image, record, packages, fw):
    # Actual compiled config and exact embedded data only: no private config or phase logs.
    require(record["source_commit"] == "30bded493722006aee43d35ae3145031b4b705ce" and rev(tree, "HEAD^{tree}") == "ac5c68267cddb7abbf9347a11e4cea32f4533b15", "unexpected downstream candidate source")
    require("CONFIG_KERNEL_NET_AIROHA_W1700K_L2=y" in (tree / ".config").read_text().splitlines(), "actual resolved opt-in absent")
    configs = list(tree.glob("build_dir/target-*/linux-airoha_an7581/linux-*/.config"))
    require(len(configs) == 1 and "CONFIG_NET_AIROHA_W1700K_L2=y" in configs[0].read_text().splitlines(), "actual compiled kernel opt-in absent")
    version = configs[0].parent.name.removeprefix("linux-")
    abi = packages.get("kernel", "")
    match = re.fullmatch(re.escape(version) + r"~([a-f0-9]{32,64})-r[0-9]+", abi)
    require(match and record["kernel_vermagic"] == match[1], "actual compiled kernel ABI mismatch")
    require(record["mt76"]["source_version"] == "02da847aac25c72b4b3ea863f09721de432c1d4a", "unexpected selected mt76 source")
    mods = ["airoha-eth.ko", "airoha_npu.ko", "cfg80211.ko", "compat.ko", "mac80211.ko", "mt76-connac-lib.ko", "mt76.ko", "mt7996e.ko", "nf_flow_table.ko"]
    firmware = {
        "/lib/firmware/airoha/en7581_MT7996_npu_data.bin": "6fd9506e399ebb309801ac2ecc74d3e10fa66731afc828c76fde8a67b2153f49",
        "/lib/firmware/airoha/en7581_MT7996_npu_rv32.bin": "7068a987bb95e89129a69de10d598f234a4400023eb23aacc8eb377e5f0fe0ea",
    }
    wanted = [f"/lib/modules/{version}/{name}" for name in mods] + list(firmware) + ["/sbin/netifd", "/lib/netifd/proto-ucode.uc"]
    payload, payloads = fit_contents(image)
    # Same actual selected-path unsquashfs method as the existing public paired verifier.
    unsquashfs = shutil.which("unsquashfs") or str(tree / "staging_dir/host/bin/unsquashfs4")
    with tempfile.TemporaryDirectory(prefix="downstream-optin-rom-") as directory:
        tmp = Path(directory); squash = tmp / "rootfs.squashfs"; squash.write_bytes(payload["rootfs-1"])
        requests = tmp / "members.txt"; requests.write_text("\n".join(x.lstrip("/") for x in wanted + ["/etc/openwrt_release", "/lib/apk/db/installed"]) + "\n")
        root = tmp / "rom"
        subprocess.run([unsquashfs, "-p", "2", "-q", "-no-progress", "-no-xattrs", "-match", "-strict-errors", "-d", str(root), "-extract-file", str(requests), str(squash)], check=True, stdout=subprocess.DEVNULL, timeout=120)
        actual = {}
        for name in wanted:
            p = root / name.lstrip("/")
            require(p.is_file() and not p.is_symlink() and p.resolve() == p and p.stat().st_size > 0, "missing actual ROM member " + name)
            actual[name] = sha256(p)
        require(len(actual) == 13 and all(actual[k] == v for k, v in firmware.items()), "original NPU firmware bytes differ")
        release = (root / "etc/openwrt_release").read_text()
        revmatch = re.search(r"(?m)^DISTRIB_REVISION='([A-Za-z0-9_.+~-]{1,80})'$", release)
        require(revmatch and revmatch[1] == fw["version"]["revision"], "actual ROM revision disagrees with fwtool")
        installed = (root / "lib/apk/db/installed").read_bytes()
        for name in ("kernel", "netifd"):
            rows = [x for x in installed.split(b"\n\n") if b"P:" + name.encode() in x.splitlines()]
            require(len(rows) == 1 and b"V:" + packages[name].encode() in rows[0].splitlines(), "actual installed DB package ABI differs: " + name)
    return {
        "source_tree": rev(tree, "HEAD^{tree}"), "resolved_build_option": "y", "compiled_kernel_option": "y",
        "kernel_config_sha256": sha256(configs[0]), "kernel_abi": abi, "netifd_version": packages["netifd"],
        "actual_rom_revision": revmatch[1], "fit_sha256": sha256(image), "fit_payloads": payloads,
        "expected_rom_file_sha256": actual, "actual_candidate_runtime_readback": False,
        "bridger_installed": "bridger" in packages,
        "not_a_physical_test": True,
    }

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
    if e.get("TEST_PROFILE") == "downstream-optin":
        record["downstream_optin"] = downstream_optin_record(tree, image, record, packages, fw)
    name = "w1700k-ubi-" + source[:12] + "-sysupgrade.itb"
    out.mkdir(exist_ok=False)
    (out / "SHA256SUMS").write_text(sha256(image) + "  " + name + "\n")
    (out / "packages.manifest").write_bytes(path.read_bytes())
    for fname, data in (("build.json", record), ("fwtool.json", safe_fw)):
        (out / fname).write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    collect(*map(Path, sys.argv[1:]))
