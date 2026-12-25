"""Offline fixtures for the same stdin entry point used inside the fastbuild container."""
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/build-record.py"
PROFILE = "gemtek_w1700k-ubi"
PREFIX = "openwrt-airoha-an7581"
PIN = "1" * 40


def git(cwd, *args):
    return sp.check_output(["git", "-C", str(cwd), *args], text=True).strip()


class RecordTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tree = self.root / "source"
        self.tree.mkdir()
        git(self.tree, "init", "-q")
        for d in ("package/kernel/mt76", "target/linux/airoha", "target/linux/generic"):
            path = self.tree / d
            path.mkdir(parents=True)
            (path / "Makefile").write_text("PKG_SOURCE_VERSION:=" + PIN + "\nPKG_RELEASE:=1\n")
        git(self.tree, "add", ".")
        git(self.tree, "-c", "user.name=Test", "-c", "user.email=t@example.invalid",
            "commit", "-qm", "fixture")
        self.sha = git(self.tree, "rev-parse", "HEAD")
        (self.tree / "feeds").mkdir()
        git(self.tree, "clone", "-q", "--local", ".", "feeds/luci")
        (self.tree / "feeds.conf").write_text("src-git luci https://SECRET@example.invalid/foo\n")
        (self.tree / ".config").write_text("CONFIG_TARGET_airoha_an7581_DEVICE_" + PROFILE + "=y\nCONFIG_SECRET=SECRET\n")
        self.image = self.root / (PREFIX + "-" + PROFILE + "-squashfs-sysupgrade.itb")
        self.image.write_bytes(b"fixture bytes only")
        self.manifest = self.root / (PREFIX + ".manifest")
        self.manifest.write_text("base-files - 1-r1\nkernel - 6.12.1~abcdef-r1\n")
        self.fw = self.root / "fw.json"
        self.fw.write_text(json.dumps({"metadata_version": "1.1", "compat_version": "1.0",
                                       "supported_devices": ["gemtek,w1700k-ubi"],
                                       "version": {"target": "airoha/an7581"}, "extra": "SECRET"}))
        self.out = self.root / "record"
        digest = "ghcr.io/w1700k/fastbuild_base@sha256:" + "2" * 64
        self.env = dict(os.environ, SOURCE_SHA=self.sha, SOURCE_BRANCH="my/patches",
                        BUILDER_SHA=PIN, BASE_PINNED=digest, SEED_PINNED=digest, SEED_USED="false")

    def invoke(self, ok=True):
        result = sp.run([sys.executable, "-", self.tree, self.image, self.fw, self.out],
                        input=SCRIPT.read_bytes(), capture_output=True, env=self.env)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(self.out.exists())

    def test_record_and_mac_verification(self):
        self.invoke()
        self.assertEqual({p.name for p in self.out.iterdir()},
                         {"SHA256SUMS", "build.json", "fwtool.json", "packages.manifest"})
        for p in self.out.iterdir():
            self.assertNotIn(b"SECRET", p.read_bytes())
        build = json.loads((self.out / "build.json").read_text())
        self.assertEqual(build["feed_commits"], {"luci": self.sha})
        self.assertEqual(build["mt76"]["source_version"], PIN)
        self.assertEqual(build["kernel_package_version"], "6.12.1~abcdef-r1")
        self.assertEqual((self.out / "packages.manifest").read_bytes(), self.manifest.read_bytes())
        name = "w1700k-ubi-" + self.sha[:12] + "-sysupgrade.itb"
        shutil.copyfile(self.image, self.out / name)
        sp.run(["shasum", "-a", "256", "-c", "SHA256SUMS"], cwd=self.out, check=True, capture_output=True)
        (self.out / name).write_bytes(b"changed")
        self.assertNotEqual(sp.run(["shasum", "-a", "256", "-c", "SHA256SUMS"],
                                  cwd=self.out, capture_output=True).returncode, 0)

    def test_ambiguous(self):
        (self.root / (PREFIX + "-" + PROFILE + ".manifest")).write_bytes(self.manifest.read_bytes())
        self.invoke(ok=False)

    def test_missing(self):
        self.manifest.rename(self.image.with_suffix(".manifest"))
        self.invoke(ok=False)

    def test_wrong_device(self):
        self.fw.write_text(self.fw.read_text().replace("gemtek,w1700k-ubi", "unrelated"))
        self.invoke(ok=False)

    def test_per_device_packages(self):
        with (self.tree / ".config").open("a") as f:
            f.write("CONFIG_TARGET_PER_DEVICE_ROOTFS=y\n")
        self.invoke(ok=False)  # Do not silently use the base package set.
        kdir = self.tree / "build_dir/target-aarch64/linux-airoha_an7581"
        kdir.mkdir(parents=True)
        (kdir / "root.squashfs+pkg=1234abcd").touch()
        actual = kdir / "target-dir-1234abcd.manifest"
        actual.write_text("base-files - 2-r1\n")
        self.invoke()
        self.assertEqual((self.out / "packages.manifest").read_bytes(), actual.read_bytes())
        self.assertIsNone(json.loads((self.out / "build.json").read_text())["kernel_package_version"])


if __name__ == "__main__":
    unittest.main()
