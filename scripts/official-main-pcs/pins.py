"""Public-only fixed inputs for the selected stock official-main W1700K target."""
SOURCE_URL='https://github.com/zalatnaicsongor/OpenW1700k.git'
SOURCE_BRANCH='dot/w1700k-pcs-rx0-main-20261230'
SOURCE='1647d9f986bbbcbee5d2350e18e4e27913267fe2'
TREE='0e4acba6e68d8b203c7c5f95b4cd5ea0ed4449f8'
PARENT='2edf927bbb219d86913c1ff7ef5d20980eb48221'
OFFICIAL_PARENT='218fac3ebf7d68c9277de724252215edafa3085f'
PATCH='target/linux/airoha/patches-6.18/608-net-pcs-airoha-quiesce-w1700k-ethernet-before-setup.patch'
PATCH_SHA='c635a121c586501ececef4527c3b23481d40a0f434ab669894b139a944eb82e7'
IMAGE='ghcr.io/openwrt/toolchain@sha256:aa4eca83295203619fc88e627926ecfcb034d39c6c918fed407cef27db841d81'
IMAGE_CONFIG='sha256:950f804fa477228ec9d2ce6e7a31d49ce5434141422faf9a1d0c47b234daab4d'
TOPIC='dot/official-main-pcs-pr2-1647d9f9'
BUILDER_PARENT='9d973501daf66d4b25709a78e12b2200191b7239'
FEEDS={'packages':'52336aab4fe15139f90f136de9e1debe5df53ede','luci':'ff50f328bfa7de48669c3605274138ad77923eb0','routing':'519acc39b13a55272937b13dee6c837c9dba1a8d','telephony':'bbaeee9aa6d420e2767ceae73c2bdc0772a8d549','video':'c8482fac2429a5b62d396ca66b49cd43214a115e'}
KERNEL='6.18.71'
KERNEL_TAR_SHA='d11c81147c62c5e79497a5b21c53e157cc76ffca768b677f52d8433664896536'
TARGET='airoha/an7581'
DEVICE='gemtek_w1700k-ubi'
BOARD='gemtek,w1700k-ubi'
PROFILE_SHA='4f9de23cf450b06812fc8f24f15424feae9c2ddc80c1a344a278e65ce5c41c41'
FEEDS_SHA='921182e06771443bf6b4f55913e4b37f3a36af90254d9a8c1eafabcf185f3bff'
GIB=1024**3
PARENT_TREE='0b6c8512ef1d7cf84fe6ff6ca468bafe9d558ed9'
PREBUILT_GENERATING_SOURCE='21724892bc60f16621323dcbb6464cfd71e4f1d1'
PREBUILT_TOOLS_TREE='7761770474d432f3a5f45af73bf0e706c209116e'
PREBUILT_TOOLCHAIN_TREE='78805181518e16fc23a8a36349e9675f1dcc1d6f'
IMAGE_COMPRESSED_BYTES=960503122
SHARED_CI='1c2c7d94c22f74368d678f72696a4d6491cf00c8'
SHARED_BUILD_SHA='42aae0e213b709dc90aba2d3a65ab6c340247258f47192575d607342ed661b81'
SELECTED_POST_SHA='bcb6dd7119d9f48eb098f3cb718190c7b35d77ff0f40668feba8b2f61ae5c595'
MT76_SHA='0d3830403a1e03c10671eedf0cce4ad17f71132f69377de5bc839f2c2fea5e21'
FIRMWARE_SHA='2cabe10253005f55bf4bbc0ebb25c0964d66f7c4121ffa47853ff1e70ea1aa54'
FIT='openwrt-airoha-an7581-gemtek_w1700k-ubi-squashfs-sysupgrade.itb'
MANIFEST='openwrt-airoha-an7581-gemtek_w1700k-ubi.manifest'
BUILTINS=('CONFIG_NET_AIROHA=y','CONFIG_NET_AIROHA_NPU=y','CONFIG_NET_DSA_MT7530=y','CONFIG_PCS_AIROHA=y','CONFIG_PCS_AIROHA_AN7581=y','CONFIG_COMMON_CLK_EN7523=y')
REQUIRED_PROFILE_PACKAGES=('fitblk','kmod-hwmon-nct7802','kmod-mt7996-firmware','wpad-basic-mbedtls','rtl826x-firmware','rtl8261c-firmware','kmod-phy-realtek')
REQUIRED_PHY_PACKAGES=('kmod-phy-realtek','rtl826x-firmware','rtl8261c-firmware')
FIRMWARE_FILES=('en7581_npu_data.bin','en7581_npu_rv32.bin','en7581_MT7996_npu_data.bin','en7581_MT7996_npu_rv32.bin')
# Proposed standard hosted ephemeral VM admission derived from actual observed complete ordinary target footprint,
# the official prebuilt+AUTOREMOVE workflow, and explicit reserve; not a measured hosted peak.
PREPULL_FLOOR=30*GIB
AFTER_PULL_FLOOR=28*GIB
LIVE_FLOOR=2*GIB
JOBS=4
# The official tools generation sets BUILD_ALL_HOST_TOOLS and archives staging_dir/host;
# its pinned llvm-bpf recipe installs this BPF-only LLVM. No system apt or mutable LLVM download.
BPF_HOST='/prebuilt_tools/staging_dir/host/llvm-bpf'
BPF_LLVM_VERSION='23.1.7'
