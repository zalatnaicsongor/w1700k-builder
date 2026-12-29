"""Public, exact standalone W1700K source pair; no local lab inputs."""
import json,re,sys

REPO='zalatnaicsongor/OpenW1700k'
BUILDER='zalatnaicsongor/w1700k-builder'
TOPIC='dot/pcs-owner-pair-proof-20261229'
SOURCE_TOPIC='dot/lan2-pcs-owner-v2-20261229'
BASE='00c19b461335f074e895fbfb4f183d831d07a6b2'
BASE_TREE='ae2d2339faa8a646faa1b3e3d05c9c0f52f71e94'
CANDIDATE='40b82d22e755a2bea87974cf979baeef17a34f6e'
CANDIDATE_TREE='50cacdfdae5f57aa0bb0afeaeed67ffd2a2e6532'
BASE_IMAGE='ghcr.io/w1700k/fastbuild_base@sha256:ceaf332cfa0161fe809049fd69c9f521d14079c150161e1f4667db39dab921a0'
SEED_IMAGE='ghcr.io/w1700k/fastbuild_base@sha256:0d9d6be0c49d719cde6423baab4332c5e1ec1eba61565fd4a7561da563656de1'
SEED_ARM64='sha256:303e368aeba39ef7b3d4696bfcd355a0a18a6786d578b37744c283e1fd8e4b6c'
PATCH='target/linux/airoha/patches-6.18/747-net-pcs-airoha-quiesce-w1700k-ethernet-before-setup.patch'
PATCH_SHA='46f3ce8905dc0e1441f635f3f9f4b7eb33fb56aa1b76013d2bcbffd3a1bef958'
EPOCH=1798473442
FEEDS={'packages':'f88dd19cdfe33f50e8df9d5612796377b9568d1a','luci':'39d730bd1e6a32f8503e93ae5248e7ffdb13b86c','routing':'e6ce3af430da766998bcc8c4f6126e2892f60743'}
PCS='drivers/net/pcs/airoha/'
PREPARED={'baseline':{PCS+'pcs-airoha-common.c':'b980f9657873993ff34133d1410c869118679c9249532bbd7c197402bbc3c146',PCS+'pcs-airoha.h':'79826a1c3f8bf8ba8bfaa219bc38a7b9159e4863a7efa68ce826394d821b473c'}, 'candidate':{PCS+'pcs-airoha-common.c':'a8bdb3b8f4b46acbcc60ded623caeb03f27f0ca8ec94bb4af1e06a1948b6f112',PCS+'pcs-airoha.h':'0f73ffccefc87b28033de343ad4e1eda83ecea4ccb9ffe48d416d8e8c6830dbb'}}
PROFILE_BLOBS={'user/ubi2/config.diff':'dc7a8e7eeff7de6c13e2c89adfdb467f2385ef54','user/default/files/998-single-wiphy.patch':'4f27e72fc40a1284a8b68719b2af07b11f5d5300','user/default/files/010-monitor-check-pcap-return-values.patch':'17abc2617080ed051b8a242b965acc5b50343f1d','scripts/build-record.py':'ec6dfa2eade48514d39a0e746aa58798bb702656'}
def need(good,message):
    if not good: raise RuntimeError(message)
def verify_dispatch(e):
    need(e['GITHUB_REPOSITORY']==BUILDER and e['GITHUB_REF']=='refs/heads/'+TOPIC and e['GITHUB_EVENT_NAME']=='workflow_dispatch','wrong proof repository/ref/event')
    need(e['TEST_PROFILE']=='pcs-owner-pair' and e['SOURCE_BRANCH']==SOURCE_TOPIC and e['SOURCE_SHA']==CANDIDATE and e['SOURCE_TREE']==CANDIDATE_TREE,'wrong exact reviewed source pin/profile')
    need(json.loads(e['FEEDS_LOCK'])==FEEDS,'wrong exact reviewed feed lock')
if __name__=='__main__':
    import os,subprocess
    verify_dispatch(os.environ)
    for path,blob in PROFILE_BLOBS.items():
        need(subprocess.check_output(['git','hash-object',path],text=True).strip()==blob,'public profile/record helper changed: '+path)
    out=subprocess.check_output(['git','ls-remote','--exit-code','https://github.com/'+REPO+'.git','refs/heads/ubi2','refs/heads/'+SOURCE_TOPIC],text=True)
    need(dict(line.split()[::-1] for line in out.splitlines())=={'refs/heads/ubi2':BASE,'refs/heads/'+SOURCE_TOPIC:CANDIDATE},'public source refs drifted or absent')
    print('EXACT_PUBLIC_PAIR_DISPATCH_PINS_PASS')
