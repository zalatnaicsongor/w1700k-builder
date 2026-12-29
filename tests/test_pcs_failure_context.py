"""Offline diagnostic receipt fixtures, no build, device or network."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts/pcs-pair'))
import failure_context as fc

class FailureReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir=Path(self.temp.name)
        self.root=self.dir/'checkout';self.root.mkdir()
        self.k=self.root/'build_dir/target-aarch64_cortex-a53_musl/linux-airoha_an7581/linux-6.18.68'
        self.src=self.k/'drivers/net/pcs/airoha/pcs-airoha-common.c'
        self.src.parent.mkdir(parents=True)
        self.src.write_text('fixture source file; must not read or publish')
        self.mk=self.root/'package/kernel/linux/Makefile'
        self.mk.parent.mkdir(parents=True);self.mk.touch()
        self.log=self.dir/'fake.log'
    def inspect(self,data,phase='candidate',rc=2):
        self.log.write_bytes(data)
        raw=fc.receipt(self.log,phase,rc,self.root)
        obj=json.loads(raw)
        self.assertEqual(obj['log_sha256'],hashlib.sha256(data).hexdigest())
        self.assertEqual(obj['log_bytes'],len(data));self.assertEqual(obj['exit_code'],rc)
        self.assertLessEqual(len(raw.encode()),fc.MAX_RECEIPT)
        self.assertFalse(obj['raw_log_or_message_text_emitted'])
        self.assertLessEqual(len(obj['events']),fc.MAX_EVENTS)
        return raw,obj
    def test_exact_known_error_context(self):
        data=(f'drivers/net/pcs/airoha/pcs-airoha-common.c:129:4: error: implicit declaration of function PRIVATE_SYMBOL\n'
              f'{self.src}:224:19: fatal error: missing_header.h: No such file or directory\n'
              f'make[4]: *** [package/kernel/linux/Makefile:58: drivers/net/pcs/airoha/pcs-airoha-common.o] Error 2\n'
              'make[3]: *** [unverified/Makefile:722: .built] Error 2\n'
              'collect2: error: ld returned 1 exit status\n'
              'No space left on device\n'
              'curl: (22) The requested URL returned error: 404\n'
              'Hash of the local file does not match\n').encode()
        raw,o=self.inspect(data)
        self.assertEqual(o['recognized_error_count'],8)
        e=o['events']
        self.assertEqual(e[0]['category'],'implicit_function_declaration')
        self.assertEqual(e[0]['public_source'],'drivers/net/pcs/airoha/pcs-airoha-common.c')
        self.assertEqual((e[0]['source_line'],e[0]['column']),(129,4))
        self.assertEqual(e[1]['category'],'missing_file_or_header')
        self.assertEqual(e[1]['public_source'],e[0]['public_source'])
        self.assertEqual((e[2]['target_class'],e[2]['public_source'],e[2]['source_line']),('pcs-airoha-common.o','package/kernel/linux/Makefile',58))
        self.assertEqual(e[3]['target_class'],'built')
        self.assertNotIn('public_source',e[3])
        self.assertEqual(e[4]['category'],'link_failed')
        self.assertEqual(e[5]['category'],'no_disk_space')
        self.assertEqual((e[6]['curl_exit_code'],e[6]['http_status']),(22,404))
        self.assertEqual(e[7]['category'],'checksum_mismatch')
        for secret in ('PRIVATE_SYMBOL','missing_header.h',str(self.dir),'fixture source file'):
            self.assertNotIn(secret,raw)
    def test_never_echo_unknown_or_private(self):
        secret='ghp_ThisIsARedactionFixture1234567890'
        outside=self.dir/'private.c';outside.write_text(secret)
        bad=self.root/'drivers'/'escape.c';bad.parent.mkdir();bad.symlink_to(outside)
        key=self.root/'package'/'private-key.pem';key.write_text(secret)
        data=(f'{outside}:8:1: error: {secret}\n'
              f'drivers/escape.c:12:1: error: private data {secret}\n'
              f'package/private-key.pem:14:2: error: {secret}\n'
              f'curl: (22) The requested URL returned error: 403 https://user:{secret}@secret.example.invalid\n'
              f'make[9]: *** [{secret}:4: https://secret.example.invalid/{secret}] Error 7\n'
              f'Authorization: Bearer {secret}\n'
              f'PRIVATE_KEY={secret} arbitrary source text\n'
              'ordinary success and unrecognized lines\n').encode()
        raw,o=self.inspect(data,phase='download',rc=7)
        self.assertEqual(o['recognized_error_count'],5)
        for value in (secret,'private.c','escape.c','private-key.pem','https://','secret.example.invalid',str(self.dir),'Authorization','PRIVATE_KEY'):
            self.assertNotIn(value,raw)
        self.assertTrue(all('public_source' not in e for e in o['events']))
    def test_bounded_long_binary_and_cascade(self):
        data=b'\xff\xfe\n'+b'a'*100000+b' error: leak\n'
        first=b'drivers/net/pcs/airoha/pcs-airoha-common.c:9:2: error: unknown type name Abc\n'
        cascade=b'make[3]: *** [Makefile:1: world] Error 2\n'*1000
        data+=first+cascade+b'curl: (28) timeout'
        _,o=self.inspect(data)
        self.assertEqual(o['long_lines_ignored'],1)
        self.assertEqual(o['log_lines'],1004)
        self.assertEqual(o['recognized_error_count'],1002)
        self.assertEqual(len(o['events']),fc.MAX_EVENTS)
        self.assertEqual(o['events'][0]['category'],'unknown_type')
        self.assertEqual(o['events'][-1]['kind'],'download')
        self.assertEqual(o['events'][-1]['log_line'],1004)
        self.assertEqual(len(o['events'][0]['line_sha256']),64)
    def test_invalid_args_and_no_error_context(self):
        _,o=self.inspect(b'nothing recognized\n')
        self.assertEqual(o['events'],[])
        self.assertEqual(o['recognized_error_count'],0)
        for args in (('wrong',1),('baseline',0),('candidate',256)):
            with self.assertRaises(ValueError):fc.receipt(self.log,*args,self.root)
if __name__=='__main__':unittest.main(verbosity=2)
