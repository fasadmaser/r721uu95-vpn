import os, tempfile, unittest, base64, json
from pathlib import Path
from unittest.mock import patch
import djalka as dj

class Check(unittest.TestCase):
    def test_compare(self):
        import subprocess
        key=subprocess.check_output(['openssl','genpkey','-algorithm','X25519','-outform','DER'])
        pub=subprocess.check_output(['openssl','pkey','-inform','DER','-pubout','-outform','DER'],input=key)
        enc=lambda data:base64.urlsafe_b64encode(data[-32:]).decode().rstrip('=')
        inbound=dict(protocol='vless',port=443,settings=dict(clients=[dict(id='abc')]),
            streamSettings=dict(security='reality',realitySettings=dict(privateKey=enc(key),
                serverNames=['example.com'],shortIds=['ab'])))
        link='vless://abc@'+dj.IP+':443?security=reality&sni=example.com&sid=ab&pbk='+enc(pub)
        self.assertTrue(all(dj.compare(link,inbound).values()))
        self.assertFalse(dj.compare(link.replace('example.com','other.invalid'),inbound)['SNI'])
        self.assertFalse(dj.compare(link.replace('sid=ab','sid=ff'),inbound)['shortId'])

    def test_rollback(self):
        import zipfile,hashlib
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            old=root/'existing.conf'
            old.write_text('existing')
            archive=root/'test.zip'
            with zipfile.ZipFile(archive,'w') as z:z.writestr('xray','dummy')
            calls=[]
            def run(*cmd,**kwargs):
                calls.append(cmd)
                if cmd[0]=='curl':Path(cmd[-1]).write_bytes(archive.read_bytes())
                if '--version' in cmd:return 'systemd 252'
                if 'LoadState' in cmd:return 'not-found'
                if 'enable' in cmd:raise RuntimeError('simulated failure')
                return ''
            with patch.multiple(dj,BASE=root/'new',UNIT=root/'new.service',
                  SHA=hashlib.sha256(archive.read_bytes()).hexdigest(),run=run,
                  memory=lambda:534,backup=lambda:None,validate=lambda *args:None,
                  generate=lambda *args:[]):
                with self.assertRaisesRegex(RuntimeError,'simulated'):dj.install()
                self.assertFalse(dj.BASE.exists())
                self.assertFalse(dj.UNIT.exists())
                self.assertEqual(old.read_text(),'existing')
                self.assertIn(('systemctl','disable','--now','new.service'),calls)
                self.assertFalse(any('ssh' in str(c) for c in calls))

    def test_reserved_ports(self):
        with patch.object(dj,'run',return_value='tcp LISTEN 0 42 *:24443 *:*\nudp UNCONN 0 0 *:24444 *:*'):
            self.assertEqual(dj.ports_free(range(24443,24446)),[24445])

if __name__=='__main__':unittest.main()
