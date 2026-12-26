import os,uuid,tempfile,shutil,unittest,json,base64,subprocess
from pathlib import Path
import agent as a
class Test(unittest.TestCase):
 def test_update(self):
    work=os.getcwd()
    self.addCleanup(os.chdir,work)
    with tempfile.TemporaryDirectory() as folder:
        os.chdir(folder)
        a.ROOT=Path(os.environ['CORE_DIR'])
        ids=[str(uuid.uuid4()) for _ in range(2)]
        devices=[dict(id=uid,rev=1,hash=a.digest(os.urandom(32)),preferred=0) for uid in ids]
        plan=dict(devices=devices,address='140.150.238.70',ports=[25443,25444,25445])
        old=a.make(plan,{})
        a.check(old)
        self.assertNotEqual(old['cache'][ids[0]]['keys'],old['cache'][ids[1]]['keys'])
        def decrypt(i):
            blob=base64.b64decode(old['answers'][0]['bundle'])
            return json.loads(a.AESGCM(bytes.fromhex(devices[i]['hash'])).decrypt(blob[:12],blob[12:],ids[0].encode()))
        with self.assertRaises(Exception):decrypt(1)
        payload=decrypt(0)
        self.assertEqual(payload['rev'],1)
        a.save('client.json',dict(outbounds=payload['profiles']))
        subprocess.run([a.ROOT/'xray','run','-test','-c','client.json'],check=True)
        devices[0]['rev']=2
        updated=a.make(plan,old)
        a.check(updated)
        self.assertEqual(updated['cache'][ids[0]]['rollback'],old['cache'][ids[0]]['keys'])
        self.assertEqual(updated['cache'][ids[1]],old['cache'][ids[1]])
        devices.pop()
        revoked=a.make(plan,updated)
        a.check(revoked)
        self.assertNotIn(ids[1],revoked['cache'])
        self.assertNotIn(old['cache'][ids[1]]['keys'][0],json.dumps(revoked))
        os.chdir(work)
if __name__=='__main__':unittest.main()
