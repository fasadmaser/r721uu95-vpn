"""Run only in a disposable checkout. No production credentials or control plane."""
import base64,json,os,uuid,tempfile
from pathlib import Path
import agent
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
root=Path.cwd()
app=root/'app/src/main'
src=app/'java/ru/djalka/vpn/MainActivity.java'
work=Path(os.environ['RUNNER_TEMP'])/'fixture'
work.mkdir(mode=0o700)
os.chdir(work)
uid=str(uuid.uuid4())
key=os.urandom(32)
state=agent.make(dict(address='140.150.238.70',ports=[25443,25444,25445],
    devices=[dict(id=uid,hash=key.hex(),rev=1,preferred=0)]),{})
for inbound in state['config']['inbounds']:inbound['listen']='127.0.0.1'
if os.getenv('DNS_CASE')=='blocked':
    cfg=state['config']
    cfg['outbounds'].append(dict(protocol='blackhole',tag='drop'))
    cfg['routing']=dict(rules=[dict(type='field',port='53,853',outboundTag='drop')])
agent.save('server.json',state['config'])
data=base64.b64decode(state['answers'][0]['bundle'])
profiles=json.loads(AESGCM(key).decrypt(data[:12],data[12:],uid.encode()))['profiles']
for item in profiles:item['settings']['address']='10.0.2.2'
(app/'assets/test.json').write_text(json.dumps(profiles))
code=src.read_text().replace('Cloud.schedule(this);','').replace('refresh();syncNow(false);','''refresh();
        try(InputStream in=getAssets().open("test.json")){profiles.save(2,in);}
        catch(Exception e){throw new IllegalStateException("Bad fixture");}
        status.postDelayed(()->{all=true;connect();},1000);''')
code=code.replace('Cloud.sync(this);','').replace('private void finishWork(){','''private void finishWork(){
        android.util.Log.i("DJTest",lastScan.replace("\\n"," | "));
        android.util.Log.i("DJTest",report.replace("\\n"," | "));''')
assert 'Cloud.sync(' not in code and 'DJTest' in code
src.write_text(code)
