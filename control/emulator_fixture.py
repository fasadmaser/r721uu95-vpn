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
if os.getenv('DNS_CASE') in ('blocked','fastblocked','cancel','oldblocked'):
    cfg=state['config']
    cfg['outbounds'].append(dict(protocol='blackhole',tag='drop'))
    cfg['routing']=dict(rules=[dict(type='field',port='53,853',outboundTag='drop')])
if os.getenv('DNS_CASE')=='offline':
    state['config']['outbounds']=[dict(protocol='blackhole')]
agent.save('server.json',state['config'])
data=base64.b64decode(state['answers'][0]['bundle'])
profiles=json.loads(AESGCM(key).decrypt(data[:12],data[12:],uid.encode()))['profiles']
for item in profiles:item['settings']['address']='10.0.2.2'
(app/'assets/test.json').write_text(json.dumps(profiles))
case=os.getenv('DNS_CASE','normal')
code=src.read_text().replace('Cloud.schedule(this);','')
code=code.replace('refresh();\n        if(has())synced=SystemClock.elapsedRealtime()-110000;\n        else syncNow(false);','refresh();syncNow(false);')
code=code.replace('refresh();syncNow(false);','''refresh();
        try(InputStream in=getAssets().open("test.json")){profiles.save(2,in);}
        catch(Exception e){throw new IllegalStateException("Bad fixture");}
        status.postDelayed(()->{fixtureStart=SystemClock.elapsedRealtime();all=true;connect();},1000);''')
if case in ('unresolved','quick_unresolved'):
    # No cached positive answers can exist for these unique, reserved names.
    for host in ('www.google.com','cp.cloudflare.com','connectivitycheck.gstatic.com'):
        assert host in code
        code=code.replace(host,uuid.uuid4().hex+'.invalid')
if case not in ('normal','blocked','unresolved'):
    start='all=false;power();'
    if case=='cancel':start+='status.postDelayed(()->toggle.performClick(),700);'
    if case=='remember':start='getPreferences(0).edit().putInt("last."+carrier(),3).apply();'+start
    code=code.replace('all=true;connect();},1000);',start+'},1000);')
code=code.replace('Cloud.sync(this);','').replace('private void finishWork(){','''private long fixtureStart;
    private void finishWork(){
        android.util.Log.i("DJTest",lastScan.replace("\\n"," | "));
        android.util.Log.i("DJTest",report.replace("\\n"," | ")+" TOTAL="+(SystemClock.elapsedRealtime()-fixtureStart)+" UP="+isUp());''')
assert 'Cloud.sync(' not in code and 'fixtureStart=SystemClock' in code
if case=='slow':
    mark='private String site(Network net,String host)throws Exception{'
    assert mark in code
    code=code.replace(mark,mark+'Thread.sleep(5500);')
src.write_text(code)
