#!/usr/bin/env python3
"""Dedicated DJALKA agent. Never receives Supabase administrative credentials."""
import base64, hashlib, http.server, ipaddress, json, os, platform, secrets, shutil
import signal, ssl, subprocess, sys, tempfile, threading, time, urllib.request, uuid, zipfile
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT=Path('/opt/djalka2')
UNIT=Path('/etc/systemd/system/djalka2.service')
DATA=Path('/var/lib/djalka2')
RPC='https://wnecczvdvybdkwikjpvg.supabase.co/rest/v1/rpc/dj2_agent'
KEY='sb_publishable_yWqBx0w8TfnL-WT4NL93tA_KgKlPMq6'
SHA='70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e'
URL='https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip'
mirror={}
def digest(value):return hashlib.sha256(value).hexdigest()
def save(name,value):
    tmp=Path(name+'.tmp')
    tmp.write_text(json.dumps(value))
    os.replace(tmp,name)

def rpc(ack=None):
    req=urllib.request.Request(RPC,json.dumps(dict(secret=Path(os.environ['CREDENTIALS_DIRECTORY'],'token').read_text(),ack=ack)).encode(),
        headers={'apikey':KEY,'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=12) as res:return json.load(res)

def certificate(address):
    ip=ipaddress.IPv4Address(address)
    if not ip.is_global:raise ValueError('Public IPv4 required')
    prefix=str(ip)
    crt=Path(prefix+'.crt')
    key=Path(prefix+'.key')
    if not crt.exists():
        subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
          '-nodes','-days','365','-subj','/CN=djalka.invalid','-addext',f'subjectAltName=DNS:djalka.invalid,IP:{ip}',
          '-keyout',key,'-out',crt],check=True,stderr=subprocess.DEVNULL)
    return crt,key

def make(plan,old):
    ip=plan['address']
    ports=plan['ports']
    if len(set(ports))!=3 or 25446 in ports or any(p<1024 or p>65535 for p in ports):raise ValueError()
    crt,key=certificate(ip)
    pin=digest(ssl.PEM_cert_to_DER_cert(crt.read_text()))
    cache={}
    users=[[],[],[]]
    answers=[]
    path=old.get('path','/'+secrets.token_hex(12))
    for device in plan['devices']:
        uid=str(uuid.UUID(device['id']))
        rev=device['rev']
        previous=old.get('cache',{}).get(uid,{})
        if previous.get('rev')==rev:entry=previous
        else:
            entry=dict(rev=rev,keys=[str(uuid.uuid4()),secrets.token_urlsafe(32),secrets.token_urlsafe(32)])
            if previous:entry['rollback']=previous['keys']
        if device.get('confirmed') and 'rollback' in entry:entry={k:v for k,v in entry.items() if k!='rollback'}
        cache[uid]=entry
        for keys in [entry['keys']]+([entry['rollback']] if 'rollback' in entry else []):
            for i,k in enumerate(['id','password','auth']):users[i].append({k:keys[i]})
        a,b,c=entry['keys']
        profiles=[]
        for i,proto in enumerate(['vless','trojan','hysteria']):
            settings=[dict(id=a,encryption='none'),dict(password=b),dict(version=2)][i]
            settings.update(address=ip,port=ports[i])
            tls=dict(serverName='djalka.invalid',pinnedPeerCertSha256=pin)
            transport=dict(network=['xhttp','raw','hysteria'][i],security='tls',tlsSettings=tls)
            if i==0:transport['xhttpSettings']=dict(path=path)
            if i==2:
                tls['alpn']=['h3']
                transport['hysteriaSettings']=dict(version=2,auth=c)
            profiles.append(dict(protocol=proto,settings=settings,streamSettings=transport))
        payload=json.dumps(dict(rev=rev,ip=ip,cert=crt.read_text(),profiles=profiles,preferred=device['preferred'])).encode()
        nonce=os.urandom(12)
        blob=nonce+AESGCM(bytes.fromhex(device['hash'])).encrypt(nonce,payload,uid.encode())
        answers.append(dict(id=uid,rev=rev,bundle=base64.b64encode(blob).decode()))
    inbounds=[]
    for i,proto in enumerate(['vless','trojan','hysteria']):
        settings=[dict(clients=users[0],decryption='none'),dict(clients=users[1]),dict(version=2,users=users[2])][i]
        tls=dict(certificates=[dict(certificateFile=str(crt.absolute()),keyFile=str(key.absolute()))])
        st=dict(network=['xhttp','raw','hysteria'][i],security='tls',tlsSettings=tls)
        if i==0:st['xhttpSettings']=dict(path=path)
        if i==2:st['hysteriaSettings']=dict(version=2);tls['alpn']=['h3']
        inbounds.append(dict(listen='0.0.0.0',port=ports[i],protocol=proto,settings=settings,streamSettings=st))
    return dict(plan=plan,path=path,cache=cache,answers=answers,
        config=dict(log=dict(loglevel='none'),inbounds=inbounds,outbounds=[dict(protocol='freedom')]))

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        item=mirror.get(self.path[1:])
        if not item:self.send_error(404);return
        self.send_response(200)
        self.send_header('Cache-Control','no-store')
        self.end_headers()
        self.wfile.write(json.dumps(dict(bundle=item['bundle'],revision=item['rev'])).encode())

class Mirror(http.server.ThreadingHTTPServer):
    daemon_threads=True
    def get_request(self):
        sock,peer=super().get_request()
        sock.settimeout(4)
        return self.ctx.wrap_socket(sock,server_side=True),peer

def check(state):
    save('candidate.json',state['config'])
    subprocess.run([ROOT/'xray','run','-test','-config','candidate.json'],check=True,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)

def start(state):
    global mirror
    mirror={v['id']:v for v in state.get('answers',[])}
    if not mirror:return None
    save('live.json',state['config'])
    process=subprocess.Popen([ROOT/'xray','run','-config','live.json'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    time.sleep(2)
    if process.poll() is not None:raise RuntimeError('core failed')
    return process

def stop(proc):
    if proc:
        proc.terminate()
        try:proc.wait(5)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()

def serve():
    old=json.loads(Path('state.json').read_text()) if Path('state.json').exists() else {}
    mirror_service=Mirror(('0.0.0.0',25446),Handler)
    def set_cert(plan):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*certificate(plan['address']))
        mirror_service.ctx=ctx
    if old:set_cert(old['plan'])
    else:mirror_service.ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    threading.Thread(target=mirror_service.serve_forever,daemon=True).start()
    proc=start(old)
    while True:
        if proc and proc.poll() is not None:raise RuntimeError('core stopped')
        try:
            plan=rpc()
            if plan!=old.get('plan'):
                new=make(plan,old)
                if new['cache']:check(new)
                stop(proc)
                try:
                    proc=start(new)
                    set_cert(plan)
                    save('state.json',new)
                    old=new
                except Exception:
                    stop(proc)
                    proc=start(old)
                    raise
                print('Applied',len(old['cache']),'devices',flush=True)
            if old.get('answers'):rpc(old['answers'])
        except Exception as e:print('Sync failed',type(e).__name__,flush=True)
        time.sleep(120)

def install():
    if os.getuid()!=0 or platform.machine()!='x86_64':sys.exit('Requires root Ubuntu amd64')
    if ROOT.exists() or DATA.exists() or UNIT.exists():sys.exit('Already installed or path in use')
    if subprocess.check_output(['systemctl','show','djalka2','-p','LoadState','--value']).strip()!=b'not-found':sys.exit('Service exists')
    mem=int(next(l.split()[1] for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:')))
    if mem<320*1024:sys.exit('Insufficient memory')
    used={l.split()[4].rsplit(':',1)[-1] for l in subprocess.check_output(['ss','-Hlnut'],text=True).splitlines()}
    if used.intersection({'25443','25444','25445','25446'}):sys.exit('Port conflict')
    ROOT.mkdir()
    ROOT.chmod(0o755)
    try:
        token=secrets.token_hex(32)
        (ROOT/'token').write_text(token)
        core=ROOT/'xray'
        source=Path('/opt/djalka12/xray')
        if source.exists() and digest(source.read_bytes())=='1c5640ac2686869b34620ced0677c46482279bd371fb290dc4bade4a5fec7fcd':
            shutil.copyfile(source,core)
        else:
            with tempfile.TemporaryDirectory() as tmp:
                archive=Path(tmp)/'core.zip'
                subprocess.run(['curl','-fsSL','--proto','=https','--proto-redir','=https','--max-time','90',URL,'-o',archive],check=True)
                if digest(archive.read_bytes())!=SHA:raise RuntimeError('Hash mismatch')
                with zipfile.ZipFile(archive) as z,z.open('xray') as src,core.open('xb') as dst:shutil.copyfileobj(src,dst)
        core.chmod(0o755)
        shutil.copyfile(__file__,ROOT/'agent.py')
        (ROOT/'agent.py').chmod(0o644)
        UNIT.write_text("""[Unit]
Description=DJALKA managed VPN
After=network-online.target
[Service]
DynamicUser=yes
StateDirectory=djalka2
StateDirectoryMode=0700
WorkingDirectory=/var/lib/djalka2
LoadCredential=token:/opt/djalka2/token
ExecStart=/usr/bin/python3 /opt/djalka2/agent.py serve
UMask=0077
Restart=on-failure
RestartSec=20
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
MemoryMax=180M
Environment=GOMEMLIMIT=88MiB GOMAXPROCS=2
TasksMax=64
[Install]
WantedBy=multi-user.target
""")
        UNIT.chmod(0o644)
        def ctl(*args):subprocess.run(['systemctl',*args],check=True)
        ctl('daemon-reload');ctl('enable','--now',UNIT.name)
        time.sleep(4);ctl('is-active',UNIT.name)
        print('HOSTKEY agent_hash:',digest(token.encode()))
    except BaseException:
        if UNIT.exists():
            subprocess.run(['systemctl','disable','--now',UNIT.name],check=True)
            UNIT.unlink()
            subprocess.run(['systemctl','daemon-reload'],check=True)
        shutil.rmtree(ROOT)
        raise
if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1:]==['install']:install()
    elif sys.argv[1:]==['serve']:serve()
