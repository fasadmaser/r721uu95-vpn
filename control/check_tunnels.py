"""Read-only local loopback test of the installed DJALKA agent. No credential output."""
import base64, json, os, socket, subprocess, sys, tempfile, time
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOSTS=('connectivitycheck.gstatic.com','cp.cloudflare.com','www.google.com')
NAMES=['XHTTP','Trojan','Hysteria2']

def request(host,port=None):
    cmd=['curl','-q','-s','--max-time','10','--connect-timeout','5','-o','/dev/null','-w','%{http_code}']
    if port is not None:
        cmd+=['--noproxy','','--socks5-hostname','127.0.0.1:'+str(port)]
    else:cmd+=['--noproxy','*']
    response=subprocess.run(cmd+['https://'+host+'/generate_204'],capture_output=True,timeout=15)
    return response.stdout.decode() if response.returncode==0 else 'curl-'+str(response.returncode)

def check(core,state):
    # Match by ID locally. Never emit state, profiles, headers, URLs with credentials or exceptions.
    devices={d['id']:d for d in state['plan']['devices']}
    item=state['answers'][0]
    device=devices[item['id']]
    if item['rev']!=device['rev']:raise ValueError()
    blob=base64.b64decode(item['bundle'],validate=True)
    plain=AESGCM(bytes.fromhex(device['hash'])).decrypt(blob[:12],blob[12:],item['id'].encode())
    payload=json.loads(plain)
    if payload['rev']!=item['rev'] or len(payload['profiles'])!=3:raise ValueError()
    print('Direct',*[request(h) for h in HOSTS])
    ok=True
    with tempfile.TemporaryDirectory() as folder:
        cfg=Path(folder)/'client.json'
        for i,out in enumerate(payload['profiles']):
            if out['protocol']!=['vless','trojan','hysteria'][i]:raise ValueError()
            if out['settings']['port']!=state['plan']['ports'][i]:raise ValueError()
            out['settings']['address']='127.0.0.1'
            with socket.socket() as s:
                s.bind(('127.0.0.1',0))
                port=s.getsockname()[1]
            inbound=dict(protocol='socks',listen='127.0.0.1',port=port)
            cfg.write_text(json.dumps(dict(log=dict(loglevel='none'),inbounds=[inbound],outbounds=[out])))
            proc=subprocess.Popen([core,'run','-c',cfg],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                env=dict(os.environ,GOMEMLIMIT='48MiB',GOMAXPROCS='1'))
            try:
                time.sleep(1)
                if proc.poll() is not None:raise RuntimeError()
                results=[request(h,port) for h in HOSTS]
                print(NAMES[i],*results,flush=True)
                ok=ok and '204' in results and proc.poll() is None
            finally:
                proc.terminate()
                try:proc.wait(3)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
    return ok

if __name__=='__main__':
    os.umask(0o077)
    try:
        if os.getuid()!=0:sys.exit('Run locally as root')
        if int(next(l for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:')).split()[1])<192*1024:
            sys.exit('Insufficient memory')
        state=json.loads(Path('/var/lib/djalka2/state.json').read_text())
        if not state.get('answers'):sys.exit('No managed profile')
        sys.exit(0 if check('/opt/djalka2/xray',state) else 1)
    except Exception as e:sys.exit('Check failed: '+type(e).__name__)
