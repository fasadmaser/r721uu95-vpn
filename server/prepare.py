"""Generate isolated Xray and sing-box server files. No services are changed."""
import base64, json, os, secrets, subprocess, sys, uuid
from pathlib import Path

if len(sys.argv)!=5:
    sys.exit("prepare.py NEW_DIRECTORY REALITY_TARGET FULLCHAIN_PEM KEY_PEM")
os.umask(0o077)
out=Path(sys.argv[1]).resolve()
target=sys.argv[2]
cert,key=[str(Path(f).resolve(strict=True)) for f in sys.argv[3:]]
out.mkdir(mode=0o700)
def write(name,data):
    (out/name).write_text(json.dumps(data,indent=2))
pair=subprocess.check_output(['xray','x25519'],text=True).splitlines()
priv,pub=[line.split(': ',1)[1] for line in pair[:2]]
sid=secrets.token_hex(8)
uid=str(uuid.uuid4())
password=lambda:secrets.token_urlsafe(32)
hy,trojan=password(),password()
ss=base64.b64encode(os.urandom(32)).decode()
def vless(port,stream):
    return dict(listen='0.0.0.0',port=port,protocol='vless',
        settings=dict(clients=[dict(id=uid)],decryption='none'),streamSettings=stream)
reality=dict(network='raw',security='reality',realitySettings=dict(
    target=target+':443',serverNames=[target],privateKey=priv,shortIds=[sid]))
xhttp=dict(network='xhttp',security='tls',xhttpSettings=dict(path='/vpn'),
    tlsSettings=dict(certificates=[dict(certificateFile=cert,keyFile=key)]))
write('xray.json',dict(inbounds=[vless(8443,reality),vless(8444,xhttp)],
    outbounds=[dict(protocol='freedom')]))
tls=dict(enabled=True,certificate_path=cert,key_path=key)
def inbound(protocol,port,**args):
    return dict(type=protocol,listen='0.0.0.0',listen_port=port,**args)
write('sing.json',dict(inbounds=[
    inbound('hysteria2',8443,tls=tls,users=[dict(password=hy)]),
    inbound('trojan',8445,tls=tls,users=[dict(password=trojan)]),
    inbound('shadowsocks',8446,method='aes-256-gcm',password=ss)]))
write('access.json',dict(server='140.150.238.70',uuid=uid,realityPublicKey=pub,
    shortId=sid,serverName=target,hysteria2=hy,trojan=trojan,shadowsocks=ss))
subprocess.run(['xray','run','-test','-config',str(out/'xray.json')],check=True)
subprocess.run(['sing-box','check','-c',str(out/'sing.json')],check=True)
