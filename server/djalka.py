#!/usr/bin/env python3
"""Independent DJALKA instance. Default operation is read-only."""
import argparse, base64, hashlib, ipaddress, json, os, platform, secrets
import shutil, signal, subprocess, sys, tarfile, tempfile, time, urllib.parse, uuid, zipfile
from pathlib import Path

IP='140.150.238.70'
BASE=Path('/opt/djalka12')
UNIT=Path('/etc/systemd/system/djalka12.service')
SHA='70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e'
URL='https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip'
DIRS=['/etc/wireguard','/etc/amnezia','/etc/xray','/usr/local/etc/xray','/etc/sing-box','/etc/hysteria','/etc/awg']
def run(*args,data=None,optional=False):
    try:
        p=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                         timeout=90,check=True)
        return p.stdout.decode().strip()
    except (OSError,subprocess.SubprocessError):
        if optional:return ''
        raise RuntimeError('Ошибка команды '+str(args[0])) from None

def memory():
    return int(next(l for l in Path('/proc/meminfo').read_text().splitlines()
                    if l.startswith('MemAvailable:')).split()[1])//1024

def compare(link,i):
    u=urllib.parse.urlsplit(link)
    q={k:v[0] for k,v in urllib.parse.parse_qs(u.query).items()}
    st=i['streamSettings']
    r=st['realitySettings']
    users=i.get('settings',{}).get('clients') or i.get('settings',{}).get('users',[])
    net=lambda n:'raw' if n in ('tcp','raw',None) else n
    result=dict(endpoint=u.hostname==IP,port=u.port==int(i['port']),
        protocol=u.scheme==i['protocol'],security=q.get('security')=='reality',
        SNI=q.get('sni') in r.get('serverNames',[]),
        shortId=q.get('sid','') in r.get('shortIds',[]),
        transport=net(q.get('type'))==net(st.get('network')),
        UUID=any(c.get('id')==u.username for c in users),
        flow=any(c.get('id')==u.username and c.get('flow','')==q.get('flow','') for c in users))
    result['publicKey']=None
    if r.get('privateKey'):
        raw=base64.urlsafe_b64decode(r['privateKey']+'===')
        if len(raw)==32:
            der=bytes.fromhex('302e020100300506032b656e04220420')+raw
            pub=base64.b64decode(run('openssl','pkey','-inform','DER','-pubout',data=der).split('-----')[2])
            result['publicKey']=base64.urlsafe_b64encode(pub[-32:]).decode().rstrip('=')==q.get('pbk')
    return result

def audit(client=None,extra=None):
    print('Память MiB',memory(),'IPv4 forwarding',Path('/proc/sys/net/ipv4/ip_forward').read_text().strip())
    sockets=run('ss','-Hlnutp')
    for line in sockets.splitlines():
        p=line.split()
        print(p[0],p[4],line.split('("')[1].split('"')[0] if '("' in line else '?')
    for svc in ['xray','sing-box','hysteria-server','djalka12','trojan','shadowsocks-libev']:
        print(svc,run('systemctl','show',svc,'-p','ActiveState','--value',optional=True) or '?')
    for tool in ['wg','awg']:
        if not shutil.which(tool):print(tool,'инструмент отсутствует');continue
        for dev in run(tool,'show','interfaces',optional=True).split():
            print(dev,'UDP',run(tool,'show',dev,'listen-port'))
            for row in run(tool,'show',dev,'dump').splitlines()[1:]:
                v=row.split('\t')
                print('peer: handshake age',int(time.time())-int(v[4]) if int(v[4]) else 'never','rx/tx',*v[5:7])
    logs=run('journalctl','-u','xray','--since=-24h','-n','2000','--no-pager',optional=True).lower()
    for msg in ['server name mismatch','failed to read client hello']:
        print(msg,logs.count(msg),'(до 2000 строк за сутки)')
    paths={p for d in DIRS for p in Path(d).rglob('*.json')}
    if extra:paths.add(Path(extra))
    if (BASE/'server.json').exists():paths.add(BASE/'server.json')
    found=0
    for p in sorted(paths):
        if p.name=='android.json':continue
        try:
            for i in json.loads(p.read_text()).get('inbounds',[]):
                st=i.get('streamSettings',{})
                print(p,i.get('protocol',i.get('type')),i.get('port',i.get('listen_port')),
                      st.get('network','raw'),st.get('security','-'))
                if st.get('security')=='reality':
                    found+=1
                    if client:print('Сверка',compare(Path(client).read_text().strip(),i))
        except Exception:print('Не удалось разобрать конфигурацию или ссылку',p)
    if found and not client:print('Нет клиентской ссылки. Сравнение REALITY не выполнено.')
    if not found:print('REALITY не найден в JSON. Укажите --config для другого пути.')
    print('Сокеты и конфигурации не подтверждают передачу данных через оператора.')

def generate(folder,ports):
    crt=folder/'cert.pem'
    key=folder/'key.pem'
    run('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
        '-nodes','-days','365','-subj','/CN=djalka.invalid','-addext','subjectAltName=DNS:djalka.invalid',
        '-keyout',key,'-out',crt)
    fingerprint=hashlib.sha256(base64.b64decode(''.join(crt.read_text().splitlines()[1:-1]))).hexdigest()
    server=[];client=[]
    for protocol,network,port in zip(['vless','trojan','hysteria'],['xhttp','raw','hysteria'],ports):
        tls=dict(certificates=[dict(certificate=crt.read_text().splitlines(),key=key.read_text().splitlines())])
        ctls=dict(serverName='djalka.invalid',pinnedPeerCertSha256=fingerprint)
        opts=dict(network=network,security='tls')
        auth=secrets.token_urlsafe(32)
        if protocol=='vless':
            user=dict(id=str(uuid.uuid4()))
            settings=dict(clients=[user],decryption='none')
            remote=dict(**user,encryption='none')
            opts['xhttpSettings']=dict(path='/'+secrets.token_hex(10))
        elif protocol=='trojan':
            remote=dict(password=auth)
            settings=dict(clients=[remote])
        else:
            settings=dict(version=2,users=[dict(auth=auth)])
            remote=dict(version=2)
            opts['hysteriaSettings']=dict(version=2)
            tls['alpn']=ctls['alpn']=['h3']
        server.append(dict(listen='0.0.0.0',port=port,protocol=protocol,settings=settings,
                           streamSettings=dict(**opts,tlsSettings=tls)))
        if protocol=='hysteria':opts['hysteriaSettings']=dict(version=2,auth=auth)
        client.append(dict(protocol=protocol,settings=dict(address=IP,port=port,**remote),
                           streamSettings=dict(**opts,tlsSettings=ctls)))
    (folder/'server.json').write_text(json.dumps(dict(log=dict(loglevel='error'),inbounds=server,
        outbounds=[dict(protocol='freedom')])))
    (folder/'android.json').write_text(json.dumps(client))
    return client

def validate(folder,core,clients):
    for file in ['server.json','check.json']:
        if file=='check.json':
            (folder/file).write_text(json.dumps(dict(inbounds=[dict(protocol='tun',tag='tun',
                settings=dict(name='xray0',MTU=1280))],outbounds=clients)))
        run(core,'run','-test','-config',folder/file)
    (folder/'check.json').unlink()

def backup():
    dest=Path(tempfile.mkdtemp(prefix='djalka-backup-',dir='/root'))
    with tarfile.open(dest/'vpn.tar','w') as archive:
        for path in DIRS:
            if Path(path).exists():archive.add(path)
    print('Резервная копия',dest,flush=True)
    return dest

def ports_free(ports):
    used={l.split()[4].rsplit(':',1)[-1] for l in run('ss','-Hlnut').splitlines()}
    return [p for p in ports if str(p) not in used]

def verify_tunnels(core,folder):
    clients=json.loads((folder/'android.json').read_text())
    for item in clients:
        item['settings']['address']='127.0.0.1'
        port=ports_free(range(29000,29100))[0]
        local=dict(listen='127.0.0.1',port=port,protocol='socks')
        test=folder/'verify.json'
        test.write_text(json.dumps(dict(inbounds=[local],outbounds=[item])))
        proc=subprocess.Popen([core,'run','-c',test],stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,env=dict(os.environ,GOMEMLIMIT='48MiB',GOMAXPROCS='1'))
        try:
            time.sleep(1)
            if proc.poll() is not None:raise RuntimeError('Не запустился тестовый клиент')
            for host in ['www.gstatic.com','www.google.com']:
                code=run('curl','-q','-s','--noproxy','','--socks5-hostname','127.0.0.1:'+str(port),
                    '--max-time','8','-o','/dev/null','-w','%{http_code}',
                    'https://'+host+'/generate_204',optional=True)
                if code=='204' and proc.poll() is None:break
            else:raise RuntimeError('Нет HTTPS 204 через '+item['protocol'])
            print(item['protocol'],'локальный клиент → сервер → HTTPS 204')
        finally:
            proc.terminate()
            try:proc.wait(timeout=3)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
            test.unlink(missing_ok=True)

def install():
    if int(run('systemctl','--version').split()[1])<247:raise RuntimeError('Нужен systemd 247+')
    if platform.machine()!='x86_64' or memory()<320:raise RuntimeError('Нужны amd64 и 320 MiB свободной памяти')
    if BASE.exists() or UNIT.exists() or run('systemctl','show','djalka12','-p','LoadState','--value')!='not-found':
        raise RuntimeError('Уже существует djalka12 или недоступен systemd')
    ports=ports_free(range(24443,24480))[:3]
    if len(ports)!=3:raise RuntimeError('Нет свободных портов')
    backup()
    BASE.mkdir(mode=0o755)
    created=False
    try:
        os.chmod(BASE,0o755)
        archive=BASE/'core.zip'
        run('curl','-fsSL','--proto','=https','--proto-redir','=https','--max-time','75',URL,'-o',archive)
        if hashlib.sha256(archive.read_bytes()).hexdigest()!=SHA:raise RuntimeError('SHA256 Xray')
        core=BASE/'xray'
        with zipfile.ZipFile(archive) as z, z.open('xray') as src,core.open('xb') as dst:
            shutil.copyfileobj(src,dst)
        archive.unlink()
        core.chmod(0o755)
        validate(BASE,core,generate(BASE,ports))
        with UNIT.open('x') as out:
            created=True
            out.write("""[Unit]
Description=DJALKA independent Xray
After=network.target
[Service]
DynamicUser=yes
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateTmp=yes
MemoryMax=160M
TasksMax=64
Environment=GOMEMLIMIT=96MiB GOMAXPROCS=2
LoadCredential=config.json:/opt/djalka12/server.json
ExecStart=/opt/djalka12/xray run -config %d/config.json
[Install]
WantedBy=multi-user.target
""")
        UNIT.chmod(0o644)
        run('systemctl','daemon-reload')
        run('systemctl','enable','--now',UNIT.name)
        time.sleep(4)
        run('systemctl','is-active',UNIT.name)
        if ports_free(ports):raise RuntimeError('Нет сокета')
        verify_tunnels(core,BASE)
        print('Локальный запуск OK. TCP XHTTP/Trojan, UDP Hysteria2:',ports)
        print('Секретный файл для SFTP:',BASE/'android.json')
    except BaseException:
        if created:
            run('systemctl','disable','--now',UNIT.name,optional=True)
            if run('systemctl','is-active',UNIT.name,optional=True)=='active':
                raise RuntimeError('Не удалось остановить djalka12. Файлы оставлены')
            UNIT.unlink()
            run('systemctl','daemon-reload',optional=True)
        shutil.rmtree(BASE)
        print('Выполнена попытка отката djalka12')
        raise

def awg():
    if not all(shutil.which(x) for x in ('awg','awg-quick','iptables','ip')):
        raise RuntimeError('Нужны установленные awg, awg-quick, iptables и поддержка AmneziaWG')
    if memory()<192:raise RuntimeError('Мало свободной памяти')
    if not Path('/sys/module/amneziawg').exists():
        raise RuntimeError('Модуль amneziawg не загружен. Установка ядра пропущена.')
    if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()!='1':
        raise RuntimeError('Выключен forwarding')
    folder=Path('/root/djalka-awg')
    if folder.exists() or run('ip','link','show','dj12',optional=True):raise RuntimeError('dj12 уже существует')
    subnet='10.219.217.0/24'
    for route in json.loads(run('ip','-j','-4','route','show','table','all')):
        dst=route.get('dst','default')
        if dst!='default' and ipaddress.ip_network(dst,strict=False).overlaps(ipaddress.ip_network(subnet)):
            raise RuntimeError('Подсеть занята')
    wan=json.loads(run('ip','-j','route','get','1.1.1.1'))[0]['dev']
    if not wan.replace('-','').replace('.','').replace('_','').isalnum():raise RuntimeError('Имя интерфейса')
    port=ports_free(range(24500,24550))[0]
    backup()
    folder.mkdir()
    conf=folder/'dj12.conf'
    added=[]
    started=False
    try:
        private=[run('awg','genkey') for _ in range(2)]
        public=[run('awg','pubkey',data=(k+'\n').encode()) for k in private]
        common='Jc = 4\nJmin = 40\nJmax = 80\nS1 = 36\nS2 = 78\n'
        common+=''.join(f'H{i} = {i*10000000+secrets.randbelow(999999)}\n' for i in range(1,5))
        conf.write_text(f'[Interface]\nPrivateKey = {private[0]}\nAddress = 10.219.217.1/24\nListenPort = {port}\n{common}\n[Peer]\nPublicKey = {public[1]}\nAllowedIPs = 10.219.217.2/32\n')
        (folder/'client.conf').write_text(f'[Interface]\nPrivateKey = {private[1]}\nAddress = 10.219.217.2/32\nDNS = 1.1.1.1\nMTU = 1280\n{common}\n[Peer]\nPublicKey = {public[0]}\nEndpoint = {IP}:{port}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n')
        run('awg-quick','up',conf)
        started=True
        for table,rule in [('nat',f'POSTROUTING -s {subnet} -o {wan} -j MASQUERADE'),
            ('filter',f'FORWARD -i dj12 -s {subnet} -o {wan} -j ACCEPT'),
            ('filter',f'FORWARD -i {wan} -o dj12 -d {subnet} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT')]:
            args=rule.split()
            args[-2:-2]=['-m','comment','--comment','djalka12']
            run('iptables','-w','5','-t',table,'-A',*args)
            added.append((table,args))
        if run('awg','show','dj12','listen-port')!=str(port):raise RuntimeError('Порт AWG')
        print('AWG до перезагрузки, UDP',port,folder/'client.conf')
    except BaseException:
        for table,args in reversed(added):
            run('iptables','-w','5','-t',table,'-D',*args,optional=True)
        if started:run('awg-quick','down',conf,optional=True)
        shutil.rmtree(folder)
        raise

def menu():
    link=Path('/root/djalka-client.txt')
    audit(link if link.is_file() else None)
    if not link.is_file():
        print('Для сверки REALITY нужен локальный /root/djalka-client.txt с одной ссылкой vless://')
    print('Новый процесс Xray, лимит 160 MiB. Существующие службы не перезапускаются.')
    if input('Для установки XHTTP, Trojan, Hysteria2 введите INSTALL, иначе Enter: ').strip()=='INSTALL':
        install()
    if input('Для временного AWG с отдельными правилами NAT и FORWARD введите AWG, иначе Enter: ').strip()=='AWG':
        awg()

if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['audit','install','awg','menu'],default='audit',nargs='?')
    parser.add_argument('--client')
    parser.add_argument('--config')
    opt=parser.parse_args()
    if os.geteuid()!=0:sys.exit('Запустите от root')
    def cancel(*unused):raise KeyboardInterrupt
    for sig in (signal.SIGHUP,signal.SIGTERM):signal.signal(sig,cancel)
    try:
        if opt.action=='audit':audit(opt.client,opt.config)
        elif opt.action=='install':install()
        elif opt.action=='menu':menu()
        else:awg()
    except RuntimeError as err:sys.exit(str(err))
    except Exception as err:sys.exit('Ошибка '+type(err).__name__)
