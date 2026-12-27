"""Verify every retained file against the original signed universal package."""
import zipfile, struct, collections, os
def inventory(path):
    sizes=collections.Counter()
    items={}
    with zipfile.ZipFile(path) as z:
        for i in z.infolist():
            n=i.filename
            if n in ('META-INF/DJALKA.SF','META-INF/DJALKA.RSA','META-INF/MANIFEST.MF'): continue
            assert n not in items
            if n.startswith('lib/'):
                sizes[n.split('/')[1]]+=i.compress_size
                z.fp.seek(i.header_offset+26)
                assert (i.header_offset+30+sum(struct.unpack('<HH',z.fp.read(4))))%16384==0
            else:
                sizes[n.split('/')[0]]+=i.compress_size
            import hashlib
            items[n]=hashlib.sha256(z.read(i)).digest()
    print(path,os.stat(path).st_size,sizes.most_common(9))
    return items
original=inventory('app-release-unsigned.apk')
arm=inventory('DJALKA-2.4-arm64-v8a.apk')
assert arm=={k:v for k,v in original.items() if not k.startswith('lib/') or k.startswith('lib/arm64-v8a/')}
assert sum(n.startswith('lib/') for n in arm)==4
