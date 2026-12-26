"""Reassemble the exact signed ZIP from unchanged compressed entries and signed metadata."""
from pathlib import Path
import base64,gzip,hashlib,json
source=Path('app-release-unsigned.apk').read_bytes()
if hashlib.sha256(source).hexdigest()!='249b33125eb34335635a8f9ff3170383d8d42ca5f4485fc70edcd119cdd568a1':
    raise ValueError('Unexpected build')
with gzip.open(Path(__file__).with_name('v2-signature.gz')) as f:
    parts=json.load(f)
with open('DJALKA-2.0.apk','wb') as out:
    for piece in parts:
        if isinstance(piece,str):
            out.write(base64.b64decode(piece))
        else:
            start,size=piece
            out.write(source[start:start+size])
