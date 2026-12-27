"""Reassemble the exact signed ZIP from unchanged compressed entries and signed metadata."""
from pathlib import Path
import base64,gzip,hashlib,json
source=Path('app-release-unsigned.apk').read_bytes()
if hashlib.sha256(source).hexdigest()!='7c7a77c147649cc85b7dd7f090a35041b2ca5614fb9892fd0f4ae3a00e1895cd':
    raise ValueError('Unexpected build')
with gzip.open(Path(__file__).with_name('v22-signature.gz')) as f:
    parts=json.load(f)
with open('DJALKA-2.2.apk','wb') as out:
    for piece in parts:
        if isinstance(piece,str):
            out.write(base64.b64decode(piece))
        else:
            start,size=piece
            out.write(source[start:start+size])
