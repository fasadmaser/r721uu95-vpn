"""Reassemble the exact signed ZIP from unchanged compressed entries and signed metadata."""
from pathlib import Path
import base64,gzip,hashlib,json
source=Path('app-release-unsigned.apk').read_bytes()
if hashlib.sha256(source).hexdigest()!='20b087a2b3ba9b1ee083580725e22e10e33a88241b33aa7670b4b7f340ca97d5':
    raise ValueError('Unexpected build')
with gzip.open(Path(__file__).with_name('v21-signature.gz')) as f:
    parts=json.load(f)
with open('DJALKA-2.1.apk','wb') as out:
    for piece in parts:
        if isinstance(piece,str):
            out.write(base64.b64decode(piece))
        else:
            start,size=piece
            out.write(source[start:start+size])
