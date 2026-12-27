"""Reassemble the exact signed ZIP from unchanged compressed entries and signed metadata."""
from pathlib import Path
import base64,gzip,hashlib,json
source=Path('app-release-unsigned.apk').read_bytes()
if hashlib.sha256(source).hexdigest()!='ab7c4602aa63481527dc190d47f5d0821cd6ca246350ad54f7657f099e5966cc':
    raise ValueError('Unexpected build')
with gzip.open(Path(__file__).with_name('v23-signature.gz')) as f:
    parts=json.load(f)
with open('DJALKA-2.3.apk','wb') as out:
    for piece in parts:
        if isinstance(piece,str):
            out.write(base64.b64decode(piece))
        else:
            start,size=piece
            out.write(source[start:start+size])
