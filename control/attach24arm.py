"""Reassemble the exact signed ZIP from unchanged compressed entries and signed metadata."""
from pathlib import Path
import base64,gzip,hashlib,json
source=Path('app-release-unsigned.apk').read_bytes()
if hashlib.sha256(source).hexdigest()!='398d1aad1c697afa66b1381e53ac3bd5bbe70a20a25a52c3555e5c80b30800ad':
    raise ValueError('Unexpected build')
with gzip.open(Path(__file__).with_name('v24arm-signature.gz')) as f:
    parts=json.load(f)
with open('DJALKA-2.4-arm64-v8a.apk','wb') as out:
    for piece in parts:
        if isinstance(piece,str):
            out.write(base64.b64decode(piece))
        else:
            start,size=piece
            out.write(source[start:start+size])
