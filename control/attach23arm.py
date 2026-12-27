"""Reassemble the exact signed ZIP from unchanged compressed entries and signed metadata."""
from pathlib import Path
import base64,gzip,hashlib,json
source=Path('app-release-unsigned.apk').read_bytes()
if hashlib.sha256(source).hexdigest()!='ebc09515307508d5d3d86c6ac7f98c6a9299aa321720474c7f4006b0eab6ac73':
    raise ValueError('Unexpected build')
with gzip.open(Path(__file__).with_name('v23arm-signature.gz')) as f:
    parts=json.load(f)
with open('DJALKA-2.3-arm64-v8a.apk','wb') as out:
    for piece in parts:
        if isinstance(piece,str):
            out.write(base64.b64decode(piece))
        else:
            start,size=piece
            out.write(source[start:start+size])
