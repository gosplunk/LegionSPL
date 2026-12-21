"""One image per process, no network, bounded memory/CPU, accepted formats only."""
import io
import json
import resource
import sys
import warnings
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parents[1]/'vendor'))
resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
resource.setrlimit(resource.RLIMIT_CPU,(5,5))
resource.setrlimit(resource.RLIMIT_FSIZE,(12*1024*1024,12*1024*1024))
from PIL import Image,ImageFile
Image.MAX_IMAGE_PIXELS=20_000_000
ImageFile.LOAD_TRUNCATED_IMAGES=False
warnings.simplefilter('error',Image.DecompressionBombWarning)
data=sys.stdin.buffer.read(10*1024*1024+1)
if not 0<len(data)<=10*1024*1024:sys.exit(2)
expected={'image/png':'PNG','image/jpeg':'JPEG','image/webp':'WEBP'}[sys.argv[1]]
with Image.open(io.BytesIO(data),formats=[expected]) as image:
    if image.format!=expected or getattr(image,'n_frames',1)!=1:sys.exit(2)
    width,height=image.size
    if width*height>20_000_000 or max(width,height)>16384:sys.exit(2)
    image.verify()
with Image.open(io.BytesIO(data),formats=[expected]) as image:
    image.load();image=image.convert('RGB');image.thumbnail((480,360))
    thumb=io.BytesIO();image.save(thumb,format='PNG')
sys.stdout.buffer.write(json.dumps(dict(mime=sys.argv[1],width=width,height=height,bytes=len(data))).encode()+b'\n'+thumb.getvalue())
