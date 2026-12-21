"""Strict image decoding in a resource-limited child process."""
import json
import os
from pathlib import Path
import subprocess
import sys
from .contracts import MAX_IMAGE, Error, require


def validate_image(data,mime):
    require(mime in ['image/png','image/jpeg','image/webp'],'Only PNG, JPEG and WebP are accepted.','invalid_image')
    require(0<len(data)<=MAX_IMAGE,'Image exceeds 10 MiB.','too_large',413)
    try:
        proc=subprocess.run([sys.executable,str(Path(__file__).with_name('image_probe.py')),mime],input=data,
                            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8,check=False,
                            env={'PATH':os.environ.get('PATH','/usr/bin'),'PYTHONPATH':str(Path(__file__).parents[1]/'vendor')})
        require(proc.returncode==0,'Image decoding failed or exceeded safety limits.','invalid_image')
        header,thumbnail=proc.stdout.split(b'\n',1)
        return json.loads(header),thumbnail
    except (subprocess.TimeoutExpired,ValueError) as exc:raise Error('invalid_image','Image decoder rejected the content or exceeded its limit.') from exc
