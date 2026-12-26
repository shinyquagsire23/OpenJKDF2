#!/usr/bin/env python3
"""Developer-only asset generation. Requires Pillow and fontTools, not needed to build/run JK."""
import argparse, struct, unicodedata
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
from fontTools.ttLib import TTFont

RANGES = [(0xa0,0x24f),(0x370,0x52f),(0x530,0x58f),(0x10a0,0x10ff),
          (0x1c80,0x1cbf),(0x1e00,0x1fff),(0x2000,0x206f),(0x20a0,0x20cf),
          (0x2c60,0x2c7f),(0xa640,0xa69f),(0xa720,0xa7ff)]
def generate(fontpath, output):
    face = ImageFont.truetype(str(fontpath), 48)
    font = TTFont(fontpath)
    cmap = font.getBestCmap()
    records = []
    for a,b in RANGES:
        for cp in range(a,b+1):
            c = chr(cp)
            if cp not in cmap or unicodedata.category(c)[0] not in 'LPSN':
                continue
            l,t,r,bt = face.getbbox(c,anchor='ls')
            if r<=l or bt<=t: continue
            im=Image.new('L',(r-l,bt-t))
            ImageDraw.Draw(im).text((-l,-t),c,font=face,fill=255,anchor='ls')
            bm=im.point(lambda v:255 if v>=105 else 0,'1')
            box=bm.getbbox()
            if not box:continue
            bm=bm.crop(box)
            if max(bm.size)>96 or not -96<=t+box[1]<=96:raise ValueError('Invalid glyph dimensions')
            records.append((cp,struct.pack('<HBBb',cp,bm.width,bm.height,t+box[1])+bm.tobytes()))
    records.sort()
    output.mkdir(parents=True,exist_ok=True)
    (output/'unicode-fallback.ufg').write_bytes(b'UFG1'+struct.pack('<H',len(records))+b''.join(v for _,v in records))
    license=font['name'].getDebugName(13)
    if not license:raise ValueError('Missing font license')
    (output/'LICENSE-DejaVu.txt').write_text(license+'\n',encoding='utf-8')
    print(f'{len(records)} glyphs')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('font',type=Path);p.add_argument('output',type=Path);a=p.parse_args();generate(a.font,a.output)
