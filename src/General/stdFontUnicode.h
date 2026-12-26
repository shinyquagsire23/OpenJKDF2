#ifndef STDFONT_UNICODE_H
#define STDFONT_UNICODE_H

/* Internal stdFont.c implementation. The original SFT and PNG pages remain
 * immutable. Missing glyphs use a separate compact atlas and tagged X
 * coordinates, resolved at every drawing entry point before rendering.
 * No FreeType, Python or new link dependency is needed by the engine. */
#if defined(QOL_IMPROVEMENTS) && defined(SDL2_RENDER) && defined(NO_JK_MMAP)

#define STDFONT_U_MAX_GLYPHS 4096
#define STDFONT_U_MAX_MASK 96
#define STDFONT_U_ATLAS_MAX 4096

typedef struct {
    uint16_t cp;
    uint8_t w, h;
    int top;
    int x, y, dw, dh, dy;
    uint8_t bits[STDFONT_U_MAX_MASK * ((STDFONT_U_MAX_MASK + 7) / 8)];
} stdFontUnicodeGlyph;

typedef struct stdFontUnicodePage {
    struct stdFontUnicodePage *next;
    stdFont *font;
    stdBitmap *bitmap;
    stdFontCharset *firstExtra;
} stdFontUnicodePage;

static stdFontUnicodePage *stdFontUnicode_pages;

static stdFontUnicodePage *stdFontUnicode_Find(const stdFont *font)
{
    for (stdFontUnicodePage *p = stdFontUnicode_pages; p; p = p->next)
        if (p->font == font) return p;
    return NULL;
}

static const stdFontEntry *stdFontUnicode_Original(stdFont *font, uint16_t cp)
{
    for (stdFontCharset *c = &font->charsetHead; c; c = c->previous)
        if (cp >= c->charFirst && cp <= c->charLast)
            return &c->pEntries[cp - c->charFirst];
    return NULL;
}

static unsigned stdFontUnicode_Pixel(const tVBuffer *v, const uint8_t *pixels, int x, int y)
{
    const uint8_t *p = pixels + (size_t)y * v->format.rowSize +
                       (size_t)x * (v->format.format.bpp / 8);
    if (v->format.format.bpp == 8) return *p;
    uint16_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static void stdFontUnicode_SetPixel(tVBuffer *v, uint8_t *pixels, int x, int y, unsigned color)
{
    uint8_t *p = pixels + (size_t)y * v->format.rowSize + (size_t)x * (v->format.format.bpp / 8);
    if (v->format.format.bpp == 8) *p = (uint8_t)color;
    else {
        uint16_t value = (uint16_t)color;
        memcpy(p, &value, sizeof(value));
    }
}

static int stdFontUnicode_ValidEntry(const stdFontEntry *e, const tVBuffer *v)
{
    return e && e->glyphTexX >= 0 && e->glyphWidth > 0 &&
           e->glyphWidth <= v->format.width && e->glyphTexX <= v->format.width - e->glyphWidth;
}

static int stdFontUnicode_Bounds(const tVBuffer *v, const uint8_t *pixels,
                                 const stdFontEntry *e, const unsigned *bg,
                                 int *w, int *top, int *bottom)
{
    if (!stdFontUnicode_ValidEntry(e, v)) return 0;
    int minx=e->glyphWidth, maxx=-1, miny=v->format.height, maxy=-1;
    for (int y=0; y<v->format.height; ++y)
        for (int x=0; x<e->glyphWidth; ++x)
            if (stdFontUnicode_Pixel(v,pixels,e->glyphTexX+x,y) != bg[y]) {
                if (x<minx) minx=x;
                if (x>maxx) maxx=x;
                if (y<miny) miny=y;
                if (y>maxy) maxy=y;
            }
    if (maxx<minx) return 0;
    *w=maxx-minx+1; *top=miny; *bottom=maxy+1; return 1;
}

static unsigned stdFontUnicode_Mode(const uint32_t *hist, unsigned n, unsigned fallback)
{
    uint32_t best=0; unsigned index=fallback;
    for (unsigned i=0; i<n; ++i) if (hist[i]>best) {best=hist[i]; index=i;}
    return index;
}

/* Resource lookup goes through the ordinary game host services (loose resource
 * paths, packaged resources, GOBs); the shipped UFG contains only open masks. */
static stdFontUnicodeGlyph *stdFontUnicode_Read(unsigned *count)
{
    stdFile_t file=std_g_pHS->fileOpen("fonts\\unicode-fallback.ufg","rb");
    if (!file) file=std_g_pHS->fileOpen("resource/fonts/unicode-fallback.ufg","rb");
    if (!file) file=std_g_pHS->fileOpen("Resource/fonts/unicode-fallback.ufg","rb");
    if (!file) { stdPlatform_Printf("UFG-DIAG: atlas not found\n"); return NULL; }
    uint8_t hdr[6];
    stdFontUnicodeGlyph *out=NULL;
    if (std_g_pHS->fileRead(file,hdr,sizeof(hdr)) != sizeof(hdr) || memcmp(hdr,"UFG1",4)) goto fail;
    unsigned n=hdr[4] | ((unsigned)hdr[5]<<8);
    stdPlatform_Printf("UFG-DIAG: records=%u limit=%u\n", n, STDFONT_U_MAX_GLYPHS);
    if (!n || n>STDFONT_U_MAX_GLYPHS) goto fail;
    out=STD_ALLOC(n*sizeof(*out));
    if (!out) goto fail;
    memset(out,0,n*sizeof(*out));
    for (unsigned i=0; i<n; ++i) {
        uint8_t r[5];
        if (std_g_pHS->fileRead(file,r,sizeof(r)) != sizeof(r)) goto fail;
        stdFontUnicodeGlyph *g=&out[i];
        g->cp=r[0]|((unsigned)r[1]<<8); g->w=r[2]; g->h=r[3]; g->top=(int8_t)r[4];
        if (!g->cp || (i && g->cp<=out[i-1].cp) || (g->cp>=0xd800 && g->cp<=0xdfff) ||
            !g->w || !g->h || g->w>STDFONT_U_MAX_MASK || g->h>STDFONT_U_MAX_MASK ||
            g->top < -96 || g->top > 96) goto fail;
        size_t bytes=(size_t)((g->w+7)/8)*g->h;
        if (std_g_pHS->fileRead(file,g->bits,bytes) != bytes) goto fail;
    }
    if (std_g_pHS->fileRead(file,hdr,1) != 0) goto fail;
    std_g_pHS->fileClose(file); *count=n; return out;
fail:
    if (out) STD_FREE(out);
    std_g_pHS->fileClose(file); return NULL;
}

static int stdFontUnicode_Scale(int value, int num, int den)
{
    return value>=0 ? (value*num+den/2)/den : -((-value*num+den/2)/den);
}
static int stdFontUnicode_Mask(const stdFontUnicodeGlyph *g, int x, int y)
{
    if (x<0 || y<0 || x>=g->dw || y>=g->dh) return 0;
    int sx=(2*x+1)*g->w/(2*g->dw), sy=(2*y+1)*g->h/(2*g->dh);
    return (g->bits[sy*((g->w+7)/8)+sx/8] >> (7-(sx&7))) & 1;
}

static void stdFontUnicode_FreeCharsets(stdFontCharset *first)
{
    while (first) {stdFontCharset *next=first->previous; STD_FREE(first); first=next;}
}

/* Build without altering any original surface or charset. Publish only when
 * all allocations, validation and rasterization have succeeded. */
static void stdFontUnicode_Extend(stdFont *font)
{
    if (!font || !font->pBitmap || !font->pBitmap->mipSurfaces || stdFontUnicode_Find(font)) return;
    stdBitmap *original=font->pBitmap;
    stdPlatform_Printf("UFG-DIAG: extending font\n");
    tVBuffer *src=original->mipSurfaces[0];
    if (!src || src->format.height<4 || src->format.height>96 ||
        (src->format.format.bpp!=8 && src->format.format.bpp!=16)) return;
    const stdFontEntry *cap=stdFontUnicode_Original(font,'H'), *lower=stdFontUnicode_Original(font,'o');
    if (!stdFontUnicode_ValidEntry(cap,src) || !stdFontUnicode_ValidEntry(lower,src)) return;
    const uint8_t *pix=stdDisplay_VBufferGetPixels(src);
    if (!pix) return;
    unsigned count=0, placed=0;
    stdFontUnicodeGlyph *glyphs=stdFontUnicode_Read(&count);
    if (!glyphs) return;
    unsigned bins=src->format.format.bpp==8 ? 256 : 65536;
    uint32_t *hist=STD_ALLOC(2*bins*sizeof(*hist));
    stdFontUnicodePage *page=NULL;
    stdBitmap *bitmap=NULL;
    stdFontCharset *head=NULL, **tail=&head;
    if (!hist) goto done;
    unsigned bg[96], key=original->colorkey & (bins-1);
    int h=src->format.height;
    if (original->palFmt&1) for (int y=0;y<h;y++) bg[y]=key;
    else {
        /* Opaque legacy fonts can have alternating background scanlines. */
        unsigned modes[2]={0,0};
        const stdFontEntry *space=stdFontUnicode_Original(font,' ');
        for (int y=0;y<2;y++) {
            memset(hist,0,bins*sizeof(*hist));
            int x0=0,x1=src->format.width;
            if (stdFontUnicode_ValidEntry(space,src)) {x0=space->glyphTexX;x1=x0+space->glyphWidth;}
            for (int x=x0;x<x1;x++) hist[stdFontUnicode_Pixel(src,pix,x,y)]++;
            modes[y]=stdFontUnicode_Mode(hist,bins,0);
        }
        for (int y=0;y<h;y++) bg[y]=modes[y&1];
    }
    int capw, ct, cb, ow, ot, ob;
    if (!stdFontUnicode_Bounds(src,pix,cap,bg,&capw,&ct,&cb) ||
        !stdFontUnicode_Bounds(src,pix,lower,bg,&ow,&ot,&ob)) goto done;
    int caph=cb-ct, baseline=cb>ob?cb:ob;
    /* Borrow only the palette colors of the locally installed font; not
       the shape or texture of any original glyph. */
    memset(hist,0,2*bins*sizeof(*hist));
    for (const char *s="HOMnoam";*s;s++) {
        const stdFontEntry *e=stdFontUnicode_Original(font,(uint16_t)*s);
        if (!stdFontUnicode_ValidEntry(e,src)) continue;
        for (int y=0;y<h;y++) for (int x=0;x<e->glyphWidth;x++) {
            int xx=e->glyphTexX+x;
            unsigned c=stdFontUnicode_Pixel(src,pix,xx,y);
            if (c==bg[y]) continue;
            int inside=(x>0 && x+1<e->glyphWidth && y>0 && y+1<h &&
                stdFontUnicode_Pixel(src,pix,xx-1,y)!=bg[y] && stdFontUnicode_Pixel(src,pix,xx+1,y)!=bg[y] &&
                stdFontUnicode_Pixel(src,pix,xx,y-1)!=bg[y-1] && stdFontUnicode_Pixel(src,pix,xx,y+1)!=bg[y+1]);
            hist[(inside?0:bins)+c]++;
        }
    }
    unsigned edge=stdFontUnicode_Mode(hist+bins,bins,(key+1)&(bins-1));
    unsigned fill=stdFontUnicode_Mode(hist,bins,edge);

    int aw=h>=24?2048:1024, x=0,y=0;
    for (unsigned i=0;i<count;i++) {
        stdFontUnicodeGlyph *g=&glyphs[i];
        if (stdFontUnicode_Original(font,g->cp)) continue;
        int dw=stdFontUnicode_Scale(g->w,capw,27);
        int dh=stdFontUnicode_Scale(g->h,caph,35);
        int dy=baseline+stdFontUnicode_Scale(g->top,caph,35);
        /* CJK ideographs have square proportions; do not squeeze them to
         * the width of a condensed Latin H. Keep punctuation on its baseline. */
        if ((g->cp>=0x3000 && g->cp<=0x30ff) ||
            (g->cp>=0x3400 && g->cp<=0x9fff) ||
            (g->cp>=0xf900 && g->cp<=0xfaff) ||
            (g->cp>=0xff00 && g->cp<=0xffef)) {
            dw=stdFontUnicode_Scale(g->w,caph,44);
            dh=stdFontUnicode_Scale(g->h,caph,44);
            dy=baseline+stdFontUnicode_Scale(g->top-4,caph,44);
        }
        if (dw<1) dw=1;
        if (dh<1) dh=1;
        if (dy<0) {dh+=dy;dy=0;}
        if (dy>=h) dy=h-1;
        if (dh>h-dy) dh=h-dy;
        if (dh<1) dh=1;
        if (dw+2>aw) goto done;
        if (x+dw+2>aw) {x=0;y+=h;}
        if (y+h>STDFONT_U_ATLAS_MAX) goto done;
        g->dw=dw; g->dh=dh; g->dy=dy; g->x=x; g->y=y;
        x+=dw+2; placed++;
    }
    if (!placed) goto done;
    tRasterInfo fmt=src->format;
    fmt.width=aw;fmt.height=y+h;
    bitmap=stdBitmap_New(1,original->palFmt,0,0,&original->format);
    if (!bitmap) goto done;
    bitmap->colorkey=key;
    if (original->palette) {
        bitmap->palette=STD_ALLOC(768);
        if (!bitmap->palette) goto done;
        memcpy(bitmap->palette,original->palette,768);
    }
    bitmap->aTextureIds=STD_ALLOC(sizeof(*bitmap->aTextureIds));
    bitmap->abLoadedToGPU=STD_ALLOC(sizeof(*bitmap->abLoadedToGPU));
    bitmap->paDataDepthConverted=STD_ALLOC(sizeof(*bitmap->paDataDepthConverted));
    if (bitmap->aTextureIds) *bitmap->aTextureIds=0;
    if (bitmap->abLoadedToGPU) *bitmap->abLoadedToGPU=0;
    if (bitmap->paDataDepthConverted) *bitmap->paDataDepthConverted=NULL;
    if (!bitmap->aTextureIds || !bitmap->abLoadedToGPU || !bitmap->paDataDepthConverted) goto done;
    bitmap->mipSurfaces[0]=stdDisplay_VBufferNew(&fmt,0,0,NULL);
    tVBuffer *dst=bitmap->mipSurfaces[0];
    if (!dst || !stdDisplay_VBufferLock(dst)) goto done;
    uint8_t *out=dst->surface_lock_alloc;
    if (!out) {stdDisplay_VBufferUnlock(dst);goto done;}
    for (int yy=0; yy<fmt.height; ++yy)
        for (int xx=0; xx<aw; ++xx) stdFontUnicode_SetPixel(dst,out,xx,yy,bg[yy%h]);

    for (unsigned i=0;i<count;i++) {
        stdFontUnicodeGlyph *g=&glyphs[i];
        if (!g->dw) continue;
        int any=0, outline=(h>=13 && edge!=fill && g->dw>=4);
        for (int yy=0;yy<g->dh;yy++) for (int xx=0;xx<g->dw;xx++)
            if (stdFontUnicode_Mask(g,xx,yy)) {
                any=1;
                if (outline) {
                    int ax=g->x+xx+1, ay=g->y+g->dy+yy;
                    stdFontUnicode_SetPixel(dst,out,ax-1,ay,edge);
                    stdFontUnicode_SetPixel(dst,out,ax+1,ay,edge);
                    if (ay>g->y) stdFontUnicode_SetPixel(dst,out,ax,ay-1,edge);
                    if (ay+1<g->y+h) stdFontUnicode_SetPixel(dst,out,ax,ay+1,edge);
                }
            }
        for (int yy=0;yy<g->dh;yy++) for (int xx=0;xx<g->dw;xx++)
            if (stdFontUnicode_Mask(g,xx,yy))
                stdFontUnicode_SetPixel(dst,out,g->x+xx+1,g->y+g->dy+yy,fill);
        if (!any) stdFontUnicode_SetPixel(dst,out,g->x+1+g->dw/2,g->y+g->dy+g->dh/2,fill);
    }
    stdDisplay_VBufferUnlock(dst);
    stdDisplay_VBufferSetColorKey(dst,key);

    /* Coalesce contiguous missing codepoints; no per-glyph heap objects. */
    for (unsigned i=0;i<count;) {
        if (!glyphs[i].dw) {i++;continue;}
        unsigned end=i+1;
        while (end<count && glyphs[end].dw && glyphs[end].cp==glyphs[end-1].cp+1) end++;
        stdFontCharset *c=STD_ALLOC(sizeof(*c)+(end-i-1)*sizeof(stdFontEntry));
        if (!c) goto done;
        memset(c,0,sizeof(*c)); c->charFirst=glyphs[i].cp;c->charLast=glyphs[end-1].cp;
        c->pEntries=&c->entries;
        for (unsigned j=i;j<end;j++) {
            c->pEntries[j-i].glyphTexX=-1-(glyphs[j].y*aw+glyphs[j].x);
            c->pEntries[j-i].glyphWidth=glyphs[j].dw+2;
        }
        *tail=c;tail=&c->previous;i=end;
    }
    page=STD_ALLOC(sizeof(*page));
    if (!page) goto done;
    page->font=font;page->bitmap=bitmap;page->firstExtra=head;page->next=stdFontUnicode_pages;
    stdFontCharset *last=&font->charsetHead;
    while (last->previous) last=last->previous;
    last->previous=head;
    stdFontUnicode_pages=page;
    bitmap=NULL;head=NULL;
done:
    if (bitmap) stdBitmap_Free(bitmap);
    stdFontUnicode_FreeCharsets(head);
    if (hist) STD_FREE(hist);
    STD_FREE(glyphs);
}

static stdBitmap *stdFontUnicode_Map(stdFont *font, rdRect *rect)
{
    if (rect->x>=0) return font->pBitmap;
    stdFontUnicodePage *page=stdFontUnicode_Find(font);
    if (!page) return NULL;
    tVBuffer *surf=page->bitmap->mipSurfaces[0];
    /* Tagged coordinates are private to the Unicode page. */
    int offset=-(rect->x+1);
    rect->x=offset%surf->format.width;
    rect->y+=offset/surf->format.width;
    if (font->pBitmap->mipSurfaces[0]->palette)
        surf->palette=font->pBitmap->mipSurfaces[0]->palette;
    return page->bitmap;
}
static int stdFontUnicode_IsExtra(const stdFont *font,const stdFontCharset *c)
{
    stdFontUnicodePage *p=stdFontUnicode_Find(font);
    return p && p->firstExtra==c;
}
static void stdFontUnicode_Free(stdFont *font)
{
    stdFontUnicodePage **link=&stdFontUnicode_pages;
    while (*link) {
        stdFontUnicodePage *p=*link;
        if (p->font==font) {
            *link=p->next;
            stdBitmap_Free(p->bitmap);
            STD_FREE(p);
            return;
        }
        link=&p->next;
    }
}

#else
static void stdFontUnicode_Extend(stdFont *font) {(void)font;}
static stdBitmap *stdFontUnicode_Map(stdFont *font,rdRect *rect) {(void)rect;return font->pBitmap;}
static int stdFontUnicode_IsExtra(const stdFont *font,const stdFontCharset *c) {(void)font;(void)c;return 0;}
static void stdFontUnicode_Free(stdFont *font) {(void)font;}
#endif
#endif
