/* Stand-alone test for stdFontUnicode.h. No game files necessary.
 * Optional fixture args use local data for testing, NEVER commit such data. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#define QOL_IMPROVEMENTS 1
#define SDL2_RENDER 1
#define NO_JK_MMAP 1
#define STD_ALLOC malloc
#define STD_FREE free
typedef struct {int x,y,width,height;} rdRect;
typedef struct {int bpp;} rdTexFormat;
typedef struct {int width,height; unsigned rowSize; rdTexFormat format;} tRasterInfo;
typedef struct {tRasterInfo format;void *surface_lock_alloc,*palette;unsigned transparent_color;} tVBuffer;
typedef struct {int palFmt;unsigned colorkey;rdTexFormat format;void *palette;tVBuffer **mipSurfaces;uint32_t *aTextureIds;int *abLoadedToGPU;void **paDataDepthConverted;} stdBitmap;
typedef struct {int32_t glyphTexX,glyphWidth;} stdFontEntry;
typedef struct stdFontCharset {struct stdFontCharset *previous;uint16_t charFirst,charLast;stdFontEntry *pEntries;stdFontEntry entries;} stdFontCharset;
typedef struct {stdBitmap *pBitmap;stdFontCharset charsetHead;} stdFont;
typedef FILE* stdFile_t;
static const char *asset;
static stdFile_t fileopen(const char *p,const char *m){(void)p;return fopen(asset,m);}
static size_t fileread(FILE *f,void *b,size_t n){return fread(b,1,n,f);}
static struct {stdFile_t (*fileOpen)(const char*,const char*);size_t (*fileRead)(FILE*,void*,size_t);int (*fileClose)(FILE*);} hs={fileopen,fileread,fclose},*std_g_pHS=&hs;
static tVBuffer *stdDisplay_VBufferNew(tRasterInfo *f,int a,int b,void*p){(void)a;(void)b;(void)p;tVBuffer*v=calloc(1,sizeof(*v));v->format=*f;v->format.rowSize=(f->width*(f->format.bpp/8)+3)&~3u;v->surface_lock_alloc=calloc(v->format.rowSize,f->height);return v;}
static int stdDisplay_VBufferLock(tVBuffer*v){return v!=NULL;}
static void stdDisplay_VBufferUnlock(tVBuffer*v){(void)v;}
static void stdDisplay_VBufferSetColorKey(tVBuffer*v,unsigned c){v->transparent_color=c;}
static void *stdDisplay_VBufferGetPixels(tVBuffer*v){return v->surface_lock_alloc;}
static stdBitmap *stdBitmap_New(int n,int p,int a,int b,rdTexFormat*f){(void)n;(void)a;(void)b;stdBitmap*v=calloc(1,sizeof(*v));v->palFmt=p;v->format=*f;v->mipSurfaces=calloc(1,sizeof(*v->mipSurfaces));return v;}
static void stdBitmap_Free(stdBitmap*b){if(b){if(b->mipSurfaces){if(b->mipSurfaces[0]){free(b->mipSurfaces[0]->surface_lock_alloc);free(b->mipSurfaces[0]);}free(b->mipSurfaces);}free(b->palette);free(b->aTextureIds);free(b->abLoadedToGPU);free(b->paDataDepthConverted);free(b);}}
#include "../src/General/stdFontUnicode.h"
static void original_free(stdFont *font){stdFontUnicode_Free(font);stdFontUnicode_FreeCharsets(font->charsetHead.previous);free(font->charsetHead.pEntries);stdBitmap_Free(font->pBitmap);}
static void check(stdFont*f,const char *name){
    tVBuffer *v=f->pBitmap->mipSurfaces[0];
    size_t n=v->format.rowSize*v->format.height;
    uint8_t *copy=malloc(n);memcpy(copy,v->surface_lock_alloc,n);
    stdFontCharset *last=&f->charsetHead;unsigned oldn=0;
    while(last->previous){oldn++;last=last->previous;}
    stdFontUnicode_Extend(f);
    stdFontUnicodePage*p=stdFontUnicode_Find(f);assert(p);
    assert(last->previous==p->firstExtra);assert(stdFontUnicode_IsExtra(f,last->previous));
    assert(!memcmp(copy,v->surface_lock_alloc,n));free(copy);
    int generated=0;
    for(stdFontCharset*c=last->previous;c;c=c->previous)for(unsigned cp=c->charFirst;cp<=c->charLast;cp++){
        stdFontEntry *e=&c->pEntries[cp-c->charFirst];assert(e->glyphTexX<0);
        rdRect r={e->glyphTexX,0,e->glyphWidth,v->format.height};
        stdBitmap *mapped=stdFontUnicode_Map(f,&r);assert(mapped==p->bitmap);
        tVBuffer *a=mapped->mipSurfaces[0];
        assert(a->format.width<=2048 && a->format.height<=2048);
        assert(r.x>=0 && r.y>=0 && r.x+r.width<=a->format.width && r.y+r.height<=a->format.height);
        int ink=0;
        for(int y=0;y<r.height;y++) {
            /* First pixel of each atlas row's glyph cell may be an outline,
               so compare against the last pixel too and against known key. */
            unsigned min=65536,max=0;
            for(int x=0;x<r.width;x++){
                unsigned value=stdFontUnicode_Pixel(a,a->surface_lock_alloc,r.x+x,r.y+y);
                if(value<min)min=value;
                if(value>max)max=value;
                if ((mapped->palFmt&1) && value!=mapped->colorkey) ink=1;
            }
            if(min!=max)ink=1;
        }
        assert(ink);generated++;
    }
    uint16_t required[]={0x0104,0x0105,0x0106,0x0107,0x0118,0x0119,0x0141,0x0142,0x0143,0x0144,0x00d3,0x00f3,0x015a,0x015b,0x0179,0x017a,0x017b,0x017c,0x03a9,0x044f};
    for(size_t i=0;i<sizeof(required)/sizeof(*required);i++)assert(stdFontUnicode_Original(f,required[i]));
    rdRect r={f->charsetHead.pEntries[0].glyphTexX,0,1,v->format.height};int x=r.x;
    assert(stdFontUnicode_Map(f,&r)==f->pBitmap&&r.x==x);
    stdFontUnicode_Extend(f);assert(stdFontUnicode_Find(f)==p);
    printf("%s: %d missing glyphs; %dx%d atlas\n",name,generated,p->bitmap->mipSurfaces[0]->format.width,p->bitmap->mipSurfaces[0]->format.height);
    original_free(f);assert(!stdFontUnicode_Find(f));(void)oldn;
}
static void synthetic(int bpp){
    stdFont f={0};rdTexFormat tex={bpp};tRasterInfo fmt={950,23,0,{bpp}};
    f.pBitmap=stdBitmap_New(1,1,0,0,&tex);f.pBitmap->colorkey=bpp==8?0:63519;
    tVBuffer *v=f.pBitmap->mipSurfaces[0]=stdDisplay_VBufferNew(&fmt,0,0,NULL);
    f.charsetHead.charFirst=32;f.charsetHead.charLast=126;f.charsetHead.pEntries=calloc(95,sizeof(stdFontEntry));
    for(int y=0;y<23;y++)for(int x=0;x<950;x++)stdFontUnicode_SetPixel(v,v->surface_lock_alloc,x,y,f.pBitmap->colorkey);
    for(int i=0;i<95;i++){f.charsetHead.pEntries[i]=(stdFontEntry){i*10,10};
        if(i)for(int y=3;y<19;y++)for(int x=1;x<9;x++)
            stdFontUnicode_SetPixel(v,v->surface_lock_alloc,i*10+x,y,bpp==8?200:65504);}
    check(&f,bpp==8?"synthetic 8-bit":"synthetic 16-bit");
}
static uint32_t get32(FILE*f){uint8_t b[4];assert(fread(b,1,4,f)==4);return (uint32_t)b[0]|(uint32_t)b[1]<<8|(uint32_t)b[2]<<16|(uint32_t)b[3]<<24;}
static void fixture(const char *path){
    FILE*file=fopen(path,"rb");assert(file);
    unsigned w=get32(file),h=get32(file),bpp=get32(file),flags=get32(file),key=get32(file),n=get32(file);
    stdFont f={0};rdTexFormat tex={bpp};tRasterInfo fmt={(int)w,(int)h,0,{bpp}};
    f.pBitmap=stdBitmap_New(1,flags,0,0,&tex);f.pBitmap->colorkey=key;
    tVBuffer*v=f.pBitmap->mipSurfaces[0]=stdDisplay_VBufferNew(&fmt,0,0,NULL);
    for(unsigned y=0;y<h;y++)assert(fread((uint8_t*)v->surface_lock_alloc+y*v->format.rowSize,1,w*bpp/8,file)==w*bpp/8);
    stdFontCharset *c=&f.charsetHead;
    for(unsigned i=0;i<n;i++){
        if(i){c->previous=calloc(1,sizeof(*c));c=c->previous;}
        c->charFirst=get32(file);c->charLast=c->charFirst;
        if(i==0)c->pEntries=malloc(sizeof(stdFontEntry));else c->pEntries=&c->entries;
        c->pEntries[0].glyphTexX=get32(file);c->pEntries[0].glyphWidth=get32(file);
    }
    fclose(file);check(&f,path);
}
int main(int argc,char**argv){assert(argc>=2);asset=argv[1];synthetic(8);synthetic(16);for(int i=2;i<argc;i++)fixture(argv[i]);assert(!stdFontUnicode_pages);puts("PASS");}
