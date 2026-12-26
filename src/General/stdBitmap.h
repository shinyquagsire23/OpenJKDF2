#ifndef _STDBITMAP_H
#define _STDBITMAP_H

#include "types.h"
#include "Engine/rdMaterial.h"

typedef struct stdBitmap
{
#ifndef OPTIMIZE_AWAY_UNUSED_FIELDS
    char fpath[32];
#endif
#ifdef STDBITMAP_PARTIAL_LOAD
    char fpath_full[128];
    BOOL bLoaded;
#endif
    int field_20;
    int palFmt;
    rdTexFormat format;
    void *palette;
    int numMips;
    int field_68;
    int xPos;
    int yPos;
    uint32_t colorkey;
    tVBuffer **mipSurfaces;
#ifdef SDL2_RENDER
    int is_16bit;
    int* abLoadedToGPU;
    uint32_t* aTextureIds;
    void** paDataDepthConverted;
#endif
#ifdef STD3D_SUPPORTS_HD_ASSETS
    // Added: optional RGBA8 PNG replacement / standalone RGBA bitmap (menus, HD fonts)
    uint8_t* pPngRgbaData;
    int pngWidth;
    int pngHeight;
    int pngScale;
    int bPngLinear;
    int bPngUploadFailed;
    uint32_t pngTexId;
#endif
} stdBitmap;

typedef struct bitmapHeader
{
    uint32_t magic;
    uint32_t field_4;
    uint32_t field_8;
    uint32_t palFmt;
    uint32_t numMips;
    uint32_t xPos;
    uint32_t yPos;
    uint32_t colorkey;
    rdTexFormat format;
    uint32_t field_58;
    uint32_t field_5C;
    uint32_t field_60;
    uint32_t field_64;
    uint32_t field_68;
    uint32_t field_6C;
    uint32_t field_70;
    uint32_t field_74;
    uint32_t field_78;
    uint32_t field_7C;
} bitmapHeader;

#define stdBitmap_Load_ADDR (0x0042CAA0)
#define stdBitmap_LoadFromFile_ADDR (0x0042CB80)
#define stdBitmap_LoadEntry_ADDR (0x0042CCA0)
#define stdBitmap_LoadEntryFromFile_ADDR (0x0042CD30)
#define stdBitmap_Free_ADDR (0x0042D040)
#define stdBitmap_FreeEntry_ADDR (0x0042D100)
#define stdBitmap_AppendToFile_ADDR (0x0042D180)
#define stdBitmap_Write_ADDR (0x0042D400)
#define stdBitmap_ConvertColorFormat_ADDR (0x0042D4B0)
#define stdBitmap_Convert24to16bpp_ADDR (0x0042D580)
#define stdBitmap_VBufferToBitmap_ADDR (0x0042D730)
#define stdBitmap_New_ADDR (0x0042D810)
#define stdBitmap_NewEntry_ADDR (0x0042D920)
#define stdBitmap_MemUsage_ADDR (0x0042D9D0)

stdBitmap* stdBitmap_Load(char *fpath, int bCreateDDrawSurface, int gpuMem);
stdBitmap* stdBitmap_Load2(char *fpath, int bCreateDDrawSurface, int gpuMem); // MOTS added
stdBitmap* stdBitmap_LoadFromFile(intptr_t fd, int bCreateDDrawSurface, int gpuMem);
int stdBitmap_LoadEntry(char *fpath, stdBitmap *out, int bCreateDDrawSurface, int gpuMem, int bPartial);
int stdBitmap_LoadEntryFromFile(intptr_t fp, stdBitmap *out, int bCreateDDrawSurface, int gpuMem, int bPartial);
void stdBitmap_ConvertColorFormat(rdTexFormat *formatTo, stdBitmap *bitmap);
void stdBitmap_FreeEntry(stdBitmap *pBitmap);
void stdBitmap_Free(stdBitmap *bitmap);

int stdBitmap_AppendToFile(stdFile_t hGobFile, stdBitmap *pBitmap);
int stdBitmap_Write(const char *fpath, stdBitmap *pBitmap);
void stdBitmap_MemUsage(stdBitmap *pBitmap, int mipIdx, tVBuffer *vbuf);
stdBitmap* stdBitmap_New(uint32_t numMips, int palFmt, int field_20, int field_68, rdTexFormat *pFormat);
int stdBitmap_NewEntry(stdBitmap *bitmap, uint32_t numMips, int palFmt, int field_20, int field_68, rdTexFormat *pFormat);

stdBitmap* stdBitmap_LoadPartial(char *fpath, int bCreateDDrawSurface, int gpuMem); // Added
int stdBitmap_EnsureData(stdBitmap *pBitmap);
int stdBitmap_UnloadData(stdBitmap* pBitmap);

// Added: RGBA8 PNG standalone bitmap and HD font atlas attachment
stdBitmap* stdBitmap_NewFromPng(
    const char* originalPath,
    const char* pngPath,
    int bLinear
);
int stdBitmap_AttachPngFontAtlas(
    stdBitmap* pBitmap,
    const char* originalPath,
    const char* pngPath
);

//static rdTexFormat* (*stdBitmap_ConvertColorFormat)(rdTexFormat *formatTo, stdBitmap *bitmap) = (void*)stdBitmap_ConvertColorFormat_ADDR;

//static stdBitmap* (*stdBitmap_Load)(char *fpath, int create_ddraw_surface, int a3) = (void*)stdBitmap_Load_ADDR;
//static void (*stdBitmap_Free)(stdBitmap *bitmap) = (void*)stdBitmap_Free_ADDR;
//static stdBitmap* (*stdBitmap_LoadFromFile)(int a1, int a2, int a3) = (void*)stdBitmap_LoadFromFile_ADDR;
//static int (*stdBitmap_LoadEntryFromFile)(intptr_t fp, stdBitmap *a2, int bCreateDDrawSurface, int gpuMem) = (void*)stdBitmap_LoadEntryFromFile_ADDR;

#endif // _STDBITMAP_H
