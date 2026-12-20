#include "stdBitmap.h"

#include "stdPlatform.h"
#include "General/stdColor.h"
#include "General/stdPng.h"
#include "General/stdString.h"
#include "Win95/stdDisplay.h"
#include "Win95/std.h"
#include "Platform/std3D.h"
#include "jk.h"

// Added: Partial loading
stdBitmap* stdBitmap_LoadCommon(char *fpath, int bCreateDDrawSurface, int gpuMem, int bPartial)
{
    stdBitmap *outAlloc; // esi
    stdBitmap *result; // eax
    intptr_t fp; // edi
    signed int v6; // ebx
    const char *v7; // eax

    outAlloc = (stdBitmap *)STD_ALLOC(sizeof(stdBitmap));
    if (!outAlloc)
    {
        stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 68, "Error: Unable to allocate memory for bitmap '%s'\n", fpath);
        return NULL;
    }

    v6 = stdBitmap_LoadEntry(fpath, outAlloc, bCreateDDrawSurface, gpuMem, bPartial);
    
    if ( v6 )
    {
        result = outAlloc;
    }
    else
    {
        STD_FREE(outAlloc);
        result = 0;
    }
    
    return result;
}

// Added: Partial loading
stdBitmap* stdBitmap_Load(char *fpath, int bCreateDDrawSurface, int gpuMem)
{
    return stdBitmap_LoadCommon(fpath, bCreateDDrawSurface, gpuMem, 0);
}

// Added: Partial loading
stdBitmap* stdBitmap_LoadPartial(char *fpath, int bCreateDDrawSurface, int gpuMem)
{
#ifdef STDBITMAP_PARTIAL_LOAD
    return stdBitmap_LoadCommon(fpath, bCreateDDrawSurface, gpuMem, 1);
#else
    return stdBitmap_LoadCommon(fpath, bCreateDDrawSurface, gpuMem, 0);
#endif
}

int stdBitmap_EnsureData(stdBitmap *pBitmap) {
#ifdef STDBITMAP_PARTIAL_LOAD
    char tmp[128];
    if (!pBitmap) return 0;

    if (pBitmap->bLoaded) {
        return 1;
    }
    stdString_SafeStrCopy(tmp, pBitmap->fpath_full, 128);
    stdBitmap_FreeEntry(pBitmap);
    stdPlatform_Printf("stdBitmap: Ensuring data for: `%s`\n", tmp);
    return stdBitmap_LoadEntry(tmp, pBitmap, 1, 0, 0); // TODO
#else
    (void)pBitmap;
    return 1;
#endif
}

// MOTS added
stdBitmap* stdBitmap_Load2(char *fpath, int bCreateDDrawSurface, int gpuMem)
{
    return stdBitmap_Load(fpath, bCreateDDrawSurface, gpuMem);
}

stdBitmap* stdBitmap_LoadFromFile(stdFile_t fd, int bCreateDDrawSurface, int gpuMem)
{
    stdBitmap* outAlloc = (stdBitmap*)STD_ALLOC(sizeof(stdBitmap));
    if (!outAlloc)
    {
        stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 103, "Error: Unable to allocate memory for bitmap.\n", 0, 0, 0, 0);
        return NULL;
    }

    if (stdBitmap_LoadEntryFromFile(fd, outAlloc, bCreateDDrawSurface, gpuMem, 0))
    {
        return outAlloc;
    }
    else
    {
        stdBitmap_Free(outAlloc);
        return 0;
    }
}

int stdBitmap_LoadEntry(char *fpath, stdBitmap *out, int bCreateDDrawSurface, int gpuMem, int bPartial)
{
    stdFile_t fd; // esi
    signed int v7; // edi

#ifdef STDBITMAP_PARTIAL_LOAD
    stdString_SafeStrCopy(out->fpath_full, fpath, 128);
#endif

    fd = std_g_pHS->fileOpen(fpath, "rb");
    if ( fd )
    {
#ifndef OPTIMIZE_AWAY_UNUSED_FIELDS
        stdString_SafeStrCopy(out->fpath, stdFileFromPath(fpath), 32);
#endif
        v7 = stdBitmap_LoadEntryFromFile(fd, out, bCreateDDrawSurface, gpuMem, bPartial);
        std_g_pHS->fileClose(fd);
        return v7;
    }
    else
    {
        stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 147, "Error: Invalid load filename '%s'.\n", fpath);
        return 0;
    }
}

int stdBitmap_LoadEntryFromFile(intptr_t fp, stdBitmap *out, int bCreateDDrawSurface, int gpuMem, int bPartial)
{
    int palFmt; // ebp
    int numMips_; // edx
    unsigned int vbufAllocSize; // esi
    tVBuffer **vbufAlloc; // edi
    int v12; // eax
    tVBuffer *surface; // esi
    char *lockAlloc; // ebp
    size_t v15; // edi
    unsigned int i; // ebx
    void *palette_map; // eax
    int v18; // [esp+10h] [ebp-DCh]
    int mipCount; // [esp+10h] [ebp-DCh]
    int numMips; // [esp+14h] [ebp-D8h]
    unsigned int v21[2]; // [esp+18h] [ebp-D4h] BYREF
    bitmapHeader bmp_header; // [esp+20h] [ebp-CCh] BYREF
    tRasterInfo vbufTexFmt; // [esp+A0h] [ebp-4Ch] BYREF

#ifndef STDBITMAP_PARTIAL_LOAD
    bPartial = 0;
#endif

    // Added: This used to wipe out fpath
    // Added: Moved this up
    _memset(&out->field_20, 0, sizeof(stdBitmap)-offsetof(stdBitmap, field_20));

    std_g_pHS->fileRead(fp, &bmp_header, sizeof(bitmapHeader));
    if ( _memcmp((const char *)&bmp_header, "BM  ", 4u) )
    {
        stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 213, "Error: Bad signature in header of bitmap file (%x).\n", *(uint32_t*)&bmp_header);
        return 0;
    }
    if ( bmp_header.field_4 != 70 )
    {
        stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 220, "Error: Bad version %d for bitmap file\n", bmp_header.field_4);
        return 0;
    }
    palFmt = bmp_header.palFmt;
    v18 = bmp_header.field_8;
    numMips_ = bmp_header.numMips;

    vbufAllocSize = sizeof(tVBuffer*) * numMips_;
    numMips = numMips_;
    vbufAlloc = (tVBuffer **)STD_ALLOC(sizeof(tVBuffer*) * numMips_);
    out->mipSurfaces = vbufAlloc;
    if ( vbufAlloc )
    {
        _memset(vbufAlloc, 0, vbufAllocSize);
        out->field_20 = v18;
        _memcpy(&out->format, &bmp_header.format, sizeof(out->format));
        out->palFmt = palFmt;
        out->numMips = numMips;
        out->palette = 0;
    }
    else
    {
        stdPrintf(std_g_pHS->messagePrint, ".\\General\\stdBitmap.c", 843, "Ran out of memory trying allocate bitmap.\n", 0, 0, 0, 0);
        // Added: Don't crash
        return 0;
    }

    out->colorkey = bmp_header.colorkey;
    out->xPos = bmp_header.xPos;
    out->yPos = bmp_header.yPos;
    _memset(&vbufTexFmt, 0, sizeof(vbufTexFmt));
    for (mipCount = 0; mipCount < out->numMips; mipCount++)
    {
        std_g_pHS->fileRead(fp, v21, 8);
        vbufTexFmt.height = v21[1];
        vbufTexFmt.width = v21[0];

        _memcpy(&vbufTexFmt.format, &out->format, sizeof(vbufTexFmt.format));

        if (bPartial) {
            out->mipSurfaces[mipCount] = NULL;
            std_g_pHS->fseek(fp, vbufTexFmt.width*vbufTexFmt.height*((unsigned int)vbufTexFmt.format.bpp >> 3), SEEK_CUR);
            continue;
        }

        surface = stdDisplay_VBufferNew(&vbufTexFmt, bCreateDDrawSurface, gpuMem, 0);
        if ( !surface ) {
            goto LABEL_17;
        }

        out->mipSurfaces[mipCount] = surface;
        stdDisplay_VBufferLock(surface);
        lockAlloc = (char*)surface->surface_lock_alloc;
        
        v15 = surface->format.width * ((unsigned int)surface->format.format.bpp >> 3);
#ifdef TARGET_RETRO_HOMEBREW
        // Added: bounce rows through a temp buffer; fileRead byte-writes internally
        // and the pVBuffer may be word-addressable-only (DC VRAM / NDS slot-2).
        char* pRowTmp = (char*)STD_ALLOC(v15);
        for ( i = 0; i < vbufTexFmt.height; ++i )
        {
            if (pRowTmp) {
                std_g_pHS->fileRead(fp, pRowTmp, v15);
                stdPlatform_Memcpy32(lockAlloc, pRowTmp, v15);
            } else {
                std_g_pHS->fileRead(fp, lockAlloc, v15);
            }
            lockAlloc += surface->format.rowSize;
        }
        if (pRowTmp) {
            STD_FREE(pRowTmp);
        }
#else
        for ( i = 0; i < vbufTexFmt.height; ++i )
        {
            std_g_pHS->fileRead(fp, lockAlloc, v15);
            lockAlloc += surface->format.rowSize;
        }
#endif
        stdDisplay_VBufferUnlock(surface);
        if ( (out->palFmt & 1) != 0 ) {
            stdDisplay_VBufferSetColorKey(surface, out->colorkey);
        }
        // TODO: Eviction caching for stdBitmap, rdMaterial
#ifdef TARGET_TWL
        if (openjkdf2_bIsExtraLowMemoryPlatform && 
            ((vbufTexFmt.width == 640 && vbufTexFmt.height == 480) /*|| (vbufTexFmt.width == 256 && vbufTexFmt.height == 192)*/)){
            STD_FREE(surface->surface_lock_alloc);
            surface->surface_lock_alloc = NULL;
        }
#endif
    }

    if ( (out->palFmt & 2) != 0  && !bPartial)
    {
        palette_map = STD_ALLOC(0x300);
        out->palette = palette_map;
        if ( !palette_map )
        {
LABEL_17:
            stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 297, "Error: Out of memory trying to load bitmap.\n", 0, 0, 0, 0);
            return 0;
        }
        // Added: checked read -- a short read here left a garbage palette
        // (the fleeting jkHud wrong-color bug). Resume short reads.
        {
            int gotPal = 0;
            while (gotPal < 0x300) {
                int r = (int)std_g_pHS->fileRead(fp, (char*)palette_map + gotPal, 0x300 - gotPal);
                if (r <= 0) {
                    stdPlatform_Printf("OpenJKDF2: bitmap palette short read %d/768!\n", gotPal);
                    break;
                }
                gotPal += r;
            }
        }
    }

#ifdef SDL2_RENDER
    out->aTextureIds = (uint32_t*)STD_ALLOC(out->numMips * sizeof(uint32_t));
    out->abLoadedToGPU = (int*)STD_ALLOC(out->numMips * sizeof(int));
    out->paDataDepthConverted = (void**)STD_ALLOC(out->numMips * sizeof(void*));

    memset(out->aTextureIds, 0, (out->numMips * sizeof(uint32_t)));
    memset(out->abLoadedToGPU, 0, (out->numMips * sizeof(int)));
    memset(out->paDataDepthConverted, 0, (out->numMips * sizeof(void*)));
    for (int i = 0; i < out->numMips; i++)
    {
        std3D_AddBitmapToTextureCache(out, i, !(out->palFmt & 1), 0);
    }
#endif

#ifdef STDBITMAP_PARTIAL_LOAD
    if (!bPartial) {
        out->bLoaded = 1;
    }
#endif

    return 1;
}

void stdBitmap_ConvertColorFormat(rdTexFormat *formatTo, stdBitmap *bitmap)
{
    rdTexFormat *formatFrom_; // eax
    int v4; // esi
    tVBuffer *v5; // eax
    rdTexFormat *formatFrom; // [esp+18h] [ebp+8h]

    // Added: nullptr check
    if (!bitmap) return;

    formatFrom_ = &bitmap->format;
    formatFrom = &bitmap->format;
    if ( _memcmp(formatTo, formatFrom, sizeof(rdTexFormat)) && (formatFrom_->is16bit || formatTo->is16bit) )
    {
        v4 = 0;
        if ( bitmap->numMips > 0 )
        {
            do
            {
                v5 = stdDisplay_VBufferConvertColorFormat(formatTo, bitmap->mipSurfaces[v4]);
                bitmap->mipSurfaces[v4] = v5;
                if ( !v5 )
                    ((void (__cdecl *)(const char *, const char *, int))std_g_pHS->assert)(
                        "Unable to allocate a new frame when converting image from 24 to 16bpp.",
                        ".\\General\\stdBitmap.c",
                        570);
                if ( (bitmap->palFmt & 1) != 0 )
                    stdDisplay_VBufferSetColorKey(bitmap->mipSurfaces[v4], bitmap->mipSurfaces[v4]->transparent_color);
                ++v4;
            }
            while ( v4 < bitmap->numMips );
            formatFrom_ = formatFrom;
        }
        if ( (bitmap->palFmt & 1) != 0 )
        {
            bitmap->colorkey = stdColor_ColorConvertOnePixel(formatTo, bitmap->colorkey, formatFrom_);
            formatFrom_ = formatFrom;
        }
        _memcpy(formatFrom_, formatTo, sizeof(rdTexFormat));
    }
}

void stdBitmap_FreeEntry(stdBitmap *pBitmap)
{
    unsigned int i; // esi
    
    // Added: nullptr check
    if (!pBitmap) return;

#ifdef SDL2_RENDER
    std3D_PurgeBitmapRefs(pBitmap);
    STD_FREE(pBitmap->aTextureIds);
    pBitmap->aTextureIds = NULL;
    STD_FREE(pBitmap->abLoadedToGPU);
    pBitmap->abLoadedToGPU = NULL;
    STD_FREE(pBitmap->paDataDepthConverted);
    pBitmap->paDataDepthConverted = NULL;
#endif
#ifdef STD3D_SUPPORTS_HD_ASSETS
    if (pBitmap->pPngRgbaData)
    {
        STD_FREE(pBitmap->pPngRgbaData);
        pBitmap->pPngRgbaData = NULL;
    }
    pBitmap->pngWidth = 0;
    pBitmap->pngHeight = 0;
    pBitmap->pngScale = 0;
    pBitmap->bPngLinear = 0;
    pBitmap->bPngUploadFailed = 0;
    pBitmap->pngTexId = 0;
#endif

    if ( pBitmap->mipSurfaces )
    {
        for ( i = 0; i < pBitmap->numMips; ++i )
        {
            if ( pBitmap->mipSurfaces[i] ) {
                stdDisplay_VBufferFree(pBitmap->mipSurfaces[i]);
            }
            pBitmap->mipSurfaces[i] = NULL; // Added
        }
        STD_FREE(pBitmap->mipSurfaces);
    }
    pBitmap->mipSurfaces = NULL; // Added
    if (pBitmap->palette) {
        STD_FREE(pBitmap->palette);
    }
    pBitmap->palette = NULL; // Added

#ifdef STDBITMAP_PARTIAL_LOAD
    pBitmap->bLoaded = 0;
#endif
    //stdPrintf(std_g_pHS->debugPrint, ".\\General\\stdBitmap.c", 359, "Bitmap elements successfully freed.\n", 0, 0, 0, 0);
}

void stdBitmap_Free(stdBitmap *pBitmap)
{
    stdBitmap_FreeEntry(pBitmap);
    STD_FREE(pBitmap);
    //stdPrintf(std_g_pHS->debugPrint, ".\\General\\stdBitmap.c", 322, "Bitmap successfully freed.\n", 0, 0, 0, 0);
}

// Added
int stdBitmap_UnloadData(stdBitmap* pBitmap) {
#ifdef STDBITMAP_PARTIAL_LOAD
    if (!pBitmap || !pBitmap->bLoaded) return 0;

    stdPlatform_Printf("stdBitmap: Unloading data for `%s`\n", pBitmap->fpath_full);
    stdBitmap_FreeEntry(pBitmap);
    pBitmap->bLoaded = 0;
#endif
    return 1;
}

int stdBitmap_AppendToFile(stdFile_t hGobFile, stdBitmap *pBitmap)
{
    bitmapHeader header;
    int written;

    _memset(&header, 0, sizeof(header));
    _strncpy((char*)&header.magic, "BM  ", 4);
    header.field_4 = 0x46;
    header.field_8 = pBitmap->field_20;
    header.palFmt = pBitmap->palFmt;
    header.numMips = pBitmap->numMips;
    header.xPos = pBitmap->xPos;
    header.yPos = pBitmap->yPos;
    header.colorkey = pBitmap->colorkey;
    _memcpy(&header.format, &pBitmap->format, sizeof(rdTexFormat));

    written = std_g_pHS->fileWrite(hGobFile, &header, sizeof(bitmapHeader));
    if ( written != sizeof(bitmapHeader) )
    {
        stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 0x1AC,
                  "Error: Unable to write %d bytes to file.", sizeof(bitmapHeader));
        return 0;
    }

    for (uint32_t i = 0; i < (uint32_t)pBitmap->numMips; i++)
    {
        tVBuffer *vbuf = pBitmap->mipSurfaces[i];
        int dims[2];
        dims[0] = vbuf->format.width;
        dims[1] = vbuf->format.height;
        written = std_g_pHS->fileWrite(hGobFile, dims, 8);
        if ( written != 8 )
        {
            stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 0x1C3,
                      "Error: Unable to write %d bytes to file.", 8);
            return 0;
        }

        stdDisplay_VBufferLock(vbuf);
        uint32_t rowBytes = (vbuf->format.format.bpp >> 3) * dims[0];
        uint8_t *pixels = (uint8_t *)vbuf->surface_lock_alloc;
        for (uint32_t row = 0; row < (uint32_t)dims[1]; row++)
        {
            written = std_g_pHS->fileWrite(hGobFile, pixels, rowBytes);
            if ( written != (int)rowBytes )
            {
                stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 0x1D4,
                          "Error: Unable to write %d bytes to file.", rowBytes);
                return 0;
            }
            pixels += vbuf->format.rowSize;
        }
        stdDisplay_VBufferUnlock(vbuf);
    }

    if ( (pBitmap->palFmt & 2) && pBitmap->palette )
    {
        written = std_g_pHS->fileWrite(hGobFile, pBitmap->palette, 0x300);
        if ( written != 0x300 )
        {
            stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 0x1E5,
                      "Error: Unable to write %d bytes to file.", 0x300);
            return 0;
        }
    }
    return 1;
}

int stdBitmap_Write(const char *fpath, stdBitmap *pBitmap)
{
    stdFile_t hGobFile = std_g_pHS->fileOpen(fpath, "wb");
    if ( !hGobFile )
    {
        stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 0x206,
                  "Error: Invalid write filename: '%s'.", fpath);
        return 0;
    }
    if ( !stdBitmap_AppendToFile(hGobFile, pBitmap) )
    {
        stdPrintf(std_g_pHS->errorPrint, ".\\General\\stdBitmap.c", 0x20D,
                  "Error writing to file '%s'.", fpath);
        std_g_pHS->fileClose(hGobFile);
        return 0;
    }
    std_g_pHS->fileClose(hGobFile);
    return 1;
}

void stdBitmap_MemUsage(stdBitmap *pBitmap, int mipIdx, tVBuffer *vbuf)
{
    pBitmap->mipSurfaces[mipIdx] = vbuf;
}

stdBitmap* stdBitmap_New(uint32_t numMips, int palFmt, int field_20, int field_68, rdTexFormat *pFormat)
{
    stdBitmap *bitmap = (stdBitmap *)STD_ALLOC(sizeof(stdBitmap));
    if ( !bitmap )
    {
        stdPrintf(std_g_pHS->statusPrint, ".\\General\\stdBitmap.c", 0x316,
                  "Ran out of memory trying allocating bitmap.");
        return NULL;
    }
    _memset(bitmap, 0, sizeof(stdBitmap));

    tVBuffer **surfaces = (tVBuffer **)STD_ALLOC(numMips * sizeof(tVBuffer *));
    bitmap->mipSurfaces = surfaces;
    if ( !surfaces )
    {
        stdPrintf(std_g_pHS->statusPrint, ".\\General\\stdBitmap.c", 0x34B,
                  "Ran out of memory trying allocating bitmap.");
        STD_FREE(bitmap);
        return NULL;
    }
    _memset(surfaces, 0, numMips * sizeof(tVBuffer *));

    bitmap->field_68 = field_68;
    bitmap->field_20 = field_20;
    _memcpy(&bitmap->format, pFormat, sizeof(rdTexFormat));
    bitmap->numMips = numMips;
    bitmap->palFmt = palFmt;
    return bitmap;
}

int stdBitmap_NewEntry(stdBitmap *bitmap, uint32_t numMips, int palFmt, int field_20, int field_68, rdTexFormat *pFormat)
{
    _memset(bitmap, 0, sizeof(stdBitmap));

    tVBuffer **surfaces = (tVBuffer **)STD_ALLOC(numMips * sizeof(tVBuffer *));
    bitmap->mipSurfaces = surfaces;
    if ( !surfaces )
    {
        stdPrintf(std_g_pHS->statusPrint, ".\\General\\stdBitmap.c", 0x34B,
                  "Ran out of memory trying allocating bitmap.");
        return 0;
    }
    _memset(surfaces, 0, numMips * sizeof(tVBuffer *));

    bitmap->field_68 = field_68;
    bitmap->numMips = numMips;
    _memcpy(&bitmap->format, pFormat, sizeof(rdTexFormat));
    bitmap->field_20 = field_20;
    bitmap->palFmt = palFmt;
    return 1;
}

// Added: Create a standalone RGBA8 stdBitmap backed by a PNG file (e.g. HD menu backgrounds).
stdBitmap* stdBitmap_NewFromPng(
    const char* originalPath,
    const char* pngPath,
    int bLinear
)
{
#ifdef STD3D_SUPPORTS_HD_ASSETS
    if (!originalPath || !originalPath[0] ||
        !pngPath || !pngPath[0] || !std3D_GetCaps()->bHasRgbaTextures)
        return NULL;

    int w = 0, h = 0, hasAlpha = 0;
    uint8_t* rgba = NULL;
    if (!stdPng_LoadReplacementAsRgba(
            originalPath, pngPath, &w, &h, &hasAlpha, &rgba))
        return NULL;

    stdBitmap* bmp = (stdBitmap*)STD_ALLOC(sizeof(stdBitmap));
    if (!bmp)
    {
        STD_FREE(rgba);
        return NULL;
    }
    _memset(bmp, 0, sizeof(stdBitmap));
#ifndef OPTIMIZE_AWAY_UNUSED_FIELDS
    stdString_SafeStrCopy(bmp->fpath, stdFileFromPath((char*)pngPath), sizeof(bmp->fpath));
#endif
#ifdef STDBITMAP_PARTIAL_LOAD
    stdString_SafeStrCopy(bmp->fpath_full, pngPath, sizeof(bmp->fpath_full));
    bmp->bLoaded = 1;
#endif
    bmp->pPngRgbaData = rgba;
    bmp->pngWidth = w;
    bmp->pngHeight = h;
    bmp->pngScale = 1;
    bmp->bPngLinear = bLinear ? 1 : 0;
    return bmp;
#else
    (void)originalPath;
    (void)pngPath;
    (void)bLinear;
    return NULL;
#endif
}

// Added: Validate and attach a 2x..4x RGBA8 PNG atlas onto an existing SFT stdBitmap.
int stdBitmap_AttachPngFontAtlas(
    stdBitmap* pBitmap,
    const char* originalPath,
    const char* pngPath
)
{
#ifdef STD3D_SUPPORTS_HD_ASSETS
    if (!pBitmap || !originalPath || !originalPath[0] ||
        !pngPath || !pngPath[0] || !std3D_GetCaps()->bHasRgbaTextures ||
        !pBitmap->mipSurfaces || !pBitmap->mipSurfaces[0])
        return 0;

    int origW = (int)pBitmap->mipSurfaces[0]->format.width;
    int origH = (int)pBitmap->mipSurfaces[0]->format.height;
    if (origW <= 0 || origH <= 0)
        return 0;

    int w = 0, h = 0, hasAlpha = 0;
    uint8_t* rgba = NULL;
    if (!stdPng_LoadReplacementAsRgba(
            originalPath, pngPath, &w, &h, &hasAlpha, &rgba))
        return 0;

    int matchedScale = 0;
    if (rgba && hasAlpha)
    {
        for (int scale = 2; scale <= 4; scale++)
        {
            if ((long long)w == (long long)origW * scale &&
                (long long)h == (long long)origH * scale)
            {
                matchedScale = scale;
                break;
            }
        }
    }

    if (matchedScale <= 0)
    {
        STD_FREE(rgba);
        return 0;
    }

    if (pBitmap->pPngRgbaData)
    {
        std3D_PurgeBitmapRefs(pBitmap);
        STD_FREE(pBitmap->pPngRgbaData);
    }

    pBitmap->pPngRgbaData = rgba;
    pBitmap->pngWidth = w;
    pBitmap->pngHeight = h;
    pBitmap->pngScale = matchedScale;
    pBitmap->bPngLinear = 1;
    pBitmap->bPngUploadFailed = 0;
    pBitmap->pngTexId = 0;

    stdPlatform_Printf("PNG font replacement registered: %s (%dx)\n", pngPath, matchedScale);
    return matchedScale;
#else
    (void)pBitmap;
    (void)originalPath;
    (void)pngPath;
    return 0;
#endif
}
