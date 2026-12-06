#ifdef TARGET_TWL
// Nintendo DSi (TWL) platform backing and present hooks for stdDisplay.
// Shared palette, mode state, dirty tracking, VBufferCopy, and VBufferFill
// live in src/Win95/stdDisplay.c.

#include "Win95/stdDisplay.h"

#include "stdPlatform.h"
#include "jk.h"
#include "Win95/Video.h"
#include "Win95/Window.h"
#include "Platform/std3D.h"

#include <nds.h>

void* stdDisplay_VBufferGetPixels(const tVBuffer* pVBuf)
{
    return pVBuf ? pVBuf->surface_lock_alloc : NULL;
}

int stdDisplay_VBufferResize(tVBuffer* pVBuf, uint32_t width, uint32_t height)
{
    if (!pVBuf || width == 0 || height == 0)
        return 0;

    uint32_t bpp = pVBuf->format.format.bpp ? pVBuf->format.format.bpp : 8;
    uint32_t bytesPerPixel = (bpp == 16) ? 2 : 1;
    uint32_t pitch = width * bytesPerPixel;
    uint32_t newSize = pitch * height;

    // Video_otherBuf is intentionally left unallocated on TWL to save ~307 KB of main RAM.
    if (pVBuf != &Video_otherBuf || pVBuf->surface_lock_alloc != NULL)
    {
        if (!pVBuf->surface_lock_alloc || pVBuf->format.size != newSize)
        {
            std3D_ReleaseVBuffer(pVBuf);
            if (pVBuf->surface_lock_alloc)
                STD_FREE(pVBuf->surface_lock_alloc);
            pVBuf->surface_lock_alloc = (char*)STD_ALLOC(newSize);
            if (!pVBuf->surface_lock_alloc)
                return 0;
            stdPlatform_Memzero32(pVBuf->surface_lock_alloc, newSize);
        }
    }

    pVBuf->format.format.bpp = bpp;
    pVBuf->format.width = width;
    pVBuf->format.height = height;
    pVBuf->format.rowWidth = width;
    pVBuf->format.rowSize = pitch;
    pVBuf->format.size = newSize;
    stdDisplay_VBufferMarkDirty(pVBuf, NULL);
    return 1;
}

MATH_FUNC int stdDisplay_SetMode(unsigned int modeIdx, const void *palette, int paged)
{
    (void)paged;
    uint32_t newW = (uint32_t)((flex_t)Window_xSize * ((480.0 * 2.0) / Window_ySize));
    uint32_t newH = 480 * 2;

    if (newW > (uint32_t)Window_xSize)
    {
        newW = Window_xSize;
        newH = Window_ySize;
    }

    if (newW < 640)
        newW = 640;
    if (newH < 480)
        newH = 480;

    stdDisplay_pCurVideoMode = &Video_renderSurface[modeIdx];
    stdDisplay_pCurVideoMode->format.format.bpp = 8;
    stdDisplay_pCurVideoMode->format.rowWidth = newW;
    stdDisplay_pCurVideoMode->format.rowSize = newW;
    stdDisplay_pCurVideoMode->format.width = newW;
    stdDisplay_pCurVideoMode->format.height = newH;

    if (!Video_bModeSet)
    {
        _memcpy(&Video_otherBuf.format, &stdDisplay_pCurVideoMode->format, sizeof(Video_otherBuf.format));
        _memcpy(&Video_menuBuffer.format, &stdDisplay_pCurVideoMode->format, sizeof(Video_menuBuffer.format));
    }

    stdDisplay_VBufferResize(&Video_menuBuffer, newW, newH);
    stdDisplay_VBufferResize(&Video_otherBuf, newW, newH);

    if (palette)
        _memcpy(stdDisplay_gammaPalette, palette, 0x300);

    Video_bModeSet = 1;
    return 1;
}

int stdDisplay_DDrawGdiSurfaceFlip()
{
    extern int Window_bFlipRequested;

    if (!jkCutscene_isRendering && !sithWorld_g_pLastLoadedWorld && !jkGame_isDDraw)
        Window_bFlipRequested = 1;
    else
        Window_SdlUpdate();
    return 1;
}

tVBuffer* stdDisplay_VBufferNew(tRasterInfo *fmt, int create_ddraw_surface, int gpu_mem, const void* palette)
{
    (void)create_ddraw_surface;
    (void)gpu_mem;
    (void)palette;
    tVBuffer* out = (tVBuffer*)STD_ALLOC(sizeof(tVBuffer));
    if (!out)
        return NULL;

    _memset(out, 0, sizeof(*out));
    _memcpy(&out->format, fmt, sizeof(out->format));

    uint32_t bytesPerPixel = (fmt->format.bpp == 16) ? 2 : 1;
    out->format.rowSize = fmt->width * bytesPerPixel;
    out->format.rowWidth = fmt->width;
    out->format.size = out->format.rowSize * fmt->height;

    // pVBuffer pixel data is only accessed word-safe on this port, so allow
    // placement in word-addressable-only memory (e.g. slot-2 RAM heap).
    int prevSuggest = std_g_pHS->suggestHeap(HEAP_WORD_ADDRESSABLE);
    out->surface_lock_alloc = (char*)STD_ALLOC(out->format.size);
    std_g_pHS->suggestHeap(prevSuggest);
    if (!out->surface_lock_alloc)
    {
        STD_FREE(out);
        return NULL;
    }

    stdDisplay_VBufferMarkDirty(out, NULL);
    return out;
}

int stdDisplay_VBufferLock(tVBuffer *buf)
{
    if (!buf || !buf->surface_lock_alloc)
        return 0;
    return 1;
}

void stdDisplay_VBufferUnlock(tVBuffer *buf)
{
    if (!buf)
        return;
    stdDisplay_VBufferMarkDirty(buf, NULL);
}

void stdDisplay_VBufferFree(tVBuffer *vbuf)
{
    if (!vbuf)
        return;
    std3D_ReleaseVBuffer(vbuf);
    stdDisplay_VBufferUnlock(vbuf);
    if (vbuf->surface_lock_alloc)
        STD_FREE(vbuf->surface_lock_alloc);
    vbuf->surface_lock_alloc = NULL;
    STD_FREE(vbuf);
}
#endif
