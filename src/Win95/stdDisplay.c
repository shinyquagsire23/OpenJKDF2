#include "stdDisplay.h"

#include "stdPlatform.h"
#include "jk.h"
#include "Win95/Video.h"
#include "Win95/Window.h"
#include "Platform/std3D.h"
#include "Main/Main.h"
#include "General/stdColor.h"
#ifdef SDL2_RENDER
#include "SDL2_helper.h"
#include <assert.h>
#endif

rdColor24 stdDisplay_masterPalette[256];

void stdDisplay_SetGammaTable(int len, flex_d_t *table)
{
    stdDisplay_gammaTableLen = len;
    stdDisplay_paGammaTable = table;
}

uint8_t* stdDisplay_GetPalette()
{
    return (uint8_t*)stdDisplay_gammaPalette;
}

void stdDisplay_GammaCorrect(const void *pPal)
{
    _memcpy(stdDisplay_tmpGammaPal, pPal, sizeof(stdDisplay_tmpGammaPal));
    if ( stdDisplay_paGammaTable && stdDisplay_gammaIdx )
        stdColor_GammaCorrect((uint8_t *)stdDisplay_gammaPalette, (uint8_t *)stdDisplay_tmpGammaPal, 256, stdDisplay_paGammaTable[stdDisplay_gammaIdx - 1]);
    else
        _memcpy(stdDisplay_gammaPalette, pPal, sizeof(stdDisplay_gammaPalette));
}

// Added: VBuffer dirty-rect tracking helpers
void stdDisplay_VBufferMarkDirty(tVBuffer* pVBuf, const rdRect* pRect)
{
#ifdef NO_JK_MMAP
    if (!pVBuf)
        return;

    int bufW = (int)pVBuf->format.width;
    int bufH = (int)pVBuf->format.height;
    if (bufW <= 0 || bufH <= 0)
        return;

    int x0 = 0;
    int y0 = 0;
    int x1 = bufW;
    int y1 = bufH;

    if (pRect)
    {
        if (pRect->width <= 0 || pRect->height <= 0)
            return;
        x0 = pRect->x;
        y0 = pRect->y;
        x1 = pRect->x + pRect->width;
        y1 = pRect->y + pRect->height;
        if (x0 < 0) x0 = 0;
        if (y0 < 0) y0 = 0;
        if (x1 > bufW) x1 = bufW;
        if (y1 > bufH) y1 = bufH;
        if (x1 <= x0 || y1 <= y0)
            return;
    }

    if (!pVBuf->bDirty)
    {
        pVBuf->dirtyRect.x = x0;
        pVBuf->dirtyRect.y = y0;
        pVBuf->dirtyRect.width = x1 - x0;
        pVBuf->dirtyRect.height = y1 - y0;
        pVBuf->bDirty = 1;
    }
    else
    {
        int curX0 = pVBuf->dirtyRect.x;
        int curY0 = pVBuf->dirtyRect.y;
        int curX1 = curX0 + pVBuf->dirtyRect.width;
        int curY1 = curY0 + pVBuf->dirtyRect.height;
        if (x0 < curX0) curX0 = x0;
        if (y0 < curY0) curY0 = y0;
        if (x1 > curX1) curX1 = x1;
        if (y1 > curY1) curY1 = y1;
        pVBuf->dirtyRect.x = curX0;
        pVBuf->dirtyRect.y = curY0;
        pVBuf->dirtyRect.width = curX1 - curX0;
        pVBuf->dirtyRect.height = curY1 - curY0;
    }

    pVBuf->dirtyGen++;
    if (pVBuf->dirtyGen == 0)
        pVBuf->dirtyGen = 1;
#else
    (void)pVBuf;
    (void)pRect;
#endif
}

void stdDisplay_VBufferClearDirty(tVBuffer* pVBuf)
{
#ifdef NO_JK_MMAP
    if (!pVBuf)
        return;
    pVBuf->gpuSyncedGen = pVBuf->dirtyGen;
    pVBuf->bDirty = 0;
    pVBuf->dirtyRect.x = 0;
    pVBuf->dirtyRect.y = 0;
    pVBuf->dirtyRect.width = 0;
    pVBuf->dirtyRect.height = 0;
#else
    (void)pVBuf;
#endif
}

#if !defined(SDL2_RENDER) && !defined(TARGET_RETRO_HOMEBREW)

void* stdDisplay_VBufferGetPixels(const tVBuffer* pVBuf)
{
    return pVBuf ? pVBuf->surface_lock_alloc : NULL;
}

int stdDisplay_VBufferResize(tVBuffer* pVBuf, uint32_t width, uint32_t height)
{
    (void)pVBuf;
    (void)width;
    (void)height;
    return 0;
}

void stdDisplay_GetPresentSize(int* outW, int* outH)
{
    int w = Video_format.width > 0 ? Video_format.width : 640;
    int h = Video_format.height > 0 ? Video_format.height : 480;
    if (outW) *outW = w;
    if (outH) *outH = h;
}

#else // SDL2_RENDER || TARGET_RETRO_HOMEBREW

int Video_bModeSet = 0;

int stdDisplay_Startup()
{
    stdDisplay_bStartup = 1;
    return 1;
}

int stdDisplay_FindClosestDevice(void* a)
{
    (void)a;
    Video_dword_866D78 = 0;
    return 0;
}

int stdDisplay_Open(int a)
{
    (void)a;
    stdDisplay_pCurDevice = &stdDisplay_aDisplayDevices[0];
    stdDisplay_bOpen = 1;
    return 1;
}

void stdDisplay_Close()
{
    stdDisplay_bOpen = 0;
}

int stdDisplay_FindClosestMode(render_pair *a1, struct StdVideoMode *render_surface, unsigned int numModes)
{
    (void)a1;
    (void)render_surface;
    (void)numModes;
    Video_curMode = 0;
    stdDisplay_bPaged = 1;
    stdDisplay_bModeSet = 1;
    return 0;
}

static void stdDisplay_InvalidateVBufferGpuState(tVBuffer* pVBuf)
{
#ifdef NO_JK_MMAP
    if (!pVBuf)
        return;
    pVBuf->gpuHandle = 0;
    pVBuf->gpuWidth = 0;
    pVBuf->gpuHeight = 0;
    pVBuf->gpuSyncedGen = 0;
    stdDisplay_VBufferMarkDirty(pVBuf, NULL);
#else
    (void)pVBuf;
#endif
}

// Added: reset GPU texture handles after context recreation without touching OpenGL directly
void stdDisplay_RecreateTextures(void)
{
    if (!Video_bModeSet)
        return;

    stdDisplay_InvalidateVBufferGpuState(&Video_menuBuffer);
    stdDisplay_InvalidateVBufferGpuState(&Video_otherBuf);
    std3D_InvalidateVBufferComposite(&Video_menuBuffer, NULL);
#ifdef SDL2_RENDER
    stdDisplay_InvalidateVBufferGpuState(&Video_overlayMapBuffer);
#endif
#ifdef RDRASTER_SOFTWARE_RENDERER
    if (Video_pSwWorldBuffer)
        stdDisplay_InvalidateVBufferGpuState(Video_pSwWorldBuffer);
#endif
}

int stdDisplay_ClearRect(tVBuffer *buf, int fillColor, rdRect *rect)
{
    return stdDisplay_VBufferFill(buf, fillColor, rect);
}

int stdDisplay_ddraw_waitforvblank()
{
    Window_SdlVblank();
    return 1;
}

int stdDisplay_SetMasterPalette(uint8_t* pal)
{
    if (!pal)
        return 0;
    _memcpy(stdDisplay_masterPalette, pal, sizeof(stdDisplay_masterPalette));
    return 1;
}

int stdDisplay_VBufferSetColorKey(tVBuffer *vbuf, int color)
{
    if (!vbuf)
        return 1;
    vbuf->transparent_color = color;
    return 1;
}

void stdDisplay_ddraw_surface_flip2()
{
}

void stdDisplay_RestoreDisplayMode()
{
}

tVBuffer* stdDisplay_VBufferConvertColorFormat(void* a, tVBuffer* b)
{
    (void)a;
    return b;
}

int stdDisplay_GammaCorrect3(int a1)
{
    (void)a1;
    _memcpy(stdDisplay_gammaPalette, stdDisplay_masterPalette, sizeof(stdDisplay_gammaPalette));
    return 1;
}

int stdDisplay_SetCooperativeLevel(uint32_t a) { (void)a; return 0; }
int stdDisplay_DrawAndFlipGdi(uint32_t a) { (void)a; return 0; }
void stdDisplay_422A50() {}

#ifdef SDL2_RENDER
// SDL3: indexed surfaces have no palette by default, and CreateSurfacePalette()
// replaces any existing palette rather than being idempotent -- reuse the
// existing one (created once at surface-creation time) on hot paths like blits.
static SDL_Palette* stdDisplay_GetOrCreateSurfacePalette(SDL_Surface* surface)
{
    SDL_Palette* palette = SDL_GetSurfacePalette(surface);
    if (!palette)
        palette = SDL_CreateSurfacePalette(surface);
    return palette;
}

static void stdDisplay_SyncSdlSurfacePalette(SDL_Surface* surface, const rdColor24* pal24)
{
    if (!surface || !pal24)
        return;
    SDL_Palette* sdlPal = stdDisplay_GetOrCreateSurfacePalette(surface);
    if (!sdlPal)
        return;

    SDL_Color tmp[256];
    for (int i = 0; i < 256; i++)
    {
        tmp[i].r = pal24[i].r;
        tmp[i].g = pal24[i].g;
        tmp[i].b = pal24[i].b;
        tmp[i].a = 0xFF;
    }
    SDL_SetPaletteColors(sdlPal, tmp, 0, 256);
}
#endif

// Shared word-safe (`HEAP_WORD_ADDRESSABLE`-compliant) VBuffer blit across SDL and retro targets
static tVBuffer* stdDisplay_blitRemapDest = NULL;
static const uint8_t* stdDisplay_blitPaletteRemap = NULL;

void stdDisplay_SetBlitPaletteRemap(tVBuffer* dest, const uint8_t* remap)
{
    stdDisplay_blitRemapDest = dest;
    stdDisplay_blitPaletteRemap = remap;
}

int stdDisplay_VBufferCopy(tVBuffer *vbuf, tVBuffer *vbuf2, unsigned int blit_x, int blit_y, rdRect *rect, int alpha_maybe)
{
    if (!vbuf)
        return 1;

    rdRect fallback = {0, 0, vbuf2 ? (int)vbuf2->format.width : (int)vbuf->format.width, vbuf2 ? (int)vbuf2->format.height : (int)vbuf->format.height};
    if (!rect)
        rect = &fallback;

#ifdef SDL2_RENDER
    if (vbuf->sdlSurface && vbuf->palette)
        stdDisplay_SyncSdlSurfacePalette(vbuf->sdlSurface, (const rdColor24*)vbuf->palette);
    if (vbuf2 && vbuf2->sdlSurface && vbuf2->palette)
        stdDisplay_SyncSdlSurfacePalette(vbuf2->sdlSurface, (const rdColor24*)vbuf2->palette);
#endif

    rdRect dstRect = {(int)blit_x, blit_y, rect->width, rect->height};
    rdRect srcRect = {rect->x, rect->y, rect->width, rect->height};

    uint8_t* srcPixels = vbuf2 ? (uint8_t*)stdDisplay_VBufferGetPixels(vbuf2) : NULL;
    uint8_t* dstPixels = (uint8_t*)stdDisplay_VBufferGetPixels(vbuf);
    uint32_t srcStride = vbuf2 ? vbuf2->format.rowSize : 0;
    uint32_t dstStride = vbuf->format.rowSize;
    uint32_t bpp = vbuf->format.format.bpp ? vbuf->format.format.bpp : 8;
    uint32_t bytesPerPixel = (bpp == 16) ? 2 : 1;

    int has_alpha = !(rect->width == 640) && (alpha_maybe & 1);

    // Unallocated source buffer fallback (e.g. TWL Video_otherBuf): clear destination when opaque
    if (!srcPixels && dstPixels)
    {
        if (has_alpha)
            return 1;

        int x0 = dstRect.x < 0 ? 0 : dstRect.x;
        int y0 = dstRect.y < 0 ? 0 : dstRect.y;
        int x1 = dstRect.x + dstRect.width;
        int y1 = dstRect.y + dstRect.height;
        if (x1 > (int)vbuf->format.width) x1 = (int)vbuf->format.width;
        if (y1 > (int)vbuf->format.height) y1 = (int)vbuf->format.height;
        if (x1 <= x0 || y1 <= y0)
            return 1;

        rdRect dirty = {x0, y0, x1 - x0, y1 - y0};
#ifdef NO_JK_MMAP
        if (vbuf->usageFlags & STDVBUFFER_USAGE_ALL_ZERO)
        {
            std3D_InvalidateVBufferComposite(vbuf, &dirty);
            return 1;
        }
#endif
        size_t spanBytes = (size_t)(x1 - x0) * bytesPerPixel;
        for (int y = y0; y < y1; y++)
            stdPlatform_Memset32(&dstPixels[(size_t)y * dstStride + (size_t)x0 * bytesPerPixel], 0, spanBytes);

#ifdef NO_JK_MMAP
        if (x0 == 0 && y0 == 0 && x1 == (int)vbuf->format.width && y1 == (int)vbuf->format.height)
            vbuf->usageFlags |= STDVBUFFER_USAGE_ALL_ZERO;
#endif
        std3D_InvalidateVBufferComposite(vbuf, &dirty);
        stdDisplay_VBufferMarkDirty(vbuf, &dirty);
        return 1;
    }

    if (!srcPixels || !dstPixels)
        return 0;

    int iStart = 0;
    if (iStart + srcRect.x < 0) iStart = -srcRect.x;
    if (iStart + dstRect.x < 0) iStart = -dstRect.x;
    int iEnd = rect->width;
    if (vbuf2 && iEnd + srcRect.x > (int)vbuf2->format.width) iEnd = (int)vbuf2->format.width - srcRect.x;
    if (iEnd + dstRect.x > (int)vbuf->format.width) iEnd = (int)vbuf->format.width - dstRect.x;

    int jStart = 0;
    if (jStart + srcRect.y < 0) jStart = -srcRect.y;
    if (jStart + dstRect.y < 0) jStart = -dstRect.y;
    int jEnd = rect->height;
    if (vbuf2 && jEnd + srcRect.y > (int)vbuf2->format.height) jEnd = (int)vbuf2->format.height - srcRect.y;
    if (jEnd + dstRect.y > (int)vbuf->format.height) jEnd = (int)vbuf->format.height - dstRect.y;

    if (iEnd <= iStart || jEnd <= jStart)
        return 1;

    rdRect dirty = {dstRect.x + iStart, dstRect.y + jStart, iEnd - iStart, jEnd - jStart};
#ifdef NO_JK_MMAP
    if (vbuf2 && (vbuf2->usageFlags & STDVBUFFER_USAGE_OFFSCREEN_3D) && !has_alpha)
    {
        rdRect clippedSrc = {rect->x + iStart, rect->y + jStart, iEnd - iStart, jEnd - jStart};
        if (std3D_RecordVBufferComposite(vbuf, vbuf2, dirty.x, dirty.y, &clippedSrc))
            return 1;
    }
#endif

    uint8_t* selfCopyBuf = NULL;
    if (dstPixels == srcPixels)
    {
        uint32_t tmpW = (uint32_t)(iEnd - iStart);
        uint32_t tmpH = (uint32_t)(jEnd - jStart);
        uint32_t tmpStride = tmpW * bytesPerPixel;
        selfCopyBuf = (uint8_t*)STD_ALLOC((size_t)tmpStride * tmpH);
        if (!selfCopyBuf)
            return 0;

        for (int j = jStart; j < jEnd; j++)
        {
            stdPlatform_Memcpy32(
                &selfCopyBuf[(size_t)(j - jStart) * tmpStride],
                &srcPixels[(size_t)(j + srcRect.y) * srcStride + (size_t)(iStart + srcRect.x) * bytesPerPixel],
                tmpStride);
        }

        srcPixels = selfCopyBuf;
        srcStride = tmpStride;
        srcRect.x = -iStart;
        srcRect.y = -jStart;
    }

    if (bytesPerPixel == 2)
    {
        uint16_t colorKey16 = vbuf2 ? (uint16_t)vbuf2->transparent_color : 0;
        if (!has_alpha)
        {
            size_t spanBytes = (size_t)(iEnd - iStart) * 2;
            for (int j = jStart; j < jEnd; j++)
            {
                stdPlatform_Memcpy32(
                    &dstPixels[(size_t)(j + dstRect.y) * dstStride + (size_t)(iStart + dstRect.x) * 2],
                    &srcPixels[(size_t)(j + srcRect.y) * srcStride + (size_t)(iStart + srcRect.x) * 2],
                    spanBytes);
            }
        }
        else
        {
            for (int j = jStart; j < jEnd; j++)
            {
                const uint16_t* pSrcRow = (const uint16_t*)&srcPixels[(size_t)(j + srcRect.y) * srcStride];
                uint16_t* pDstRow = (uint16_t*)&dstPixels[(size_t)(j + dstRect.y) * dstStride];
                for (int i = iStart; i < iEnd; i++)
                {
                    uint16_t pixel = pSrcRow[i + srcRect.x];
                    if (pixel == colorKey16)
                        continue;
                    pDstRow[i + dstRect.x] = pixel;
                }
            }
        }
    }
    else if (!has_alpha)
    {
        // Opaque 8bpp fast path: word-safe row copies
        size_t spanBytes = (size_t)(iEnd - iStart);
        for (int j = jStart; j < jEnd; j++)
        {
            stdPlatform_Memcpy32(
                &dstPixels[(size_t)(j + dstRect.y) * dstStride + (size_t)(iStart + dstRect.x)],
                &srcPixels[(size_t)(j + srcRect.y) * srcStride + (size_t)(iStart + srcRect.x)],
                spanBytes);
        }
    }
    else
    {
        for (int j = jStart; j < jEnd; j++)
        {
            const uint8_t* pSrcRow = &srcPixels[(size_t)(j + srcRect.y) * srcStride];
            uint8_t* pDstRow = &dstPixels[(size_t)(j + dstRect.y) * dstStride];
            for (int i = iStart; i < iEnd; i++)
            {
                uint8_t pixel = pSrcRow[i + srcRect.x];
                if (!pixel)
                    continue;
                int dstX = i + dstRect.x;
                // Word-safe store (vbuffers may be word-addressable-only on retro targets)
                if (vbuf == stdDisplay_blitRemapDest && stdDisplay_blitPaletteRemap)
                    pixel = stdDisplay_blitPaletteRemap[pixel];
                stdPlatform_WriteByte16(&pDstRow[dstX], pixel);
            }
        }
    }

    if (selfCopyBuf)
        STD_FREE(selfCopyBuf);

#ifdef NO_JK_MMAP
    if (vbuf2 && (vbuf2->usageFlags & STDVBUFFER_USAGE_OFFSCREEN_3D))
    {
        if (has_alpha)
        {
            rdRect clippedSrc = {rect->x + iStart, rect->y + jStart, iEnd - iStart, jEnd - jStart};
            std3D_RecordVBufferComposite(vbuf, vbuf2, dirty.x, dirty.y, &clippedSrc);
        }
    }
    else if (!has_alpha)
    {
        std3D_InvalidateVBufferComposite(vbuf, &dirty);
    }

    if (vbuf2 && (vbuf2->usageFlags & STDVBUFFER_USAGE_ALL_ZERO))
    {
        if (!has_alpha && dirty.x == 0 && dirty.y == 0 &&
            dirty.width == (int)vbuf->format.width && dirty.height == (int)vbuf->format.height)
        {
            vbuf->usageFlags |= STDVBUFFER_USAGE_ALL_ZERO;
        }
    }
    else
    {
        vbuf->usageFlags &= ~STDVBUFFER_USAGE_ALL_ZERO;
    }
#endif
    stdDisplay_VBufferMarkDirty(vbuf, &dirty);
    return 1;
}

// Shared word-safe (`HEAP_WORD_ADDRESSABLE`-compliant) VBuffer fill across SDL and retro targets
int stdDisplay_VBufferFill(tVBuffer *vbuf, int fillColor, rdRect *rect)
{
    if (!vbuf)
        return 1;

    rdRect fallback = {0, 0, (int)vbuf->format.width, (int)vbuf->format.height};
    if (!rect)
        rect = &fallback;

    uint8_t* dstPixels = (uint8_t*)stdDisplay_VBufferGetPixels(vbuf);
    if (!dstPixels)
        return 0;

    int x0 = rect->x < 0 ? 0 : rect->x;
    int y0 = rect->y < 0 ? 0 : rect->y;
    int x1 = rect->x + rect->width;
    int y1 = rect->y + rect->height;
    if (x1 > (int)vbuf->format.width) x1 = (int)vbuf->format.width;
    if (y1 > (int)vbuf->format.height) y1 = (int)vbuf->format.height;
    if (x1 <= x0 || y1 <= y0)
        return 1;

    uint32_t dstStride = vbuf->format.rowSize;
    uint32_t bpp = vbuf->format.format.bpp ? vbuf->format.format.bpp : 8;
    int isZeroFill = (bpp == 16) ? (((uint16_t)fillColor) == 0) : (((uint8_t)fillColor) == 0);
    int isFullFill = (x0 == 0 && y0 == 0 && x1 == (int)vbuf->format.width && y1 == (int)vbuf->format.height);
    rdRect dirty = {x0, y0, x1 - x0, y1 - y0};

#ifdef NO_JK_MMAP
    if (isZeroFill && (vbuf->usageFlags & STDVBUFFER_USAGE_ALL_ZERO))
    {
        std3D_InvalidateVBufferComposite(vbuf, &dirty);
        return 1;
    }
#endif

    if (bpp == 16)
    {
        uint16_t fill16 = (uint16_t)fillColor;
        for (int y = y0; y < y1; y++)
        {
            uint16_t* pDstRow = (uint16_t*)&dstPixels[(size_t)y * dstStride];
            for (int x = x0; x < x1; x++)
                pDstRow[x] = fill16;
        }
    }
    else
    {
        size_t span = (size_t)(x1 - x0);
        for (int y = y0; y < y1; y++)
            stdPlatform_Memset32(&dstPixels[(size_t)y * dstStride + (size_t)x0], (uint8_t)fillColor, span);
    }

#ifdef NO_JK_MMAP
    if (isZeroFill)
    {
        if (isFullFill)
            vbuf->usageFlags |= STDVBUFFER_USAGE_ALL_ZERO;
    }
    else
    {
        vbuf->usageFlags &= ~STDVBUFFER_USAGE_ALL_ZERO;
    }
#endif
    std3D_InvalidateVBufferComposite(vbuf, &dirty);
    stdDisplay_VBufferMarkDirty(vbuf, &dirty);
    return 1;
}

#ifdef SDL2_RENDER

void stdDisplay_GetPresentSize(int* outW, int* outH)
{
    int w = Window_xSize;
    int h = Window_ySize;
    if (!Main_bHeadless)
    {
        SDL_Window* pWin = SDL_GL_GetCurrentWindow();
        if (pWin)
            SDL_GetWindowSizeInPixels(pWin, &w, &h);
    }
    if (w < 1) w = 640;
    if (h < 1) h = 480;
    if (outW) *outW = w;
    if (outH) *outH = h;
}

void* stdDisplay_VBufferGetPixels(const tVBuffer* pVBuf)
{
    if (!pVBuf)
        return NULL;
    if (pVBuf->sdlSurface)
        return pVBuf->sdlSurface->pixels;
    return pVBuf->surface_lock_alloc;
}

int stdDisplay_VBufferResize(tVBuffer* pVBuf, uint32_t width, uint32_t height)
{
    if (!pVBuf || width == 0 || height == 0)
        return 0;

    uint32_t bpp = pVBuf->format.format.bpp ? pVBuf->format.format.bpp : 8;

    if (pVBuf->sdlSurface &&
        pVBuf->sdlSurface->w == (int)width &&
        pVBuf->sdlSurface->h == (int)height)
    {
        pVBuf->format.width = width;
        pVBuf->format.height = height;
        pVBuf->format.rowSize = pVBuf->sdlSurface->pitch;
        pVBuf->format.rowWidth = (bpp == 8) ? pVBuf->sdlSurface->pitch : width;
        pVBuf->format.size = pVBuf->sdlSurface->pitch * height;
        stdDisplay_VBufferMarkDirty(pVBuf, NULL);
        return 1;
    }

    int hadPalette = 0;
    SDL_Color savedColors[256];
    if (pVBuf->sdlSurface && bpp == 8)
    {
        SDL_Palette* oldPal = SDL_GetSurfacePalette(pVBuf->sdlSurface);
        if (oldPal && oldPal->ncolors >= 256)
        {
            _memcpy(savedColors, oldPal->colors, sizeof(savedColors));
            hadPalette = 1;
        }
    }

    std3D_ReleaseVBuffer(pVBuf);

    if (pVBuf->sdlSurface)
    {
        if (pVBuf->surface_lock_alloc)
        {
            pVBuf->surface_lock_alloc = NULL;
            SDL_UnlockSurface(pVBuf->sdlSurface);
        }
        SDL_DestroySurface(pVBuf->sdlSurface);
        pVBuf->sdlSurface = NULL;
    }

    SDL_Surface* surface = SDL_CreateSurface(width, height, SDL_GetPixelFormatForMasks(bpp, 0, 0, 0, 0));
    if (!surface)
    {
        stdPlatform_Printf("Failed to resize VBuffer! %s, w %u h %u bpp %u\n", SDL_GetError(), width, height, bpp);
        assert(0);
        return 0;
    }

    if (hadPalette)
    {
        SDL_Palette* newPal = stdDisplay_GetOrCreateSurfacePalette(surface);
        if (newPal)
            SDL_SetPaletteColors(newPal, savedColors, 0, 256);
    }

    pVBuf->sdlSurface = surface;
    pVBuf->format.format.bpp = bpp;
    pVBuf->format.width = width;
    pVBuf->format.height = height;
    pVBuf->format.rowSize = surface->pitch;
    pVBuf->format.rowWidth = (bpp == 8) ? surface->pitch : width;
    pVBuf->format.size = surface->pitch * height;
#ifdef NO_JK_MMAP
    pVBuf->usageFlags |= STDVBUFFER_USAGE_ALL_ZERO;
#endif
    stdDisplay_VBufferMarkDirty(pVBuf, NULL);
    return 1;
}

int stdDisplay_SetMode(unsigned int modeIdx, const void *palette, int paged)
{
    (void)paged;
    int presentW = 640;
    int presentH = 480;
    stdDisplay_GetPresentSize(&presentW, &presentH);
    uint32_t newW = (uint32_t)presentW;
    uint32_t newH = (uint32_t)presentH;

    // Added: size menu/HUD buffer from gameplay resolution aspect when in-game so HUD/console pixels stay 1:1
    Window_GetMenuBufferSize(jkGame_isDDraw, &newW, &newH);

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
        _memcpy(&Video_overlayMapBuffer.format, &stdDisplay_pCurVideoMode->format, sizeof(Video_overlayMapBuffer.format));
    }

    stdDisplay_VBufferResize(&Video_otherBuf, newW, newH);
    stdDisplay_VBufferResize(&Video_menuBuffer, newW, newH);
    stdDisplay_VBufferResize(&Video_overlayMapBuffer, newW, newH);

    if (palette)
    {
        _memcpy(stdDisplay_gammaPalette, palette, 0x300);
        const rdColor24* pal24 = (const rdColor24*)palette;
        stdDisplay_SyncSdlSurfacePalette(Video_otherBuf.sdlSurface, pal24);
        stdDisplay_SyncSdlSurfacePalette(Video_menuBuffer.sdlSurface, pal24);
        stdDisplay_SyncSdlSurfacePalette(Video_overlayMapBuffer.sdlSurface, pal24);
    }

    Video_bModeSet = 1;
    return 1;
}

int stdDisplay_DDrawGdiSurfaceFlip()
{
    Window_SdlUpdate();
    return 1;
}

tVBuffer* stdDisplay_VBufferNew(tRasterInfo *fmt, int create_ddraw_surface, int gpu_mem, const void* palette)
{
    (void)create_ddraw_surface;
    (void)gpu_mem;
    (void)palette;
    STD_ASSERTREL((fmt->format.bpp % 8) == 0); // Added
    tVBuffer* out = (tVBuffer*)STD_ALLOC(sizeof(tVBuffer));
    if (!out)
        return NULL;

    _memset(out, 0, sizeof(*out));
    _memcpy(&out->format, fmt, sizeof(out->format));

    SDL_Surface* surface = SDL_CreateSurface(fmt->width, fmt->height, SDL_GetPixelFormatForMasks(fmt->format.bpp, 0, 0, 0, 0));
    if (surface)
    {
        out->format.rowSize = surface->pitch;
        out->format.rowWidth = fmt->width;
        out->format.size = surface->pitch * fmt->height;
    }
    else
    {
        stdPlatform_Printf("Failed to allocate VBuffer! %s, w %u h %u bpp %u\n", SDL_GetError(), fmt->width, fmt->height, fmt->format.bpp);
        assert(0);
    }

    out->sdlSurface = surface;
#ifdef NO_JK_MMAP
    out->usageFlags |= STDVBUFFER_USAGE_ALL_ZERO;
#endif
    stdDisplay_VBufferMarkDirty(out, NULL);
    return out;
}

int stdDisplay_VBufferLock(tVBuffer *buf)
{
    if (!buf)
        return 0;

#ifdef NO_JK_MMAP
    buf->usageFlags &= ~STDVBUFFER_USAGE_ALL_ZERO;
#endif

    if (buf->sdlSurface)
    {
        SDL_LockSurface(buf->sdlSurface);
        buf->surface_lock_alloc = (char*)buf->sdlSurface->pixels;
        return 1;
    }

    return buf->surface_lock_alloc != NULL;
}

void stdDisplay_VBufferUnlock(tVBuffer *buf)
{
    if (!buf)
        return;

    if (buf->sdlSurface)
    {
        buf->surface_lock_alloc = NULL;
        SDL_UnlockSurface(buf->sdlSurface);
    }

    stdDisplay_VBufferMarkDirty(buf, NULL);
}

void stdDisplay_VBufferFree(tVBuffer *vbuf)
{
    // Added: Safety fallbacks
    if (!vbuf)
        return;

    std3D_ReleaseVBuffer(vbuf);
    if (vbuf->sdlSurface)
    {
        if (vbuf->surface_lock_alloc)
            stdDisplay_VBufferUnlock(vbuf);
        SDL_DestroySurface(vbuf->sdlSurface);
        vbuf->sdlSurface = NULL;
    }
    STD_FREE(vbuf);
}

#else // !SDL2_RENDER (TARGET_RETRO_HOMEBREW)

void stdDisplay_GetPresentSize(int* outW, int* outH)
{
    int w = Window_xSize > 0 ? Window_xSize : 640;
    int h = Window_ySize > 0 ? Window_ySize : 480;
    if (outW) *outW = w;
    if (outH) *outH = h;
}

#endif // SDL2_RENDER

#endif // SDL2_RENDER || TARGET_RETRO_HOMEBREW
