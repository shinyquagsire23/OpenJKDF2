#include "Video.h"
#include "Win95/Window.h"

#include "Engine/rdroid.h"
#include "Engine/sithCamera.h"
#include "Engine/sithRender.h"
#include "Win95/stdDisplay.h"
#include "Platform/std3D.h"
#include "General/stdPalEffects.h"
#include "Main/Main.h"
#include "Main/jkHud.h"
#include "Main/jkHudInv.h"
#include "Main/jkHudScope.h"
#include "Main/jkHudCameraView.h"
#include "Main/jkDev.h"
#include "Main/jkGame.h"
#include "World/jkPlayer.h"

static flex_d_t aGammaTable[10] = {
    1.0,
    0.9090909090909091,
    0.8333333333333334,
    0.7142857142857143,
    0.625,
    0.5555555555555556,
    0.5263157894736842,
    0.5,
    0.47619047619047616,
    0.4347826086956522,
};

#ifdef SDL2_RENDER
rdCanvas* Video_pCanvasOverlayMap = NULL;
tVBuffer* Video_pOverlayMapBuffer = NULL;
tVBuffer Video_overlayMapBuffer;
#endif

// Added: shared presentation viewport and active rdCanvas dimension helpers
void Video_GetGameplayViewport(int backbufW, int backbufH, int* outX, int* outY, int* outW, int* outH)
{
    int vpX = 0, vpY = 0, vpW = backbufW, vpH = backbufH;
#ifdef SDL2_RENDER
    if (Window_resW > 0 && Window_resH > 0 && backbufW > 0 && backbufH > 0)
    {
        double targetAspect = (double)Window_resW / (double)Window_resH;
        double winAspect = (double)backbufW / (double)backbufH;
        double aspectDiff = winAspect - targetAspect;
        if (aspectDiff < 0.0) aspectDiff = -aspectDiff;
        if (aspectDiff > 0.005)
        {
            if (winAspect > targetAspect)
            {
                vpH = backbufH;
                vpW = (int)((double)backbufH * targetAspect + 0.5);
                if (vpW > backbufW) vpW = backbufW;
                vpX = (backbufW - vpW) / 2;
                vpY = 0;
            }
            else
            {
                vpW = backbufW;
                vpH = (int)((double)backbufW / targetAspect + 0.5);
                if (vpH > backbufH) vpH = backbufH;
                vpX = 0;
                vpY = (backbufH - vpH) / 2;
            }
        }
    }
#endif
    if (vpW < 1) vpW = 1;
    if (vpH < 1) vpH = 1;
    if (outX) *outX = vpX;
    if (outY) *outY = vpY;
    if (outW) *outW = vpW;
    if (outH) *outH = vpH;
}

void Video_GetMenuViewport(int containerW, int containerH, flex_t* outX, flex_t* outY, flex_t* outW, flex_t* outH)
{
    flex_t vpX = 0.0;
    flex_t vpY = 0.0;
    flex_t vpW = (flex_t)(containerW > 0 ? containerW : 640);
    flex_t vpH = (flex_t)(containerH > 0 ? containerH : 480);

    if (containerW > 0 && containerH > 0)
    {
        if ((int64_t)containerW * 480 >= (int64_t)containerH * 640)
        {
            vpH = (flex_t)containerH;
            vpW = (flex_t)containerH * (640.0 / 480.0);
            vpX = ((flex_t)containerW - vpW) * 0.5;
            vpY = 0.0;
        }
        else
        {
            vpW = (flex_t)containerW;
            vpH = (flex_t)containerW * (480.0 / 640.0);
            vpX = 0.0;
            vpY = ((flex_t)containerH - vpH) * 0.5;
        }
    }

    if (outX) *outX = vpX;
    if (outY) *outY = vpY;
    if (outW) *outW = vpW;
    if (outH) *outH = vpH;
}

void Video_GetSceneRenderSize(int* outW, int* outH)
{
    int w = 640, h = 480;
    stdDisplay_GetPresentSize(&w, &h);
#ifdef SDL2_RENDER
    if (Window_resW > 0 && Window_resH > 0)
    {
        w = Window_resW;
        h = Window_resH;
    }
#endif
    if (w < 1) w = 640;
    if (h < 1) h = 480;
    if (outW) *outW = w;
    if (outH) *outH = h;
}

void Video_GetActiveCanvasSurfaceSize(int* outW, int* outH)
{
    rdCanvas* pCanvas = (rdCamera_g_pCurCamera && rdCamera_g_pCurCamera->pCanvas) ? rdCamera_g_pCurCamera->pCanvas : Video_pCanvas;
    int w = 640;
    int h = 480;
    if (pCanvas)
    {
        if (pCanvas->pVBuffer && pCanvas->pVBuffer->format.width > 0 && pCanvas->pVBuffer->format.height > 0)
        {
            w = (int)pCanvas->pVBuffer->format.width;
            h = (int)pCanvas->pVBuffer->format.height;
        }
        else
        {
            w = pCanvas->widthMinusOne + 1;
            h = pCanvas->heightMinusOne + 1;
        }
    }
    if (w < 1) w = 640;
    if (h < 1) h = 480;
    if (outW) *outW = w;
    if (outH) *outH = h;
}

#ifdef SDL2_RENDER
void Video_CalcPngMenuBackgroundQuad(
    int presentW, int presentH, int pngW, int pngH,
    flex_t* outX0, flex_t* outY0, flex_t* outX1, flex_t* outY1,
    flex_t* outU0, flex_t* outV0, flex_t* outU1, flex_t* outV1
)
{
    if (presentW < 1) presentW = 640;
    if (presentH < 1) presentH = 480;
    if (pngW < 1) pngW = 640;
    if (pngH < 1) pngH = 480;

    flex_t menuX, menuY, menuW, menuH;
    Video_GetMenuViewport(presentW, presentH, &menuX, &menuY, &menuW, &menuH);
    (void)menuX;
    (void)menuW;

    flex_t pngAspect = (flex_t)pngW / (flex_t)pngH;
    flex_t pngDisplayW = menuH * pngAspect;

    flex_t x0 = (flex_t)0.0;
    flex_t x1 = (flex_t)presentW;
    flex_t u0 = (flex_t)0.0;
    flex_t u1 = (flex_t)1.0;

    if (pngDisplayW <= (flex_t)presentW)
    {
        x0 = ((flex_t)presentW - pngDisplayW) * (flex_t)0.5;
        x1 = x0 + pngDisplayW;
    }
    else if (pngDisplayW > (flex_t)0.0)
    {
        flex_t cropX = (flex_t)presentW / pngDisplayW;
        u0 = (flex_t)0.5 - (flex_t)0.5 * cropX;
        u1 = (flex_t)0.5 + (flex_t)0.5 * cropX;
    }

    if (outX0) *outX0 = x0;
    if (outY0) *outY0 = menuY;
    if (outX1) *outX1 = x1;
    if (outY1) *outY1 = menuY + menuH;
    if (outU0) *outU0 = u0;
    if (outV0) *outV0 = (flex_t)0.0;
    if (outU1) *outU1 = u1;
    if (outV1) *outV1 = (flex_t)1.0;
}

void Video_EmitCutsceneSubrects(int presentW, int presentH, Video_MenuSubrectEmitFn emitFn, void* userData)
{
    if (!emitFn)
        return;

    if (presentW < 1) presentW = 640;
    if (presentH < 1) presentH = 480;

    double fake_windowW = (double)presentW;
    double fake_windowH = (double)presentH;

    int video_height = Main_bMotsCompat ? 350 : 300;
    int subs_y = Main_bMotsCompat ? 400 : 350;
    int subs_h = Main_bMotsCompat ? 80  : 130;

    // Limit ultrawide video width to 16:9
    if (presentW > presentH && ((double)presentW / (double)presentH) > (Main_bMotsCompat ? (16.0 / 9.0) : (21.0 / 9.0)))
        fake_windowW = fake_windowH * (16.0 / 9.0);

    flex_t upscale  = (flex_t)(fake_windowW / 640.0);
    flex_t upscale2 = (flex_t)((fake_windowH - (50.0 + (double)video_height * (double)upscale)) / (double)subs_h);
    flex_t upscale3 = (flex_t)1.0;

    if (upscale2 < (flex_t)1.0)
    {
        upscale2 = (flex_t)1.0;
        if (fake_windowH > 480.0)
            upscale2 = (flex_t)2.0;
    }
    if (upscale2 > upscale)
        upscale2 = upscale;

    flex_t shift_y = (flex_t)(((double)presentH - fake_windowH) / 2.0);
    flex_t shift_x = (flex_t)(((double)presentW - fake_windowW) / 2.0);

    flex_t sub_width = (flex_t)640.0 * upscale2;
    flex_t sub_x = (flex_t)((fake_windowW - (double)sub_width) / 2.0);

    flex_t pause_width = (flex_t)640.0 * upscale3;
    flex_t pause_x = (flex_t)((fake_windowW - (double)pause_width) / 2.0);

    // Main video view
    emitFn(0, 50, 640, (flex_t)video_height, shift_x, shift_y + (flex_t)50.0, upscale, 255, 255, 255, 255, userData);

    // Subtitles (black outline + white foreground)
    if (jkCutscene_dword_55B750)
    {
        flex_t sub_dstX = shift_x + sub_x;
        flex_t sub_dstY = shift_y + (flex_t)fake_windowH - ((flex_t)subs_h * upscale2);
        emitFn(0, (flex_t)subs_y, 640, (flex_t)subs_h, sub_dstX - 2, sub_dstY,     upscale2, 0, 0, 0, 255, userData);
        emitFn(0, (flex_t)subs_y, 640, (flex_t)subs_h, sub_dstX + 2, sub_dstY,     upscale2, 0, 0, 0, 255, userData);
        emitFn(0, (flex_t)subs_y, 640, (flex_t)subs_h, sub_dstX,     sub_dstY - 2, upscale2, 0, 0, 0, 255, userData);
        emitFn(0, (flex_t)subs_y, 640, (flex_t)subs_h, sub_dstX,     sub_dstY + 2, upscale2, 0, 0, 0, 255, userData);
        emitFn(0, (flex_t)subs_y, 640, (flex_t)subs_h, sub_dstX,     sub_dstY,     upscale2, 255, 255, 255, 255, userData);
    }

    // Pause banner
    emitFn(0, 10, 640, 40, shift_x + pause_x, shift_y, upscale3, 255, 255, 255, 255, userData);
}

void Video_EmitMenuOrHudSubrects(int presentW, int presentH, int bFixHudScale, int bSkipFullHudQuad, Video_MenuSubrectEmitFn emitFn, void* userData)
{
    if (!emitFn)
        return;

    if (jkCutscene_isRendering)
    {
        Video_EmitCutsceneSubrects(presentW, presentH, emitFn, userData);
        return;
    }

    if (!jkGame_isDDraw)
    {
        if (bSkipFullHudQuad)
            return;
        flex_t menuX, menuY, menuW, menuH;
        Video_GetMenuViewport(presentW, presentH, &menuX, &menuY, &menuW, &menuH);
        emitFn(0, 0, 640, 480, menuX, menuY, menuW / (flex_t)640.0, 255, 255, 255, 255, userData);
        return;
    }

    flex_t srcW = (flex_t)Video_menuBuffer.format.width;
    flex_t srcH = (flex_t)Video_menuBuffer.format.height;
    if (srcW < (flex_t)1.0 || srcH < (flex_t)1.0)
        return;

    if (!bFixHudScale)
    {
        if (!bSkipFullHudQuad)
            emitFn(0, 0, srcW, srcH, 0, 0, (flex_t)0.0, 255, 255, 255, 255, userData);
        return;
    }

    int hudVpX, hudVpY, hudVpW, hudVpH;
    Video_GetGameplayViewport(presentW, presentH, &hudVpX, &hudVpY, &hudVpW, &hudVpH);
    flex_t hudScale = (flex_t)hudVpH / (flex_t)480.0;

    emitFn(0, 128, srcW, srcH - 256, 0, 128, (flex_t)0.0, 255, 255, 255, 255, userData);
    emitFn(0, srcH - 64, 64, 64, 0, (flex_t)hudVpH - 64 * hudScale, hudScale, 255, 255, 255, 255, userData);
    emitFn(srcW - 64, srcH - 64, 64, 64, (flex_t)hudVpW - 64 * hudScale, (flex_t)hudVpH - 64 * hudScale, hudScale, 255, 255, 255, 255, userData);
    emitFn((srcW / 2) - 128, srcH - 64, 256, 64, ((flex_t)hudVpW / 2) - (128 * hudScale), (flex_t)hudVpH - 64 * hudScale, hudScale, 255, 255, 255, 255, userData);

    flex_t textScale = hudScale;
    if (jkDev_BMFontHeight > 11)
        textScale *= (flex_t)11.0 / (flex_t)jkDev_BMFontHeight;
    flex_t textWidth = srcW - (48 * 2);
    flex_t textHeight = (flex_t)jkDev_BMFontHeight * (flex_t)5.5;
    flex_t destTextWidth = textWidth * textScale;
    emitFn(48, 0, textWidth, textHeight, ((flex_t)hudVpW / 2) - (destTextWidth / 2), 0, textScale, 255, 255, 255, 255, userData);
    emitFn(srcW - 48, 0, 48, 128, (flex_t)hudVpW - (48 * hudScale), 0, hudScale, 255, 255, 255, 255, userData);
}
#endif

#ifdef RDRASTER_SOFTWARE_RENDERER
tVBuffer* Video_pSwWorldBuffer = NULL;
int Video_swWorldPresentPending = 0;

tVBuffer* Video_swEnsureWorldBuffer(void)
{
    // The menu buffer's SDL surface (allocated by stdDisplay_SetMode) defines the target size.
    if (Video_pMenuBuffer == NULL || Video_pMenuBuffer->format.width == 0 || Video_pMenuBuffer->format.height == 0)
        return NULL;

    int w = Video_pMenuBuffer->format.width;
    int h = Video_pMenuBuffer->format.height;
    if (Window_resW > 0 && Window_resH > 0)
    {
        w = Window_resW;
        h = Window_resH;
    }

    // Drop the old buffer when the window (and thus the menu buffer) resized.
    if (Video_pSwWorldBuffer != NULL
        && (Video_pSwWorldBuffer->format.width != w || Video_pSwWorldBuffer->format.height != h))
    {
        stdDisplay_VBufferFree(Video_pSwWorldBuffer);
        Video_pSwWorldBuffer = NULL;
    }

    if (Video_pSwWorldBuffer == NULL)
    {
        tRasterInfo fmt = Video_pMenuBuffer->format; // 8bpp, matching stride/palette layout
        fmt.format.bpp = 8;
        fmt.width = w;
        fmt.height = h;
        Video_pSwWorldBuffer = stdDisplay_VBufferNew(&fmt, 0, 0, NULL);
    }

    return Video_pSwWorldBuffer;
}

// Nearest-neighbor scaled blit of pSrc's [0,srcW)x[0,srcH) region into pDst's
// [dstX,dstX+dstW)x[dstY,dstY+dstH) region, skipping source index 0 (transparent). Both buffers must
// be locked (surface_lock_alloc valid); strides come from format.rowSize.
static void Video_swBlitScaledKeyed(tVBuffer* pDst, tVBuffer* pSrc,
                                    int srcW, int srcH, int dstX, int dstY, int dstW, int dstH)
{
    if (dstW <= 0 || dstH <= 0 || srcW <= 0 || srcH <= 0) return;
    uint8_t* pDstPix = (uint8_t*)pDst->surface_lock_alloc;
    const uint8_t* pSrcPix = (const uint8_t*)pSrc->surface_lock_alloc;
    if (pDstPix == NULL || pSrcPix == NULL) return;
    int dstStride = pDst->format.rowSize;
    int srcStride = pSrc->format.rowSize;
    int dstBoundW = pDst->format.width;
    int dstBoundH = pDst->format.height;

    for (int dy = 0; dy < dstH; dy++)
    {
        int wy = dstY + dy;
        if (wy < 0 || wy >= dstBoundH) continue;
        int sy = dy * srcH / dstH;
        const uint8_t* pSrcRow = pSrcPix + sy * srcStride;
        uint8_t* pDstRow = pDstPix + wy * dstStride;
        for (int dx = 0; dx < dstW; dx++)
        {
            int wx = dstX + dx;
            if (wx < 0 || wx >= dstBoundW) continue;
            uint8_t idx = pSrcRow[dx * srcW / dstW];
            if (idx != 0)
                pDstRow[wx] = idx;
        }
    }
}

// "One software frame": composite the 2D overlays (HUD, and the overlay map when visible) that were
// drawn into their own 640x480-logical / full-res buffers INTO the full-resolution software world
// buffer, so the whole frame is a single software image (like JK's original all-software renderer)
// instead of the world being a separate GL layer under a GL menu-overlay present. std3D_DrawMenu then
// presents just the world buffer and skips its menu quad (see Video_swWorldPresentPending). No-op
// unless the software renderer rendered the world this frame.
void Video_swCompositeOverlaysIntoWorld(void)
{
    if (!rdroid_bSoftwareRenderer || !Video_swWorldPresentPending) return;
    tVBuffer* pWorld = Video_pSwWorldBuffer;
    if (pWorld == NULL || Video_pMenuBuffer == NULL) return;
    int worldW = pWorld->format.width;
    int worldH = pWorld->format.height;

    stdDisplay_VBufferLock(pWorld);
    stdDisplay_VBufferLock(Video_pMenuBuffer);

    // HUD: the menu buffer's top-left 640x480 texels, scaled into the 4:3-centered region of the
    // world buffer (matches std3D_DrawMenu's in-game present, which samples that same 640x480 sub-rect
    // and letterboxes it 4:3). The world buffer shares the window aspect, so this stays centered.
    {
        int dstH = worldH;
        int dstW = (worldH * 640) / 480;
        int dstX = (worldW - dstW) / 2;
        Video_swBlitScaledKeyed(pWorld, Video_pMenuBuffer, 640, 480, dstX, 0, dstW, dstH);
    }
    stdDisplay_VBufferUnlock(Video_pMenuBuffer);

#ifdef SDL2_RENDER
    // Overlay map (automap): a full-resolution buffer the game draws the map into. Its GL present
    // (std3D_DrawMapOverlay) early-returns on desktop, so compositing it here is what shows the map in
    // the software frame. Full-res -> full-res (1:1), index 0 transparent, only when the map is up.
    if (sithOverlayMap_bMapVisible && Video_pOverlayMapBuffer != NULL)
    {
        stdDisplay_VBufferLock(Video_pOverlayMapBuffer);
        int mapW = Video_pOverlayMapBuffer->format.width;
        int mapH = Video_pOverlayMapBuffer->format.height;
        if (mapW > worldW) mapW = worldW;
        if (mapH > worldH) mapH = worldH;
        Video_swBlitScaledKeyed(pWorld, Video_pOverlayMapBuffer, mapW, mapH, 0, 0, mapW, mapH);
        stdDisplay_VBufferUnlock(Video_pOverlayMapBuffer);
    }
#endif

    stdDisplay_VBufferUnlock(pWorld);
}
#endif

void Video_SwitchToGDI()
{
    jkDev_Close();
#ifndef LINUX_TMP
    jkHud_Close();
    jkHudInv_Close();
#endif
    sithCamera_Close();

#ifdef SDL2_RENDER
    rdCanvas_Free(Video_pCanvasOverlayMap);
    Video_pCanvasOverlayMap = NULL;
#endif
    rdCanvas_Free(Video_pCanvas);
    Video_pCanvas = NULL;
    rdClose();
    if ( Video_modeStruct.b3DAccel )
    {
        //std3D_PurgeTextureCache(); // Added: Don't purge
        std3D_Shutdown();
    }

    stdDisplay_VBufferFill(Video_pMenuBuffer, Video_fillColor, 0);
    stdDisplay_DDrawGdiSurfaceFlip();
    stdDisplay_ddraw_surface_flip2();
    stdDisplay_VBufferFill(Video_pMenuBuffer, Video_fillColor, 0);

#ifndef SDL2_RENDER
    if ( !Video_modeStruct.b3DAccel )
        stdDisplay_VBufferFree(Video_pVbufIdk);
#else
    jkGame_isDDraw = 0;
#endif
    Video_bOpened = 0;
}

int Video_Startup()
{
    if (stdDisplay_Startup())
    {
        stdDisplay_SetGammaTable(10, aGammaTable); // TODO: actually decode the flex_d_ts
        jkHud_Startup();
        if (Main_bMotsCompat) {
            jkHudScope_Startup();
            jkHudCameraView_Startup();
        }
        Video_pOtherBuf = &Video_otherBuf;
        Video_pMenuBuffer = &Video_menuBuffer;
#ifdef SDL2_RENDER
        Video_pOverlayMapBuffer = &Video_overlayMapBuffer;
#endif
        stdPalEffects_Open(stdDisplay_SetMasterPalette);
        sithCamera_Startup();
        Video_bInitted = 1;
        return 1;
    }
    return 0;
}

void Video_Shutdown()
{
    stdPlatform_Printf("OpenJKDF2: %s\n", __func__);
    
    sithCamera_Shutdown();
    jkHud_Shutdown();
    if (Main_bMotsCompat) {
        jkHudScope_Shutdown();
        jkHudCameraView_Shutdown();
    }
    stdPalEffects_Close();
    stdDisplay_Close();
    stdDisplay_RestoreDisplayMode();
    Video_bInitted = 0;
}

int Video_camera_related()
{
    int y; // edi
    int v1; // ebp
    uint32_t v2; // ecx
    int64_t v3; // rax
    int x; // ebx
    int64_t v5; // rax
    unsigned int w; // esi
    unsigned int h; // eax
    int v8; // edx
    int v10; // [esp+10h] [ebp-20h]
    signed int v11; // [esp+14h] [ebp-1Ch]
    flex_t a1; // [esp+18h] [ebp-18h]
    int a1a; // [esp+18h] [ebp-18h]
    rdRect viewRect; // [esp+20h] [ebp-10h] BYREF

    y = 0;
    v10 = 0;
    stdDisplay_VBufferFill(Video_pMenuBuffer, Video_fillColor, 0);
#if !defined(SDL2_RENDER) && !defined(TARGET_RETRO_HOMEBREW)
    stdDisplay_DDrawGdiSurfaceFlip();
    stdDisplay_ddraw_surface_flip2();
    stdDisplay_VBufferFill(Video_pMenuBuffer, Video_fillColor, 0);
#endif
    v1 = Video_modeStruct.aViewSizes[Video_modeStruct.viewSizeIdx].xMin;
    v2 = Video_modeStruct.aViewSizes[Video_modeStruct.viewSizeIdx].yMin;
    v11 = v2;
    if ( v1 == Video_format.width && v2 == Video_format.height )
        v10 = 1;
    a1 = (flex_d_t)(unsigned int)v1 * 0.5;
    v3 = (int64_t)(Video_modeStruct.aViewSizes[Video_modeStruct.viewSizeIdx].xMax - a1);
    if ( (int)v3 < 0 )
    {
        x = 0;
    }
    else if ( (int)v3 > (signed int)(Video_format.width - 1) )
    {
        x = Video_format.width - 1;
    }
    else
    {
        x = (int64_t)(Video_modeStruct.aViewSizes[Video_modeStruct.viewSizeIdx].xMax - a1);
    }
    v5 = (int64_t)(Video_modeStruct.aViewSizes[Video_modeStruct.viewSizeIdx].yMax - (flex_d_t)v2 * 0.5);
    if ( (int)v5 >= 0 )
    {
        y = Video_format.height - 1;
        if ( (int)v5 <= Video_format.height - 1 )
            y = (int64_t)(Video_modeStruct.aViewSizes[Video_modeStruct.viewSizeIdx].yMax - (flex_d_t)v2 * 0.5);
    }
    w = x + v1 - 1;
    if ( w > Video_format.width - 1 )
        w = Video_format.width - 1;
    h = y + v2 - 1;
    if ( h > Video_format.height - 1 )
        h = Video_format.height - 1;
    v8 = 2;
    a1a = 2;
    if ( Video_modeStruct.b3DAccel )
    {
#ifdef JKM_LIGHTING
        a1a = Main_bMotsCompat ? 0xAA : 0x2A;
#else
        a1a = 0x2A;
#endif
    }
    if ( !v10 )
        v8 = 3;
    Video_pCanvas = rdCanvas_New(v8, Video_pMenuBuffer, Video_pVbufIdk, x, y, w, h, 6);
#ifdef SDL2_RENDER
    if (Video_pCanvasOverlayMap)
        rdCanvas_Free(Video_pCanvasOverlayMap);
    Video_pCanvasOverlayMap = rdCanvas_New(2, Video_pOverlayMapBuffer, Video_pOverlayMapBuffer, 0, 0, Video_format.width - 1, Video_format.height - 1, 6);
#endif
    if ( Video_modeStruct.b3DAccel )
    {
        viewRect.x = x;
        viewRect.y = y;
        viewRect.width = v1;
        viewRect.height = v11;
        std3D_InitializeViewport(&viewRect);
    }
    sithRender_SetRenderFlags(a1a);
    sithRender_SetGeoMode(Video_modeStruct.geoMode);
    sithRender_SetLightingMode(Video_modeStruct.lightMode);
    sithRender_SetTexMode(Video_modeStruct.texMode);
    sithCamera_Open(Video_pCanvas, stdDisplay_pCurVideoMode->widthMaybe);
    return 1;
}

int Video_SetVideoDesc(const void *color_buf)
{
    int v1; // ecx
    signed int result; // eax
    int v3; // eax
    int v4; // eax
    int v5; // eax
    int v6; // eax
    char *v7; // eax

    stdDisplay_VBufferFill(Video_pMenuBuffer, Video_fillColor, 0);
    stdDisplay_DDrawGdiSurfaceFlip();
    stdDisplay_ddraw_surface_flip2();
    stdDisplay_VBufferFill(Video_pMenuBuffer, Video_fillColor, 0);
    if ( stdDisplay_bOpen )
    {
        if ( Video_dword_866D78 == Video_modeStruct.modeIdx )
        {
            v1 = 0;
            goto LABEL_9;
        }
        if ( stdDisplay_bOpen )
            stdDisplay_Close();
    }
    if ( !stdDisplay_Open(Video_modeStruct.modeIdx) )
        return 0;
    v1 = 1;
LABEL_9:
    v3 = Video_modeStruct.b3DAccel != 0;
    if ( !v1 && stdDisplay_bModeSet && Video_modeStruct.descIdx == Video_curMode && v3 == stdDisplay_bPaged )
    {
        if ( !Video_renderSurface[Video_modeStruct.descIdx].format.format.is16bit )
            stdDisplay_GammaCorrect(color_buf);
    }
    else if ( !stdDisplay_SetMode(Video_modeStruct.descIdx, color_buf, v3) )
    {
        return 0;
    }
    stdDisplay_GammaCorrect3(Video_modeStruct.Video_8606A4);
    _memcpy(&Video_format, &stdDisplay_pCurVideoMode->format, sizeof(Video_format));
    _memcpy(Video_aPalette, color_buf, sizeof(Video_aPalette));
    Video_pOtherBuf = &Video_otherBuf;
    Video_pMenuBuffer = &Video_menuBuffer;
    if ( !Video_modeStruct.b3DAccel )
    {
        Video_pMenuBuffer = stdDisplay_VBufferNew(&Video_format, 0, 0, color_buf);
        if ( !Video_modeStruct.b3DAccel )
        {
            result = rdOpen(0);
            if ( !result )
                return result;
            v6 = rdGetRenterOptions();
            v6 &= ~0x100;
            rdSetRenderOptions(v6);
            _memcpy(&Video_format2, &Video_format, sizeof(Video_format2));
            Video_format2.format.bpp = 16;
            Video_pVbufIdk = stdDisplay_VBufferNew(&Video_format2, 0, 0, 0);
            goto LABEL_25;
        }
    }
    std3D_Startup();
    if ( !std3D_FindClosestDevice(Video_modeStruct.Video_8605C8, 1) )
    {
        std3D_Shutdown();
        return 0;
    }
    if ( !d3d_device_ptr->hasColorModel )
    {
        v4 = std3D_GetRenderList();
        std3D_SetRenderList(v4 & ~0x1B2u);
    }
    std3D_GetValidDimensions(Video_modeStruct.Video_8606A8, Video_modeStruct.Video_8606A8, 256, 256);
    result = rdOpen(1);
    if ( result )
    {
        v5 = rdGetRenterOptions();
        v5 |= 0x100;
        rdSetRenderOptions(v5);
        Video_pVbufIdk = &Video_bufIdk;
LABEL_25:
        sithRender_SetExtraThingRenderFunc(jkPlayer_renderSaberWeaponMesh);
        Video_camera_related();
        stdPalEffects_RefreshPalette();
        v7 = (char*)stdDisplay_GetPalette();
        sithRender_SetPalette(v7);
        jkHudInv_LoadItemRes();
        jkHud_Open();
        if (Main_bMotsCompat) {
            jkHudScope_Open();
            jkHudCameraView_Open();
        }
        jkDev_Open();
        result = 1;
        Video_dword_5528A0 = 0;
        Video_dword_5528A4 = 0;
        Video_dword_5528A8 = 0;
        Video_lastTimeMsec = 0;
        _memcpy(&Video_modeStruct2, &Video_modeStruct, sizeof(Video_modeStruct2));
        Video_bOpened = 1;
    }
    return result;
}