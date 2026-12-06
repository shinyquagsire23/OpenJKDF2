#include "jkGame.h"
#include "Main/stdCapture.h"

#include "General/stdPalEffects.h"
#include "Main/sithMain.h"
#include "Engine/rdroid.h"
#include "Raster/rdCache.h"
#include "Raster/rdZRaster.h"
#include "Engine/sithRender.h"
#include "World/sithWorld.h"
#include "World/jkPlayer.h"
#include "World/sithSector.h"
#include "Win95/Video.h"
#include "Win95/Window.h"
#include "Win95/stdComm.h"
#include "Platform/std3D.h"
#include "Win95/stdDisplay.h"
#include "Main/jkHud.h"
#include "Main/jkHudInv.h"
#include "Main/jkHudScope.h"
#include "Main/jkHudCameraView.h"
#include "Main/jkDev.h"
#include "Main/jkStrings.h"
#include "Main/jkQuakeConsole.h"
#include "Main/jkTouchControls.h"
#include "Engine/rdColormap.h"
#include "Engine/sithCamera.h"
#include "General/stdString.h"

#include "stdPlatform.h"
#include "jk.h"

#if defined(TARGET_TWL)
#include <nds.h>
#endif

int jkGame_Startup()
{
    stdPlatform_Printf("OpenJKDF2: %s\n", __func__);
    
    sithWorld_RegisterTextSectionParser("jk", jkGame_ParseSection);
    jkGame_bInitted = 1;
    return 1;
}

int jkGame_ParseSection(SithWorld* a1, int a2)
{
    return a2 == 0;
}

void jkGame_ForceRefresh()
{
    sithCamera_Close();
    rdCanvas_Free(Video_pCanvas);
#ifdef SDL2_RENDER
    rdCanvas_Free(Video_pCanvasOverlayMap);
#endif
}

void jkGame_Shutdown()
{
    stdPlatform_Printf("OpenJKDF2: %s\n", __func__);
    
    jkGame_bInitted = 0;
}

void jkGame_ScreensizeIncrease()
{
    if ( Video_modeStruct.viewSizeIdx < 0xAu )
    {
        // MOTS added
        if (Main_bMotsCompat) {
            jkHudScope_Close();
            jkHudCameraView_Close();
        }

#ifndef LINUX_TMP
        sithCamera_Close();
        rdCanvas_Free(Video_pCanvas);
        Video_pCanvas = NULL;
#ifdef SDL2_RENDER
        rdCanvas_Free(Video_pCanvasOverlayMap);
        Video_pCanvasOverlayMap = NULL;
#endif
        ++Video_modeStruct.viewSizeIdx;
        Video_camera_related();
#endif
        // MOTS added
        if (Main_bMotsCompat) {
            jkHudScope_Open();
            jkHudCameraView_Open();
        }
    }
}

void jkGame_ScreensizeDecrease()
{
    if ( Video_modeStruct.viewSizeIdx )
    {
        // MOTS added
        if (Main_bMotsCompat) {
            jkHudScope_Close();
            jkHudCameraView_Close();
        }

#ifndef LINUX_TMP
        sithCamera_Close();
        rdCanvas_Free(Video_pCanvas);
        Video_pCanvas = NULL;
#ifdef SDL2_RENDER
        rdCanvas_Free(Video_pCanvasOverlayMap);
        Video_pCanvasOverlayMap = NULL;
#endif
        --Video_modeStruct.viewSizeIdx;
        Video_camera_related();
#endif
        // MOTS added
        if (Main_bMotsCompat) {
            jkHudScope_Open();
            jkHudCameraView_Open();
        }
    }
}

void jkGame_SetDefaultSettings()
{
#ifdef TARGET_DREAMCAST
    // Added: subtitles default on (cutscene voice audio can be unreliable, and
    // the opening cutscene expects them). Overridden by a saved player config.
    jkPlayer_setFullSubtitles = 1;
#else
    jkPlayer_setFullSubtitles = 0;
#endif
    jkPlayer_setDisableCutscenes = 0;
    jkPlayer_setRotateOverlayMap = 1;
    jkPlayer_setDrawStatus = 1;
    jkPlayer_setCrosshair = 0;
    jkPlayer_setSaberCam = 0;
}

int jkGame_Update()
{
    int64_t v0; // rcx
    SithThing *v2; // esi
    int v3; // eax
    flex_d_t v4; // st7
    int result; // eax
    int v6; // [esp+1Ch] [ebp-1Ch]

    static int jkGame_Update_Start = 0;
    static int jkGame_Update_ClearScreen = 0;
    static int jkGame_Update_AdvanceFrame = 0;
    static int jkGame_Update_UpdateCamera = 0;
    static int jkGame_Update_DrawPov = 0;
    static int jkGame_Update_HudDrawn = 0;
    static int jkGame_Update_End = 0;

    jkGame_Update_Start = stdPlatform_GetTimeMsec();

    // HACK HACK HACK: Adjust nearPlane depending on if we're using the scope/camera views
#if defined(SDL2_RENDER) || defined(TARGET_RETRO_HOMEBREW)
    if (sithCamera_g_aCameras[0].rdCamera.pClipFrustum) {
        sithCamera_g_aCameras[0].rdCamera.pClipFrustum->nearPlane = SITHCAMERA_ZNEAR_FIRSTPERSON;

        if (Main_bMotsCompat) {
            if (playerThings[playerThingIdx].actorThing->actorParams.flags & SITH_AF_SCOPEHUD) {
                sithCamera_g_aCameras[0].rdCamera.pClipFrustum->nearPlane = SITHCAMERA_ZNEAR;
            }
            if ((playerThings[playerThingIdx].actorThing->actorParams.flags & SITH_AF_ARACHNID) != 0) {
                sithCamera_g_aCameras[0].rdCamera.pClipFrustum->nearPlane = SITHCAMERA_ZNEAR;
            }
        }
    }
    
#endif

#if defined(SDL2_RENDER) || defined(TARGET_RETRO_HOMEBREW)
    // HACK
    Video_modeStruct.b3DAccel = 1;
#endif

#if !defined(SDL2_RENDER) && !defined(TARGET_RETRO_HOMEBREW)
    if ( Video_modeStruct.Video_8606C0 || Video_modeStruct.geoMode <= 2 )
#endif
#if !defined(TARGET_TWL)
        // DC (like SDL2) composites the whole menu buffer as an overlay, so it must
        // be cleared to the color key each frame or the HUD overlay shows stale
        // content over the 3D scene. TWL skips this (it reads only HUD sub-regions).
        stdDisplay_VBufferFill(Video_pMenuBuffer, Video_fillColor, 0); // Significant delay on TWL
#endif
    jkDev_DrawLog();
    jkHudInv_ClearRects();
    jkHud_ClearRects(0);
    jkGame_Update_ClearScreen = stdPlatform_GetTimeMsec();

    stdPalEffects_UpdatePalette(stdDisplay_GetPalette());
#if !defined(SDL2_RENDER) && !defined(TARGET_RETRO_HOMEBREW)
    if ( Video_modeStruct.b3DAccel )
#endif
        rdSetColorEffects(&stdPalEffects_state.effect);

#if defined(SDL2_RENDER) || defined(TARGET_RETRO_HOMEBREW)
    _memcpy(stdDisplay_masterPalette, sithWorld_g_pCurrentWorld->colormaps->colors, 0x300);
#endif
    rdAdvanceFrame();
    jkGame_Update_AdvanceFrame = stdPlatform_GetTimeMsec();
#ifdef RDRASTER_SOFTWARE_RENDERER
    // Added: render the world 3D through the software (CPU) rasterizer when the r_softwareRenderer
    // cvar is on. Acceleration is set to 0 so rdCache_Flush takes its software branch; the world +
    // weapon draw is redirected into a dedicated full-resolution buffer (presented full-screen by
    // std3D_DrawMenu), keeping Video_menuBuffer as the 640x480-logical HUD overlay composited on top.
    // When the cvar is OFF, none of this runs and the normal hardware (GL) path renders the frame.
    int rdsw_bActive = rdroid_bSoftwareRenderer;
    int rdsw_savedAccel = rdroid_curAcceleration;
    tVBuffer* rdsw_pWorldBuf = NULL;
    tVBuffer* rdsw_pSavedVBuf = NULL;
    tVBuffer* rdsw_pRenderBuf = NULL;
    rdCanvas rdsw_savedCanvas;
    int rdsw_bSavedCanvas = 0;
    // On a hardware->software transition, free the material GL textures the hardware path uploaded:
    // the software rasterizer samples texels from the system-RAM SDL surfaces and never touches VRAM,
    // so those textures are dead weight while SW is active. They re-upload lazily (texture_loaded is
    // reset) if the user switches back to hardware. (UI/HUD textures are a separate cache, untouched.)
    static int rdsw_bWasActive = 0;
    if (rdsw_bActive && !rdsw_bWasActive)
        std3D_PurgeEntireTextureCache();
    rdsw_bWasActive = rdsw_bActive;
    if (rdsw_bActive)
    {
        rdroid_curAcceleration = 0;
        // The world buffer matches the menu buffer dims, so redirecting the canvas at it leaves the
        // canvas geometry unchanged. (std3D_DrawMenu samples only a 640x480 sub-rect of the menu
        // buffer, which is why rendering the world there put it in a corner.)
        rdsw_pWorldBuf = Video_swEnsureWorldBuffer();
        rdsw_pRenderBuf = rdsw_pWorldBuf;
        if (rdsw_pWorldBuf && Video_pCanvas)
        {
            rdsw_savedCanvas = *Video_pCanvas;
            rdsw_bSavedCanvas = 1;
            rdsw_pSavedVBuf = Video_pCanvas->pVBuffer;
            if ((Video_pCanvas->bIdk & 1) && rdsw_pSavedVBuf && rdsw_pSavedVBuf->format.width > 0 && rdsw_pSavedVBuf->format.height > 0)
            {
                int srcW = (int)rdsw_pSavedVBuf->format.width;
                int srcH = (int)rdsw_pSavedVBuf->format.height;
                int dstW = (int)rdsw_pWorldBuf->format.width;
                int dstH = (int)rdsw_pWorldBuf->format.height;
                int swX0 = (Video_pCanvas->xStart * dstW) / srcW;
                int swY0 = (Video_pCanvas->yStart * dstH) / srcH;
                int swX1 = ((Video_pCanvas->widthMinusOne + 1) * dstW) / srcW - 1;
                int swY1 = ((Video_pCanvas->heightMinusOne + 1) * dstH) / srcH - 1;
                rdCanvas_NewEntry(Video_pCanvas, Video_pCanvas->bIdk, rdsw_pWorldBuf, Video_pCanvas->d3d_vbuf, swX0, swY0, swX1, swY1, Video_pCanvas->field_14);
            }
            else
            {
                rdCanvas_NewEntry(Video_pCanvas, 0, rdsw_pWorldBuf, Video_pCanvas->d3d_vbuf, 0, 0, 0, 0, Video_pCanvas->field_14);
            }
            // Clear to fill color (index 0) so untouched pixels present transparent (menu shader
            // discards index 0), matching the per-frame Video_pMenuBuffer fill for the world.
            stdDisplay_VBufferLock(rdsw_pWorldBuf);
            stdDisplay_VBufferFill(rdsw_pWorldBuf, Video_fillColor, 0);
        }
        else
        {
            // No world buffer yet — fall back to the menu buffer (renders into the corner, as before).
            rdsw_pRenderBuf = Video_pMenuBuffer;
            // The software rasterizer writes pixels directly, so the canvas surface must be
            // locked (surface_lock_alloc is NULL otherwise on the accelerated present path).
            stdDisplay_VBufferLock(Video_pMenuBuffer);
        }
#ifdef RDRASTER_SW_ZBUFFER
        // Clear the software depth buffer for the frame BEFORE the world is drawn. This must happen
        // here (not only via std3D_ClearZBuffer) because rdCamera_AdvanceFrame clears JK's software
        // z-buffer by filling canvas->d3d_vbuf on the accel<=0 path, so the std3D hook never fires at
        // scene start — leaving the depth buffer unallocated until DrawPov clears it (hence the world
        // only appeared once a POV weapon existed).
        rdZRaster_BeginFrame(rdsw_pRenderBuf);
#endif
    }
#endif
#if !defined(SDL2_RENDER) && !defined(TARGET_RETRO_HOMEBREW)
    if ( Video_modeStruct.b3DAccel )
#endif
    {
        sithDrawScene();
    }
#if !defined(SDL2_RENDER) && !defined(TARGET_RETRO_HOMEBREW)
    else
    {
        stdDisplay_VBufferLock(Video_pMenuBuffer);
        stdDisplay_VBufferLock(Video_pVbufIdk);
        sithDrawScene();
        stdDisplay_VBufferUnlock(Video_pVbufIdk);
        stdDisplay_VBufferUnlock(Video_pMenuBuffer);
    }
#endif
    jkGame_Update_UpdateCamera = stdPlatform_GetTimeMsec();
#ifdef RDRASTER_SOFTWARE_RENDERER
    // Added: keep acceleration off + the surface locked across DrawPov so the first-person weapon
    // renders through the software path into the menu buffer, exactly as the original did (JK ran
    // the whole frame in software). DrawPov itself calls std3D_ClearZBuffer + RD_ZBUFFER_READ_WRITE
    // (which now also clears the software depth buffer), so the weapon draws in front of the world.
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (!stdCapture_IsActive()) // Added: omit POV weapon during capture
#endif
    jkPlayer_DrawPov();
    if (rdsw_bActive)
    {
        if (rdsw_pWorldBuf && Video_pCanvas)
        {
            stdDisplay_VBufferUnlock(rdsw_pWorldBuf);
            if (rdsw_bSavedCanvas)
                *Video_pCanvas = rdsw_savedCanvas;
            else
                Video_pCanvas->pVBuffer = rdsw_pSavedVBuf; // restore the menu-buffer canvas for the HUD
            Video_swWorldPresentPending = 1;             // world rendered this frame → present it
        }
        else
        {
            stdDisplay_VBufferUnlock(Video_pMenuBuffer);
        }
        rdroid_curAcceleration = rdsw_savedAccel;
    }
#else
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (!stdCapture_IsActive()) // Added: omit POV weapon during capture
#endif
    jkPlayer_DrawPov();
#endif
    jkGame_Update_DrawPov = stdPlatform_GetTimeMsec();

#if 1
    //if (Main_bMotsCompat)
    ++Video_dword_5528A0; // MOTS added
    if ( Main_bDispStats )
    {
        v2 = sithWorld_g_pCurrentWorld->pLocalPlayer;
        //++Video_dword_5528A0; // MOTS removed
        v3 = stdPlatform_GetTimeMsec();
        v0 = v3 - Video_lastTimeMsec;
        Video_dword_5528A8 = v3;
        if ( (unsigned int)(v3 - Video_lastTimeMsec) > 0x3E8 )
        {
            if ( Main_bDispStats )
            {
                v6 = v2->sector->id;
                Video_flt_55289C = (flex_d_t)(Video_dword_5528A0 - Video_dword_5528A4) * 1000.0 / (flex_d_t)v0;
                _sprintf(
                    std_g_genBuffer,
                    "%02.3f (%02d%%)f %3ds %3da %3dz %4dp %3d curSector %3d fo",
                    Video_flt_55289C,
                    (unsigned int)(__int64)((flex_d_t)(unsigned int)jkGame_updateMsecsTotal / (flex_d_t)(int)v0 * 100.0),
                    sithRender_numRenderedSectors,
                    sithRender_geoThingsDrawn,
                    sithRender_nongeoThingsDrawn,
                    rdCache_drawnFaces,
                    v6,
                    sithNet_thingsIdx);
                if ( sithNet_isMulti )
                    _sprintf(&std_g_genBuffer[_strlen(std_g_genBuffer)], " %d m %d b", stdComm_dword_8321F4, stdComm_dword_8321F0);
                jkDev_sub_41FC40(100, std_g_genBuffer);
                v3 = Video_dword_5528A8;
            }
            Video_lastTimeMsec = v3;
            Video_dword_5528A4 = Video_dword_5528A0;
            jkGame_dword_552B5C = 0;
            jkGame_updateMsecsTotal = 0;
            stdComm_dword_8321F0 = 0;
            stdComm_dword_8321F4 = 0;
        }
    }
    else if ( Main_bFrameRate )
    {
        //++Video_dword_5528A0; // MOTS removed
        Video_dword_5528A8 = stdPlatform_GetTimeMsec();
        if ( (unsigned int)(Video_dword_5528A8 - Video_lastTimeMsec) > 1000 )
        {
            v4 = (flex_d_t)(Video_dword_5528A0 - Video_dword_5528A4) * 1000.0 / (flex_d_t)(unsigned int)(Video_dword_5528A8 - Video_lastTimeMsec);
            Video_flt_55289C = v4;
            _sprintf(std_g_genBuffer, "%02.3f", v4);
            jkDev_sub_41FC40(100, std_g_genBuffer);
            Video_lastTimeMsec = Video_dword_5528A8;
            Video_dword_5528A4 = Video_dword_5528A0;
        }
    }
#endif

#if defined(SDL2_RENDER)
    tVBuffer* pOverlayBuffer = Video_pCanvasOverlayMap->pVBuffer;
    stdDisplay_VBufferLock(pOverlayBuffer);
    stdDisplay_VBufferFill(pOverlayBuffer, Video_fillColor, 0);
    stdDisplay_VBufferUnlock(pOverlayBuffer);
#endif

    // MOTS added: scope/security cam overlays
    if (!Main_bMotsCompat) {
        if ( (playerThings[playerThingIdx].actorThing->actorParams.flags & SITH_AF_NOIDLECAMERA) == 0 ) {
            jkHud_Draw();
        }
    }
    else {
        if (playerThings[playerThingIdx].actorThing->actorParams.flags & SITH_AF_SCOPEHUD) {
            jkHudScope_Draw();
        }
        if ((playerThings[playerThingIdx].actorThing->actorParams.flags & SITH_AF_ARACHNID) == 0) {
            if ((playerThings[playerThingIdx].actorThing->actorParams.flags & SITH_AF_NOIDLECAMERA) == 0) {
                jkHud_Draw();
            }
        }
        else {
            jkHudCameraView_Draw();
        }
    }

    jkGame_Update_HudDrawn = stdPlatform_GetTimeMsec();

    jkDev_BlitLogToScreen();
    jkHudInv_Draw();
#if !defined(SDL2_RENDER) && !defined(TARGET_RETRO_HOMEBREW)
    if ( Video_modeStruct.b3DAccel )
        std3D_DrawOverlay();
#endif

    // MOTS added
    /*
    if (Main_bRecord != 0) {
        jkGame_Screenshot();
    }
    */

#if defined(SDL2_RENDER)
    jkQuakeConsole_Render();
#endif

    // Added: on-screen gamepad for touch-only devices. This call site is what
    // scopes the overlay to gameplay -- jkGame_Update only runs while the world
    // is being drawn, so the menus never see it.
    jkTouchControls_Render();

#ifdef RDRASTER_SOFTWARE_RENDERER
    // Software renderer: fold the 2D overlays (HUD + map) into the world buffer so the whole frame is
    // one software image; std3D_DrawMenu then presents just that buffer and skips its menu-overlay quad.
    Video_swCompositeOverlaysIntoWorld();
#endif
#if defined(SDL2_RENDER) || defined(TARGET_RETRO_HOMEBREW)
    std3D_DrawMenu();
#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM) && !defined(RENDER_GL11)
#ifdef OPENJKDF2_ENABLE_CAPTURE
    Window_RenderProbeGameplayFrame(); // Added: capture render probe frame
#endif
#endif
    rdFinishFrame();
#endif

#ifdef RDRASTER_SOFTWARE_RENDERER
    // Added: headless capture for software-renderer bring-up. If OPENJKDF2_AUTOSHOT_MS is
    // set, screenshot the presented frame once after that many ms, then exit.
    {
        const char* pShotMs = getenv("OPENJKDF2_AUTOSHOT_MS");
        if (pShotMs)
        {
            static uint32_t rdsw_shotStartMs = 0;
            uint32_t nowMs = stdPlatform_GetTimeMsec();
            if (!rdsw_shotStartMs)
                rdsw_shotStartMs = nowMs;
            if (nowMs - rdsw_shotStartMs > (uint32_t)atoi(pShotMs))
            {
                const char* pShotPath = getenv("OPENJKDF2_AUTOSHOT_PATH");
                // Capture the presented window (world present + HUD), not the pre-composite scene FBO.
                std3D_ScreenshotWindow(pShotPath ? pShotPath : "sw_autoshot.png");
                stdPlatform_Printf("OPENJKDF2_AUTOSHOT: captured window screenshot, exiting\n");
                exit(0);
            }
        }
    }
#endif

    // MOTS removed
    if ( Video_modeStruct.b3DAccel )
        result = stdDisplay_DDrawGdiSurfaceFlip();
    else
        result = stdDisplay_VBufferCopy(Video_pOtherBuf, Video_pMenuBuffer, 0, 0, 0, 0);
    // end MOTS removed

    // MOTS added
    /*
    if ((Video_modeStruct.Video_motsNew1 != 0) && (Video_modeStruct.b3DAccel == 0)) {
        result = stdDisplay_VBufferCopy(Video_pOtherBuf,Video_pMenuBuffer,0,0,NULL,0);
        return result;
    }
    result = stdDisplay_DDrawGdiSurfaceFlip();
    */

    jkGame_Update_End = stdPlatform_GetTimeMsec();

#if defined(TARGET_TWL)
    int jkGame_Delta_Start_ClearScreen = jkGame_Update_ClearScreen - jkGame_Update_Start;
    int jkGame_Delta_ClearScreen_AdvanceFrame = jkGame_Update_AdvanceFrame - jkGame_Update_ClearScreen;
    int jkGame_Delta_AdvanceFrame_UpdateCamera = jkGame_Update_UpdateCamera - jkGame_Update_AdvanceFrame;
    int jkGame_Delta_UpdateCamera_DrawPov = jkGame_Update_DrawPov - jkGame_Update_UpdateCamera;
    int jkGame_Delta_DrawPov_HudDrawn = jkGame_Update_HudDrawn - jkGame_Update_DrawPov;
    int jkGame_Delta_HudDrawn_End = jkGame_Update_End - jkGame_Update_HudDrawn;
    
    static int last_time_ms = 0;
    int now_ms = stdPlatform_GetTimeMsec();
    int total_delta = now_ms - last_time_ms;
    last_time_ms = now_ms;
    extern int std3D_timeWastedWaitingAround;
    extern int32_t sithRender_g_numVisibleSectors;

    int healthNum = 0;
    int shieldsNum = 0;
    int forceNum = 0;
    int ammoNum = 0;
    int currentItemBin = 0;
    int currentForceBin = 0;
    int bHasSuperShields = 0;
    int bHasSuperWeapon = 0;
    int bHasForceSurge = 0;
    int bHasFieldLight = 0;

    if (sithWorld_g_pCurrentWorld) {
        SithThing* pPlayer = sithWorld_g_pCurrentWorld->pLocalPlayer;
        if ( pPlayer->type == SITH_THING_PLAYER ) {
            healthNum = pPlayer->actorParams.health;
            shieldsNum = (int32_t)sithInventory_GetInventory(pPlayer, SITHBIN_SHIELDS);
            forceNum = (int32_t)sithInventory_GetInventory(pPlayer, SITHBIN_FORCEMANA);
            ammoNum = jkHud_GetWeaponAmmo(pPlayer);

            bHasSuperShields = playerThings[playerThingIdx].bHasSuperShields;
            bHasSuperWeapon = playerThings[playerThingIdx].bHasSuperWeapon;
            bHasForceSurge = playerThings[playerThingIdx].bHasForceSurge;
            bHasFieldLight = sithInventory_IsInventoryActivated(pPlayer, SITHBIN_FIELDLIGHT);
        }
    }

    char resetConsole[16];
    int consoleX, consoleY;
    consoleGetCursor(NULL, &consoleX, &consoleY);
    snprintf(resetConsole, sizeof(resetConsole)-1, "\x1b[%d;%dH\x1b[97m", consoleY, consoleX);
    stdPlatform_Printf("\x1b[0;0H                                \r\x1b[0;0H\x1b[%d;1m%cHLTH %03d \x1b[%d;1m%cSHLD %03d \x1b[39;0m%c\n                               \n", (bHasSuperShields ? 33 : 31), (bHasSuperShields ? '*' : ' '), healthNum, (bHasSuperShields ? 33 : 32), (bHasSuperShields ? '*' : ' '), shieldsNum, (bHasFieldLight ? '*' : ' '));
    stdPlatform_Printf(resetConsole);
    if (ammoNum < 0) {
        stdPlatform_Printf("\x1b[1;0H                                \r\x1b[1;0H\x1b[%d;1m%cAMMO --- \x1b[%d;1m%cMANA %03d   \n                               \n\x1b[39;0m", (bHasSuperWeapon ? 33 : 39), (bHasSuperWeapon ? '*' : ' '), (bHasForceSurge ? 33 : 39), (bHasForceSurge ? '*' : ' '), forceNum);
    }
    else {
        stdPlatform_Printf("\x1b[1;0H                                \r\x1b[1;0H\x1b[33;%dm%cAMMO %03d \x1b[%d;1m%cMANA %03d   \n                               \n\x1b[39;0m", (bHasSuperWeapon ? 1 : 0), (bHasSuperWeapon ? '*' : ' '), ammoNum, (bHasForceSurge ? 33 : 36), (bHasForceSurge ? '*' : ' '), forceNum);
    }
    stdPlatform_Printf("\x1b[6;0H                                \r");
    stdPlatform_Printf("\x1b[5;0H                                \r");
    stdPlatform_Printf("\x1b[4;0H                                \r");
    stdPlatform_Printf("\x1b[3;0H                                \r");
    stdPlatform_Printf("\x1b[2;0H                                \r\x1b[2;0H");
    
    jkDev_UpdateEntries();
    jkDev_PrintfLog();
    stdPlatform_Printf("\x1b[7;0H                                \r");
    stdPlatform_Printf(resetConsole);
    stdPlatform_Printf("\x1b[10;0H                               \rdlt all=%d mn=%d %d wrld=%d\n                               \r pov=%d hud=%d drw=%d wst=%d %d \n                               \n                               \n", total_delta-std3D_timeWastedWaitingAround, sithMain_tickEndMs-sithMain_tickStartMs, jkGame_Delta_ClearScreen_AdvanceFrame, jkGame_Delta_AdvanceFrame_UpdateCamera, jkGame_Delta_UpdateCamera_DrawPov, jkGame_Delta_DrawPov_HudDrawn, jkGame_Delta_HudDrawn_End - std3D_timeWastedWaitingAround, std3D_timeWastedWaitingAround, sithRender_g_numVisibleSectors);
    stdPlatform_Printf(resetConsole);
    stdPlatform_Printf("\x1b[13;0H                               \r");
    stdPlatform_PrintHeapStats();
    stdPlatform_Printf(resetConsole);
    //world=28 drw=15 emu
    //world=48 drw=33 dsi, 33 down to 25 with jank phys?
#endif

    return result;
}

#ifdef SDL2_RENDER
// Added: the shot is taken at the end of the frame, once the HUD and messages are drawn.
static char jkGame_aScreenshotPending[128];
int jkGame_bScreenshotMessage = 0;

void jkGame_ScreenshotFlush()
{
    if (!jkGame_aScreenshotPending[0]) return;
    std3D_Screenshot(jkGame_aScreenshotPending);
    jkGame_aScreenshotPending[0] = 0;
    if (jkGame_bScreenshotMessage)
        jkDev_PrintUniString(jkStrings_GetUniStringWithFallback("GAME_SCREENSHOT"));
    jkGame_bScreenshotMessage = 0;
}

void jkGame_Screenshot()
{
    //stdPlatform_Printf("TODO: Implement screenshots\n");
    char local_80[128];
    int bVar2 = 0;
    do {
        stdString_snprintf(local_80, sizeof(local_80), "SHOT%04d.PNG", Video_dword_5528B0);
        stdFile_t fp = pHS->fileOpen(local_80, "r");
        if (fp == 0) {
            bVar2 = 1;
        }
        else {
            pHS->fileClose(fp);
        }
        Video_dword_5528B0++;
        if (Video_dword_5528B0 > 9999) {
            bVar2 = 1;
        }
    } while (!bVar2);

    // Fixed: was std3D_Screenshot here, mid-frame, which only saw the 3D scene
    stdString_SafeStrCopy(jkGame_aScreenshotPending, local_80, sizeof(jkGame_aScreenshotPending));
}
#endif

void jkGame_Gamma()
{
    int v0; // eax
    char *v1; // eax

    v0 = ++Video_modeStruct.Video_8606A4;
    if ( Video_modeStruct.Video_8606A4 >= 0xAu )
    {
        v0 = 0;
        Video_modeStruct.Video_8606A4 = 0;
    }
    stdDisplay_GammaCorrect3(v0);
#if !defined(SDL2_RENDER) && !defined(TARGET_RETRO_HOMEBREW)
    stdPalEffects_RefreshPalette();
    if ( Video_modeStruct.b3DAccel )
    {
        v1 = stdDisplay_GetPalette();
        sithRender_SetPalette(v1);
    }
#endif
}

void jkGame_PrecalcViewSizes(int width, int height, jkViewSize *aOut)
{
    flex_d_t v5; // st7
    flex_d_t v6; // st6
    flex_t v7; // [esp+4h] [ebp-Ch]
    flex_t v8;
    flex_t widtha; // [esp+14h] [ebp+4h]
    flex_t widthb; // [esp+14h] [ebp+4h]
    flex_t heighta; // [esp+18h] [ebp+8h]

    v5 = (flex_d_t)width;

    widtha = (flex_t)height;
    heighta = widtha;
    v6 = widtha * 0.5;
    widthb = v5 * 0.5;
    v8 = v6;
    v7 = heighta * 0.36000001;
    aOut[10].xMax = widthb;
    aOut[10].yMax = v6;
    aOut[9].xMax = widthb;
    aOut[9].yMax = v8;
    aOut[10].xMin = width;
    aOut[10].yMin = height;
    aOut[9].xMin = width;
    aOut[9].yMin = height;
    aOut[8].xMin = (__int64)(v5 * 0.9375 - -0.5);
    aOut[8].xMax = widthb;
    aOut[8].yMax = v8;
    aOut[8].yMin = (__int64)(heighta * 0.9375 - -0.5);
    aOut[7].xMin = (__int64)(v5 * 0.875 - -0.5);
    aOut[7].xMax = widthb;
    aOut[7].yMax = v8;
    aOut[7].yMin = (__int64)(heighta * 0.875 - -0.5);
    aOut[6].xMin = (__int64)(v5 * 0.8125 - -0.5);
    aOut[6].xMax = widthb;
    aOut[6].yMax = v8;
    aOut[6].yMin = (__int64)(heighta * 0.8125 - -0.5);
    aOut[5].xMin = (__int64)(v5 * 0.71875 - -0.5);
    aOut[5].xMax = widthb;
    aOut[5].yMax = v7;
    aOut[5].yMin = (__int64)(heighta * 0.71875 - -0.5);
    aOut[4].xMin = (__int64)(v5 * 0.625 - -0.5);
    aOut[4].xMax = widthb;
    aOut[4].yMax = v7;
    aOut[4].yMin = (__int64)(heighta * 0.625 - -0.5);
    aOut[3].xMin = (__int64)(v5 * 0.53125 - -0.5);
    aOut[3].xMax = widthb;
    aOut[3].yMax = v7;
    aOut[3].yMin = (__int64)(heighta * 0.53125 - -0.5);
    aOut[2].xMin = (__int64)(v5 * 0.4375 - -0.5);
    aOut[2].xMax = widthb;
    aOut[2].yMax = v7;
    aOut[2].yMin = (__int64)(heighta * 0.4375 - -0.5);
    aOut[1].xMin = (__int64)(v5 * 0.34375 - -0.5);
    aOut[1].xMax = widthb;
    aOut[1].yMax = v7;
    aOut[1].yMin = (__int64)(heighta * 0.34375 - -0.5);
    aOut->xMin = (__int64)(v5 * 0.25 - -0.5);
    aOut->yMin = (__int64)(heighta * 0.25 - -0.5);
    aOut->xMax = widthb;
    aOut->yMax = v7;
}

void jkGame_ddraw_idk_palettes()
{
    if ( Video_bOpened )
    {
        stdDisplay_VBufferFill(Video_pMenuBuffer, Video_fillColor, 0);
        stdDisplay_DDrawGdiSurfaceFlip();
        stdDisplay_ddraw_surface_flip2();
        stdDisplay_VBufferFill(Video_pMenuBuffer, Video_fillColor, 0);
        sithRender_SetPalette(stdDisplay_GetPalette());
    }
}

void jkGame_nullsub_36()
{
    ;
}
