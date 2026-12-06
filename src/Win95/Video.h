#ifndef _WIN95_VIDEO_H
#define _WIN95_VIDEO_H

#include "types.h"
#include "globals.h"

#define Video_Startup_ADDR (0x004018C0)
#define Video_Shutdown_ADDR (0x00401910)
#define Video_SetVideoDesc_ADDR (0x00401940)
#define Video_SwitchToGDI_ADDR (0x00401C10)
#define Video_camera_related_ADDR (0x00401CD0)

int Video_Startup();
void Video_Shutdown();
void Video_SwitchToGDI();
int Video_camera_related();
int Video_SetVideoDesc(const void *color_buf);

// Added: shared presentation viewport and active rdCanvas dimension queries
void Video_GetGameplayViewport(int backbufW, int backbufH, int* outX, int* outY, int* outW, int* outH);
void Video_GetMenuViewport(int containerW, int containerH, flex_t* outX, flex_t* outY, flex_t* outW, flex_t* outH);
void Video_GetSceneRenderSize(int* outW, int* outH);
void Video_GetActiveCanvasSurfaceSize(int* outW, int* outH);

#ifdef SDL2_RENDER
extern rdCanvas* Video_pCanvasOverlayMap;
extern tVBuffer* Video_pOverlayMapBuffer;
extern tVBuffer Video_overlayMapBuffer;

// Added: shared 2D menu / cutscene / HUD subrect & PNG background layout helpers
typedef void (*Video_MenuSubrectEmitFn)(
    flex_t srcX, flex_t srcY, flex_t srcW, flex_t srcH,
    flex_t dstX, flex_t dstY, flex_t scale,
    uint8_t r, uint8_t g, uint8_t b, uint8_t a,
    void* userData
);

void Video_CalcPngMenuBackgroundQuad(
    int presentW, int presentH, int pngW, int pngH,
    flex_t* outX0, flex_t* outY0, flex_t* outX1, flex_t* outY1,
    flex_t* outU0, flex_t* outV0, flex_t* outU1, flex_t* outV1
);
void Video_EmitCutsceneSubrects(int presentW, int presentH, Video_MenuSubrectEmitFn emitFn, void* userData);
void Video_EmitMenuOrHudSubrects(int presentW, int presentH, int bFixHudScale, int bSkipFullHudQuad, Video_MenuSubrectEmitFn emitFn, void* userData);
#endif

#ifdef RDRASTER_SOFTWARE_RENDERER
// Dedicated full-resolution color buffer the software renderer draws the world into (sized to
// Video_menuBuffer, i.e. aspect*960 x 960). Kept SEPARATE from Video_menuBuffer so the world can be
// presented full-screen while the HUD/menu stays the 640x480-logical overlay composited on top
// (std3D_DrawMenu samples only a 640x480 sub-rect of the menu buffer). NULL until first ensured.
extern tVBuffer* Video_pSwWorldBuffer;
// Set by the jkGame_Update software bracket on frames that actually render the world; consumed by
// std3D's full-screen present so stale world frames aren't shown during menus/cutscenes.
extern int Video_swWorldPresentPending;
// Lazily (re)allocate Video_pSwWorldBuffer to match Video_menuBuffer's current dimensions (tracks
// window resize). Returns the buffer, or NULL if the menu buffer isn't ready yet.
tVBuffer* Video_swEnsureWorldBuffer(void);
// Composite the 2D overlays (HUD + overlay map) into the software world buffer so the frame is a
// single software image. Called after the HUD is drawn, before std3D_DrawMenu presents. No-op unless
// the software renderer rendered the world this frame.
void Video_swCompositeOverlaysIntoWorld(void);
#endif

//static void (*Video_camera_related)() = (void*)Video_camera_related_ADDR;

//static void (*Video_Shutdown)() = (void*)Video_Shutdown_ADDR;
//static void (*Video_SwitchToGDI)() = (void*)Video_SwitchToGDI_ADDR;
//static int (*Video_Startup)() = (void*)Video_Startup_ADDR;

#endif // _WIN95_VIDEO_H
