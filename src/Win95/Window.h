#ifndef _WINDOW_H
#define _WINDOW_H

#include "types.h"
#include "globals.h"

#define Window_Main_ADDR (0x0050E750)
#define Window_MessageLoop_ADDR (0x0050E9C0)
#define Window_ShowCursorUnwindowed_ADDR (0x0050EAA0)
#define Window_Fullscreen_ADDR (0x0050EAFD)
#define Window_Show_ADDR (0x0050EB20)
#define Window_sub_50EB30_ADDR (0x0050EB30)
#define Window_AddMsgHandler_ADDR (0x0050EB40)
#define Window_RemoveMsgHandler_ADDR (0x0050EB80)
#define Window_AddDialogHwnd_ADDR (0x0050EBD0)
#define Window_sub_50EC00_ADDR (0x0050EC00)
#define Window_SetDrawHandlers_ADDR (0x0050EC70)
#define Window_GetDrawHandlers_ADDR (0x0050EC90)
#define Window_msg_main_handler_ADDR (0x0050ECB0)

extern int Window_xSize;
extern int Window_ySize;
#ifdef OPENJKDF2_ENABLE_CAPTURE
#ifdef __cplusplus
extern "C" {
#endif
extern int Window_bRenderProbe;
#ifdef __cplusplus
}
#endif
void Window_RenderProbeApplySettings(void);
void Window_RenderProbeGameplayFrame(void);
#endif

int Window_AddMsgHandler(WindowHandler_t a1);
int Window_RemoveMsgHandler(WindowHandler_t a1);
int Window_AddDialogHwnd(HWND a1);
int Window_msg_main_handler(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
int Window_Main(HINSTANCE hInstance, int a2, char *lpCmdLine, int nShowCmd, LPCSTR lpWindowName);
void Window_SetDrawHandlers(WindowDrawHandler_t a1, WindowDrawHandler_t a2);
void Window_GetDrawHandlers(WindowDrawHandler_t *a1, WindowDrawHandler_t *a2);

//static void (*Window_GetDrawHandlers)(int *a1, int *a2) = (void*)Window_GetDrawHandlers_ADDR;
//static void (*Window_SetDrawHandlers)(int a1, int a2) = (void*)Window_SetDrawHandlers_ADDR;

//static int (*_Window_msg_main_handler)(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam) = (void*)Window_msg_main_handler_ADDR;

// Added
int Window_DefaultHandler(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam, void* unused);

enum WindowFullscreenMode_e {
    WINDOW_MODE_WINDOWED = 0,
    WINDOW_MODE_BORDERLESS = 1,
    WINDOW_MODE_FULLSCREEN = 2,
};

typedef struct WindowDisplayMode {
    int w;
    int h;
    int hz;
} WindowDisplayMode;

extern int Window_isHiDpi;
extern int Window_isFullscreen;
extern int Window_fullscreenMode;
extern int Window_resW;
extern int Window_resH;
extern int Window_resHz;
extern int Window_rMode;
extern int Window_rWidth;
extern int Window_rHeight;
void Window_SetHiDpi(int val);
void Window_SetFullscreen(int val);
void Window_SetFullscreenMode(int mode);
void Window_SetResolution(int w, int h, int hz);
void Window_ApplyVideoCvars(void);
void Window_GetMenuBufferSize(int bGameplay, uint32_t* outW, uint32_t* outH);
void Window_GetWindowSizePoints(int* outW, int* outH);
int Window_EnumDisplayModes(WindowDisplayMode* outModes, int maxModes, int includeHz);


extern stdControlAxisValue_t Window_lastXRel;
extern stdControlAxisValue_t Window_lastYRel;
#ifdef SDL2_RENDER
void Window_ClearMouseMotion(void);
#endif
extern int Window_lastSampleMs;
extern int Window_bMouseLeft;
extern int Window_bMouseRight;
extern int Window_mouseWheelY;
extern int Window_mouseWheelX;
extern int Window_bShouldPopSteamKeyboard;
extern int Window_bNeedsKeyboardFixed;

#if !defined(SDL2_RENDER) && defined(WIN32)
//static int (*Window_ShowCursorUnwindowed)(int a1) = (void*)Window_ShowCursorUnwindowed_ADDR;
//static int (*Window_MessageLoop)() = (void*)Window_MessageLoop_ADDR;
//static int (*Window_AddMsgHandler)(WindowHandler_t handler) = (void*)Window_AddMsgHandler_ADDR;
//static int (*Window_RemoveMsgHandler)(WindowHandler_t handler) = (void*)Window_RemoveMsgHandler_ADDR;
#else
int Window_Main_Linux(int argc, char** argv);
//int Window_AddMsgHandler(WindowHandler_t a1);
//int Window_RemoveMsgHandler(WindowHandler_t a1);
int Window_ShowCursorUnwindowed(int a1);
int Window_MessageLoop();
void Window_SdlUpdate();
void Window_SdlUpdateModal(); // Added (DroidWorks): pump one frame from a nested modal loop
void Window_SdlVblank();
void Window_RecreateSDL2Window();
#endif

#endif // _WINDOW_H
