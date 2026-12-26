#include "Window.h"

#include "Win95/stdGdi.h"
#include "Platform/std3D.h"
#include "Main/Main.h"
#include "Main/jkMain.h"
#include "Main/jkGame.h"
#include "Engine/rdroid.h"
#include "Gui/jkGUI.h"
#include "Gui/jkGUIRend.h"
#include "Win95/stdDisplay.h"
#include "World/jkPlayer.h"
#include "Platform/stdControl.h"
#include "stdPlatform.h"
#include "Devices/sithConsole.h"
#include "Devices/sithControl.h"
#include "Platform/wuRegistry.h"
#include "Main/jkQuakeConsole.h"
#include "Main/jkTouchControls.h"

#include "Dw/dwMain.h"

#include "jk.h"

#ifdef ARCH_WASM
#include <emscripten.h>
#endif

#ifdef SDL2_RENDER

#include <fcntl.h> 
#include <stdio.h>
#ifndef _WIN32
#include <unistd.h>
#endif //!_WIN32

#if !defined(WIN64_MINGW) && !defined(_WIN32)
#include <sys/ioctl.h>
#include <sys/select.h>
#include <termios.h>
#else
#include <conio.h>
#endif
//#include <stropts.h>

#include "SDL2_helper.h"

#ifdef TARGET_IOS
#include "Platform/iOS/iosAngle.h"
#define SDL_GL_SwapWindow(pWindow)          iosAngle_SwapBuffers()
#define SDL_GL_SetSwapInterval(interval)    iosAngle_SetSwapInterval(interval)
#define SDL_GL_DestroyContext(pContext)     iosAngle_DestroyContext()
#define SDL_GL_MakeCurrent(pWindow, pCtx)   ((void)0)
#endif

#include <string.h>

//#include <GL/glew.h>
#ifndef MACOS
//#include <GL/gl.h>
#endif
#include "Win95/Video.h"

#if defined(MACOS)
#include <stdbool.h>
#import <Carbon/Carbon.h>
#endif

extern int Window_xPos, Window_yPos;
#endif // SDL2_RENDER

int Window_xSize = WINDOW_DEFAULT_WIDTH;
int Window_ySize = WINDOW_DEFAULT_HEIGHT;
static int Window_screenXSize = WINDOW_DEFAULT_WIDTH;
static int Window_screenYSize = WINDOW_DEFAULT_HEIGHT;
int Window_isHiDpi = 0;
int Window_isFullscreen = 0;
int Window_fullscreenMode = WINDOW_MODE_WINDOWED;
int Window_resW = 0;
int Window_resH = 0;
int Window_resHz = 0;
int Window_rMode = -2; // idTech3/ioquake3 r_mode: -2 = Auto, -1 = Custom (r_width x r_height), 0..11 = standard modes
int Window_rWidth = 0;
int Window_rHeight = 0;
int Window_needsRecreate = 0;

// Standard idTech3 / ioquake3 r_mode resolution table
static const int Window_aRModes[][2] = {
    {320, 240},   // 0
    {400, 300},   // 1
    {512, 384},   // 2
    {640, 480},   // 3
    {800, 600},   // 4
    {960, 720},   // 5
    {1024, 768},  // 6
    {1152, 864},  // 7
    {1280, 1024}, // 8
    {1600, 1200}, // 9
    {2048, 1536}, // 10
    {856, 480},   // 11
};
#define WINDOW_NUM_RMODES ((int)(sizeof(Window_aRModes) / sizeof(Window_aRModes[0])))
int Window_bShouldPopSteamKeyboard = 0;
#ifdef OPENJKDF2_ENABLE_CAPTURE
int Window_bRenderProbe = 0;
#endif

void Window_SetHiDpi(int val)
{
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) return;
#endif
    if (Window_isHiDpi != val)
    {
        Window_isHiDpi = val;

        Window_needsRecreate = 1;
    }

    wuRegistry_SaveBool("Window_isHiDpi", Window_isHiDpi);
}

void Window_SetFullscreenMode(int mode)
{
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) return;
#endif
    if (mode < WINDOW_MODE_WINDOWED || mode > WINDOW_MODE_FULLSCREEN)
        mode = WINDOW_MODE_WINDOWED;

    int isFs = (mode != WINDOW_MODE_WINDOWED) ? 1 : 0;
    if (Window_fullscreenMode != mode || Window_isFullscreen != isFs)
    {
        if (Window_isFullscreen && !isFs) {
            if (Window_resW > 0 && Window_resH > 0) {
                Window_xSize = Window_resW;
                Window_ySize = Window_resH;
                Window_screenXSize = Window_resW;
                Window_screenYSize = Window_resH;
            }
            else {
                Window_xSize = WINDOW_DEFAULT_WIDTH;
                Window_ySize = WINDOW_DEFAULT_HEIGHT;
                Window_screenXSize = WINDOW_DEFAULT_WIDTH;
                Window_screenYSize = WINDOW_DEFAULT_HEIGHT;
            }
#ifdef SDL2_RENDER
            Window_xPos = SDL_WINDOWPOS_CENTERED;
            Window_yPos = SDL_WINDOWPOS_CENTERED;
#endif
        }

        Window_fullscreenMode = mode;
        Window_isFullscreen = isFs;
        Window_needsRecreate = 1;
    }

    wuRegistry_SaveInt("Window_fullscreenMode", Window_fullscreenMode);
    wuRegistry_SaveBool("Window_isFullscreen", Window_isFullscreen);
}

void Window_SetFullscreen(int val)
{
    Window_SetFullscreenMode(val ? WINDOW_MODE_BORDERLESS : WINDOW_MODE_WINDOWED);
}

void Window_SetResolution(int w, int h, int hz)
{
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) return;
#endif
    if (w <= 0 || h <= 0) {
        w = 0;
        h = 0;
        hz = 0;
    }
    if (hz < 0)
        hz = 0;

    if (Window_resW != w || Window_resH != h || Window_resHz != hz)
    {
        Window_resW = w;
        Window_resH = h;
        Window_resHz = hz;

        if (Window_fullscreenMode == WINDOW_MODE_WINDOWED) {
            if (w > 0 && h > 0) {
                Window_xSize = w;
                Window_ySize = h;
                Window_screenXSize = w;
                Window_screenYSize = h;
            }
            else {
                Window_xSize = WINDOW_DEFAULT_WIDTH;
                Window_ySize = WINDOW_DEFAULT_HEIGHT;
                Window_screenXSize = WINDOW_DEFAULT_WIDTH;
                Window_screenYSize = WINDOW_DEFAULT_HEIGHT;
            }
        }
        Window_needsRecreate = 1;
    }

    // Keep r_mode / r_width / r_height synchronized with the active resolution
    Window_rWidth = w;
    Window_rHeight = h;
    if (w == 0 && h == 0) {
        Window_rMode = -2;
    }
    else {
        int matched = -1;
        for (int i = 0; i < WINDOW_NUM_RMODES; i++) {
            if (Window_aRModes[i][0] == w && Window_aRModes[i][1] == h) {
                matched = i;
                break;
            }
        }
        Window_rMode = matched;
    }

    wuRegistry_SaveInt("Window_resW", Window_resW);
    wuRegistry_SaveInt("Window_resH", Window_resH);
    wuRegistry_SaveInt("Window_resHz", Window_resHz);
}

void Window_ApplyVideoCvars(void)
{
    int w = 0;
    int h = 0;
    int requestedMode = Window_rMode;

    if (requestedMode == -2) {
        w = 0;
        h = 0;
    }
    else if (requestedMode == -1) {
        if (Window_rWidth <= 0 || Window_rHeight <= 0)
            return;
        w = Window_rWidth;
        h = Window_rHeight;
    }
    else if (requestedMode >= 0 && requestedMode < WINDOW_NUM_RMODES) {
        w = Window_aRModes[requestedMode][0];
        h = Window_aRModes[requestedMode][1];
    }
    else {
        return;
    }

    int hz = (w == Window_resW && h == Window_resH) ? Window_resHz : 0;
    Window_SetResolution(w, h, hz);
    Window_rMode = requestedMode;
}

void Window_GetWindowSizePoints(int* outW, int* outH)
{
    int w = Window_screenXSize > 0 ? Window_screenXSize : WINDOW_DEFAULT_WIDTH;
    int h = Window_screenYSize > 0 ? Window_screenYSize : WINDOW_DEFAULT_HEIGHT;
    if (outW) *outW = w;
    if (outH) *outH = h;
}

void Window_GetMenuBufferSize(int bGameplay, uint32_t* outW, uint32_t* outH)
{
    int presentW = 640, presentH = 480;
    if (bGameplay)
        Video_GetSceneRenderSize(&presentW, &presentH);
    else
        stdDisplay_GetPresentSize(&presentW, &presentH);
    uint32_t baseW = (uint32_t)presentW;
    uint32_t baseH = (uint32_t)presentH;

    uint32_t newW = baseW;
    uint32_t newH = baseH;
    if (baseH > 0) {
        newW = (uint32_t)((flex_t)baseW * ((480.0 * 2.0) / (flex_t)baseH) + 0.5);
        newH = 480 * 2;
    }

    if (newW > baseW) {
        newW = baseW;
        newH = baseH;
    }

    if (newW < 640 || newH < 480) {
        if (baseW > 0 && baseH > 0) {
            if ((uint64_t)baseW * 480 >= (uint64_t)baseH * 640) {
                newH = 480;
                newW = (uint32_t)((flex_t)baseW * (480.0 / (flex_t)baseH) + 0.5);
            }
            else {
                newW = 640;
                newH = (uint32_t)((flex_t)baseH * (640.0 / (flex_t)baseW) + 0.5);
            }
        }
        else {
            newW = 640;
            newH = 480;
        }
    }

    if (outW) *outW = newW;
    if (outH) *outH = newH;
}

int Window_EnumDisplayModes(WindowDisplayMode* outModes, int maxModes, int includeHz)
{
    int count = 0;
    if (!outModes || maxModes <= 0)
        return 0;

    // Entry 0 is always Auto
    outModes[count].w = 0;
    outModes[count].h = 0;
    outModes[count].hz = 0;
    count++;

#ifdef SDL2_RENDER
    extern SDL_Window* displayWindow;
    SDL_DisplayID displayID = displayWindow ? SDL_GetDisplayForWindow(displayWindow) : 0;
    if (!displayID)
        displayID = SDL_GetPrimaryDisplay();
    if (displayID)
    {
        int numModes = 0;
        SDL_DisplayMode** modes = SDL_GetFullscreenDisplayModes(displayID, &numModes);
        if (modes)
        {
            for (int i = 0; i < numModes && count < maxModes; i++)
            {
                SDL_DisplayMode* m = modes[i];
                if (!m || m->w <= 0 || m->h <= 0)
                    continue;
                int hz = includeHz ? (int)(m->refresh_rate + 0.5f) : 0;
                int dup = 0;
                for (int j = 1; j < count; j++)
                {
                    if (outModes[j].w == m->w && outModes[j].h == m->h && (!includeHz || outModes[j].hz == hz))
                    {
                        dup = 1;
                        break;
                    }
                }
                if (!dup)
                {
                    outModes[count].w = m->w;
                    outModes[count].h = m->h;
                    outModes[count].hz = hz;
                    count++;
                }
            }
            SDL_free(modes);
        }
    }

    // Ensure classic 4:3 / 5:4 resolutions are always available in Windowed and Borderless Fullscreen modes.
    if (!includeHz)
    {
        static const int classicModes[][2] = {
            {640, 480},
            {800, 600},
            {1024, 768},
            {1280, 1024},
        };
        for (size_t i = 0; i < sizeof(classicModes) / sizeof(classicModes[0]) && count < maxModes; i++)
        {
            int cw = classicModes[i][0];
            int ch = classicModes[i][1];
            int dup = 0;
            for (int j = 1; j < count; j++)
            {
                if (outModes[j].w == cw && outModes[j].h == ch)
                {
                    dup = 1;
                    break;
                }
            }
            if (!dup)
            {
                outModes[count].w = cw;
                outModes[count].h = ch;
                outModes[count].hz = 0;
                count++;
            }
        }
    }
#endif
    return count;
}

//static wm_handler Window_ext_handlers[16] = {0};

int Window_AddMsgHandler(WindowHandler_t a1)
{
    int i = 0;

    // Added: no duplicates
    for (i = 0; i < 16; i++)
    {
        if (Window_ext_handlers[i].exists && Window_ext_handlers[i].handler == a1)
            return 1;
    }

    for (i = 0; i < 16; i++)
    {
        if ( !Window_ext_handlers[i].exists )
            break;
    }
    
    // Added: no OOB
    if (i >= 16) return 1;

    Window_ext_handlers[i].handler = a1;
    Window_ext_handlers[i].exists = 1;
    ++g_handler_count;
    return 1;
}

int Window_RemoveMsgHandler(WindowHandler_t a1)
{
    int i = 0;

    // Added: the original would still decrement on missing handlers
    for (i = 0; i < 16; i++)
    {
        if ( Window_ext_handlers[i].handler == a1 )
        {
            Window_ext_handlers[i].handler = 0;
            Window_ext_handlers[i].exists = 0;
            g_handler_count -= 1; // doing g_handler_count-- changes behavior???
            return 1;
        }
    }

    return 1;
}

int Window_AddDialogHwnd(HWND a1)
{
    int v1; // eax

    v1 = g_thing_two_some_dialog_count;
    if ( (unsigned int)g_thing_two_some_dialog_count >= 0x10 )
        return 0;
    Window_aDialogHwnds[g_thing_two_some_dialog_count] = a1;
    g_thing_two_some_dialog_count = v1 + 1;
    return 1;
}

#if !defined(SDL2_RENDER) && defined(WIN32)
#define dword_855E98 (*(int*)0x855E98)
#define dword_855DE4 (*(int*)0x855DE4)
#else
static int dword_855E98 = 0;
static int dword_855DE4 = 0;
#endif // SDL2_RENDER

int Window_msg_main_handler(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam)
{
    int handler_count; // ebx
    struct wm_handler *ext_handler; // esi
    DWORD dwProcessId; // [esp+10h] [ebp-8h] BYREF
    LRESULT v10; // [esp+14h] [ebp-4h] BYREF

    switch ( Msg )
    {
        case WM_CREATE:
            g_app_active = 0;
            g_window_active = 0;
            break;
        case WM_DESTROY:
            g_window_not_destroyed = 0;
            Main_Shutdown();
            break;
        case WM_ACTIVATE:
            if ( (uint16_t)wParam == 2 || (uint16_t)wParam == 1 )// WA_ACTIVE or WA_CLICKACTIVE
            {
                g_window_active = 1;
                if ( dword_855E98 )
                {
                    dword_855E98 = 0;
                    if ( Window_setCooperativeLevel )
                        Window_setCooperativeLevel(0);
                }
#ifdef WIN32_BLOBS
                jk_SetFocus(g_hWnd);
#endif
            }
            else
            {
                if ( dword_855DE4 == 1 && g_window_not_destroyed && g_app_active && !dword_855E98 )
                {
                    dwProcessId = 0;
                    lParam = 1;
                    if ( lParam )
                    {
#ifdef WIN32_BLOBS
                        jk_GetWindowThreadProcessId((HWND)lParam, (LPDWORD)&lParam);
                        jk_GetWindowThreadProcessId(hWnd, &dwProcessId);
#endif
                    }
                    if ( dwProcessId == lParam )
                    {
                        dword_855E98 = 1;
                        if ( Window_drawAndFlip )
                            Window_drawAndFlip(0);
                    }
                }
                g_window_active = 0;
            }
            break;
        case WM_ACTIVATEAPP:
            g_app_active = wParam != 0;
            break;
        default:
            break;
    }

    if ( !g_app_active || (g_app_suspended = 1, !g_window_active) )
        g_app_suspended = 0;
    handler_count = 0;

    if ( g_handler_count <= 0 )
        return Window_DefaultHandler(hWnd, Msg, wParam, lParam, NULL);

    for ( ext_handler = Window_ext_handlers; !ext_handler->exists || !ext_handler->handler(hWnd, Msg, wParam, lParam, &v10); ++ext_handler )
    {
        if ( ++handler_count >= g_handler_count )
            return Window_DefaultHandler(hWnd, Msg, wParam, lParam, NULL);
    }
    return v10;
}

#if !defined(SDL2_RENDER) && defined(WIN32)

int Window_Main(HINSTANCE hInstance, int a2, char *lpCmdLine, int nShowCmd, LPCSTR lpWindowName)
{
    int result;
    WNDCLASSEXA wndClass;
    MSG msg;

    g_handler_count = 0;
    g_thing_two_some_dialog_count = 0;
    g_should_exit = 0;
    g_window_not_destroyed = 0;
    g_hInstance = hInstance;
    g_nShowCmd = nShowCmd;

    wndClass.cbSize = 48;
    wndClass.hInstance = hInstance;
    wndClass.lpszClassName = "wKernel";
    wndClass.lpszMenuName = 0;
    wndClass.lpfnWndProc = Window_msg_main_handler;
    wndClass.style = 3;
    wndClass.hIcon = jk_LoadIconA(hInstance, "APPICON");
    if ( !wndClass.hIcon )
        wndClass.hIcon = jk_LoadIconA(0, (void*)32512);
    wndClass.hIconSm = jk_LoadIconA(hInstance, "APPICON");
    if ( !wndClass.hIconSm )
        wndClass.hIconSm = jk_LoadIconA(0, (void*)32512);
    wndClass.hCursor = jk_LoadCursorA(0, (void*)0x7F00);
    wndClass.cbClsExtra = 0;
    wndClass.cbWndExtra = 0;
    wndClass.hbrBackground = jk_GetStockObject(4);

    if (jk_RegisterClassExA(&wndClass))
    {
        if ( jk_FindWindowA("wKernel", lpWindowName) )
            jk_exit(-1);

        uint32_t hres = jk_GetSystemMetrics(1);
        uint32_t vres = jk_GetSystemMetrics(0);
        g_hWnd = jk_CreateWindowExA(0x40000u, "wKernel", lpWindowName, 0x90000000, 0, 0, vres, hres, 0, 0, hInstance, 0);

        if (g_hWnd)
        {
            g_hInstance = hInstance;
            jk_ShowWindow(g_hWnd, 1);
            jk_UpdateWindow(g_hWnd);
        }
    }

    stdGdi_SetHwnd(g_hWnd);
    stdGdi_SetHInstance(g_hInstance);
    jk_InitCommonControls();

    g_855E8C = 2 * jk_GetSystemMetrics(32);
    uint32_t metrics_32 = jk_GetSystemMetrics(32);
    g_855E90 = jk_GetSystemMetrics(15) + 2 * metrics_32;
    result = Main_Startup(lpCmdLine);

    if (!result) return result;

    
    g_window_not_destroyed = 1;

    while (1)
    {
        if (jk_PeekMessageA(&msg, 0, 0, 0, 0))
        {
            if (!jk_GetMessageA(&msg, 0, 0, 0))
            {
                result = msg.wParam;
                g_should_exit = 1;
                break;
            }

            uint32_t some_cnt = 0;
            if (g_thing_two_some_dialog_count > 0)
            {
#if 0
                v16 = &thing_three;
                do
                {
                    //TODO if ( jk_IsDialogMessageA(*v16, &msg) )
                    //  break;
                    ++some_cnt;
                    ++v16;
                }
                while ( some_cnt < g_thing_two_some_dialog_count );
#endif
            }

            if (some_cnt == g_thing_two_some_dialog_count)
            {
                jk_TranslateMessage(&msg);
                jk_DispatchMessageA(&msg);
            }

            if (!jk_PeekMessageA(&msg, 0, 0, 0, 0))
            {
                result = 0;
                if ( g_should_exit )
                    return result;
            }
        }

        //if (user32->stopping) break;

        jkMain_GuiAdvance();
    }

    return result;
}

int Window_DefaultHandler(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam, void* unused)
{
    return DefWindowProcA(hWnd, Msg, wParam, lParam);
}

#endif

#ifdef SDL2_RENDER

SDL_Window* displayWindow = NULL;
SDL_Event event;
SDL_GLContext glWindowContext;
static int Window_bHeadlessStartup = 0;
#ifdef OPENJKDF2_ENABLE_CAPTURE
#include "Win95/RenderProbe.h"
#include <sys/stat.h>
static RenderProbeOptions Window_probe;
static uint64_t Window_probeStarted, Window_probeGameplayStarted;
static int Window_probeFrames, Window_probeCapture;

void Window_RenderProbeApplySettings(void)
{
    if (!Window_bRenderProbe) return;
    jkPlayer_enableBloom = Window_probe.bloom;
    jkPlayer_enableSSAO = Window_probe.ssao;
    jkPlayer_enableVsync = 0;
#ifdef RDRASTER_SOFTWARE_RENDERER
    rdroid_bSoftwareRenderer = 0;
#endif
    Window_isFullscreen = Window_isHiDpi = 0;
    Window_bShouldPopSteamKeyboard = Window_bNeedsKeyboardFixed = 0;
}

void Window_RenderProbeGameplayFrame(void)
{
#ifdef STD3D_SUPPORTS_CAPTURE
    if (!Window_bRenderProbe || g_should_exit) return;
    uint64_t now = SDL_GetTicks();
    if (!Window_probeGameplayStarted) Window_probeGameplayStarted = now;
    if (now - Window_probeGameplayStarted < (uint64_t)Window_probe.delayMs) return;
    ++Window_probeFrames;
    int target = ((Window_probeCapture + 1) * Window_probe.frames + 2) / 3;
    if (Window_probeFrames < target) return;
    char filename[768];
    snprintf(filename, sizeof(filename), "%s/frame-%06d.png", Window_probe.output, Window_probeFrames);
    extern int std3D_RenderProbeCapture(const char*, int, int, int);
    if (!std3D_RenderProbeCapture(filename, Window_probe.width, Window_probe.height, Window_probeFrames)) {
        fprintf(stderr, "RENDERPROBE_FAILED capture frame=%d\n", Window_probeFrames);
        exit(3);
    }
    ++Window_probeCapture;
    if (Window_probeCapture == 3) {
        printf("RENDERPROBE_COMPLETE frames=%d captures=3 elapsed_ms=%llu\n", Window_probeFrames, (unsigned long long)(now-Window_probeGameplayStarted));
        fflush(stdout);
        g_should_exit = 1;
    }
#endif
}

#endif

stdControlAxisValue_t Window_lastXRel = 0;
stdControlAxisValue_t Window_lastYRel = 0;
int Window_lastSampleTime = 0;
int Window_lastSampleMs = 0;
int Window_bMouseLeft = 0;
int Window_bMouseRight = 0;
int Window_resized = 0;
int Window_mouseX = 0;
int Window_mouseY = 0;
int Window_mouseWheelX = 0;
int Window_mouseWheelY = 0;
int Window_lastMouseX = 0;
int Window_lastMouseY = 0;
int Window_xPos = SDL_WINDOWPOS_CENTERED;
int Window_yPos = SDL_WINDOWPOS_CENTERED;
int last_jkGame_isDDraw = 0;
#ifdef QUAKE_CONSOLE
int last_jkQuakeConsole_bOpen = 0;
#endif
int Window_menu_mouseX = 0;
int Window_menu_mouseY = 0;

// map raw SDL window coords into the letterboxed 640x480 canvas via shared Video_GetMenuViewport.
static void Window_TranslateMouseToCanvas(int rawX, int rawY, int* pOutX, int* pOutY)
{
    if (!jkGame_isDDraw)
    {
        flex_t menu_x = 0.0, menu_y = 0.0, menu_w = 640.0, menu_h = 480.0;
        Video_GetMenuViewport(Window_screenXSize, Window_screenYSize, &menu_x, &menu_y, &menu_w, &menu_h);

        *pOutX = (menu_w > 0.0) ? (int)((((flex_t)rawX - menu_x) / menu_w) * 640.0) : 0;
        *pOutY = (menu_h > 0.0) ? (int)((((flex_t)rawY - menu_y) / menu_h) * 480.0) : 0;
    }
    else
    {
        *pOutX = rawX;
        *pOutY = rawY;
    }

    if (*pOutX < 0)
        *pOutX = 0;
    if (*pOutY < 0)
        *pOutY = 0;
}

void Window_ClearMouseMotion(void)
{
    sithControl_ClearPendingTurn();
    Window_lastXRel = 0;
    Window_lastYRel = 0;
    stdControl_aAxisStates[AXIS_MOUSE_X] = 0;
    stdControl_aAxisStates[AXIS_MOUSE_Y] = 0;
}

void Window_HandleMouseMove(SDL_MouseMotionEvent *event)
{
    int x = (int)event->x;
    int y = (int)event->y;

    Window_lastMouseX = Window_mouseX;
    Window_lastMouseY = Window_mouseY;

    Window_TranslateMouseToCanvas(x, y, &Window_mouseX, &Window_mouseY);

    if (jkQuakeConsole_bOpen) return; // Hijack all input to console

    uint32_t pos = ((Window_mouseX) & 0xFFFF) | (((Window_mouseY) << 16) & 0xFFFF0000);
    
    // event->timestamp is nanoseconds as of SDL3 (was milliseconds); convert to
    // milliseconds to keep Window_lastSampleTime's units (set from SDL_GetTicks()).
    Window_lastSampleMs = (int)(event->timestamp / 1000000) - Window_lastSampleTime;
    //Window_lastSampleTime = event->timestamp;
    Window_lastXRel += (stdControlAxisValue_t)event->xrel;
    Window_lastYRel += (stdControlAxisValue_t)event->yrel;

    Window_msg_main_handler(g_hWnd, WM_MOUSEMOVE, 0, pos);
}

int jkCutscene_wasPaused = 0;
int jkGame_wasDDraw = 0;
int Window_bNeedsKeyboardFixed = 0;
void Window_HandleWindowEvent(SDL_Event* event)
{
    // SDL3 flattened window sub-events into top-level SDL_EVENT_WINDOW_* types
    // (no more nested event->window.event); this dispatches on event->type,
    // called for the whole SDL_EVENT_WINDOW_FIRST..LAST range.
    switch (event->type)
    {
        case SDL_EVENT_WINDOW_SHOWN:
#ifdef MACOS
            {
                static int bMacosOnlyOncePerProcessLifetimeTriggerTheStupidDylibLoad = 0;
                if (!bMacosOnlyOncePerProcessLifetimeTriggerTheStupidDylibLoad)
                {
                    CGEventRef ref = CGEventCreateKeyboardEvent(NULL, 0x72 /* help */, 1);
                    CGEventSetFlags( ref, kCGEventFlagMaskNumericPad );
                    CGEventSetFlags( ref, kCGEventFlagMaskSecondaryFn );
                    CGEventPost(kCGHIDEventTap, ref);
                    CFRelease(ref);
                    bMacosOnlyOncePerProcessLifetimeTriggerTheStupidDylibLoad = 1;
                }
            }
#endif
            //printf("Window %d shown", event->window.windowID);
            break;
        case SDL_EVENT_WINDOW_HIDDEN:
            //printf("Window %d hidden", event->window.windowID);
            break;
        case SDL_EVENT_WINDOW_EXPOSED:
            if (jkGuiRend_IsMenuActive())
                jkGuiRend_InvalidateGdi();
            //printf("Window %d exposed", event->window.windowID);
            break;
        case SDL_EVENT_WINDOW_MOVED:
            /*printf("Window %d moved to %d,%d",
                    event->window.windowID, event->window.data1,
                    event->window.data2);*/
            Window_xPos = event->window.data1;
            Window_yPos = event->window.data2;
            break;
        case SDL_EVENT_WINDOW_RESIZED:
        case SDL_EVENT_WINDOW_PIXEL_SIZE_CHANGED:
            if (Window_xSize != event->window.data1 || Window_ySize != event->window.data2)
                Window_resized = 1;

            //Window_xSize = event->window.data1;
            //Window_ySize = event->window.data2;
            SDL_GetWindowSizeInPixels(displayWindow, &Window_xSize, &Window_ySize);
            SDL_GetWindowSize(displayWindow, &Window_screenXSize, &Window_screenYSize);

            if (Window_xSize < 640) Window_xSize = 640;
            if (Window_ySize < 480) Window_ySize = 480;
            //printf("%u %u\n", Window_xSize, Window_ySize);
            break;
        case SDL_EVENT_WINDOW_MINIMIZED:
            stdPlatform_Printf("Window %d minimized", event->window.windowID);

            // HACK: Cutscene audio gets messed up when multitasking on Android :/
#ifdef TARGET_ANDROID
            stdPlatform_Printf("SDL_EVENT_WINDOW_MINIMIZED");
            jkCutscene_wasPaused = jkCutscene_55AA54 && jkCutscene_isRendering && std3D_IsReady();
            jkGame_wasDDraw = jkGame_isDDraw;
            if (std3D_IsReady() && jkCutscene_isRendering && !jkCutscene_wasPaused) {
                stdPlatform_Printf("Pause cutscene...\n");
                Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_SPACE, 0);
                Window_msg_main_handler(g_hWnd, WM_CHAR, VK_SPACE, 0);
            }
            else if (std3D_IsReady() && jkGame_isDDraw) {
                stdPlatform_Printf("Pause game...\n");
                Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_ESCAPE, 0);
                Window_msg_main_handler(g_hWnd, WM_CHAR, VK_ESCAPE, 0);
            }
#endif
            break;
        case SDL_EVENT_WINDOW_MAXIMIZED:
            stdPlatform_Printf("Window %d maximized", event->window.windowID);
            break;
        case SDL_EVENT_WINDOW_RESTORED:
            stdPlatform_Printf("Window %d restored", event->window.windowID);

            // HACK: Cutscene audio gets messed up when multitasking on Android :/
#ifdef TARGET_ANDROID
            stdPlatform_Printf("SDL_EVENT_WINDOW_RESTORED");
            if (std3D_IsReady() && jkCutscene_isRendering && !jkCutscene_wasPaused) {
                stdPlatform_Printf("Play cutscene...\n");
                Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_SPACE, 0);
                Window_msg_main_handler(g_hWnd, WM_CHAR, VK_SPACE, 0);
            }
            else if (std3D_IsReady() && !jkGame_isDDraw && jkGame_wasDDraw) {
                stdPlatform_Printf("Resume game...\n");
                Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_ESCAPE, 0);
                Window_msg_main_handler(g_hWnd, WM_CHAR, VK_ESCAPE, 0);
            }
#endif
            break;
        case SDL_EVENT_WINDOW_MOUSE_ENTER:
            stdPlatform_Printf("Mouse entered window %d\n", event->window.windowID);
            break;
        case SDL_EVENT_WINDOW_MOUSE_LEAVE:
            stdPlatform_Printf("Mouse left window %d\n", event->window.windowID);
            break;
        case SDL_EVENT_WINDOW_FOCUS_GAINED:
            if (event->window.windowID == SDL_GetWindowID(displayWindow))
                Window_ClearMouseMotion();
            stdPlatform_Printf("Window %d gained keyboard focus\n", event->window.windowID);
            Window_bNeedsKeyboardFixed = 0;
            break;
        case SDL_EVENT_WINDOW_FOCUS_LOST:
            if (event->window.windowID == SDL_GetWindowID(displayWindow))
                Window_ClearMouseMotion();
            stdPlatform_Printf("Window %d lost keyboard focus\n", event->window.windowID);
            if (stdControl_IsSystemKeyboardShowing() && Window_bNeedsKeyboardFixed) {
                stdPlatform_Printf("Fixing keyboard...\n");

                SDL_Window* gimmeKeyboard = SDL_CreateWindow("Gimme Keyboard", 20, 20, SDL_WINDOW_KEYBOARD_GRABBED | SDL_WINDOW_INPUT_FOCUS | SDL_WINDOW_MOUSE_FOCUS);
                SDL_RaiseWindow(gimmeKeyboard);
                SDL_DestroyWindow(gimmeKeyboard);
                SDL_RaiseWindow(displayWindow);

                SDL_MinimizeWindow(displayWindow);
                SDL_RestoreWindow(displayWindow);
                SDL_RaiseWindow(displayWindow);
            }
            break;
        case SDL_EVENT_WINDOW_CLOSE_REQUESTED:
            //printf("Window %d closed", event->window.windowID);
            break;
        case SDL_EVENT_WINDOW_HIT_TEST:
            //printf("Window %d has a special hit test", event->window.windowID);
            break;
    }
}

#if defined(WIN64_MINGW) || defined(_WIN32)
CHAR my_getch() {
    DWORD mode;
    DWORD num = 0;
    INPUT_RECORD irInBuf[1];
    HANDLE h = GetStdHandle( STD_INPUT_HANDLE );

    if (h == NULL || h == INVALID_HANDLE_VALUE || !GetConsoleMode(h, &mode)) {
        return 0; // No console input (including redirected files and pipes).
    }

    if (!GetNumberOfConsoleInputEvents(h, &num) || !num) {
        return 0;
    }

    // ReadConsoleInput reads events directly; line/echo modes only govern
    // ReadConsole/ReadFile and need not be changed on an inherited console.
    if (!ReadConsoleInput(h, irInBuf, 1, &num) || !num) {
        return 0;
    }
    if (irInBuf[0].EventType == KEY_EVENT && irInBuf[0].Event.KeyEvent.bKeyDown) {
        return irInBuf[0].Event.KeyEvent.uChar.AsciiChar;
    }
    return 0;
}

int my_kbhit() {
    DWORD num = 0;
    DWORD mode;
    HANDLE h = GetStdHandle( STD_INPUT_HANDLE );
    if (h == NULL || h == INVALID_HANDLE_VALUE || !GetConsoleMode(h, &mode)) {
        return 0; // No console input (including redirected files and pipes).
    }

    return GetNumberOfConsoleInputEvents(h, &num) && num > 0;
}
#else
int my_kbhit() {
    static const int STDIN = 0;
    static int initialized = 0;

    if (! initialized) {
        // Use termios to turn off line buffering
        struct termios term;
        tcgetattr(STDIN, &term);
        term.c_lflag &= ~ICANON;
        term.c_lflag &= ~ECHO;
        tcsetattr(STDIN, TCSANOW, &term);
        setbuf(stdin, NULL);
        initialized = 1;
    }

    int bytesWaiting;
    ioctl(STDIN, FIONREAD, &bytesWaiting);
    return bytesWaiting;
}
#endif

static char Window_headlessBuffer[256];

void Window_UpdateHeadless()
{
    char buffer[32];
    size_t bytes_read = 0;

    if (my_kbhit() > 0) {
#if defined(WIN64_MINGW) || (_WIN32)
        buffer[0] = my_getch();
        buffer[1] = 0;
        bytes_read = 1;
#else
        int fd = STDIN_FILENO;
        bytes_read = read(fd, buffer, sizeof(buffer)-1);
        buffer[bytes_read] = 0;
#endif

        for (int i = 0; i < bytes_read; i++)
        {
            if (buffer[i] == '\n' || buffer[i] == '\r') {
                printf("\r> %s\n", Window_headlessBuffer);
                sithConsole_ExeCommand(Window_headlessBuffer);
                memset(Window_headlessBuffer, 0, sizeof(Window_headlessBuffer));
                continue;
            }
            else if (buffer[i] == 0x7F && strlen(Window_headlessBuffer)) {
                Window_headlessBuffer[strlen(Window_headlessBuffer)-1] = 0;
                printf("\r> %s ", Window_headlessBuffer);
                continue;
            }
            else if (buffer[i] < ' ' || buffer[i] > '~')
            {
                continue;
            }

            char tmp[2] = {buffer[i], 0};
            strncat(Window_headlessBuffer, tmp, 255);
        }
    }
    
    printf("\r> %s", Window_headlessBuffer);
    //printf("> %x %x %s\n", buffer[0], my_kbhit(), Window_headlessBuffer);
    fflush(stdout);

    if (Window_resized)
    {
        jkMain_FixRes();
        if (!jkGui_SetModeMenu(0))
        {
            stdDisplay_SetMode(0, 0, 0);
            //jkMain_FixRes();
        }

        jkGui_SetModeGame();

        // -droidworks keeps its own fixed 640x480 canvas, re-push the palette + dirty the whole screen
        if (Main_bDroidWorks)
        {
            dwMain_NotifyWindowResized();
            Window_msg_main_handler(g_hWnd, WM_PAINT, 0, 0);
        }

        Window_resized = 0;
    }

    int sampleTime_roundtrip = SDL_GetTicks() - Window_lastSampleTime;
    //printf("%u\n", sampleTime_roundtrip);
    Window_lastSampleTime = SDL_GetTicks();

    static int sampleTime_delay = 0;
    int menu_framelimit_amt_ms = 6;

    if (!jkGame_isDDraw)
    {
        std3D_StartScene();
#ifdef QUAKE_CONSOLE
        jkQuakeConsole_Render();
#endif
        std3D_DrawMenu();
        std3D_EndScene();
    }
    else
    {
        // Save mouse position for menu
        if (jkGame_isDDraw != last_jkGame_isDDraw) {
            Window_menu_mouseX = Window_mouseX;
            Window_menu_mouseY = Window_mouseY;
            Window_ClearMouseMotion();
        }
    }

    // Keep entire loop at 6ms (150FPS)
    if (sampleTime_roundtrip < menu_framelimit_amt_ms) {
        sampleTime_delay++;
    }
    else {
        sampleTime_delay--;
    }
    if (sampleTime_delay <= 0) {
        sampleTime_delay = 1;
    }
    if (sampleTime_delay >= menu_framelimit_amt_ms) {
        sampleTime_delay = menu_framelimit_amt_ms;
    }
    SDL_Delay(sampleTime_delay);

    last_jkGame_isDDraw = jkGame_isDDraw;
    last_jkQuakeConsole_bOpen = jkQuakeConsole_bOpen;
}

// reentrancy guard for Window_SdlUpdate
static int Window_bInSdlUpdate = 0;

void Window_SdlUpdate()
{
#ifdef OPENJKDF2_ENABLE_CAPTURE
    stdCapture_CheckDeadline(SDL_GetTicks());
#endif
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) {
        SDL_Event probeEvent;
        while (SDL_PollEvent(&probeEvent)) {
            if (probeEvent.type == SDL_EVENT_QUIT) g_should_exit = 1;
        }
        Window_RenderProbeApplySettings();
        g_app_active = g_window_active = g_app_suspended = 1;
        if (Window_resized) {
            jkMain_FixRes();
            if (!jkGui_SetModeMenu(0)) stdDisplay_SetMode(0,0,0);
            Window_resized = 0;
        }
        if (!jkGame_isDDraw) {
            std3D_StartScene(); std3D_DrawMenu(); std3D_EndScene();
            SDL_GL_SwapWindow(displayWindow);
        }
        if (SDL_GetTicks() - Window_probeStarted > 120000) {
            fprintf(stderr,"RENDERPROBE_FAILED timeout before three captures\n");
            exit(4);
        }
        SDL_Delay(1);
        return;
    }
#endif
    if (Main_bHeadless)
    {
        Window_UpdateHeadless();
        return;
    }

    // reentrancy guard. This function both drains the SDL event queue AND presents
    // (std3D_DrawMenu + SDL_GL_SwapWindow) at its tail. DroidWorks' WM_MOUSEMOVE handler calls
    // dwCursor_Redraw() -> stdDisplay_DDrawGdiSurfaceFlip() -> Window_SdlUpdate(), so a motion
    // event dispatched from this function's drain re-enters it recursively
    if (Window_bInSdlUpdate)
        return;
    Window_bInSdlUpdate = 1;

    uint16_t left, right;
    uint32_t pos, msgl, msgr;
    int hasLeft, hasRight;
    SDL_Event event;
    SDL_MouseButtonEvent* mevent;

    // HACK: Escape key for controllers
    extern int stdControl_bControllerEscapeKey;
    extern int stdControl_bControllerEscapeKey_last;

    while (SDL_PollEvent(&event))
    {
#ifdef OPENJKDF2_ENABLE_CAPTURE
        if (stdCapture_IsActive()) continue; // The user's keyboard, mouse and controller never drive capture.
#endif
        int bIsOdin = 0;
        int bIsGamepad = 0;

        // Added: route touches to the on-screen pad first; it returns 1 when it
        // has claimed the finger.
        if (jkTouchControls_HandleSdlEvent(&event)) {
            continue;
        }

        // Added: any real hardware input retires the on-screen pad. Mouse
        // events synthesized from touches carry SDL_TOUCH_MOUSEID and must not
        // count, or the pad would hide itself the instant it was used.
        switch (event.type)
        {
            case SDL_EVENT_KEY_DOWN:
            case SDL_EVENT_GAMEPAD_BUTTON_DOWN:
            case SDL_EVENT_GAMEPAD_AXIS_MOTION:
            case SDL_EVENT_JOYSTICK_BUTTON_DOWN:
                jkTouchControls_NotifyPhysicalInput();
                break;
            case SDL_EVENT_MOUSE_BUTTON_DOWN:
                if (event.button.which != SDL_TOUCH_MOUSEID) {
                    jkTouchControls_NotifyPhysicalInput();
                }
                break;
            case SDL_EVENT_MOUSE_MOTION:
                if (event.motion.which != SDL_TOUCH_MOUSEID) {
                    jkTouchControls_NotifyPhysicalInput();
                }
                break;
            default:
                break;
        }

        if (event.type == SDL_EVENT_JOYSTICK_BUTTON_DOWN || event.type == SDL_EVENT_JOYSTICK_BUTTON_UP) {
            const char* name = SDL_GetJoystickNameForID(event.jbutton.which);
            bIsOdin = name && strcmp(name, "Odin Controller") == 0;
            bIsGamepad = SDL_IsGamepad(event.jbutton.which);
        }
        if (event.type == SDL_EVENT_GAMEPAD_BUTTON_DOWN || event.type == SDL_EVENT_GAMEPAD_BUTTON_UP) {
            bIsGamepad = 1;
        }

        switch (event.type)
        {
            case SDL_EVENT_JOYSTICK_ADDED: {
                stdPlatform_Printf("[ev] JOYSTICK_ADDED %d\n", (int)event.jdevice.which); // Added: field-debug
                stdControl_bReadJoysticks = 1;
                stdControl_InitSdlJoysticks();
                break;
            }
            case SDL_EVENT_JOYSTICK_REMOVED: {
                stdPlatform_Printf("[ev] JOYSTICK_REMOVED %d\n", (int)event.jdevice.which); // Added: field-debug
                stdControl_InitSdlJoysticks();
                break;
            }
            case SDL_EVENT_GAMEPAD_ADDED:
                stdPlatform_Printf("[ev] GAMEPAD_ADDED %d\n", (int)event.gdevice.which);
                break;
            case SDL_EVENT_GAMEPAD_REMOVED:
                stdPlatform_Printf("[ev] GAMEPAD_REMOVED %d\n", (int)event.gdevice.which);
                stdControl_InitSdlJoysticks();
                break;
            case SDL_EVENT_GAMEPAD_REMAPPED:
                stdPlatform_Printf("[ev] GAMEPAD_REMAPPED %d\n", (int)event.gdevice.which);
                break;

            case SDL_EVENT_TEXT_INPUT:
                for (int i = 0; i < _strlen(event.text.text); i++)
                {
                    Window_msg_main_handler(g_hWnd, WM_CHAR, event.text.text[i], 0);
                }
                break;
            case SDL_EVENT_KEY_DOWN:
                //stdPlatform_Printf("scancode %d\n", event.key.scancode);
                //handleKey(&event.key.keysym, WM_KEYDOWN, 0x1);
                if (event.key.key == SDLK_ESCAPE)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_ESCAPE, event.key.repeat & 0xFFFF);
                    Window_msg_main_handler(g_hWnd, WM_CHAR, VK_ESCAPE, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_PAGEUP)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_PRIOR, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_PAGEDOWN)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_NEXT, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_LEFT)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_LEFT, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_RIGHT)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_RIGHT, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_UP)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_UP, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_DOWN)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_DOWN, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_BACKSPACE)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_BACK, event.key.repeat & 0xFFFF);
                    Window_msg_main_handler(g_hWnd, WM_CHAR, VK_BACK, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_DELETE)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_DELETE, event.key.repeat & 0xFFFF);
                    //Window_msg_main_handler(g_hWnd, WM_CHAR, VK_DELETE, 0);
                }
                else if (event.key.key == SDLK_INSERT)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_INSERT, event.key.repeat & 0xFFFF);
                    Window_msg_main_handler(g_hWnd, WM_CHAR, VK_INSERT, 0);
                }
                else if (event.key.key == SDLK_RETURN)
                {
                    // HACK apparently Windows buffers these events in some way, but to replicate the behavior in jkGUI we just spam KEYFIRST
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_RETURN, event.key.repeat & 0xFFFF);
                    Window_msg_main_handler(g_hWnd, WM_CHAR, VK_RETURN, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_LSHIFT)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_LSHIFT, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_RSHIFT)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_RSHIFT, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_TAB)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_TAB, event.key.repeat & 0xFFFF);
                    Window_msg_main_handler(g_hWnd, WM_CHAR, VK_TAB, event.key.repeat & 0xFFFF);
                }
                else if (event.key.key == SDLK_END)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_END, event.key.repeat & 0xFFFF);
                    //Window_msg_main_handler(g_hWnd, WM_CHAR, 0x23, 0);
                }
                else if (event.key.key == SDLK_HOME)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_HOME, event.key.repeat & 0xFFFF);
                    //Window_msg_main_handler(g_hWnd, WM_CHAR, 0x24, 0);
                }
                else if (event.key.key == SDLK_GRAVE)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_OEM_3, event.key.repeat & 0xFFFF);
                }
                else if (event.key.scancode == SDL_SCANCODE_AC_BACK) {
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_ESCAPE, 0);
                    Window_msg_main_handler(g_hWnd, WM_CHAR, VK_ESCAPE, event.key.repeat & 0xFFFF);
                }

                //if (!event.key.repeat)
                //    stdControl_SetSDLKeydown(event.key.scancode, 1, event.key.timestamp);
                break;
            case SDL_EVENT_KEY_UP:
                if (event.key.key == SDLK_ESCAPE)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_ESCAPE, 0);
                }
                else if (event.key.key == SDLK_PAGEUP)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_PRIOR, 0);
                }
                else if (event.key.key == SDLK_PAGEDOWN)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_NEXT, 0);
                }
                else if (event.key.key == SDLK_LEFT)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_LEFT, 0);
                }
                else if (event.key.key == SDLK_RIGHT)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_RIGHT, 0);
                }
                else if (event.key.key == SDLK_UP)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_UP, 0);
                }
                else if (event.key.key == SDLK_DOWN)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_DOWN, 0);
                }
                else if (event.key.key == SDLK_BACKSPACE)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_BACK, 0);
                }
                else if (event.key.key == SDLK_DELETE)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_DELETE, 0);
                }
                else if (event.key.key == SDLK_INSERT)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_INSERT, 0);
                }
                else if (event.key.key == SDLK_RETURN)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_RETURN, 0); // 0xB?
                }
                else if (event.key.key == SDLK_LSHIFT)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_LSHIFT, 0);
                }
                else if (event.key.key == SDLK_RSHIFT)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_RSHIFT, 0);
                }
                else if (event.key.key == SDLK_TAB)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_TAB, 0);
                }
                else if (event.key.key == SDLK_END)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_END, 0);
                }
                else if (event.key.key == SDLK_HOME)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_HOME, 0);
                }
                else if (event.key.key == SDLK_GRAVE)
                {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_OEM_3, 0);
                }
                else if (event.key.scancode == SDL_SCANCODE_AC_BACK) {
                    Window_msg_main_handler(g_hWnd, WM_KEYUP, VK_ESCAPE, 0);
                }
                //handleKey(&event.key.keysym, WM_KEYUP, 0xc0000001);

                if (jkQuakeConsole_bOpen) break; // Hijack all input to console

                stdControl_SetSDLKeydown(event.key.scancode, 0, (uint32_t)(event.key.timestamp / 1000000));
                break;
            case SDL_EVENT_MOUSE_MOTION:
                // Added: while the on-screen pad owns the screen, drop the mouse
                // events SDL synthesizes from touches -- otherwise a thumbstick
                // drag also warps the cursor and holds fire (KEY_MOUSE_B1 is
                // bound to INPUT_FUNC_FIRE1 by default).
                //
                // This deliberately filters the events rather than switching
                // SDL_HINT_TOUCH_MOUSE_EVENTS off: SDL tracks finger_touching /
                // track_fingerid *inside* the same `if (touch_mouse_events)`
                // block that emits the events, so flipping the hint mid-gesture
                // strands that state -- the synthetic button-up never fires
                // (stuck firing) and finger_touching stays true forever, after
                // which no tap ever produces a click again (dead menus, and
                // cutscenes that cannot be skipped).
                if (jkTouchControls_IsShown() && event.motion.which == SDL_TOUCH_MOUSEID) {
                    break;
                }
                Window_HandleMouseMove(&event.motion);
                break;
            case SDL_EVENT_MOUSE_BUTTON_DOWN:
            case SDL_EVENT_MOUSE_BUTTON_UP:
                // Added: as above -- but a button-UP is always let through, so
                // that a press which began before the pad came up can never stay
                // latched down.
                if (jkTouchControls_IsShown() && event.button.which == SDL_TOUCH_MOUSEID
                    && event.type == SDL_EVENT_MOUSE_BUTTON_DOWN) {
                    break;
                }

                mevent = (SDL_MouseButtonEvent*)&event;
                left = 0;
                right = 0;
                hasLeft = 0;
                hasRight = 0;
                if (event.type == SDL_EVENT_MOUSE_BUTTON_DOWN)
                {
                    left = (mevent->button == SDL_BUTTON_LEFT ? 1 : 0);
                    right = (mevent->button == SDL_BUTTON_RIGHT ? 2 : 0);
                    
                    if (left)
                        hasLeft = 1;
                    if (right)
                        hasRight = 1;
                }
                else if (event.type == SDL_EVENT_MOUSE_BUTTON_UP)
                {
                    left = (mevent->button == SDL_BUTTON_LEFT ? 0 : 1);
                    right = (mevent->button == SDL_BUTTON_RIGHT ? 0 : 2);
                    
                    if (!left)
                        hasLeft = 1;
                    if (!right)
                        hasRight = 1;
                }
                
                if (hasLeft)
                    Window_bMouseLeft = left;
                if (hasRight)
                    Window_bMouseRight = right;

                // route button coords through the same letterbox transform as motion
                Window_TranslateMouseToCanvas((int)mevent->x, (int)mevent->y, &Window_mouseX, &Window_mouseY);

                pos = ((Window_mouseX) & 0xFFFF) | (((Window_mouseY) << 16) & 0xFFFF0000);
                msgl = (event.type == SDL_EVENT_MOUSE_BUTTON_DOWN ? WM_LBUTTONDOWN : WM_LBUTTONUP);
                msgr = (event.type == SDL_EVENT_MOUSE_BUTTON_DOWN ? WM_RBUTTONDOWN : WM_RBUTTONUP);

                // Middle mouse button activates the highlighted menu item.
                if (mevent->button == SDL_BUTTON_MIDDLE &&
                    jkGuiRend_IsMenuActive())
                {
                    if (event.type == SDL_EVENT_MOUSE_BUTTON_DOWN &&
                        !jkQuakeConsole_bOpen)
                    {
                        Window_msg_main_handler(g_hWnd, WM_MBUTTONDOWN, 0, 0);
                    }

                    break;
                }

                if (jkQuakeConsole_bOpen) break; // Hijack all input to console
                
                if (hasLeft)
                    Window_msg_main_handler(g_hWnd, msgl, left | right, pos);
                if (hasRight)
                    Window_msg_main_handler(g_hWnd, msgr, left | right, pos);

                //stdControl_UpdateKeyState(KEY_MOUSE_B1, Window_bMouseLeft, mevent->timestamp);
                //stdControl_UpdateKeyState(KEY_MOUSE_B2, Window_bMouseRight, mevent->timestamp);

                break;
            case SDL_EVENT_MOUSE_WHEEL:
            {
                int wheelY = (int)event.wheel.y;

                Window_mouseWheelY = wheelY;
                Window_mouseWheelX = (int)event.wheel.x;

                // Preserve console scrolling.
                if (jkQuakeConsole_bOpen)
                    break;

                // Send wheel movement to the active game menu.
                if (jkGuiRend_IsMenuActive())
                {
                    int steps = wheelY > 0 ? wheelY : -wheelY;
                    int key = wheelY > 0 ? VK_UP : VK_DOWN;

                    for (int i = 0; i < steps; i++)
                        Window_msg_main_handler(g_hWnd, WM_KEYFIRST, key, 0);

                    // Prevent menu scrolling from reaching gameplay.
                    Window_mouseWheelY = 0;
                    Window_mouseWheelX = 0;
                }

                break;
            }

            // HACK: Escape key for controllers
            case SDL_EVENT_JOYSTICK_BUTTON_DOWN:
            case SDL_EVENT_JOYSTICK_BUTTON_UP:
                if (!bIsGamepad) {
                    //stdPlatform_Printf("button %d, %d\n", event.jbutton.button, event.jbutton.state);
                }
                if (bIsOdin && !bIsGamepad && (event.jbutton.button == 6 || event.jbutton.button == 4)) {
                    stdControl_bControllerEscapeKey = event.jbutton.down;
                }
                else if (!bIsGamepad && jkCutscene_isRendering && event.type == SDL_EVENT_JOYSTICK_BUTTON_DOWN && event.jbutton.button == 3) { // y
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_SPACE, 0);
                    Window_msg_main_handler(g_hWnd, WM_CHAR, VK_SPACE, 0);
                }
                else if (!bIsGamepad && jkCutscene_isRendering  && event.type == SDL_EVENT_JOYSTICK_BUTTON_DOWN&& event.jbutton.button == 2) { // x
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_SPACE, 0);
                    Window_msg_main_handler(g_hWnd, WM_CHAR, VK_SPACE, 0);
                }
                else if (!bIsGamepad && jkCutscene_isRendering && event.type == SDL_EVENT_JOYSTICK_BUTTON_DOWN && event.jbutton.button == 1) { // b
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_ESCAPE, 0);
                    Window_msg_main_handler(g_hWnd, WM_CHAR, VK_ESCAPE, 0);
                }
                else if (!bIsGamepad && jkCutscene_isRendering && event.type == SDL_EVENT_JOYSTICK_BUTTON_DOWN && event.jbutton.button == 0) { // a
                    Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_ESCAPE, 0);
                    Window_msg_main_handler(g_hWnd, WM_CHAR, VK_ESCAPE, 0);
                }
                break;

            case SDL_EVENT_JOYSTICK_AXIS_MOTION:
                if (event.jaxis.which == 0) {
                    //stdPlatform_Printf("axis %d, %d\n", event.jaxis.axis, event.jaxis.value);
                }
                break;

            case SDL_EVENT_GAMEPAD_BUTTON_DOWN:
            case SDL_EVENT_GAMEPAD_BUTTON_UP:
                if (bIsGamepad) {
                    //stdPlatform_Printf("gpad button %d, %d\n", event.gbutton.button, event.gbutton.state);
                    if (event.gbutton.button == SDL_GAMEPAD_BUTTON_START || event.gbutton.button == SDL_GAMEPAD_BUTTON_BACK) {
                        stdControl_bControllerEscapeKey = event.gbutton.down;
                    }
                    else if (jkCutscene_isRendering && event.type == SDL_EVENT_GAMEPAD_BUTTON_DOWN && event.gbutton.button == SDL_GAMEPAD_BUTTON_NORTH) { // y
                        Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_SPACE, 0);
                        Window_msg_main_handler(g_hWnd, WM_CHAR, VK_SPACE, 0);
                    }
                    else if (jkCutscene_isRendering  && event.type == SDL_EVENT_GAMEPAD_BUTTON_DOWN && event.gbutton.button == SDL_GAMEPAD_BUTTON_WEST) { // x
                        Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_SPACE, 0);
                        Window_msg_main_handler(g_hWnd, WM_CHAR, VK_SPACE, 0);
                    }
                    else if (jkCutscene_isRendering && event.type == SDL_EVENT_GAMEPAD_BUTTON_DOWN && event.gbutton.button == SDL_GAMEPAD_BUTTON_EAST) { // b
                        Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_ESCAPE, 0);
                        Window_msg_main_handler(g_hWnd, WM_CHAR, VK_ESCAPE, 0);
                    }
                    else if (jkCutscene_isRendering && event.type == SDL_EVENT_GAMEPAD_BUTTON_DOWN && event.gbutton.button == SDL_GAMEPAD_BUTTON_SOUTH) { // a
                        Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_ESCAPE, 0);
                        Window_msg_main_handler(g_hWnd, WM_CHAR, VK_ESCAPE, 0);
                    }
                }
                break;
            case SDL_EVENT_GAMEPAD_AXIS_MOTION:
                //stdPlatform_Printf("Controller %d Axis %d moved to %d\n",
                //       event.caxis.which, event.caxis.axis, event.caxis.value);
                break;

            case SDL_EVENT_QUIT:
                stdPlatform_Printf("Quit!\n");

                // Added
                if (jkPlayer_bHasLoadedSettingsOnce) {
                    jkPlayer_WriteConf(jkPlayer_playerShortName);
                }
                
                exit(-1);
                break;
            default:
                if (event.type >= SDL_EVENT_WINDOW_FIRST &&
                    event.type <= SDL_EVENT_WINDOW_LAST)
                {
                    Window_HandleWindowEvent(&event);
                }
                break;
        }
    }

    // HACK: Escape key for controllers
    if (stdControl_bControllerEscapeKey && !stdControl_bControllerEscapeKey_last) {
        Window_msg_main_handler(g_hWnd, WM_KEYFIRST, VK_ESCAPE, 0);
        Window_msg_main_handler(g_hWnd, WM_CHAR, VK_ESCAPE, 0);
    }
    stdControl_bControllerEscapeKey_last = stdControl_bControllerEscapeKey;
    
    if (Window_resized)
    {
        jkMain_FixRes();
        if (!jkGui_SetModeMenu(0))
        {
            stdDisplay_SetMode(0, 0, 0);
            //jkMain_FixRes();
        }
        if (jkGuiRend_IsMenuActive())
            jkGuiRend_InvalidateGdi();

        // -droidworks keeps its own fixed 640x480 canvas, re-push the palette + dirty the whole screen
        if (Main_bDroidWorks)
        {
            dwMain_NotifyWindowResized();
            Window_msg_main_handler(g_hWnd, WM_PAINT, 0, 0);
        }

        Window_resized = 0;
    }
    
    static int sampleTime_delay = 0;
    int sampleTime_roundtrip = SDL_GetTicks() - Window_lastSampleTime;
    //printf("%u\n", sampleTime_roundtrip);
    Window_lastSampleTime = SDL_GetTicks();

    static int jkPlayer_enableVsync_last = 0;
    int menu_framelimit_amt_ms = 16;

    if (jkPlayer_enableVsync_last != jkPlayer_enableVsync)
    {
        SDL_GL_SetSwapInterval(jkPlayer_enableVsync);
    }

    if (!jkGame_isDDraw)
    {
        // Restore menu mouse position
        if (jkGame_isDDraw != last_jkGame_isDDraw) {
            SDL_WarpMouseInWindow(displayWindow, Window_menu_mouseX, Window_menu_mouseY);
        }

        SDL_SetWindowRelativeMouseMode(displayWindow, false);

        std3D_StartScene();
#ifdef QUAKE_CONSOLE
        jkQuakeConsole_Render();
#endif
        std3D_DrawMenu();
        std3D_EndScene();
        SDL_GL_SwapWindow(displayWindow);

        if (Window_needsRecreate) {
            std3D_PurgeEntireTextureCache();
            Window_RecreateSDL2Window();
        }
        
        // Keep menu FPS at 60FPS, to avoid cranking the GPU unnecessarily.
        if (sampleTime_roundtrip < menu_framelimit_amt_ms) {
            sampleTime_delay++;
        }
        else {
            sampleTime_delay--;
        }
        if (sampleTime_delay <= 0) {
            sampleTime_delay = 1;
        }
        if (sampleTime_delay >= menu_framelimit_amt_ms) {
            sampleTime_delay = menu_framelimit_amt_ms;
        }
        SDL_Delay(sampleTime_delay);
    }
    else
    {
        // Save mouse position for menu
        if (jkGame_isDDraw != last_jkGame_isDDraw) {
            Window_menu_mouseX = Window_mouseX;
            Window_menu_mouseY = Window_mouseY;
            Window_ClearMouseMotion();
        }

#ifdef QUAKE_CONSOLE

        if (jkQuakeConsole_bOpen && jkQuakeConsole_bOpen != last_jkQuakeConsole_bOpen) {
            SDL_WarpMouseInWindow(displayWindow, Window_menu_mouseX, Window_menu_mouseY);
        }
        else if (!jkQuakeConsole_bOpen && jkQuakeConsole_bOpen != last_jkQuakeConsole_bOpen) {
            Window_menu_mouseX = Window_mouseX;
            Window_menu_mouseY = Window_mouseY;
            Window_ClearMouseMotion();
        }

        if (jkQuakeConsole_bOpen)
        {
            SDL_SetWindowRelativeMouseMode(displayWindow, false);
        }

        if (!jkQuakeConsole_bOpen && SDL_GetWindowFlags(displayWindow) & SDL_WINDOW_MOUSE_FOCUS) {
            SDL_SetWindowRelativeMouseMode(displayWindow, true);
            //SDL_WarpMouseInWindow(displayWindow, 100, 100);
        }
        else
        {
            SDL_SetWindowRelativeMouseMode(displayWindow, false);
        }
#endif
    }

    jkPlayer_enableVsync_last = jkPlayer_enableVsync;

    last_jkGame_isDDraw = jkGame_isDDraw;
#ifdef QUAKE_CONSOLE
    last_jkQuakeConsole_bOpen = jkQuakeConsole_bOpen;
#endif

    Window_bInSdlUpdate = 0; // release the reentrancy guard
}

void Window_SdlUpdateModal()
{
    int saved = Window_bInSdlUpdate;
    Window_bInSdlUpdate = 0;
    Window_SdlUpdate();
    Window_bInSdlUpdate = saved;
}

void Window_SdlVblank()
{
    if (Main_bHeadless) return;
    // Added: menu sub-canvas 3D passes (character preview, DroidWorks 3D views, map screen)
    // call rdFinishFrame() mid-paint; only full-screen gameplay swaps in vblank.
    if (!jkGame_isDDraw) return;
#if !defined(RENDER_GL11)
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (stdCapture_FrameReady()) stdCapture_Complete(std3D_CaptureInspectionFrame());
#endif
#endif

    //static uint32_t roundtrip = 0;
    //uint32_t before = stdPlatform_GetTimeMsec();
    jkGame_ScreenshotFlush(); // Added: F12 shots capture the finished frame
    SDL_GL_SwapWindow(displayWindow);
    //uint32_t after = stdPlatform_GetTimeMsec();
    //printf("%u %u\n", after-before, before-roundtrip);

    //roundtrip = before;

    if (Window_needsRecreate)
        Window_RecreateSDL2Window();

#ifdef ARCH_WASM
    //emscripten_sleep(1);
#endif
}

#ifdef ARCH_WASM
// Fixed: this is embedded JavaScript, not C -- `canvas` refers to the
// <canvas id="canvas"> element the browser auto-exposes as a global (per the
// HTML "named access on the Window object" spec), not the C rdCanvas struct.
// An automated rd*-struct-member rename pass (d84fc7328) mistakenly renamed
// it to `pCanvas` along with the real C-side renames, breaking WASM at
// runtime with "pCanvas is not defined" (SDL_CreateWindow's size args).
EM_JS(int, canvas_get_width, (), {
  return canvas.width;
});

EM_JS(int, canvas_get_height, (), {
  return canvas.height;
});
#endif

void Window_RecreateSDL2Window()
{
#ifdef ARCH_WASM
    static int onlyOnce = 0;
    if (onlyOnce) {
        return;
    }
    onlyOnce = 1;
#endif

    if (Main_bHeadless) return;

    stdPlatform_Printf("Recreating SDL2 Window!\n");
    Window_needsRecreate = 0;

    SDL_WindowFlags flags = SDL_WINDOW_OPENGL | SDL_WINDOW_RESIZABLE;

    if (displayWindow) {
#ifdef OPENJKDF2_ENABLE_CAPTURE
        if (!Window_bRenderProbe)
#endif
            flags = SDL_GetWindowFlags(displayWindow) | SDL_WINDOW_OPENGL | SDL_WINDOW_RESIZABLE;
        flags &= ~(SDL_WINDOW_FULLSCREEN | SDL_WINDOW_HIGH_PIXEL_DENSITY);

        std3D_FreeResources();
        SDL_GL_DestroyContext(glWindowContext);
        SDL_DestroyWindow(displayWindow);
        glWindowContext = NULL;
        displayWindow = NULL;
    }

    // HACK: side-step the json stuff
    if (Window_bShouldPopSteamKeyboard) {
        Window_isFullscreen = 1;
        Window_isHiDpi = 1;
    }

#ifdef WIN64_STANDALONE
    // SDL_HINT_WINDOWS_DPI_AWARENESS has no SDL3 equivalent (removed) -- SDL3
    // windows are DPI-aware by default.
#endif

    if (Window_isHiDpi)
        flags |= SDL_WINDOW_HIGH_PIXEL_DENSITY;
    else
        flags &= ~SDL_WINDOW_HIGH_PIXEL_DENSITY;

    if (Window_isFullscreen) {
        //flags |= SDL_WINDOW_FULLSCREEN_DESKTOP;
    }
    else {
        //flags &= ~SDL_WINDOW_FULLSCREEN_DESKTOP;
    }

#if defined(ARCH_WASM)
    //flags &= ~SDL_WINDOW_RESIZABLE;
#endif

#ifdef TARGET_ANDROID
    flags = SDL_WINDOW_OPENGL;
#endif

#ifdef TARGET_IOS
    flags = SDL_WINDOW_FULLSCREEN | SDL_WINDOW_HIGH_PIXEL_DENSITY;
#endif

    // SDL/GL initialization precedes Main_Startup's command-line parsing.
    // Keep that bootstrap context, but never show or focus its headless window.
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bHeadlessStartup || Window_bRenderProbe) {
#else
    if (Window_bHeadlessStartup) {
#endif
        flags |= SDL_WINDOW_HIDDEN;
    }
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (stdCapture_IsActive()) {
        flags |= SDL_WINDOW_HIDDEN | SDL_WINDOW_NOT_FOCUSABLE;
        flags &= ~(SDL_WINDOW_FULLSCREEN | SDL_WINDOW_HIGH_PIXEL_DENSITY);
        Window_screenXSize = stdCapture_request.width;
        Window_screenYSize = stdCapture_request.height;
    }
#endif
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) {
        flags = SDL_WINDOW_OPENGL | SDL_WINDOW_HIDDEN | SDL_WINDOW_NOT_FOCUSABLE;
        Window_screenXSize = Window_probe.width;
        Window_screenYSize = Window_probe.height;
    }
#endif

    // SDL3 SDL_CreateWindow() dropped the x/y position params; position is set
    // separately below via SDL_SetWindowPosition() on desktop.
#if !defined(ARCH_WASM) && !defined(TARGET_ANDROID) && !defined(TARGET_IOS)
    if (Window_fullscreenMode == WINDOW_MODE_WINDOWED && Window_resW > 0 && Window_resH > 0
#ifdef OPENJKDF2_ENABLE_CAPTURE
        && !stdCapture_IsActive() && !Window_bRenderProbe
#endif
    ) {
        Window_screenXSize = Window_resW;
        Window_screenYSize = Window_resH;
    }
#endif
#ifdef ARCH_WASM
    displayWindow = SDL_CreateWindow(Window_isHiDpi ? "OpenJKDF2 HiDPI" : "OpenJKDF2", canvas_get_width(), canvas_get_height(), flags);
#elif defined(TARGET_ANDROID)
    displayWindow = SDL_CreateWindow(Window_isHiDpi ? "OpenJKDF2 HiDPI" : "OpenJKDF2", Window_screenXSize, Window_screenYSize, flags);
#else
    displayWindow = SDL_CreateWindow(Window_isHiDpi ? "OpenJKDF2 HiDPI" : "OpenJKDF2", Window_screenXSize, Window_screenYSize, flags);
#endif
    if (!displayWindow) {
        char errtmp[256];
        snprintf(errtmp, 256, "!! Failed to create SDL2 window !!\n%s", SDL_GetError());
#ifdef OPENJKDF2_ENABLE_CAPTURE
        if (Window_bHeadlessStartup || Window_bRenderProbe) {
#else
        if (Window_bHeadlessStartup) {
#endif
            fprintf(stderr, "%s\n", errtmp);
        }
        else {
            SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "Error", errtmp, NULL);
        }
        exit (-1);
    }
    //SDL_SetRenderDrawBlendMode(displayRenderer, SDL_BLENDMODE_BLEND);

#if !defined(ARCH_WASM) && !defined(TARGET_ANDROID) && !defined(TARGET_IOS)
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (!Window_bRenderProbe)
#endif
    SDL_SetWindowPosition(displayWindow, Window_xPos, Window_yPos);
#endif

#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (!Window_bHeadlessStartup && !Window_bRenderProbe) {
#else
    if (!Window_bHeadlessStartup) {
#endif
        if (Window_fullscreenMode == WINDOW_MODE_FULLSCREEN) {
            SDL_DisplayID displayID = SDL_GetDisplayForWindow(displayWindow);
            if (!displayID)
                displayID = SDL_GetPrimaryDisplay();
            SDL_DisplayMode closest;
            if (displayID && Window_resW > 0 && Window_resH > 0
                && SDL_GetClosestFullscreenDisplayMode(displayID, Window_resW, Window_resH, (float)Window_resHz, Window_isHiDpi ? true : false, &closest)) {
                SDL_SetWindowFullscreenMode(displayWindow, &closest);
            }
            else if (displayID) {
                const SDL_DisplayMode* desktopMode = SDL_GetDesktopDisplayMode(displayID);
                SDL_SetWindowFullscreenMode(displayWindow, desktopMode);
            }
            else {
                SDL_SetWindowFullscreenMode(displayWindow, NULL);
            }
            SDL_SetWindowFullscreen(displayWindow, true);
        }
        else if (Window_fullscreenMode == WINDOW_MODE_BORDERLESS) {
            SDL_SetWindowFullscreenMode(displayWindow, NULL);
            SDL_SetWindowFullscreen(displayWindow, true);
        }
        else {
            SDL_SetWindowFullscreen(displayWindow, false);
        }
        SDL_RaiseWindow(displayWindow);
    }

#ifdef TARGET_IOS
    if (!iosAngle_CreateContext(displayWindow))
    {
        char errtmp[320];
        snprintf(errtmp, sizeof(errtmp), "!! Failed to initialize ANGLE !!\n%s", iosAngle_GetError());
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "Error", errtmp, NULL);
        exit(-1);
    }
#else
    glWindowContext = SDL_GL_CreateContext(displayWindow);
    
    // Retry with 3.30 instead
    if (glWindowContext == NULL)
    {
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 3);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE);
        SDL_GL_SetAttribute(SDL_GL_SHARE_WITH_CURRENT_CONTEXT, 1);
        glWindowContext = SDL_GL_CreateContext(displayWindow);
    }

    // Retry with 3.20 and this thing instead
    if (glWindowContext == NULL)
    {
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 2);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE);
        SDL_GL_SetAttribute(SDL_GL_SHARE_WITH_CURRENT_CONTEXT, 1);
        SDL_GL_SetAttribute(SDL_GL_CONTEXT_FLAGS, SDL_GL_CONTEXT_FORWARD_COMPATIBLE_FLAG);
        glWindowContext = SDL_GL_CreateContext(displayWindow);
    }
    
    if (glWindowContext == NULL)
    {
        char errtmp[256];
        snprintf(errtmp, 256, "!! Failed to initialize SDL OpenGL context !!\n%s", SDL_GetError());
#ifdef OPENJKDF2_ENABLE_CAPTURE
        if (Window_bHeadlessStartup || Window_bRenderProbe) {
#else
        if (Window_bHeadlessStartup) {
#endif
            fprintf(stderr, "%s\n", errtmp);
        }
        else {
            SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "Error", errtmp, NULL);
        }
        exit(-1);
    }
#endif // TARGET_IOS

    SDL_GL_MakeCurrent(displayWindow, glWindowContext);
    SDL_GL_SetSwapInterval(jkPlayer_enableVsync); // Disable vsync
#if !defined(TARGET_ANDROID) && !defined(TARGET_IOS)
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (!Window_bHeadlessStartup && !Window_bRenderProbe) {
#else
    if (!Window_bHeadlessStartup) {
#endif
        SDL_StartTextInput(displayWindow);
    }
#endif

    SDL_GetWindowSizeInPixels(displayWindow, &Window_xSize, &Window_ySize);
    SDL_GetWindowSize(displayWindow, &Window_screenXSize, &Window_screenYSize);
    if (jkGame_isDDraw) {
        jkMain_FixRes();
        stdDisplay_SetMode(0, 0, 0);
    }
    else {
        stdDisplay_RecreateTextures();
    }

    Window_resized = 1;
}

void Window_Main_Loop()
{
    jkMain_GuiAdvance(); // TODO needed?
#ifdef TARGET_DREAMCAST
    // Loop-phase tracer (see std3D border tracer). BLUE (set in std3D_EndScene) still
    // showing here => hang inside the tick after the render; CYAN => hang in the
    // present; WHITE => hang at the top of the next tick's sim (before its render).
    std3D_BorderTrace(0, 255, 255);   // CYAN: tick returned, about to present
#endif
    Window_msg_main_handler(g_hWnd, WM_PAINT, 0, 0);
#ifdef TARGET_DREAMCAST
    std3D_BorderTrace(255, 255, 255); // WHITE: presented, looping to next tick
#endif

    //Window_SdlUpdate();
}

int Window_Main_Linux(int argc, char** argv)
{
    char cmdLine[1024];
    int result;

#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (!stdCapture_Init(argc, argv)) { fprintf(stderr, "capture: invalid request or isolated session\n"); return 6; }
    if (stdCapture_IsActive()) {
#if defined(RENDER_GL11) || defined(ARCH_WASM) || defined(TARGET_ANDROID) || defined(TARGET_IOS)
        fprintf(stderr, "capture: this backend is unsupported\n"); return 6;
#endif
        Window_isFullscreen = 0;
        Window_isHiDpi = 0;
    }
    if (!RenderProbe_Parse(argc, argv, &Window_probe)) {
        fprintf(stderr,"Invalid render probe options: requires -renderprobe -autostart -renderout ABSOLUTE_LOCAL_DIRECTORY; width640..4096 height480..2160 frames3..18000 delayms0..60000 bloom/ssao0|1; incompatible with -headless.\n");
        exit(2);
    }
    Window_bRenderProbe = Window_probe.enabled;
#endif
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) {
#if !defined(TARGET_CAN_JKGM) || defined(RENDER_GL11) || defined(TARGET_ANDROID) || defined(TARGET_IOS) || defined(ARCH_WASM)
        fprintf(stderr,"Render probe requires the desktop OpenGL3 renderer with PNG support.\n"); exit(2);
#else
        struct stat outputStat;
        if (stat(Window_probe.output,&outputStat) || !(outputStat.st_mode & S_IFDIR)) {
            fprintf(stderr,"Render probe output directory must already exist.\n"); exit(2);
        }
        if (stat("resource/jk_.cd", &outputStat) || outputStat.st_size != 4) {
            fprintf(stderr,"Render probe requires an existing local game-data working directory (resource/jk_.cd); no installer or picker will be opened.\n"); exit(2);
        }
        Window_probeFrames = Window_probeCapture = 0;
        Window_probeGameplayStarted = 0;
        Window_probeStarted = SDL_GetTicks();
        Window_RenderProbeApplySettings();
#endif
    }
#endif

    Window_bHeadlessStartup = 0;
    for (int i = 1; i < argc; i++) {
        if (!__strcmpi(argv[i], "-headless") || !__strcmpi(argv[i], "/headless")) {
            Window_bHeadlessStartup = 1;
            break;
        }
    }

#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (stdCapture_IsActive()) Window_bHeadlessStartup = 1;
#endif

    // Init SDL
    SDL_SetHint(SDL_HINT_NO_SIGNAL_HANDLERS, "1");
    SDL_SetHint(SDL_HINT_APP_NAME, "OpenJKDF2");

#if defined(TARGET_ANDROID)
    //SDL_SetHint(SDL_HINT_JOYSTICK_DEBUG, "1");
    SDL_SetHint(SDL_HINT_JOYSTICK_HIDAPI, "1");
    SDL_SetHint(SDL_HINT_JOYSTICK_HIDAPI_JOY_CONS, "1");
    SDL_SetHint(SDL_HINT_JOYSTICK_HIDAPI_PS4, "1");
    SDL_SetHint(SDL_HINT_JOYSTICK_HIDAPI_XBOX, "1");
    //SDL_SetHint(SDL_HINT_AUTO_UPDATE_JOYSTICKS, "1");
    // SDL_HINT_ACCELEROMETER_AS_JOYSTICK has no SDL3 equivalent (removed).
    SDL_SetHint(SDL_HINT_ANDROID_TRAP_BACK_BUTTON, "1");
    SDL_SetHint("SDL_MIXER_DEBUG_MUSIC_INTERFACES", "1");
    SDL_SetHint(SDL_HINT_AUDIO_DRIVER, "aaudio"); // This is fine for music tbh
    SDL_SetHint(SDL_HINT_ORIENTATIONS, "LandscapeLeft LandscapeRight");
#endif

#if defined(TARGET_IOS)
    SDL_SetHint(SDL_HINT_ORIENTATIONS, "LandscapeLeft LandscapeRight");
    SDL_SetHint(SDL_HINT_JOYSTICK_HIDAPI, "1");
    // Added: deliberately do NOT set SDL_HINT_AUDIO_CATEGORY here. Its "playback"
    // value makes SDL want Playback + DuckOthers alone (0x2), but iOS implicitly
    // adds MixWithOthers whenever DuckOthers is set, so a live session ALWAYS
    // reports 0x3 -- a value that hint can never match. SDL's UpdateAudioSession
    // would then take its mismatch branch every time and call [session
    // setActive:NO], permanently stopping OpenAL's RemoteIO unit (music, which is
    // SDL's own device, keeps playing while every sound effect goes silent).
    // Left unset, SDL derives MixWithOthers|DuckOthers == 0x3, which is exactly
    // what iosAudioSession_Initialize() installs, so SDL leaves the session alone.
#endif

#ifdef OPENJKDF2_ENABLE_CAPTURE
    SDL_Init(stdCapture_IsActive() ? SDL_INIT_VIDEO : SDL_INIT_VIDEO | SDL_INIT_AUDIO | SDL_INIT_JOYSTICK | SDL_INIT_GAMEPAD);
#endif
#ifndef OPENJKDF2_ENABLE_CAPTURE
    SDL_Init(SDL_INIT_VIDEO | SDL_INIT_AUDIO | SDL_INIT_JOYSTICK | SDL_INIT_GAMEPAD);
#endif
#ifdef OPENJKDF2_ENABLE_CAPTURE
    stdCapture_CheckDeadline(SDL_GetTicks());
#endif

    
    if (
#ifdef OPENJKDF2_ENABLE_CAPTURE
        !stdCapture_IsActive() &&
#endif
        (SDL_GetHintBoolean("SteamClientLaunch", 0) || SDL_GetHintBoolean("SteamOS", 0) || SDL_GetHintBoolean("SteamDeck", 0)) && SDL_GetHintBoolean("SteamGamepadUI", 0)) {
        Window_bShouldPopSteamKeyboard = 1;
        Window_isFullscreen = 1;
        Window_isHiDpi = 1;
    }

#if defined(RENDER_GL11)
    // Legacy fixed-function GL 1.1 backend: request a compatibility context.
    // Requesting 1.1 makes desktop drivers return their highest legacy
    // (compatibility) context, which is what old XP-era hardware exposes.
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 1);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 1);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_COMPATIBILITY);
    SDL_GL_SetAttribute(SDL_GL_SHARE_WITH_CURRENT_CONTEXT, 1);
#elif defined(MACOS)
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE);
    SDL_GL_SetAttribute(SDL_GL_SHARE_WITH_CURRENT_CONTEXT, 1);
#else

#if defined(WIN64_STANDALONE)
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE);
    SDL_GL_SetAttribute(SDL_GL_SHARE_WITH_CURRENT_CONTEXT, 1);

    // apitrace
#if 0
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_COMPATIBILITY);
    SDL_GL_SetAttribute(SDL_GL_SHARE_WITH_CURRENT_CONTEXT, 1);
#endif
#elif defined(TARGET_ANDROID)
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 0);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_ES);
    SDL_GL_SetAttribute(SDL_GL_SHARE_WITH_CURRENT_CONTEXT, 1);
#elif defined(ARCH_WASM)
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 0);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_ES);
    SDL_GL_SetAttribute(SDL_GL_SHARE_WITH_CURRENT_CONTEXT, 1);
#else
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE);
    SDL_GL_SetAttribute(SDL_GL_SHARE_WITH_CURRENT_CONTEXT, 1);
#endif

#endif

    Window_RecreateSDL2Window();
#if !defined(TARGET_ANDROID) && !defined(TARGET_IOS) && !defined(ARCH_WASM) && !defined(RENDER_GL11)
    glewInit();
#endif
    
    //SDL_RenderClear(displayRenderer);
    //SDL_RenderPresent(displayRenderer);
    
    
    strcpy(cmdLine, "");
    
    g_handler_count = 0;
    g_thing_two_some_dialog_count = 0;
    g_should_exit = 0;
    g_window_not_destroyed = 0;
    g_hInstance = 0;//hInstance;
    g_nShowCmd = 0;//nShowCmd;
    
    for (int i = 1; i < argc; i++)
    {
#ifdef OPENJKDF2_ENABLE_CAPTURE
        int probeArgSize = RenderProbe_OptionSize(argv[i]);
        if (probeArgSize) { i += probeArgSize-1; continue; }
        if ((Window_bRenderProbe || stdCapture_IsActive()) && strlen(cmdLine)+strlen(argv[i])+2 >= sizeof(cmdLine)) {
            fprintf(stderr,"Capture/probe engine command line is too long.\n"); exit(2);
        }
#endif
        strcat(cmdLine, argv[i]);
        strcat(cmdLine, " ");
    }
    
    result = Main_Startup(cmdLine);
#ifdef OPENJKDF2_ENABLE_CAPTURE
    Window_RenderProbeApplySettings();
#endif

    int legacyFullscreen = wuRegistry_GetBool("Window_isFullscreen", 0);
    int fullscreenMode = wuRegistry_GetInt("Window_fullscreenMode", legacyFullscreen ? WINDOW_MODE_BORDERLESS : WINDOW_MODE_WINDOWED);
    int hidpi = wuRegistry_GetBool("Window_isHiDpi", 0);
    int resW = wuRegistry_GetInt("Window_resW", 0);
    int resH = wuRegistry_GetInt("Window_resH", 0);
    int resHz = wuRegistry_GetInt("Window_resHz", 0);
    Window_SetResolution(resW, resH, resHz);
    Window_SetFullscreenMode(fullscreenMode);
    Window_SetHiDpi(hidpi);
    Window_RecreateSDL2Window();

    if (!result) {
#ifdef OPENJKDF2_ENABLE_CAPTURE
        if (Window_bRenderProbe) {
            fprintf(stderr, "RENDERPROBE_FAILED engine startup\n");
            return 7;
        }
#endif
        return result;
    }

#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Main_bHeadless && !stdCapture_IsActive())
#else
    if (Main_bHeadless)
#endif
    {
        if (displayWindow) {
            std3D_FreeResources();
            SDL_GL_DestroyContext(glWindowContext);
            SDL_DestroyWindow(displayWindow);
            glWindowContext = NULL;
            displayWindow = NULL;
        }
    }

    g_window_not_destroyed = 1;
    
    Window_msg_main_handler(g_hWnd, 0x1, 0, 0); // WM_CREATE
    Window_msg_main_handler(g_hWnd, 0x6, 2, 0); // WM_ACTIVATE
    Window_msg_main_handler(g_hWnd, 0x1C, 1, 0); // WM_ACTIVATEAPP
    Window_msg_main_handler(g_hWnd, 0x18, 0, 0); // WM_SHOWWINDOW
    Window_msg_main_handler(g_hWnd, WM_PAINT, 0, 0);


#ifdef ARCH_WASM
    //int fps = 0; // Use browser's requestAnimationFrame
    //emscripten_set_main_loop_arg(Window_Main_Loop, NULL, fps, 1);
    while (1)
    {
        Window_Main_Loop();
        if (g_should_exit) break;
    }
#else
    while (1)
    {
        Window_Main_Loop();
        if (g_should_exit) break;
    }
#endif

    // Added
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (jkPlayer_bHasLoadedSettingsOnce && !Window_bRenderProbe) {
#else
    if (jkPlayer_bHasLoadedSettingsOnce) {
#endif
        jkPlayer_WriteConf(jkPlayer_playerShortName);
    }

#if defined(TARGET_IOS) || defined(TARGET_ANDROID)
    // Added: settings are already flushed above, so quit hard rather than
    // unwinding. Two things make the orderly path hang here: UIKit owns the run
    // loop, so returning out of main never terminates the process, and
    // Main_Shutdown() tears down ANGLE/OpenAL/SDL while the platform still holds
    // references to them. _Exit rather than exit deliberately -- exit() would
    // still run atexit handlers and the libraries' static destructors, which is
    // the teardown being avoided.
    _Exit(0);
#endif

    Main_Shutdown();
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) {
        if (Window_probeCapture == 3) return 0;
        fprintf(stderr, "RENDERPROBE_FAILED stopped before three captures\n");
        return 6;
    }
#endif
    return 1;
}

int Window_Main(HINSTANCE hInstance, int a2, char *lpCmdLine, int nShowCmd, LPCSTR lpWindowName)
{
    int result;

    g_handler_count = 0;
    g_thing_two_some_dialog_count = 0;
    g_should_exit = 0;
    g_window_not_destroyed = 0;
    g_hInstance = hInstance;
    g_nShowCmd = nShowCmd;
#if 0
    if (jk_RegisterClassExA(&wndClass))
    {
        if ( jk_FindWindowA("wKernel", lpWindowName) )
            jk_exit(-1);

        uint32_t hres = jk_GetSystemMetrics(1);
        uint32_t vres = jk_GetSystemMetrics(0);
        g_hWnd = jk_CreateWindowExA(0x40000u, "wKernel", lpWindowName, 0x90000000, 0, 0, vres, hres, 0, 0, hInstance, 0);

        if (g_hWnd)
        {
            g_hInstance = hInstance;
            jk_ShowWindow(g_hWnd, 1);
            jk_UpdateWindow(g_hWnd);
        }
    }

    stdGdi_SetHwnd(g_hWnd);
    stdGdi_SetHInstance(g_hInstance);
    jk_InitCommonControls();

    g_855E8C = 2 * jk_GetSystemMetrics(32);
    uint32_t metrics_32 = jk_GetSystemMetrics(32);
    g_855E90 = jk_GetSystemMetrics(15) + 2 * metrics_32;
    result = Main_Startup(lpCmdLine);

    if (!result) return result;

    
    g_window_not_destroyed = 1;

    while (1)
    {
        if (jk_PeekMessageA(&msg, 0, 0, 0, 0))
        {
            if (!jk_GetMessageA(&msg, 0, 0, 0))
            {
                result = msg.wParam;
                g_should_exit = 1;
                break;
            }

            uint32_t some_cnt = 0;
            if (g_thing_two_some_dialog_count > 0)
            {
#if 0
                v16 = &thing_three;
                do
                {
                    //TODO if ( jk_IsDialogMessageA(*v16, &msg) )
                    //  break;
                    ++some_cnt;
                    ++v16;
                }
                while ( some_cnt < g_thing_two_some_dialog_count );
#endif
            }

            if (some_cnt == g_thing_two_some_dialog_count)
            {
                jk_TranslateMessage(&msg);
                jk_DispatchMessageA(&msg);
            }

            if (!jk_PeekMessageA(&msg, 0, 0, 0, 0))
            {
                result = 0;
                if ( g_should_exit )
                    return result;
            }
        }

        //if (user32->stopping) break;

        jkMain_GuiAdvance();
    }
#endif
    result = 1;
    return result;
}

int Window_ShowCursorUnwindowed(int a1)
{
    return stdControl_ShowMouseCursor(a1);
}

int Window_DefaultHandler(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam, void* unused)
{
    return 0;
}

int Window_MessageLoop()
{
    // Recursion guard
    int bWasInSdlUpdate = Window_bInSdlUpdate;
    Window_bInSdlUpdate = 0;

    // Added: controller menuing
    jkGuiRend_UpdateController();

    jkMain_GuiAdvance();
    Window_msg_main_handler(g_hWnd, WM_PAINT, 0, 0);
    
    //Window_SdlUpdate();

    Window_bInSdlUpdate = bWasInSdlUpdate;
    return 0;
}

#endif // SDL2_RENDER

void Window_SetDrawHandlers(WindowDrawHandler_t a1, WindowDrawHandler_t a2)
{
    Window_drawAndFlip = a1;
    Window_setCooperativeLevel = a2;
}

void Window_GetDrawHandlers(WindowDrawHandler_t *a1, WindowDrawHandler_t *a2)
{
    *a1 = Window_drawAndFlip;
    *a2 = Window_setCooperativeLevel;
}
