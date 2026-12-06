#include "Platform/stdControl.h"

#include "Devices/sithControl.h"
#include "Win95/Window.h"
#include "stdPlatform.h"
#include "Main/jkQuakeConsole.h"
#include "Main/jkTouchControls.h"

#include <SDL3/SDL.h>
#include "Platform/SDL2/stdCaptureUi.h"

#include "jk.h"

const uint8_t stdControl_aSdlToDik[256] =
{
    0,
    0,
    0,
    0,
    DIK_A,
    DIK_B,
    DIK_C,
    DIK_D,
    DIK_E,
    DIK_F,
    DIK_G,
    DIK_H,
    DIK_I,
    DIK_J,
    DIK_K,
    DIK_L,
    DIK_M,
    DIK_N,
    DIK_O,
    DIK_P,
    DIK_Q,
    DIK_R,
    DIK_S,
    DIK_T,
    DIK_U,
    DIK_V,
    DIK_W,
    DIK_X,
    DIK_Y,
    DIK_Z,

    DIK_1,
    DIK_2,
    DIK_3,
    DIK_4,
    DIK_5,
    DIK_6,
    DIK_7,
    DIK_8,
    DIK_9,
    DIK_0,

    DIK_RETURN,
    DIK_ESCAPE,
    DIK_BACK,
    DIK_TAB,
    DIK_SPACE,

    DIK_MINUS,
    DIK_EQUALS,
    DIK_LBRACKET,
    DIK_RBRACKET,
    DIK_BACKSLASH,
    0,
    DIK_SEMICOLON,
    DIK_APOSTROPHE,
    DIK_GRAVE,
    DIK_COMMA,
    DIK_PERIOD,
    DIK_SLASH,

    DIK_CAPITAL,

    DIK_F1,
    DIK_F2,
    DIK_F3,
    DIK_F4,
    DIK_F5,
    DIK_F6,
    DIK_F7,
    DIK_F8,
    DIK_F9,
    DIK_F10,
    DIK_F11,
    DIK_F12,

    0,//DIK_PRINTSCREEN,
    DIK_SCROLL,
    DIK_PAUSE,
    DIK_INSERT, // Added: was off ("this gets stuck down?"): as the Controls screen's
                // Add shortcut it bound itself; stdControl_IgnoreHeldKeys stops that
    DIK_HOME,
    DIK_PRIOR,
    DIK_DELETE,
    DIK_END,
    DIK_NEXT,
    DIK_RIGHT,
    DIK_LEFT,
    DIK_DOWN,
    DIK_UP,

    DIK_NUMLOCK, // Added: was 0
    DIK_DIVIDE,
    DIK_MULTIPLY,
    DIK_SUBTRACT,
    DIK_ADD,
    DIK_NUMPADENTER,
    DIK_NUMPAD1,
    DIK_NUMPAD2,
    DIK_NUMPAD3,
    DIK_NUMPAD4,
    DIK_NUMPAD5,
    DIK_NUMPAD6,
    DIK_NUMPAD7,
    DIK_NUMPAD8,
    DIK_NUMPAD9,
    DIK_NUMPAD0,
    DIK_DECIMAL,

    DIK_BACKSLASH,
    DIK_APPS, // Added: was 0
    DIK_POWER,
    DIK_NUMPADEQUALS,
    DIK_F13,
    DIK_F14,
    DIK_F15,
    0,//DIK_F16,
    0,//DIK_F17,
    0,//DIK_F18,
    0,//DIK_F19,
    0,//DIK_F20,
    0,//DIK_F21,
    0,//DIK_F22,
    0,//DIK_F23,
    0,//DIK_F24,
    0,//DIK_EXECUTE,
    0,//DIK_HELP,
    0,//DIK_MENU,
    0,//DIK_SELECT,
    0,//DIK_STOP,
    0,//DIK_AGAIN,
    0,//DIK_UNDO,
    0,//DIK_CUT,
    0,//DIK_COPY,
    0,//DIK_PASTE,
    0,//DIK_FIND,
    DIK_MUTE,
    DIK_VOLUMEUP,
    DIK_VOLUMEDOWN,
    0,
    0,
    0,
    DIK_NUMPADCOMMA,
    DIK_NUMPADEQUALS,

    0,//DIK_INTERNATIONAL1,
    0,//DIK_INTERNATIONAL2,
    0,//DIK_INTERNATIONAL3,
    0,//DIK_INTERNATIONAL4,
    0,//DIK_INTERNATIONAL5,
    0,//DIK_INTERNATIONAL6,
    0,//DIK_INTERNATIONAL7,
    0,//DIK_INTERNATIONAL8,
    0,//DIK_INTERNATIONAL9,
    0,//DIK_LANG1,
    0,//DIK_LANG2,
    0,//DIK_LANG3,
    0,//DIK_LANG4,
    0,//DIK_LANG5,
    0,//DIK_LANG6,
    0,//DIK_LANG7,
    0,//DIK_LANG8,
    0,//DIK_LANG9,

    0,//DIK_ALTERASE,
    0,//DIK_SYSREQ,
    0,//DIK_CANCEL,
    0,//DIK_CLEAR,
    DIK_PRIOR,
    0,//DIK_RETURN2,
    0,//DIK_SEPARATOR,
    0,//DIK_OUT,
    0,//DIK_OPER,
    0,//DIK_CLEARAGAIN,
    0,//DIK_CRSEL,
    0,//DIK_EXSEL,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,//DIK_KP_00,
    0,//DIK_KP_000,
    0,//DIK_THOUSANDSSEPARATOR,
    0,//DIK_DECIMALSEPARATOR,
    0,//DIK_CURRENCYUNIT,
    0,//DIK_CURRENCYSUBUNIT,
    0,//DIK_KP_LEFTPAREN,
    0,//DIK_KP_RIGHTPAREN,
    0,//DIK_KP_LEFTBRACE,
    0,//DIK_KP_RIGHTBRACE,
    0,//DIK_KP_TAB,
    0,//DIK_KP_BACKSPACE,
    0,//DIK_KP_A,
    0,//DIK_KP_B,
    0,//DIK_KP_C,
    0,//DIK_KP_D,
    0,//DIK_KP_E,
    0,//DIK_KP_F,
    0,//DIK_KP_XOR,
    0,//DIK_KP_POWER,
    0,//DIK_KP_PERCENT,
    0,//DIK_KP_LESS,
    0,//DIK_KP_GREATER,
    0,//DIK_KP_AMPERSAND,
    0,//DIK_KP_DBLAMPERSAND,
    0,//DIK_KP_VERTICALBAR,
    0,//DIK_KP_DBLVERTICALBAR,
    0,//DIK_KP_COLON,
    0,//DIK_KP_HASH,
    0,//DIK_KP_SPACE,
    0,//DIK_KP_AT,
    0,//DIK_KP_EXCLAM,
    0,//DIK_KP_MEMSTORE,
    0,//DIK_KP_MEMRECALL,
    0,//DIK_KP_MEMCLEAR,
    0,//DIK_KP_MEMADD,
    0,//DIK_KP_MEMSUBTRACT,
    0,//DIK_KP_MEMMULTIPLY,
    0,//DIK_KP_MEMDIVIDE,
    0,//DIK_KP_PLUSMINUS,
    0,//DIK_KP_CLEAR,
    0,//DIK_KP_CLEARENTRY,
    0,//DIK_KP_BINARY,
    0,//DIK_KP_OCTAL,
    0,//DIK_KP_DECIMAL,
    0,//DIK_KP_HEXADECIMAL,
    0,
    0,
    DIK_LCONTROL,
    DIK_LSHIFT,
    DIK_LMENU,
    0,//DIK_LGUI,
    DIK_RCONTROL,
    DIK_RSHIFT,
    DIK_RMENU,
    0,//DIK_RGUI,
};

uint8_t stdControl_aDebounce[256];

#define SDL2_MIN_BINARY_THRESH (-0x5000)
#define SDL2_MAX_BINARY_THRESH (0x5000)

#define QUIRK_NINTENDO_TRIGGER_AXIS_TO_BUTTON (1)
#define QUIRK_ODIN_CONTROLLLER (2)

static uint32_t stdControl_aJoystickQuirks[JK_NUM_JOYSTICKS] = {0};
static SDL_Joystick *pJoysticks[JK_NUM_JOYSTICKS] = {0};
static SDL_Gamepad *pGamepads[JK_NUM_JOYSTICKS] = {0};
static int stdControl_aJoystickNumAxes[JK_NUM_JOYSTICKS] = {0};
static int stdControl_bKeyboardBeingShown = 0;
int stdControl_bControllerEscapeKey = 0;
int stdControl_bControllerEscapeKey_last = 0;

// Added: SDL2
void stdControl_SetSDLKeydown(int keyNum, int bDown, uint32_t readTime)
{
    if (keyNum < 0 || keyNum >= 256)
        return;

    if (!stdControl_aSdlToDik[keyNum])
        return;

    if (bDown) {
        //stdControl_bControlsIdle = 0;
    }

    stdControl_UpdateKeyState(stdControl_aSdlToDik[keyNum], bDown, readTime);
}

// Added: a key held right now counts again only once it's let go and pressed.
// The Controls screen calls this as it starts waiting for a key, so the Insert
// that starts the wait (its Add shortcut) isn't read as the key to bind. The
// original game read buffered DirectInput key events, which behaved this way.
void stdControl_IgnoreHeldKeys()
{
    const bool *state = SDL_GetKeyboardState(NULL);
    for (int i = 0; i < 256; i++)
    {
        stdControl_aDebounce[i] = !!state[i];
    }
}

// Added: see stdControl.h -- tracks real hardware separately from
// stdControl_aJoystickExists, which touch builds populate for the virtual pad.
int stdControl_bHasPhysicalJoystick = 0;

void stdControl_FreeSdlJoysticks()
{
    stdPlatform_Printf("Free SDL joysticks...\n");
    stdControl_bHasPhysicalJoystick = 0; // Added:
    for (int i = 0; i < JK_NUM_JOYSTICKS; i++) {
        if (pJoysticks[i])
            SDL_CloseJoystick(pJoysticks[i]);
        if (pGamepads[i])
            SDL_CloseGamepad(pGamepads[i]);
        pJoysticks[i] = NULL;
        pGamepads[i] = NULL;
    }

    for (int i = 0; i < JK_NUM_JOYSTICKS; i++) {
        stdControl_aJoystickExists[i] = 0;
        stdControl_aJoystickMaxButtons[i] = 0;
        stdControl_aJoystickEnabled[i] = 0;

        stdControl_aJoystickQuirks[i] = 0;
        stdControl_aJoystickNumAxes[i] = 0;
    }
}

void stdControl_InitSdlJoysticks()
{
    stdControl_FreeSdlJoysticks();

    //SDL_AddGamepadMappingsFromFile("gamecontrollerdb.txt");

    int numJoysticks = 0;
    SDL_JoystickID* aJoystickIds = SDL_GetJoysticks(&numJoysticks);
    stdPlatform_Printf ("SDL has %u joysticks.\n", numJoysticks);
    for (int i = 0; i < numJoysticks; i++) {
        if (i >= JK_NUM_JOYSTICKS) break;

        SDL_JoystickID joyId = aJoystickIds[i];
        int bIsController = SDL_IsGamepad(joyId);
        int numAxes = 0;
        int numButtons = 0;
        int numHats = 0;

        if (bIsController) {
            pGamepads[i] = SDL_OpenGamepad(joyId);
            if (!pGamepads[i]) break;

            numAxes = 6;
            numButtons = 16;
            numHats = 1;

            stdPlatform_Printf("SDL Gamepad %u: %s, %u axes %u buttons %u hats\n", i, SDL_GetJoystickNameForID(joyId), numAxes, numButtons, numHats, bIsController);
        }
        else {
            pJoysticks[i] = SDL_OpenJoystick(joyId);
            if (!pJoysticks[i]) break;

            numAxes = SDL_GetNumJoystickAxes(pJoysticks[i]);
            numButtons = SDL_GetNumJoystickButtons(pJoysticks[i]);
            numHats = SDL_GetNumJoystickHats(pJoysticks[i]);

            stdPlatform_Printf("SDL Joystick %u: %s, %u axes %u buttons %u hats\n", i, SDL_GetJoystickNameForID(joyId), numAxes, numButtons, numHats);
        }

        if (numButtons > JK_JOYSTICK_BUTTON_STRIDE + JK_JOYSTICK_EXT_BUTTON_STRIDE) {
            numButtons = JK_JOYSTICK_BUTTON_STRIDE + JK_JOYSTICK_EXT_BUTTON_STRIDE;
        }

        if (numAxes > JK_JOYSTICK_AXIS_STRIDE) {
            numAxes = JK_JOYSTICK_AXIS_STRIDE;
        }

        uint32_t quirks = 0;
        //if (!strcmp(SDL_GetJoystickNameForID(joyId), "Nintendo Switch Pro Controller")) {
        //    quirks |= QUIRK_NINTENDO_TRIGGER_AXIS_TO_BUTTON;
        //}

        if (!strcmp(SDL_GetJoystickNameForID(joyId), "Odin Controller") && !bIsController) {
            quirks |= QUIRK_ODIN_CONTROLLLER;
        }
        else if (!strcmp(SDL_GetJoystickNameForID(joyId), "Android Accelerometer")) {
            continue;
        }

        if (quirks & (QUIRK_NINTENDO_TRIGGER_AXIS_TO_BUTTON | QUIRK_ODIN_CONTROLLLER)) {
            numAxes -= 2;
        }

        // Each axis gets a binary button
        numButtons += numAxes * 2;

        stdControl_aJoystickQuirks[i] = quirks;
        stdControl_aJoystickExists[i] = 1;
        stdControl_aJoystickEnabled[i] = 1;
        stdControl_bHasPhysicalJoystick = 1; // Added:
        stdControl_aJoystickMaxButtons[i] = numButtons;
        stdControl_aJoystickNumAxes[i] = numAxes;
        for (int j = 0; j < numAxes; j++) {
            stdControl_RegisterAxis((JK_JOYSTICK_AXIS_STRIDE*i) + AXIS_JOY1_X + j, -0x7FFF, 0x7FFF, 0.2);
        }
    }
    SDL_free(aJoystickIds);

#if defined(TARGET_IOS) || defined(TARGET_ANDROID)
    // Added: with no physical pad, touch devices advertise joystick 0 as a
    // "virtual" Xbox-style pad for the on-screen controls (jkTouchControls) to
    // report through.
    //
    // This has to happen HERE, not in jkTouchControls_Startup(), because
    // sithControl_BindAxis() bails out unless the axis is already registered
    // (`if ((stdControl_aAxes[axis].flags & 1) == 0) return 0;`). Register later
    // than sithControl_DefaultInit() and the stick bindings are silently never
    // created -- the buttons work, the sticks read as permanently centred.
    //
    // The three descriptor arrays below are what jkGuiJoystick_PopulateList()
    // filters its bindings list on -- aJoystickExists gates the axis rows,
    // aJoystickMaxButtons the button rows, aJoystickEnabled the hat rows -- so
    // leaving them clear makes the controls menu report no pad at all and offer
    // nothing to bind.
    if (!stdControl_bHasPhysicalJoystick) {
        stdControl_aJoystickExists[0] = 1;
        stdControl_aJoystickEnabled[0] = 1;
        stdControl_aJoystickNumAxes[0] = 4;
        // Highest button the overlay emits is KEY_JOY1_B17 (right trigger),
        // which the menu indexes as 16; the list shows buttons < this bound.
        stdControl_aJoystickMaxButtons[0] = 17;

        stdControl_RegisterAxis(AXIS_JOY1_X, -0x7FFF, 0x7FFF, 0.0);
        stdControl_RegisterAxis(AXIS_JOY1_Y, -0x7FFF, 0x7FFF, 0.0);
        stdControl_RegisterAxis(AXIS_JOY1_Z, -0x7FFF, 0x7FFF, 0.0);
        stdControl_RegisterAxis(AXIS_JOY1_R, -0x7FFF, 0x7FFF, 0.0);
    }
#endif
}

int stdControl_Startup()
{
    //UINT v0; // ebp
    //int v2; // ebx
    UINT v4; // eax
    int v5; // ecx
    int v6; // edi
    int v7; // eax
    flex_d_t v8; // st7
    UINT v14; // [esp+40h] [ebp-1B4h]
    int *v15; // [esp+44h] [ebp-1B0h]
    int v17; // [esp+58h] [ebp-19Ch]
    int v18; // [esp+5Ch] [ebp-198h]
#if 0
    struct joyinfo_tag pji; // [esp+48h] [ebp-1ACh] BYREF
    stdControlJoystickEntry *pJoystickIter; // esi
    IDirectInputDeviceAVtbl *v9; // esi
    struct tagJOYCAPSA pjc; // [esp+60h] [ebp-194h] BYREF
#endif

    //v0 = 0;
    _memset(stdControl_aKeyIdleTimes, 0, sizeof(int) * JK_NUM_KEYS);
    _memset(stdControl_aKeyInfo, 0, sizeof(int) * JK_NUM_KEYS);
    _memset(stdControl_aAxes, 0, sizeof(stdControlJoystickEntry) * JK_NUM_AXES);
    _memset(stdControl_aAxisStates, 0, sizeof(int) * JK_NUM_AXES);
    _memset(stdControl_aDebounce, 0, sizeof(stdControl_aDebounce)); // Added

#if 0
    DirectX_DirectInputCreateA(stdGdi_GetHInstance(), 0x500u, &stdControl_pDI, 0);
    if ( stdControl_pDI && !stdControl_pDI->lpVtbl->CreateDevice(stdControl_pDI, &CLSID_GUID_SysKeyboard, &stdControl_keyboardIDirectInputDevice, 0) )
    {
        stdControl_keyboardIDirectInputDevice->lpVtbl->SetDataFormat(stdControl_keyboardIDirectInputDevice, &stdControl_stru_50E730);
        pji.wXpos = 20;
        pji.wYpos = 16;
        pji.wZpos = 0;
        pji.wButtons = 0;
        v17 = 32;
        stdControl_keyboardIDirectInputDevice->lpVtbl->SetProperty(stdControl_keyboardIDirectInputDevice, (const GUID *const)1, (LPCDIPROPHEADER)&pji);
    }
#endif

    stdPlatform_Printf("Free SDL joysticks...\n");
    for (int i = 0; i < JK_NUM_JOYSTICKS; i++) {
        stdControl_aJoystickExists[i] = 0;
        stdControl_aJoystickMaxButtons[i] = 0;
        stdControl_aJoystickEnabled[i] = 0;

        stdControl_aJoystickQuirks[i] = 0;
        stdControl_aJoystickNumAxes[i] = 0;
        pJoysticks[i] = NULL;
    }
    //v2 = 2;

    stdControl_InitSdlJoysticks();

#if 0
    v14 = joyGetNumDevs();
    if ( v14 >= 2 )
        v14 = 2;
    if ( v14 )
    {
        v15 = stdControl_aJoystickEnabled;
        pJoystickIter = stdControl_aAxes;
        do
        {
            if ( !joyGetPos(v0, &pji) && !joyGetDevCapsA(v0, &pjc, 0x194u) )
            {
                v4 = pjc.wMaxButtons;
                stdControl_aJoystickExists[v0] = 1;
                if ( v4 >= 0xC )
                    v4 = 12;
                v5 = pjc.wXmax;
                v6 = pjc.wXmin;
                stdControl_aJoystickMaxButtons[v0] = v4;
                pJoystickIter->flags |= 1u;
                v7 = v6 + (v5 - v6 + 1) / 2;
                pJoystickIter->uMinVal = v6;
                pJoystickIter->uMaxVal = v5;
                pJoystickIter->dwXoffs = v7;
                v18 = v5 - v7;
                v8 = (flex_d_t)(v5 - v7);
                pJoystickIter->fRangeConversion = 1.0 / v8;
                if ( 0.1 == 0.0 )
                    pJoystickIter->dwYoffs = 0;
                else
                    pJoystickIter->dwYoffs = (__int64)(v8 * 0.1);
                stdControl_RegisterAxis(v2 - 1, pjc.wYmin, pjc.wYmax, 0.1);
                if ( (pjc.wCaps & 1) != 0 )
                    stdControl_RegisterAxis(v2, pjc.wZmin, pjc.wZmax, 0.1);
                if ( (pjc.wCaps & 2) != 0 )
                    stdControl_RegisterAxis(v2 + 1, pjc.wRmin, pjc.wRmax, 0.1);
                if ( (pjc.wCaps & 4) != 0 )
                    stdControl_RegisterAxis(v2 + 2, pjc.wUmin, pjc.wUmax, 0.1);
                if ( (pjc.wCaps & 8) != 0 )
                    stdControl_RegisterAxis(v2 + 3, pjc.wVmin, pjc.wVmax, 0.1);
                if ( (pjc.wCaps & 0x10) != 0 )
                    *v15 = 1;
            }
            ++v0;
            pJoystickIter += JK_JOYSTICK_AXIS_STRIDE;
            v2 += JK_JOYSTICK_AXIS_STRIDE;
            ++v15;
        }
        while ( v0 < v14 );
    }

    if ( stdControl_pDI )
    {
        GetSystemMetrics(43);
        if ( !stdControl_pDI->lpVtbl->CreateDevice(stdControl_pDI, &CLSID_GUID_SysMouse, &stdControl_mouseDirectInputDevice, 0)
          && !stdControl_mouseDirectInputDevice->lpVtbl->SetDataFormat(stdControl_mouseDirectInputDevice, (LPCDIDATAFORMAT)stdControl_dword_50D710) )
        {
            v9 = stdControl_mouseDirectInputDevice->lpVtbl;
            if ( !v9->SetCooperativeLevel(stdControl_mouseDirectInputDevice, stdGdi_GetHwnd(), 5) )
            {
                pji.wXpos = 20;
                pji.wYpos = 16;
                pji.wZpos = 0;
                pji.wButtons = 0;
                v17 = 32;
                stdControl_mouseDirectInputDevice->lpVtbl->SetProperty(stdControl_mouseDirectInputDevice, (const GUID *const)1, (LPCDIPROPHEADER)&pji);
                stdControl_RegisterAxis(12, -250, 250, 0.0);
                stdControl_RegisterAxis(13, -200, 200, 0.0);
                stdControl_RegisterAxis(14, -20, 20, 0.0);
            }
        }
    }
#endif

    // SDL2 replacements, mouse axis
    stdControl_RegisterAxis(AXIS_MOUSE_X, -250, 250, 0.0);
    stdControl_RegisterAxis(AXIS_MOUSE_Y, -200, 200, 0.0);
    stdControl_RegisterAxis(AXIS_MOUSE_Z, -20, 20, 0.0);

    stdControl_Reset();

    stdControl_bStartup = 1;
    return 1;
}

void stdControl_Shutdown()
{
    stdControl_FreeSdlJoysticks();
    stdControl_bStartup = 0;
#if 0
    if ( stdControl_mouseDirectInputDevice )
        stdControl_mouseDirectInputDevice->lpVtbl->Release(stdControl_mouseDirectInputDevice);
    if ( stdControl_keyboardIDirectInputDevice )
        stdControl_keyboardIDirectInputDevice->lpVtbl->Release(stdControl_keyboardIDirectInputDevice);
    if ( stdControl_pDI )
        stdControl_pDI->lpVtbl->Release(stdControl_pDI);
#endif
}

int stdControl_Open()
{
    stdControl_bOpen = 1;

#if 0
    if ( stdControl_mouseDirectInputDevice && stdControl_bReadMouse )
    {
        stdControl_mouseDirectInputDevice->lpVtbl->Acquire(stdControl_mouseDirectInputDevice);
        ShowCursor(0);
    }
    if ( stdControl_keyboardIDirectInputDevice )
        stdControl_keyboardIDirectInputDevice->lpVtbl->Acquire(stdControl_keyboardIDirectInputDevice);
#endif
    stdControl_bControlsActive = 1;
    return 1;
}

int stdControl_Close()
{
    if ( !stdControl_bOpen )
        return 0;

#if 0
    if ( stdControl_mouseDirectInputDevice )
    {
        stdControl_mouseDirectInputDevice->lpVtbl->Unacquire(stdControl_mouseDirectInputDevice);
        ShowCursor(1);
    }
    if ( stdControl_keyboardIDirectInputDevice )
        stdControl_keyboardIDirectInputDevice->lpVtbl->Unacquire(stdControl_keyboardIDirectInputDevice);
#endif

    stdControl_bControlsActive = 0;
    stdControl_bOpen = 0;
    return 1;
}

void stdControl_Flush()
{
    uint32_t v0; // ecx
    unsigned int i; // eax
    int v2; // edx
    uint32_t v3; // ebx
    int v4; // esi
    int *v5; // ecx
    unsigned int v6; // eax
    int v7; // edx
    int v8; // edx
    int v9; // [esp+24h] [ebp-14h] BYREF
    char v10[16]; // [esp+28h] [ebp-10h] BYREF

    stdControl_curReadTime = stdPlatform_GetTimeMsec();

    _memset(stdControl_aKeyIdleTimes, 0, sizeof(int) * JK_NUM_KEYS);
    _memset(stdControl_aKeyPressed, 0, sizeof(int) * JK_NUM_KEYS);
    _memset(stdControl_aKeyInfo, 0, sizeof(int) * JK_NUM_KEYS);
    stdControl_ReadControls();

#if 0
    if ( stdControl_keyboardIDirectInputDevice )
    {
        v9 = -1;
        stdControl_keyboardIDirectInputDevice->lpVtbl->GetDeviceData(stdControl_keyboardIDirectInputDevice, 16, 0, (LPDWORD)&v9, 0);
        v0 = stdControl_readDeltaTime;
        for ( i = 0; i < 256; ++i )
        {
            if ( stdControl_aKeyInfo[i] )
            {
                v2 = stdControl_aKeyIdleTimes[i];
                stdControl_aKeyInfo[i] = 0;
                if ( !v2 )
                    stdControl_aKeyIdleTimes[i] = v0;
                stdControl_aKeyIdleTimes[i] = stdControl_aKeyIdleTimes[i];
            }
        }
    }
    if ( stdControl_mouseDirectInputDevice )
    {
        v9 = -1;
        if ( stdControl_bReadMouse )
        {
            stdControl_mouseDirectInputDevice->lpVtbl->GetDeviceState(stdControl_mouseDirectInputDevice, 16, v10);
            stdControl_mouseDirectInputDevice->lpVtbl->GetDeviceData(stdControl_mouseDirectInputDevice, 16, 0, (LPDWORD)&v9, 0);
            v3 = stdControl_readDeltaTime;
            v4 = 0;
            v5 = &stdControl_aKeyIdleTimes[KEY_MOUSE_B1]; 
            v6 = 0;
            while ( v10[v4 + 12] )
            {
                if ( stdControl_aKeyInfo[v6 + KEY_MOUSE_B1] )
                {
                    if ( !v10[v4 + 12] )
                        break;
                }
                else
                {
                    v7 = stdControl_aKeyPressed[v6 + KEY_MOUSE_B1];
                    stdControl_aKeyInfo[v6 + KEY_MOUSE_B1] = 1;
                    *v5 = 0;
                    stdControl_aKeyPressed[v6 + KEY_MOUSE_B1] = v7 + 1;
                }
LABEL_19:
                ++v6;
                ++v4;
                ++v5;
                if ( v6 >= 4 )
                    return;
            }
            if ( stdControl_aKeyInfo[v6 + KEY_MOUSE_B1] )
            {
                v8 = *v5;
                stdControl_aKeyInfo[v6 + KEY_MOUSE_B1] = 0;
                if ( !v8 )
                    *v5 = v3;
                *v5 = *v5;
            }
            goto LABEL_19;
        }
    }
#endif
}

void stdControl_SetActivation(int a)
{
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) { stdControl_bControlsActive = 0; return; }
#endif
    extern SDL_Window* displayWindow;

    if ( stdControl_bOpen )
    {
        if ( a )
        {
            if ( stdControl_mouseDirectInputDevice && stdControl_bReadMouse )
            {
                //stdControl_mouseDirectInputDevice->lpVtbl->Acquire(stdControl_mouseDirectInputDevice);
                stdControl_ShowMouseCursor(0);
            }
            //if ( stdControl_keyboardIDirectInputDevice )
            //    stdControl_keyboardIDirectInputDevice->lpVtbl->Acquire(stdControl_keyboardIDirectInputDevice);
            stdControl_bControlsActive = 1;
        }
        else
        {
            if ( stdControl_mouseDirectInputDevice )
            {
                //stdControl_mouseDirectInputDevice->lpVtbl->Unacquire(stdControl_mouseDirectInputDevice);
                stdControl_ShowMouseCursor(1);
            }
            //if ( stdControl_keyboardIDirectInputDevice )
            //    stdControl_keyboardIDirectInputDevice->lpVtbl->Unacquire(stdControl_keyboardIDirectInputDevice);
            stdControl_bControlsActive = 0;
        }
    }

    SDL_SetWindowRelativeMouseMode(displayWindow, !!a);
}

static int _cursorState = 0;

int stdControl_ShowMouseCursor(int a)
{
    if (a)
    {
        _cursorState++;
    }
    else
    {
        _cursorState--;
    }
    return _cursorState;
}

void stdControl_ToggleMouse()
{
    if ( stdControl_bReadMouse )
    {
        stdControl_bReadMouse = 0;
        stdControl_ShowMouseCursor(1);
    }
    else
    {
        stdControl_bReadMouse = 1;
        stdControl_ShowMouseCursor(0);
    }
}

void stdControl_ReadGamepad(int idx) {
    SDL_Gamepad* pGamepad = pGamepads[idx];
    if (!pGamepad) return;

    // HACK
    stdControl_aAxisEnabled[idx] = 1;
    stdControl_aAxes[(JK_JOYSTICK_AXIS_STRIDE * idx) + 0].flags |= 2;
    stdControl_aAxes[(JK_JOYSTICK_AXIS_STRIDE * idx) + 1].flags |= 2;
    stdControl_aAxes[(JK_JOYSTICK_AXIS_STRIDE * idx) + 2].flags |= 2;
    stdControl_aAxes[(JK_JOYSTICK_AXIS_STRIDE * idx) + 3].flags |= 2;

    int stickLX = SDL_GetGamepadAxis(pGamepad, SDL_GAMEPAD_AXIS_LEFTX);
    int stickLY = SDL_GetGamepadAxis(pGamepad, SDL_GAMEPAD_AXIS_LEFTY);
    int stickRX = SDL_GetGamepadAxis(pGamepad, SDL_GAMEPAD_AXIS_RIGHTX);
    int stickRY = SDL_GetGamepadAxis(pGamepad, SDL_GAMEPAD_AXIS_RIGHTY);
    int trigL = SDL_GetGamepadAxis(pGamepad, SDL_GAMEPAD_AXIS_LEFT_TRIGGER);
    int trigR = SDL_GetGamepadAxis(pGamepad, SDL_GAMEPAD_AXIS_RIGHT_TRIGGER);

    stdControl_aAxisStates[(JK_JOYSTICK_AXIS_STRIDE * idx) + 0] = stickLX;
    stdControl_aAxisStates[(JK_JOYSTICK_AXIS_STRIDE * idx) + 1] = stickLY;
    stdControl_aAxisStates[(JK_JOYSTICK_AXIS_STRIDE * idx) + 2] = stickRX;
    stdControl_aAxisStates[(JK_JOYSTICK_AXIS_STRIDE * idx) + 3] = stickRY;
    stdControl_aAxisStates[(JK_JOYSTICK_AXIS_STRIDE * idx) + 4] = trigL;
    stdControl_aAxisStates[(JK_JOYSTICK_AXIS_STRIDE * idx) + 5] = trigR;

    //SDL_GetGamepadAxis
    //SDL_GetGamepadButton

    /*
    sithControl_BindAxis(INPUT_FUNC_FORWARD, AXIS_JOY1_Y, 4u);
    if (Main_bMotsCompat) {
        sithControl_BindAxis(INPUT_FUNC_SLIDE, AXIS_JOY1_X, 4u);
    }
    else {
        sithControl_BindAxis(INPUT_FUNC_SLIDE, AXIS_JOY1_X, 0u);
    }
    sithControl_BindAxis(INPUT_FUNC_PITCH, AXIS_JOY1_R, 4u);
    sithControl_BindAxis(INPUT_FUNC_TURN, AXIS_JOY1_Z, 4u);

    sithControl_DefaultHelper(INPUT_FUNC_USELASTSELECTED, KEY_JOY1_B1, 2); // a
    sithControl_DefaultHelper(INPUT_FUNC_DUCK, KEY_JOY1_B2, 2); // b
    sithControl_DefaultHelper(INPUT_FUNC_ACTIVATE, KEY_JOY1_B3, 2); // x
    sithControl_BindControl(INPUT_FUNC_JUMP, KEY_JOY1_B4, 0); // y

    sithControl_DefaultHelper(INPUT_FUNC_USEINV, KEY_JOY1_B8, 2); // lstick click
    sithControl_DefaultHelper(INPUT_FUNC_USESKILL, KEY_JOY1_B9, 2); // rstick click

    sithControl_BindControl(INPUT_FUNC_NEXTINV, KEY_JOY1_HUP, 0);
    sithControl_BindControl(INPUT_FUNC_PREVINV, KEY_JOY1_HDOWN, 0);
    sithControl_BindControl(INPUT_FUNC_PREVSKILL, KEY_JOY1_HLEFT, 0);
    sithControl_BindControl(INPUT_FUNC_NEXTSKILL, KEY_JOY1_HRIGHT, 0);

    sithControl_BindControl(INPUT_FUNC_PREVWEAPON, KEY_JOY1_B10, 0); // lbump
    sithControl_BindControl(INPUT_FUNC_NEXTWEAPON, KEY_JOY1_B11, 0); // rbump

    sithControl_DefaultHelper(INPUT_FUNC_FIRE2, KEY_JOY1_B16, 2); // ltrig
    sithControl_DefaultHelper(INPUT_FUNC_FIRE1, KEY_JOY1_B17, 2); // rtrig
    */

    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B1, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_SOUTH) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B2, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_EAST) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B3, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_WEST) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B4, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_NORTH) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B5, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_BACK) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B6, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_GUIDE) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B7, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_START) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B8, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_LEFT_STICK) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B9, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_RIGHT_STICK) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B10, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_LEFT_SHOULDER) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B11, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_RIGHT_SHOULDER) /* button val */, stdControl_curReadTime);

    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B16, (trigL > 0x2666) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_B17, (trigR > 0x2666) /* button val */, stdControl_curReadTime);

    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_HLEFT, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_DPAD_LEFT) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_HUP, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_DPAD_UP) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_HRIGHT, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_DPAD_RIGHT) /* button val */, stdControl_curReadTime);
    stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*idx) + KEY_JOY1_HDOWN, !!SDL_GetGamepadButton(pGamepad, SDL_GAMEPAD_BUTTON_DPAD_DOWN) /* button val */, stdControl_curReadTime);
}

void stdControl_ReadControls()
{
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (stdCapture_IsActive() || Window_bRenderProbe) return;
#endif
    flex_d_t khz;

    if (!stdControl_bControlsActive)
        return;
    if (jkQuakeConsole_bOpen) return; // Hijack input to console

    _memset(stdControl_aKeyIdleTimes, 0, sizeof(int) * JK_NUM_KEYS);
    stdControl_bControlsIdle = 1;
    _memset(stdControl_aKeyPressed, 0, sizeof(int) * JK_NUM_KEYS);
    stdControl_curReadTime = stdPlatform_GetTimeMsec();
    stdControl_readDeltaTime = stdControl_curReadTime - stdControl_lastReadTime;
    if (stdControl_readDeltaTime != 0)
        khz = 1.0 / (flex_d_t)(__int64)(stdControl_readDeltaTime);
    else
        khz = 1.0;
    _memset(stdControl_aAxisStates, 0, sizeof(int) * JK_NUM_AXES);
    stdControl_updateKHz = khz;
    stdControl_updateHz = khz * 1000.0;

    static int stdControl_bDisableKeyboard_last = 0;
    if (!stdControl_bDisableKeyboard && stdControl_bDisableKeyboard_last)
    {
        stdControl_IgnoreHeldKeys();
        stdControl_aDebounce[SDL_SCANCODE_RETURN] = 1; // Added: was SDLK_RETURN, a keycode, which is J's scancode slot
    }
    stdControl_bDisableKeyboard_last = stdControl_bDisableKeyboard;
    stdControl_bControllerEscapeKey_last = stdControl_bControllerEscapeKey;

    if ( !stdControl_bDisableKeyboard )
    {
        // Added: a few game keys come from two scancodes (Page Up and SDL's
        // Prior, the two backslash keys), and the second one, never held,
        // let go of the first every frame, so a held Page Up or \ did nothing.
        // A game key is now held while any of its scancodes is.
        const bool *state = SDL_GetKeyboardState(NULL);
        uint8_t aDikRead[256] = {0};
        uint8_t aDikDown[256] = {0};
        for (int i = 0; i < 256; i++)
        {
            int s = !!state[i];
            if (s && stdControl_aDebounce[i]) {
                continue;
            }
            stdControl_aDebounce[i] = 0;
            aDikRead[stdControl_aSdlToDik[i]] = 1;
            aDikDown[stdControl_aSdlToDik[i]] |= s;
        }
        for (int dik = 1; dik < 256; dik++)
        {
            if (aDikRead[dik])
                stdControl_UpdateKeyState(dik, aDikDown[dik], stdControl_curReadTime);
        }
        // stdControl_UpdateKeyState(keyNum, keyVal, timestamp)
    }

    // HACK: ehh
    //if ( stdControl_bReadJoysticks )
    {
        for (int i = 0; i < JK_NUM_JOYSTICKS; i++)
        {
            if ( !(/*stdControl_aAxisEnabled[i] &&*/ stdControl_aJoystickExists[i]) )
                continue;

            if (pGamepads[i]) {
                stdControl_ReadGamepad(i);
                continue;
            }
            if (!pJoysticks[i]) continue;

            uint32_t quirks = stdControl_aJoystickQuirks[i];

            // HACK
            stdControl_aAxisEnabled[i] = 1;

            
            for (int j = 0; j < JK_JOYSTICK_AXIS_STRIDE; j++)
            {
                int axisShift = 0;
                if (quirks & QUIRK_ODIN_CONTROLLLER) {
                    //axisShift += 2;
                }

                int val = SDL_GetJoystickAxis(pJoysticks[i], j+axisShift);
                //stdPlatform_Printf("stick %d: %d %s\n", j, val, SDL_GetError());
                stdControl_aAxisStates[(JK_JOYSTICK_AXIS_STRIDE * i) + j] = val;

                stdControl_aAxes[(JK_JOYSTICK_AXIS_STRIDE * i) + j].flags |= 2; // HACK

                SDL_ClearError();
            }

            int numAxes = stdControl_aJoystickNumAxes[i];
            int numButtons = stdControl_aJoystickMaxButtons[i];
            int numRealButtons = numButtons - (numAxes * 2);
            int numAxisButtons = numAxes * 2;
            int numHats = SDL_GetNumJoystickHats(pJoysticks[i]);

            uint8_t hatState = 0;
            if (numHats) {
                hatState = SDL_GetJoystickHat(pJoysticks[i], 0);
            }
            if (quirks & QUIRK_ODIN_CONTROLLLER) {
                hatState = 0;
            }
            
            for (int j = 0; j < JK_NUM_JOY_BUTTONS + JK_NUM_EXT_JOY_BUTTONS; ++j )
            {
                if (j > numButtons) {
                    break;
                }

                int val = 0;
                if (j < numRealButtons) {
                    val = SDL_GetJoystickButton(pJoysticks[i], j);
                }

                if (quirks & QUIRK_NINTENDO_TRIGGER_AXIS_TO_BUTTON) {
                    if (j == 15) { // Capture
                        val = SDL_GetJoystickAxis(pJoysticks[i],4) > 0;
                    }
                    else if (j == 5) { // Home
                        val = SDL_GetJoystickAxis(pJoysticks[i],5) > 0;
                    }
                }

                int axisShift = 0;
                if (quirks & QUIRK_ODIN_CONTROLLLER) {
                    //axisShift += 2;
                }

                if (j >= numRealButtons && j < numButtons) {
                    int axisButtonNum = (j - numRealButtons);
                    int axisNum = (axisButtonNum / 2) + axisShift;
                    if (axisButtonNum & 1) {
                        val = !!(SDL_GetJoystickAxis(pJoysticks[i], axisNum) < SDL2_MIN_BINARY_THRESH);
                    }
                    else {
                        val = !!(SDL_GetJoystickAxis(pJoysticks[i], axisNum) > SDL2_MAX_BINARY_THRESH);
                    }
                }
                
                int idx = j + (KEY_JOY1_B1 + JK_JOYSTICK_BUTTON_STRIDE*i);
                if (j >= JK_NUM_JOY_BUTTONS) {
                    idx = (j - JK_NUM_JOY_BUTTONS) + (KEY_JOY1_EXT_STARTIDX + (JK_JOYSTICK_EXT_BUTTON_STRIDE*i));
                }
                //printf("%u: %u %x\n", j, val, idx);
                if (val) {
                    //stdControl_bControlsIdle = 0;
                }

                // HACK: Ayn Thor ??? why is the hat wrong
                if (quirks & QUIRK_ODIN_CONTROLLLER) {
                    if (idx == KEY_JOY1_B12) {
                        hatState |= val ? SDL_HAT_UP : 0;
                        continue;
                    }
                    else if (idx == KEY_JOY1_B13) {
                        hatState |= val ? SDL_HAT_DOWN : 0;
                        continue;
                    }
                    else if (idx == KEY_JOY1_B14) {
                        hatState |= val ? SDL_HAT_LEFT : 0;
                        continue;
                    }
                    else if (idx == KEY_JOY1_B15) {
                        hatState |= val ? SDL_HAT_RIGHT : 0;
                        continue;
                    }
                    else if (idx == KEY_JOY1_B5) { // back button
                        continue;
                    }
                    else if (idx == KEY_JOY1_B7) { // back button
                        continue;
                    }
                }

                stdControl_UpdateKeyState(idx, val /* button val */, stdControl_curReadTime);

                // HACK: Escape key for controllers
                /*if (idx == KEY_JOY1_B7) {
                    stdControl_bControllerEscapeKey = val;
                    stdPlatform_Printf("asdfasdf\n");
                }
                stdPlatform_Printf("idx %d %d\n", idx, val);*/
            }
            
            stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*i) + KEY_JOY1_HLEFT, !!(hatState & SDL_HAT_LEFT) /* button val */, stdControl_curReadTime);
            stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*i) + KEY_JOY1_HUP, !!(hatState & SDL_HAT_UP) /* button val */, stdControl_curReadTime);
            stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*i) + KEY_JOY1_HRIGHT, !!(hatState & SDL_HAT_RIGHT) /* button val */, stdControl_curReadTime);
            stdControl_UpdateKeyState((JK_JOYSTICK_BUTTON_STRIDE*i) + KEY_JOY1_HDOWN, !!(hatState & SDL_HAT_DOWN) /* button val */, stdControl_curReadTime);
        }
    }
    // Added: fold the on-screen touch pad in before the mouse read -- it feeds
    // look deltas into the same Window_lastXRel/YRel that ReadMouse consumes.
    jkTouchControls_ReadControls();

    stdControl_ReadMouse();
    stdControl_lastReadTime = stdControl_curReadTime;
}

void stdControl_ReadMouse()
{
    if (!stdControl_bReadMouse)
        return;
    if (jkQuakeConsole_bOpen) return; // Hijack input to console

    // Treat mouse wheel movement as two virtual buttons.
    stdControl_UpdateKeyState(
        KEY_MOUSE_WHEELUP,
        Window_mouseWheelY > 0,
        stdControl_curReadTime
    );

    stdControl_UpdateKeyState(
        KEY_MOUSE_WHEELDOWN,
        Window_mouseWheelY < 0,
        stdControl_curReadTime
    );

    int winPtsW = 640, winPtsH = 480;
    Window_GetWindowSizePoints(&winPtsW, &winPtsH);
    (void)winPtsH;

    stdControl_aAxes[AXIS_MOUSE_X].dwYoffs = 0;
    stdControl_aAxes[AXIS_MOUSE_X].uMaxVal = (__int64)(250.0 * (640.0 / winPtsW));
    stdControl_aAxes[AXIS_MOUSE_X].uMinVal = -stdControl_aAxes[AXIS_MOUSE_X].uMaxVal;
    stdControl_aAxes[AXIS_MOUSE_X].flags |= 1u;
    stdControl_aAxes[AXIS_MOUSE_X].dwXoffs = (2 * stdControl_aAxes[AXIS_MOUSE_X].uMaxVal + 1) / 2 - stdControl_aAxes[AXIS_MOUSE_X].uMaxVal;
    stdControl_aAxes[AXIS_MOUSE_X].fRangeConversion = 1.0 / (flex_d_t)(stdControl_aAxes[AXIS_MOUSE_X].uMaxVal - stdControl_aAxes[AXIS_MOUSE_X].dwXoffs);

    stdControl_aAxes[AXIS_MOUSE_Y].dwYoffs = 0;
    stdControl_aAxes[AXIS_MOUSE_Y].uMaxVal = (__int64)(200.0 * (480.0 / winPtsW));
    stdControl_aAxes[AXIS_MOUSE_Y].uMinVal = -stdControl_aAxes[AXIS_MOUSE_Y].uMaxVal;
    stdControl_aAxes[AXIS_MOUSE_Y].flags |= 1u;
    stdControl_aAxes[AXIS_MOUSE_Y].dwXoffs = (2 * stdControl_aAxes[AXIS_MOUSE_Y].uMaxVal + 1) / 2 - stdControl_aAxes[AXIS_MOUSE_Y].uMaxVal;
    stdControl_aAxes[AXIS_MOUSE_Y].fRangeConversion = 1.0 / (flex_d_t)(stdControl_aAxes[AXIS_MOUSE_Y].uMaxVal - stdControl_aAxes[AXIS_MOUSE_Y].dwXoffs);

    stdControl_aAxisStates[AXIS_MOUSE_Z] = Window_mouseWheelY; // TODO
    stdControl_aAxisStates[AXIS_MOUSE_X] = Window_lastXRel; // TODO
    stdControl_aAxisStates[AXIS_MOUSE_Y] = Window_lastYRel; // TODO

    if (Window_lastXRel || Window_lastYRel || Window_mouseWheelX || Window_mouseWheelY) {
        stdControl_bControlsIdle = 0;
    }

    if ( stdControl_readDeltaTime < 25 )
    {
        //stdControl_aAxisStates[AXIS_MOUSE_X] = (stdControl_aAxisStates[AXIS_MOUSE_X] + stdControl_dwLastMouseX) >> 1;
        //stdControl_aAxisStates[AXIS_MOUSE_Y] = (stdControl_aAxisStates[AXIS_MOUSE_Y] + stdControl_dwLastMouseY) >> 1;
    }
    stdControl_dwLastMouseX = Window_lastXRel; // TODO
    stdControl_dwLastMouseY = Window_lastYRel; // TODO

    Window_lastXRel = 0;
    Window_lastYRel = 0;
    Window_mouseWheelX = 0;
    Window_mouseWheelY = 0;

    for (int i = 0; i < 32; i++)
    {
        //stdControl_UpdateKeyState(268 + i, 0 /* buttonval */, stdControl_curReadTime);
    }

    for (int i = 0; i < 4; i++)
    {
        //stdControl_UpdateKeyState(KEY_MOUSE_B1 + i, 0 /* buttonval */, stdControl_curReadTime);
    }

    float x,y;
    uint32_t buttons = SDL_GetMouseState(&x, &y);

    stdControl_UpdateKeyState(KEY_MOUSE_B1, Window_bMouseLeft, stdControl_curReadTime);
    stdControl_UpdateKeyState(KEY_MOUSE_B2, Window_bMouseRight, stdControl_curReadTime);
    stdControl_UpdateKeyState(KEY_MOUSE_B3, !!(buttons & SDL_BUTTON_MMASK), stdControl_curReadTime);
    stdControl_UpdateKeyState(KEY_MOUSE_B4, !!(buttons & SDL_BUTTON_X1MASK), stdControl_curReadTime);
    stdControl_UpdateKeyState(KEY_MOUSE_B5, !!(buttons & SDL_BUTTON_X2MASK), stdControl_curReadTime);
}

void stdControl_ShowSystemKeyboard() {
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) return;
#endif
    extern SDL_Window* displayWindow;
    if (stdControl_bKeyboardBeingShown) {
        return;
    }
    SDL_StartTextInput(displayWindow);
    if (Window_bShouldPopSteamKeyboard) {
        SDL_OpenURL("steam://open/keyboard?XPosition=0&YPosition=0&Width=0&Height=0&Mode=1");

        Window_bNeedsKeyboardFixed = 1;
    }
    stdControl_bKeyboardBeingShown = 1;
}

void stdControl_HideSystemKeyboard() {
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) return;
#endif
    extern SDL_Window* displayWindow;
    if (!stdControl_bKeyboardBeingShown) {
        return;
    }
    if (Window_bShouldPopSteamKeyboard) {
        SDL_OpenURL("steam://close/keyboard");
    }
    SDL_StopTextInput(displayWindow);
    // SDL_RaiseWindow() already raises AND focuses the window in SDL3;
    // the separate SDL_SetWindowInputFocus() call is gone.
    SDL_RaiseWindow(displayWindow);
    stdControl_bKeyboardBeingShown = 0;
    Window_bNeedsKeyboardFixed = 0;
}

BOOL stdControl_IsSystemKeyboardShowing() {
    return stdControl_bKeyboardBeingShown;
}
