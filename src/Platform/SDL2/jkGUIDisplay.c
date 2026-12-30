#include "Gui/jkGUIDisplay.h"

#include "General/Darray.h"
#include "General/stdBitmap.h"
#include "General/stdFont.h"
#include "General/stdString.h"
#include "Engine/rdMaterial.h" // TODO move tVBuffer
#include "Engine/rdroid.h"
#include "stdPlatform.h"
#include "jk.h"
#include "Gui/jkGUIRend.h"
#include "Gui/jkGUI.h"
#include "Gui/jkGUISetup.h"
#include "Main/jkStrings.h"
#include "World/jkPlayer.h"
#include "Win95/Window.h"
#include "Platform/std3D.h"

#ifdef TARGET_CAN_JKGM
static int jkGuiDisplay_bBloomRequired = 0;

static int jkGuiDisplay_BloomClicked(
    jkGuiElement *element,
    jkGuiMenu *menu,
    int32_t mouseX,
    int32_t mouseY,
    BOOL redraw)
{
    // Required bloom cannot be disabled from the menu.
    if (jkGuiDisplay_bBloomRequired)
        return 0;

    return jkGuiRend_DrawClickableAndUpdatebool(element, menu, mouseX, mouseY, redraw);
}
#endif

enum jkGuiDecisionButton_t
{
    GUI_GENERAL = 100,
    GUI_GAMEPLAY = 101,
    GUI_DISPLAY = 102,
    GUI_SOUND = 103,
    GUI_CONTROLS = 104,

    GUI_SUB_DISPLAY = 105,
    GUI_SUB_VISUALS = 106,
    GUI_SUB_ADVANCED = 107,

    GUI_WINMODE_PREV = 200,
    GUI_WINMODE_NEXT = 201,
    GUI_RENDERER_PREV = 202,
    GUI_RENDERER_NEXT = 203,
};

#define JKGUI_DISPLAY_MAX_MODES 128

static char16_t render_level[256] = {0};
static char16_t gamma_level[256] = {0};
static char16_t hud_level[256] = {0};

static char16_t slider_val_text[5] = {0};
static char16_t slider_val_text_2[5] = {0};

static char16_t window_mode_text[64] = {0};
static char16_t renderer_text[64] = {0};

static int slider_images[2] = {JKGUI_BM_SLIDER_BACK, JKGUI_BM_SLIDER_THUMB};
static int32_t listbox_images[2] = {JKGUI_BM_UP_15, JKGUI_BM_DOWN_15};

static Darray jkGuiDisplay_darrResModes;
static int jkGuiDisplay_bDarrInitted = 0;
static WindowDisplayMode jkGuiDisplay_aModes[JKGUI_DISPLAY_MAX_MODES];
static int jkGuiDisplay_numModes = 0;

static int jkGuiDisplay_pendingWindowMode = WINDOW_MODE_WINDOWED;
static int jkGuiDisplay_pendingHiDpi = 0;
static int jkGuiDisplay_pendingSwRenderer = 0;
static int jkGuiDisplay_pendingResW = 0;
static int jkGuiDisplay_pendingResH = 0;
static int jkGuiDisplay_pendingResHz = 0;
static int jkGuiDisplay_bPendingDisplayDirty = 0;

void jkGuiDisplay_FovDraw(jkGuiElement *element, jkGuiMenu *menu, tVBuffer *vbuf, int redraw);
void jkGuiDisplay_FramelimitDraw(jkGuiElement *element, jkGuiMenu *menu, tVBuffer *vbuf, int redraw);
int jkGuiDisplay_WindowModeClicked(jkGuiElement *pElement, jkGuiMenu *pMenu, int32_t mouseX, int32_t mouseY, BOOL redraw);
int jkGuiDisplay_RendererClicked(jkGuiElement *pElement, jkGuiMenu *pMenu, int32_t mouseX, int32_t mouseY, BOOL redraw);

// Display submenu element indices
enum {
    DISP_ELEM_FPS_SLIDER = 13,
    DISP_ELEM_FPS_VAL = 14,
    DISP_ELEM_VSYNC = 15,
    DISP_ELEM_HIDPI = 16,
    DISP_ELEM_GAMMA_BOX = 18,
    DISP_ELEM_WINMODE_PREV = 20,
    DISP_ELEM_WINMODE_VAL = 21,
    DISP_ELEM_WINMODE_NEXT = 22,
    DISP_ELEM_RENDERER_LBL = 23,
    DISP_ELEM_RENDERER_PREV = 24,
    DISP_ELEM_RENDERER_VAL = 25,
    DISP_ELEM_RENDERER_NEXT = 26,
    DISP_ELEM_RES_LIST = 28,
};

static jkGuiElement jkGuiDisplay_aElements[30] = {
    { ELEMENT_TEXT,        0,                 0, NULL,                         3, {0, 410, 640, 20},   1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXT,        0,                 6, "GUI_SETUP",                  3, {20, 20, 600, 40},   1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_GENERAL,       2, "GUI_GENERAL",                3, {20, 80, 120, 40},   1, 0, "GUI_GENERAL_HINT",          0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_GAMEPLAY,      2, "GUI_GAMEPLAY",               3, {140, 80, 120, 40},  1, 0, "GUI_GAMEPLAY_HINT",         0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_DISPLAY,       2, "GUIEXT_GRAPHICS",            3, {260, 80, 120, 40},  1, 0, "GUIEXT_GRAPHICS_HINT",      0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_SOUND,         2, "GUI_SOUND",                  3, {380, 80, 120, 40},  1, 0, "GUI_SOUND_HINT",            0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_CONTROLS,      2, "GUI_CONTROLS",               3, {500, 80, 120, 40},  1, 0, "GUI_CONTROLS_HINT",         0, 0, 0, {0}, 0},

    { ELEMENT_TEXTBUTTON,  GUI_SUB_DISPLAY,   2, "GUI_DISPLAY",                3, {90, 120, 150, 35},  1, 0, "GUI_DISPLAY_HINT",          0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_SUB_VISUALS,   2, "GUIEXT_VISUALS",             3, {245, 120, 150, 35}, 1, 0, "GUIEXT_VISUALS_HINT",       0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_SUB_ADVANCED,  2, "GUI_ADVANCED",               3, {400, 120, 150, 35}, 1, 0, "GUIEXT_ADVANCED_HINT",      0, 0, 0, {0}, 0},

    { ELEMENT_TEXTBUTTON,  1,                 2, "GUI_OK",                     3, {440, 430, 200, 40}, 1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON, -1,                 2, "GUI_CANCEL",                 3, {0, 430, 200, 40},   1, 0, NULL,                        0, 0, 0, {0}, 0},

    // 12: FPS Limit + VSync + HiDPI + Gamma
    { ELEMENT_TEXT,        0,                 0, "GUIEXT_FPS_LIMIT",           3, {20, 165, 300, 20},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_SLIDER,      0,                 0, (const char*)(FPS_LIMIT_MAX - FPS_LIMIT_MIN), 0, {10, 187, 320, 30}, 1, 0, "GUIEXT_FPS_LIMIT_HINT", jkGuiDisplay_FramelimitDraw, 0, slider_images, {0}, 0},
    { ELEMENT_TEXT,        0,                 0, slider_val_text_2,            3, {20, 217, 300, 20},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                 0, "GUIEXT_EN_VSYNC",            0, {20, 250, 220, 30},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                 0, "GUIEXT_EN_HIDPI",            0, {20, 285, 220, 30},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXT,        0,                 0, "GUIEXT_GAMMA_VAL",           0, {20, 325, 130, 20},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBOX,     0,                 0, NULL,                       100, {160, 325, 80, 20},  1, 0, NULL,                        0, 0, 0, {0}, 0},

    // 19: Window Mode selector (arrow buttons matching New Character / NetHost)
    { ELEMENT_TEXT,        0,                 0, "GUIEXT_WINDOW_MODE",         0, {350, 163, 85, 20},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_PICBUTTON,   GUI_WINMODE_PREV,  0, NULL,      JKGUI_BM_ARROW_LEFT,  {438, 160, 24, 24},  1, 0, "GUIEXT_WINDOW_MODE_HINT",   0, jkGuiDisplay_WindowModeClicked, 0, {0}, 0},
    { ELEMENT_TEXT,        0,                 0, window_mode_text,             3, {464, 163, 130, 20}, 1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_PICBUTTON,   GUI_WINMODE_NEXT,  0, NULL,      JKGUI_BM_ARROW_RIGHT, {596, 160, 24, 24},  1, 0, "GUIEXT_WINDOW_MODE_HINT",   0, jkGuiDisplay_WindowModeClicked, 0, {0}, 0},

    // 23: Renderer selector
    { ELEMENT_TEXT,        0,                 0, "GUIEXT_RENDERER",            0, {350, 195, 85, 20},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_PICBUTTON,   GUI_RENDERER_PREV, 0, NULL,      JKGUI_BM_ARROW_LEFT,  {438, 192, 24, 24},  1, 0, "GUIEXT_RENDERER_HINT",      0, jkGuiDisplay_RendererClicked, 0, {0}, 0},
    { ELEMENT_TEXT,        0,                 0, renderer_text,                3, {464, 195, 130, 20}, 1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_PICBUTTON,   GUI_RENDERER_NEXT, 0, NULL,      JKGUI_BM_ARROW_RIGHT, {596, 192, 24, 24},  1, 0, "GUIEXT_RENDERER_HINT",      0, jkGuiDisplay_RendererClicked, 0, {0}, 0},

    // 27: Resolution listbox
    { ELEMENT_TEXT,        0,                 0, "GUIEXT_RESOLUTION",          0, {350, 224, 270, 20}, 1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_LISTBOX,     0,                 0, NULL,                         0, {350, 246, 270, 150}, 1, 0, "GUIEXT_RESOLUTION_HINT",   0, 0, listbox_images, {0}, 0},

    { ELEMENT_END,         0,                 0, NULL,                         0, {0},                 0, 0, NULL,                        0, 0, 0, {0}, 0},
};

static jkGuiMenu jkGuiDisplay_menu = { jkGuiDisplay_aElements, 0, 0xFF, 0xE1, 0x0F, 0, 0, jkGui_stdBitmaps, jkGui_stdFonts, 0, 0, "thermloop01.wav", "thrmlpu2.wav", 0, 0, 0, 0, 0, 0 };

// Visuals submenu element indices
enum {
    VIS_ELEM_FOV_SLIDER = 13,
    VIS_ELEM_FOV_VAL = 14,
    VIS_ELEM_FOV_VERT = 15,
    VIS_ELEM_ORIG_ASPECT = 16,
    VIS_ELEM_TEX_FILTER = 17,
    VIS_ELEM_BLOOM = 18,
    VIS_ELEM_SSAO = 19,
    VIS_ELEM_SSAA_BOX = 21,
    VIS_ELEM_HUD_BOX = 23,
};

static jkGuiElement jkGuiDisplay_aElementsVisuals[25] = {
    { ELEMENT_TEXT,        0,                0, NULL,                         3, {0, 410, 640, 20},   1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXT,        0,                6, "GUI_SETUP",                  3, {20, 20, 600, 40},   1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_GENERAL,      2, "GUI_GENERAL",                3, {20, 80, 120, 40},   1, 0, "GUI_GENERAL_HINT",          0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_GAMEPLAY,     2, "GUI_GAMEPLAY",               3, {140, 80, 120, 40},  1, 0, "GUI_GAMEPLAY_HINT",         0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_DISPLAY,      2, "GUIEXT_GRAPHICS",            3, {260, 80, 120, 40},  1, 0, "GUIEXT_GRAPHICS_HINT",      0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_SOUND,        2, "GUI_SOUND",                  3, {380, 80, 120, 40},  1, 0, "GUI_SOUND_HINT",            0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_CONTROLS,     2, "GUI_CONTROLS",               3, {500, 80, 120, 40},  1, 0, "GUI_CONTROLS_HINT",         0, 0, 0, {0}, 0},

    { ELEMENT_TEXTBUTTON,  GUI_SUB_DISPLAY,  2, "GUI_DISPLAY",                3, {90, 120, 150, 35},  1, 0, "GUI_DISPLAY_HINT",          0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_SUB_VISUALS,  2, "GUIEXT_VISUALS",             3, {245, 120, 150, 35}, 1, 0, "GUIEXT_VISUALS_HINT",       0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_SUB_ADVANCED, 2, "GUI_ADVANCED",               3, {400, 120, 150, 35}, 1, 0, "GUIEXT_ADVANCED_HINT",      0, 0, 0, {0}, 0},

    { ELEMENT_TEXTBUTTON,  1,                2, "GUI_OK",                     3, {440, 430, 200, 40}, 1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON, -1,                2, "GUI_CANCEL",                 3, {0, 430, 200, 40},   1, 0, NULL,                        0, 0, 0, {0}, 0},

    // 12: FoV + Aspect + Visual checkboxes
    { ELEMENT_TEXT,        0,                0, "GUIEXT_FOV",                 3, {20, 165, 300, 20},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_SLIDER,      0,                0, (const char*)(FOV_MAX - FOV_MIN), 0, {10, 187, 320, 30}, 1, 0, "GUIEXT_FOV_HINT", jkGuiDisplay_FovDraw, 0, slider_images, {0}, 0},
    { ELEMENT_TEXT,        0,                0, slider_val_text,              3, {20, 217, 300, 20},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_FOV_VERTICAL",        0, {20, 242, 240, 28},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_EN_SQUARE_ASPECT",    0, {20, 274, 300, 28},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_EN_TEXTURE_FILTERING",0, {20, 306, 300, 28},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_EN_BLOOM",            0, {20, 338, 300, 28},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_EN_SSAO",             0, {20, 370, 300, 28},  1, 0, NULL,                        0, 0, 0, {0}, 0},

    // 20: SSAA Multiplier + HUD Scale
    { ELEMENT_TEXT,        0,                0, "GUIEXT_SSAA_MULT",           2, {350, 175, 150, 20}, 1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBOX,     0,                0, NULL,                       100, {510, 175, 80, 20},  1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXT,        0,                0, "GUIEXT_HUD_SCALE",           2, {350, 215, 150, 20}, 1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBOX,     0,                0, NULL,                       100, {510, 215, 80, 20},  1, 0, NULL,                        0, 0, 0, {0}, 0},

    { ELEMENT_END,         0,                0, NULL,                         0, {0},                 0, 0, NULL,                        0, 0, 0, {0}, 0},
};

static jkGuiMenu jkGuiDisplay_menuVisuals = { jkGuiDisplay_aElementsVisuals, 0, 0xFF, 0xE1, 0x0F, 0, 0, jkGui_stdBitmaps, jkGui_stdFonts, 0, 0, "thermloop01.wav", "thrmlpu2.wav", 0, 0, 0, 0, 0, 0 };

// Advanced submenu element indices
enum {
    ADV_ELEM_JKGM = 12,
    ADV_ELEM_PRECACHE = 13,
#ifdef SITHRENDER_ARCH_LIGHT_SAMPLING
    ADV_ELEM_ARCH_LIGHT = 14,
    ADV_ELEM_NEAREST_MENU = 15,
    ADV_ELEM_NEAREST_CUTSCENE = 16,
    ADV_ELEM_NEAREST_GAMEPLAY = 17,
#else
    ADV_ELEM_NEAREST_MENU = 14,
    ADV_ELEM_NEAREST_CUTSCENE = 15,
    ADV_ELEM_NEAREST_GAMEPLAY = 16,
#endif
};

static jkGuiElement jkGuiDisplay_aElementsAdvanced[20] = {
    { ELEMENT_TEXT,        0,                0, NULL,                         3, {0, 410, 640, 20},   1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXT,        0,                6, "GUI_SETUP",                  3, {20, 20, 600, 40},   1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_GENERAL,      2, "GUI_GENERAL",                3, {20, 80, 120, 40},   1, 0, "GUI_GENERAL_HINT",          0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_GAMEPLAY,     2, "GUI_GAMEPLAY",               3, {140, 80, 120, 40},  1, 0, "GUI_GAMEPLAY_HINT",         0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_DISPLAY,      2, "GUIEXT_GRAPHICS",            3, {260, 80, 120, 40},  1, 0, "GUIEXT_GRAPHICS_HINT",      0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_SOUND,        2, "GUI_SOUND",                  3, {380, 80, 120, 40},  1, 0, "GUI_SOUND_HINT",            0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_CONTROLS,     2, "GUI_CONTROLS",               3, {500, 80, 120, 40},  1, 0, "GUI_CONTROLS_HINT",         0, 0, 0, {0}, 0},

    { ELEMENT_TEXTBUTTON,  GUI_SUB_DISPLAY,  2, "GUI_DISPLAY",                3, {90, 120, 150, 35},  1, 0, "GUI_DISPLAY_HINT",          0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_SUB_VISUALS,  2, "GUIEXT_VISUALS",             3, {245, 120, 150, 35}, 1, 0, "GUIEXT_VISUALS_HINT",       0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON,  GUI_SUB_ADVANCED, 2, "GUI_ADVANCED",               3, {400, 120, 150, 35}, 1, 0, "GUIEXT_ADVANCED_HINT",      0, 0, 0, {0}, 0},

    { ELEMENT_TEXTBUTTON,  1,                2, "GUI_OK",                     3, {440, 430, 200, 40}, 1, 0, NULL,                        0, 0, 0, {0}, 0},
    { ELEMENT_TEXTBUTTON, -1,                2, "GUI_CANCEL",                 3, {0, 430, 200, 40},   1, 0, NULL,                        0, 0, 0, {0}, 0},

    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_EN_JKGFXMOD",         0, {20, 165, 560, 32},  1, 0, "GUIEXT_EN_JKGFXMOD_HINT",         0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_EN_TEXTURE_PRECACHE", 0, {20, 201, 560, 32},  1, 0, "GUIEXT_EN_TEXTURE_PRECACHE_HINT", 0, 0, 0, {0}, 0},
#ifdef SITHRENDER_ARCH_LIGHT_SAMPLING
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_EN_ARCH_LIGHTING",    0, {20, 237, 560, 32},  1, 0, "GUIEXT_EN_ARCH_LIGHTING_HINT",    0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_NEAREST_MENU_HUD",    0, {20, 273, 560, 32},  1, 0, "GUIEXT_NEAREST_MENU_HUD_HINT",    0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_NEAREST_CUTSCENES",   0, {20, 309, 560, 32},  1, 0, "GUIEXT_NEAREST_CUTSCENES_HINT",   0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_NEAREST_GAMEPLAY",    0, {20, 345, 560, 32},  1, 0, "GUIEXT_NEAREST_GAMEPLAY_HINT",    0, 0, 0, {0}, 0},
#else
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_NEAREST_MENU_HUD",    0, {20, 237, 560, 32},  1, 0, "GUIEXT_NEAREST_MENU_HUD_HINT",    0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_NEAREST_CUTSCENES",   0, {20, 273, 560, 32},  1, 0, "GUIEXT_NEAREST_CUTSCENES_HINT",   0, 0, 0, {0}, 0},
    { ELEMENT_CHECKBOX,    0,                0, "GUIEXT_NEAREST_GAMEPLAY",    0, {20, 309, 560, 32},  1, 0, "GUIEXT_NEAREST_GAMEPLAY_HINT",    0, 0, 0, {0}, 0},
#endif

    { ELEMENT_END,         0,                0, NULL,                         0, {0},                 0, 0, NULL,                        0, 0, 0, {0}, 0},
};

static jkGuiMenu jkGuiDisplay_menuAdvanced = { jkGuiDisplay_aElementsAdvanced, 0, 0xFF, 0xE1, 0x0F, 0, 0, jkGui_stdBitmaps, jkGui_stdFonts, 0, 0, "thermloop01.wav", "thrmlpu2.wav", 0, 0, 0, 0, 0, 0 };

static void jkGuiDisplay_UpdateWindowModeLabel(void)
{
    const char* key = "GUIEXT_WINMODE_WINDOWED";
    if (jkGuiDisplay_pendingWindowMode == WINDOW_MODE_BORDERLESS)
        key = "GUIEXT_WINMODE_BORDERLESS";
    else if (jkGuiDisplay_pendingWindowMode == WINDOW_MODE_FULLSCREEN)
        key = "GUIEXT_WINMODE_FULLSCREEN";

    jk_snwprintf(window_mode_text, 63, u"%ls", jkStrings_GetUniStringWithFallback(key));
    jkGuiDisplay_aElements[DISP_ELEM_WINMODE_VAL].wstr = window_mode_text;
}

static void jkGuiDisplay_UpdateRendererLabel(void)
{
    const char* key = jkGuiDisplay_pendingSwRenderer ? "GUIEXT_RENDERER_SOFTWARE" : "GUIEXT_RENDERER_OPENGL";
    jk_snwprintf(renderer_text, 63, u"%ls", jkStrings_GetUniStringWithFallback(key));
    jkGuiDisplay_aElements[DISP_ELEM_RENDERER_VAL].wstr = renderer_text;
}

static void jkGuiDisplay_PopulateResolutions(void)
{
    int includeHz = (jkGuiDisplay_pendingWindowMode == WINDOW_MODE_FULLSCREEN) ? 1 : 0;

    if (!jkGuiDisplay_bDarrInitted)
    {
        jkGuiRend_DarrayNewStr(&jkGuiDisplay_darrResModes, 32, 1);
        jkGuiDisplay_bDarrInitted = 1;
    }
    jkGuiRend_DarrayFreeEntry(&jkGuiDisplay_darrResModes);

    jkGuiDisplay_numModes = Window_EnumDisplayModes(jkGuiDisplay_aModes, JKGUI_DISPLAY_MAX_MODES, includeHz);

    int selectedIdx = 0;
    for (int i = 0; i < jkGuiDisplay_numModes; i++)
    {
        char16_t label[64];
        if (jkGuiDisplay_aModes[i].w == 0)
        {
            jk_snwprintf(label, 63, u"%ls", jkStrings_GetUniStringWithFallback("GUIEXT_RES_AUTO"));
        }
        else if (includeHz && jkGuiDisplay_aModes[i].hz > 0)
        {
            jk_snwprintf(label, 63, u"%dx%d @ %dHz", jkGuiDisplay_aModes[i].w, jkGuiDisplay_aModes[i].h, jkGuiDisplay_aModes[i].hz);
        }
        else
        {
            jk_snwprintf(label, 63, u"%dx%d", jkGuiDisplay_aModes[i].w, jkGuiDisplay_aModes[i].h);
        }

        jkGuiRend_DarrayReallocStr(&jkGuiDisplay_darrResModes, label, i);

        if (jkGuiDisplay_pendingResW > 0
            && jkGuiDisplay_aModes[i].w == jkGuiDisplay_pendingResW
            && jkGuiDisplay_aModes[i].h == jkGuiDisplay_pendingResH)
        {
            if (!includeHz || jkGuiDisplay_pendingResHz == 0 || jkGuiDisplay_aModes[i].hz == jkGuiDisplay_pendingResHz)
            {
                selectedIdx = i;
            }
            else if (selectedIdx == 0)
            {
                selectedIdx = i;
            }
        }
    }

    jkGuiRend_DarrayReallocStr(&jkGuiDisplay_darrResModes, NULL, 0);
    jkGuiRend_SetClickableString(&jkGuiDisplay_aElements[DISP_ELEM_RES_LIST], &jkGuiDisplay_darrResModes);
    jkGuiDisplay_aElements[DISP_ELEM_RES_LIST].selectedTextEntry = selectedIdx;
}

static void jkGuiDisplay_SyncPendingResolutionFromList(void)
{
    int idx = jkGuiDisplay_aElements[DISP_ELEM_RES_LIST].selectedTextEntry;
    if (idx >= 0 && idx < jkGuiDisplay_numModes)
    {
        jkGuiDisplay_pendingResW = jkGuiDisplay_aModes[idx].w;
        jkGuiDisplay_pendingResH = jkGuiDisplay_aModes[idx].h;
        if (jkGuiDisplay_pendingWindowMode == WINDOW_MODE_FULLSCREEN)
            jkGuiDisplay_pendingResHz = jkGuiDisplay_aModes[idx].hz;
    }
}

int jkGuiDisplay_WindowModeClicked(jkGuiElement *pElement, jkGuiMenu *pMenu, int32_t mouseX, int32_t mouseY, BOOL redraw)
{
    jkGuiDisplay_SyncPendingResolutionFromList();

    if (pElement->hoverId == GUI_WINMODE_PREV)
        jkGuiDisplay_pendingWindowMode = (jkGuiDisplay_pendingWindowMode + 2) % 3;
    else
        jkGuiDisplay_pendingWindowMode = (jkGuiDisplay_pendingWindowMode + 1) % 3;

    jkGuiDisplay_UpdateWindowModeLabel();
    jkGuiDisplay_PopulateResolutions();

    jkGuiRend_UpdateAndDrawClickable(&jkGuiDisplay_aElements[DISP_ELEM_WINMODE_VAL], pMenu, 1);
    jkGuiRend_UpdateAndDrawClickable(&jkGuiDisplay_aElements[DISP_ELEM_RES_LIST], pMenu, 1);
    return 0;
}

int jkGuiDisplay_RendererClicked(jkGuiElement *pElement, jkGuiMenu *pMenu, int32_t mouseX, int32_t mouseY, BOOL redraw)
{
    jkGuiDisplay_pendingSwRenderer = !jkGuiDisplay_pendingSwRenderer;
    jkGuiDisplay_UpdateRendererLabel();
    jkGuiRend_UpdateAndDrawClickable(&jkGuiDisplay_aElements[DISP_ELEM_RENDERER_VAL], pMenu, 1);
    return 0;
}

static void jkGuiDisplay_SetupSubmenuHeader(jkGuiMenu *menu, int activeSub)
{
    jkGui_sub_412E20(menu, 100, 104, GUI_DISPLAY);
    jkGui_sub_412E20(menu, GUI_SUB_DISPLAY, GUI_SUB_ADVANCED, activeSub);
    jkGuiSetup_sub_412EF0(menu, 0);
    // Keep the Graphics sub-tabs enabled so the user can switch freely between Display, Visuals, and Advanced.
    menu->paElements[7].enableHover = 0;
    menu->paElements[8].enableHover = 0;
    menu->paElements[9].enableHover = 0;
    jkGuiRend_MenuSetReturnKeyShortcutElement(menu, &menu->paElements[10]);
    jkGuiRend_MenuSetEscapeKeyShortcutElement(menu, &menu->paElements[11]);
}

void jkGuiDisplay_Startup()
{
    flex32_t ftmp;
    jkGui_InitMenu(&jkGuiDisplay_menu, jkGui_stdBitmaps[JKGUI_BM_BK_SETUP]);
    jkGui_InitMenu(&jkGuiDisplay_menuVisuals, jkGui_stdBitmaps[JKGUI_BM_BK_SETUP]);
    jkGui_InitMenu(&jkGuiDisplay_menuAdvanced, jkGui_stdBitmaps[JKGUI_BM_BK_SETUP]);

    jkGuiDisplay_aElements[DISP_ELEM_GAMMA_BOX].wstr = gamma_level;
    jkGuiDisplay_aElementsVisuals[VIS_ELEM_SSAA_BOX].wstr = render_level;
    jkGuiDisplay_aElementsVisuals[VIS_ELEM_HUD_BOX].wstr = hud_level;

    ftmp = jkPlayer_ssaaMultiple;
    jk_snwprintf(render_level, 255, u"%.2f", ftmp);
    ftmp = jkPlayer_gamma;
    jk_snwprintf(gamma_level, 255, u"%.2f", ftmp);
    ftmp = jkPlayer_hudScale;
    jk_snwprintf(hud_level, 255, u"%.2f", ftmp);
}

void jkGuiDisplay_Shutdown()
{
    if (jkGuiDisplay_bDarrInitted)
    {
        jkGuiRend_DarrayFree(&jkGuiDisplay_darrResModes);
        jkGuiDisplay_bDarrInitted = 0;
    }
}

void jkGuiDisplay_FovDraw(jkGuiElement *element, jkGuiMenu *menu, tVBuffer *vbuf, int redraw)
{
    uint32_t tmp = FOV_MIN + jkGuiDisplay_aElementsVisuals[VIS_ELEM_FOV_SLIDER].selectedTextEntry;

    jk_snwprintf(slider_val_text, 5, u"%u", tmp);
    jkGuiDisplay_aElementsVisuals[VIS_ELEM_FOV_VAL].wstr = slider_val_text;

    jkGuiRend_SliderDraw(element, menu, vbuf, redraw);

    jkGuiRend_UpdateAndDrawClickable(&jkGuiDisplay_aElementsVisuals[VIS_ELEM_FOV_VAL], menu, 1);
}

void jkGuiDisplay_FramelimitDraw(jkGuiElement *element, jkGuiMenu *menu, tVBuffer *vbuf, int redraw)
{
    uint32_t tmp = FPS_LIMIT_MIN + jkGuiDisplay_aElements[DISP_ELEM_FPS_SLIDER].selectedTextEntry;

    if (tmp)
        jk_snwprintf(slider_val_text_2, 5, u"%u", tmp);
    else
        jk_snwprintf(slider_val_text_2, 5, u"None");

    jkGuiDisplay_aElements[DISP_ELEM_FPS_VAL].wstr = slider_val_text_2;

    jkGuiRend_SliderDraw(element, menu, vbuf, redraw);

    jkGuiRend_UpdateAndDrawClickable(&jkGuiDisplay_aElements[DISP_ELEM_FPS_VAL], menu, 1);
}

static int jkGuiDisplay_ShowDisplayTab(void)
{
    flex32_t ftmp;
    int v0;

    jkGuiDisplay_SetupSubmenuHeader(&jkGuiDisplay_menu, GUI_SUB_DISPLAY);

    jkGuiDisplay_aElements[DISP_ELEM_FPS_SLIDER].selectedTextEntry = jkPlayer_fpslimit - FPS_LIMIT_MIN;
    jkGuiDisplay_aElements[DISP_ELEM_VSYNC].selectedTextEntry = jkPlayer_enableVsync;
    jkGuiDisplay_aElements[DISP_ELEM_HIDPI].selectedTextEntry = jkGuiDisplay_pendingHiDpi;

    ftmp = jkPlayer_gamma;
    jk_snwprintf(gamma_level, 255, u"%.2f", ftmp);

    jkGuiDisplay_UpdateWindowModeLabel();
    jkGuiDisplay_PopulateResolutions();

#ifdef RDRASTER_SOFTWARE_RENDERER
    jkGuiDisplay_aElements[DISP_ELEM_RENDERER_LBL].bIsVisible = 1;
    jkGuiDisplay_aElements[DISP_ELEM_RENDERER_PREV].bIsVisible = 1;
    jkGuiDisplay_aElements[DISP_ELEM_RENDERER_VAL].bIsVisible = 1;
    jkGuiDisplay_aElements[DISP_ELEM_RENDERER_NEXT].bIsVisible = 1;
    jkGuiDisplay_UpdateRendererLabel();
#else
    jkGuiDisplay_aElements[DISP_ELEM_RENDERER_LBL].bIsVisible = 0;
    jkGuiDisplay_aElements[DISP_ELEM_RENDERER_PREV].bIsVisible = 0;
    jkGuiDisplay_aElements[DISP_ELEM_RENDERER_VAL].bIsVisible = 0;
    jkGuiDisplay_aElements[DISP_ELEM_RENDERER_NEXT].bIsVisible = 0;
#endif

    v0 = jkGuiRend_DisplayAndReturnClicked(&jkGuiDisplay_menu);
    if (v0 != -1)
    {
        jkPlayer_fpslimit = FPS_LIMIT_MIN + jkGuiDisplay_aElements[DISP_ELEM_FPS_SLIDER].selectedTextEntry;
        jkPlayer_enableVsync = jkGuiDisplay_aElements[DISP_ELEM_VSYNC].selectedTextEntry;
        jkGuiDisplay_pendingHiDpi = jkGuiDisplay_aElements[DISP_ELEM_HIDPI].selectedTextEntry;
        jkGuiDisplay_SyncPendingResolutionFromList();
        jkGuiDisplay_bPendingDisplayDirty = 1;

#ifdef RDRASTER_SOFTWARE_RENDERER
        rdroid_bSoftwareRenderer = jkGuiDisplay_pendingSwRenderer;
#endif

        char tmp[256];
        stdString_WcharToChar(tmp, gamma_level, 255);
        if (_sscanf(tmp, "%f", &ftmp) != 1)
            jkPlayer_gamma = 1.0;
        else
            jkPlayer_gamma = ftmp;

        jkPlayer_WriteConf(jkPlayer_playerShortName);
    }
    return v0;
}

static int jkGuiDisplay_ShowVisualsTab(void)
{
    flex32_t ftmp;
    int v0;

    jkGuiDisplay_SetupSubmenuHeader(&jkGuiDisplay_menuVisuals, GUI_SUB_VISUALS);

    jkGuiDisplay_aElementsVisuals[VIS_ELEM_FOV_SLIDER].selectedTextEntry = jkPlayer_fov - FOV_MIN;
    jkGuiDisplay_aElementsVisuals[VIS_ELEM_FOV_VERT].selectedTextEntry = jkPlayer_fovIsVertical;
    jkGuiDisplay_aElementsVisuals[VIS_ELEM_ORIG_ASPECT].selectedTextEntry = jkPlayer_enableOrigAspect;
    jkGuiDisplay_aElementsVisuals[VIS_ELEM_TEX_FILTER].selectedTextEntry = jkPlayer_enableTextureFilter;
    jkGuiDisplay_aElementsVisuals[VIS_ELEM_BLOOM].selectedTextEntry = jkPlayer_enableBloom;

#ifdef TARGET_CAN_JKGM
    jkGuiDisplay_bBloomRequired = std3D_IsBloomRequired();
    jkGuiDisplay_aElementsVisuals[VIS_ELEM_BLOOM].enableHover = jkGuiDisplay_bBloomRequired;

    jkGuiDisplay_aElementsVisuals[VIS_ELEM_BLOOM].clickHandlerFunc = jkGuiDisplay_BloomClicked;

    if (jkGuiDisplay_bBloomRequired)
        jkGuiDisplay_aElementsVisuals[VIS_ELEM_BLOOM].selectedTextEntry = 1;
#endif
    jkGuiDisplay_aElementsVisuals[VIS_ELEM_SSAO].selectedTextEntry = jkPlayer_enableSSAO;

    ftmp = jkPlayer_ssaaMultiple;
    jk_snwprintf(render_level, 255, u"%.2f", ftmp);
    ftmp = jkPlayer_hudScale;
    jk_snwprintf(hud_level, 255, u"%.2f", ftmp);

    v0 = jkGuiRend_DisplayAndReturnClicked(&jkGuiDisplay_menuVisuals);
    if (v0 != -1)
    {
        jkPlayer_fov = FOV_MIN + jkGuiDisplay_aElementsVisuals[VIS_ELEM_FOV_SLIDER].selectedTextEntry;
        jkPlayer_fovIsVertical = jkGuiDisplay_aElementsVisuals[VIS_ELEM_FOV_VERT].selectedTextEntry;
        jkPlayer_enableOrigAspect = jkGuiDisplay_aElementsVisuals[VIS_ELEM_ORIG_ASPECT].selectedTextEntry;
        jkPlayer_enableTextureFilter = jkGuiDisplay_aElementsVisuals[VIS_ELEM_TEX_FILTER].selectedTextEntry;
#ifdef TARGET_CAN_JKGM
        // Do not save required bloom as the manual preference.
        if (!jkGuiDisplay_bBloomRequired)
#endif
            jkPlayer_enableBloom = jkGuiDisplay_aElementsVisuals[VIS_ELEM_BLOOM].selectedTextEntry;
        jkPlayer_enableSSAO = jkGuiDisplay_aElementsVisuals[VIS_ELEM_SSAO].selectedTextEntry;

        char tmp[256];
        stdString_WcharToChar(tmp, render_level, 255);
        if (_sscanf(tmp, "%f", &ftmp) != 1)
            jkPlayer_ssaaMultiple = 1.0;
        else
            jkPlayer_ssaaMultiple = ftmp;

        stdString_WcharToChar(tmp, hud_level, 255);
        if (_sscanf(tmp, "%f", &ftmp) != 1)
            jkPlayer_hudScale = 1.0;
        else
            jkPlayer_hudScale = ftmp;

        if (jkPlayer_hudScale > 100.0)
            jkPlayer_hudScale = 100.0;

        jkPlayer_WriteConf(jkPlayer_playerShortName);
    }
    return v0;
}

int jkGuiDisplay_ShowAdvanced()
{
    int v0;

    jkGuiDisplay_SetupSubmenuHeader(&jkGuiDisplay_menuAdvanced, GUI_SUB_ADVANCED);

    jkGuiDisplay_aElementsAdvanced[ADV_ELEM_JKGM].selectedTextEntry = jkPlayer_bEnableJkgm;
    jkGuiDisplay_aElementsAdvanced[ADV_ELEM_PRECACHE].selectedTextEntry = jkPlayer_bEnableTexturePrecache;
#ifdef SITHRENDER_ARCH_LIGHT_SAMPLING
    jkGuiDisplay_aElementsAdvanced[ADV_ELEM_ARCH_LIGHT].selectedTextEntry = jkPlayer_bEnableArchLighting;
#endif
    jkGuiDisplay_aElementsAdvanced[ADV_ELEM_NEAREST_MENU].selectedTextEntry = jkPlayer_bNearestMenuHud;
    jkGuiDisplay_aElementsAdvanced[ADV_ELEM_NEAREST_CUTSCENE].selectedTextEntry = jkPlayer_bNearestCutscenes;
    jkGuiDisplay_aElementsAdvanced[ADV_ELEM_NEAREST_GAMEPLAY].selectedTextEntry = jkPlayer_bNearestGameplay;

    v0 = jkGuiRend_DisplayAndReturnClicked(&jkGuiDisplay_menuAdvanced);
    if (v0 != -1)
    {
        int jkgmChanged = jkPlayer_bEnableJkgm != jkGuiDisplay_aElementsAdvanced[ADV_ELEM_JKGM].selectedTextEntry;
        jkPlayer_bEnableJkgm = jkGuiDisplay_aElementsAdvanced[ADV_ELEM_JKGM].selectedTextEntry;

#ifdef TARGET_CAN_JKGM
        if (!jkPlayer_bEnableJkgm)
        {
            std3D_ResetBloomRequirement();
            std3D_ResetAutoBloomNotification();
        }
#endif
        jkPlayer_bEnableTexturePrecache = jkGuiDisplay_aElementsAdvanced[ADV_ELEM_PRECACHE].selectedTextEntry;
#ifdef SITHRENDER_ARCH_LIGHT_SAMPLING
        jkPlayer_bEnableArchLighting = jkGuiDisplay_aElementsAdvanced[ADV_ELEM_ARCH_LIGHT].selectedTextEntry;
#endif
        jkPlayer_bNearestMenuHud = jkGuiDisplay_aElementsAdvanced[ADV_ELEM_NEAREST_MENU].selectedTextEntry;
        jkPlayer_bNearestCutscenes = jkGuiDisplay_aElementsAdvanced[ADV_ELEM_NEAREST_CUTSCENE].selectedTextEntry;
        jkPlayer_bNearestGameplay = jkGuiDisplay_aElementsAdvanced[ADV_ELEM_NEAREST_GAMEPLAY].selectedTextEntry;

        if (jkgmChanged)
            std3D_PurgeEntireTextureCache();

        jkPlayer_WriteConf(jkPlayer_playerShortName);
    }
    return v0;
}

int jkGuiDisplay_Show()
{
    int activeSub = GUI_SUB_DISPLAY;
    int v0 = 0;

    jkGuiDisplay_pendingWindowMode = Window_fullscreenMode;
    jkGuiDisplay_pendingHiDpi = Window_isHiDpi;
    jkGuiDisplay_pendingResW = Window_resW;
    jkGuiDisplay_pendingResH = Window_resH;
    jkGuiDisplay_pendingResHz = Window_resHz;
#ifdef RDRASTER_SOFTWARE_RENDERER
    jkGuiDisplay_pendingSwRenderer = rdroid_bSoftwareRenderer ? 1 : 0;
#endif
    jkGuiDisplay_bPendingDisplayDirty = 0;

    while (1)
    {
        if (activeSub == GUI_SUB_DISPLAY)
            v0 = jkGuiDisplay_ShowDisplayTab();
        else if (activeSub == GUI_SUB_VISUALS)
            v0 = jkGuiDisplay_ShowVisualsTab();
        else if (activeSub == GUI_SUB_ADVANCED)
            v0 = jkGuiDisplay_ShowAdvanced();
        else
            break;

        if (v0 == GUI_SUB_DISPLAY || v0 == GUI_SUB_VISUALS || v0 == GUI_SUB_ADVANCED)
        {
            activeSub = v0;
            continue;
        }
        break;
    }

    // Apply window mode/resolution/HiDPI changes only when confirming or leaving Graphics (not on sub-tab switches).
    if (v0 != -1 && jkGuiDisplay_bPendingDisplayDirty)
    {
        Window_SetResolution(jkGuiDisplay_pendingResW, jkGuiDisplay_pendingResH,
            jkGuiDisplay_pendingWindowMode == WINDOW_MODE_FULLSCREEN ? jkGuiDisplay_pendingResHz : 0);
        Window_SetFullscreenMode(jkGuiDisplay_pendingWindowMode);
        Window_SetHiDpi(jkGuiDisplay_pendingHiDpi);
    }

    return v0;
}
