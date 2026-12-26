#include "Platform/std3D.h"

#include "Raster/rdCache.h"
#include "Raster/rdZRaster.h"
#include "Win95/stdDisplay.h"
#include "Win95/Window.h"
#include "Win95/Video.h"
#include "World/sithWorld.h"
#include "Engine/rdColormap.h"
#include "Engine/rdMaterial.h" // Full indexed texture precaching.
#include "Engine/rdroid.h"
#include "Main/jkGame.h"
#include "Gui/jkGUIRend.h"
#include "World/jkPlayer.h"
#include "General/stdBitmap.h"
#include "stdPlatform.h"

#include "jk.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include "Platform/GL/shader_utils.h"
#include "Platform/GL/jkgm.h"
#include "Platform/GL/std3D_readback.h"
#if defined(OPENJKDF2_ENABLE_CAPTURE) && defined(TARGET_CAN_JKGM) && !defined(TARGET_IOS) && !defined(TARGET_ANDROID) && !defined(ARCH_WASM)
#include "Main/stdCapture.h"
#include "Platform/GL/render_probe_output.h"
#endif

#include "SDL2_helper.h"
#include "General/stdString.h"

#ifdef WIN32
// Force Optimus/AMD to use non-integrated GPUs by default.
__declspec(dllexport) DWORD NvOptimusEnablement = 1;
__declspec(dllexport) int AmdPowerXpressRequestHighPerformance = 1;
#endif

#define TEX_MODE_TEST 0
#define TEX_MODE_WORLDPAL 1
#define TEX_MODE_BILINEAR 2
#define TEX_MODE_16BPP 5
#define TEX_MODE_BILINEAR_16BPP 6

// Added: Custom RGB lightsaber triangle marker.
#define RD_TRI_FLAG_SABER_RGB 0x40000

typedef struct std3DSimpleTexStage
{
    GLuint program;

    GLint attribute_coord3d;
    GLint attribute_v_color;
    GLint attribute_v_uv;
    GLint attribute_v_norm;

    GLint uniform_mvp;
    GLint uniform_tex;
    GLint uniform_tex2;
    GLint uniform_tex3;
    GLint uniform_iResolution;

    GLint uniform_param1;
    GLint uniform_param2;
    GLint uniform_param3;
} std3DSimpleTexStage;

#define STD3D_BLOOM_LEVELS 6

#define STD3D_DEFAULT_ATTR_COORD3D 0
#define STD3D_DEFAULT_ATTR_COLOR   1
#define STD3D_DEFAULT_ATTR_LIGHT   2
#define STD3D_DEFAULT_ATTR_UV      3

#define STD3D_POST_ATTR_COORD2D 0
#define STD3D_POST_ATTR_UV      1
#define STD3D_POST_ATTR_COLOR   2

#define STD3D_BIND_ATTRIBS_NONE  0
#define STD3D_BIND_ATTRIBS_WORLD 1
#define STD3D_BIND_ATTRIBS_POST  2

typedef enum std3DFboFormat
{
    STD3D_FBO_FMT_RGBA8 = 0,
    STD3D_FBO_FMT_R11G11B10F = 1,
    STD3D_FBO_FMT_R8 = 2
} std3DFboFormat;

typedef struct std3DDefaultProgram
{
    GLuint program;
    GLint uniform_mvp;
    GLint uniform_tex;
    GLint uniform_texEmiss;
    GLint uniform_displacement_map;
    GLint uniform_tex_mode;
    GLint uniform_blend_mode;
    GLint uniform_worldPalette;
    GLint uniform_worldPaletteLights;
    GLint uniform_tint;
    GLint uniform_filter;
    GLint uniform_fade;
    GLint uniform_add;
    GLint uniform_emissiveFactor;
    GLint uniform_albedoFactor;
    GLint uniform_light_mult;
    GLint uniform_displacement_factor;
    GLint uniform_iResolution;
    GLint uniform_saberRgbEnabled;
    GLint uniform_saberRgbColor;
} std3DDefaultProgram;

typedef struct std3DIntermediateFbo
{
    GLuint fbo;
    GLuint tex;

    int32_t w;
    int32_t h;

    int32_t iw;
    int32_t ih;
} std3DIntermediateFbo;

typedef struct std3DFramebuffer
{
    GLuint fbo;
    GLuint tex0;     // Color: GL_RGB10_A2 (main scene) or GL_RGBA8 (offscreen preview)
    GLuint tex1;     // Emissive: GL_R11F_G11F_B10F
    GLuint tex2;     // Packed view-space XY normal: GL_RG8
    GLuint depthTex; // Sampleable depth+stencil: GL_DEPTH24_STENCIL8

    std3DIntermediateFbo window;
    std3DIntermediateFbo main;

    // Added: Processed multiplayer character preview framebuffer.
    std3DIntermediateFbo characterPreview;
    int characterPreviewReady;

    int enable_extra;
    int numBloomLevels;
    std3DIntermediateFbo bloomMip[STD3D_BLOOM_LEVELS];

    std3DIntermediateFbo ssaoBlur1;
    std3DIntermediateFbo ssaoBlurTemp;
    std3DIntermediateFbo ssaoBlur2;
    int bWorldSsaoComputed;
    int bPovDrawnAfterClear;

    int32_t w;
    int32_t h;
} std3DFramebuffer;

GLint std3D_windowFbo = 0;
std3DFramebuffer std3D_framebuffers[2];
std3DFramebuffer *std3D_pFb = NULL;

static bool has_initted = false;
#ifdef OPENJKDF2_ENABLE_CAPTURE
static int std3D_probeDrawBloom = 0, std3D_probeDrawSSAO = 0;
#endif

static void* last_overlay = NULL;

static int std3D_activeFb = 1;
static int std3D_bSceneFboActive = 0;

int init_once = 0;
static std3DDefaultProgram std3D_progDefault;
static std3DDefaultProgram std3D_progDefaultAlphaDiscard;
GLuint programMenu;

// RGB state defined in jkSaber.c.
extern float jkSaber_rgbRed;
extern float jkSaber_rgbGreen;
extern float jkSaber_rgbBlue;

GLint programMenu_attribute_coord3d, programMenu_attribute_v_color, programMenu_attribute_v_uv, programMenu_attribute_v_norm;
GLint programMenu_uniform_mvp, programMenu_uniform_tex, programMenu_uniform_displayPalette;
static GLint programMenu_uniform_rgbaMode;
static GLint programMenu_uniform_menuBilinear;

std3DSimpleTexStage std3D_uiProgram;
std3DSimpleTexStage std3D_texFboStage;
std3DSimpleTexStage std3D_texFboAddStage;
std3DSimpleTexStage std3D_blurGaussStage;
std3DSimpleTexStage std3D_blurKawaseDownStage;
std3DSimpleTexStage std3D_blurKawaseUpStage;
std3DSimpleTexStage std3D_ssaoStage;
std3DSimpleTexStage std3D_ssaoMixStage;
static GLuint post_quad_vbo = 0;

GLuint blank_tex, blank_tex_white;

#ifdef STD3D_SUPPORTS_HD_ASSETS
// Added: Track stdBitmaps with uploaded RGBA PNG textures so GL teardown resets them cleanly.
#define STD3D_MAX_PNG_BITMAPS 128
static stdBitmap* std3D_aPngBitmaps[STD3D_MAX_PNG_BITMAPS] = {0};
static size_t std3D_numPngBitmaps = 0;
#endif

void* blank_data = NULL, *blank_data_white = NULL;
GLuint worldpal_texture;
void* worldpal_data = NULL;
GLuint worldpal_lights_texture;
void* worldpal_lights_data = NULL;
GLuint displaypal_texture;
void* displaypal_data = NULL;
GLuint tiledrand_texture;
rdVector3* tiledrand_data = NULL;

size_t std3D_loadedUITexturesAmt = 0;
stdBitmap* std3D_aUIBitmaps[STD3D_MAX_TEXTURES] = {0};
GLuint std3D_aUITextures[STD3D_MAX_TEXTURES] = {0};
static rdUITri GL_tmpUITris[STD3D_MAX_UI_TRIS] = {0};
static size_t GL_tmpUITrisAmt = 0;
GLuint last_ui_tex = 0;
int last_ui_flags = 0;
static D3DVERTEX GL_tmpUIVertices[STD3D_MAX_UI_VERTICES] = {0};
static size_t GL_tmpUIVerticesAmt = 0;

rdDDrawSurface* std3D_aLoadedSurfaces[STD3D_MAX_TEXTURES] = {0};
GLuint std3D_aLoadedTextures[STD3D_MAX_TEXTURES] = {0};
size_t std3D_loadedTexturesAmt = 0;
static rdTri GL_tmpTris[STD3D_MAX_TRIS] = {0};
static size_t GL_tmpTrisAmt = 0;
static rdLine GL_tmpLines[STD3D_MAX_VERTICES] = {0};
static size_t GL_tmpLinesAmt = 0;
static D3DVERTEX GL_tmpVertices[STD3D_MAX_VERTICES] = {0};
static size_t GL_tmpVerticesAmt = 0;
static size_t rendered_tris = 0;

static void* loaded_colormap = NULL;

rdDDrawSurface* last_tex = NULL;
int last_flags = 0;

D3DVERTEX* world_data_all = NULL;
GLushort* world_data_elements = NULL;
GLuint world_vbo_all;
GLuint world_ibo_triangle;

D3DVERTEX* menu_data_all = NULL;
GLushort* menu_data_elements = NULL;
GLuint menu_vbo_all;
GLuint menu_ibo_triangle;

// Added: dedicated offscreen sub-canvas framebuffer and VBuffer composite state
typedef struct std3DVBufferComposite
{
    tVBuffer* pDst;
    tVBuffer* pSrc;
    rdRect dstRect;
    rdRect srcRect;
    int bValid;
} std3DVBufferComposite;

static std3DFramebuffer std3D_offscreenFb;
static std3DFramebuffer* std3D_pSavedFb = NULL;
static rdCanvas* std3D_pOffscreenCanvas = NULL;
static int32_t std3D_offscreenCanvasW = 0;
static int32_t std3D_offscreenCanvasH = 0;
static std3DVBufferComposite std3D_menuOffscreenComposite = {0};

static void std3D_ResolveOffscreenFb(std3DFramebuffer* pFb, int32_t logicalW);

int std3D_bInitted = 0;
rdColormap std3D_ui_colormap;
int std3D_bReinitHudElements = 0;

void std3D_generateIntermediateFbo(int32_t width, int32_t height, std3DIntermediateFbo* pFbo, std3DFboFormat fmt)
{
    if (width < 1) width = 1;
    if (height < 1) height = 1;

    memset(pFbo, 0, sizeof(*pFbo));

    pFbo->w = width;
    pFbo->h = height;
    pFbo->iw = width;
    pFbo->ih = height;

    GLint internalFmt = GL_RGBA8;
    GLenum uploadFmt = GL_RGBA;
    GLenum uploadType = GL_UNSIGNED_BYTE;
    if (fmt == STD3D_FBO_FMT_R11G11B10F)
    {
        internalFmt = GL_R11F_G11F_B10F;
        uploadFmt = GL_RGB;
        uploadType = GL_UNSIGNED_INT_10F_11F_11F_REV;
    }
    else if (fmt == STD3D_FBO_FMT_R8)
    {
        internalFmt = GL_R8;
        uploadFmt = GL_RED;
        uploadType = GL_UNSIGNED_BYTE;
    }

    glActiveTexture(GL_TEXTURE0);

    glGenFramebuffers(1, &pFbo->fbo);
    glBindFramebuffer(GL_FRAMEBUFFER, pFbo->fbo);

    glGenTextures(1, &pFbo->tex);
    glBindTexture(GL_TEXTURE_2D, pFbo->tex);
    glTexImage2D(GL_TEXTURE_2D, 0, internalFmt, width, height, 0, uploadFmt, uploadType, NULL);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);

    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, pFbo->tex, 0);

    if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
        stdPlatform_Printf("std3D: ERROR, Intermediate framebuffer is incomplete (fmt=%d)!\n", (int)fmt);
    glBindFramebuffer(GL_FRAMEBUFFER, 0);
}

void std3D_deleteIntermediateFbo(std3DIntermediateFbo* pFbo)
{
    if (pFbo->fbo)
        glDeleteFramebuffers(1, &pFbo->fbo);
    if (pFbo->tex)
        glDeleteTextures(1, &pFbo->tex);
    memset(pFbo, 0, sizeof(*pFbo));
}

static void std3D_SetSceneDrawBuffers(int bWriteNormals)
{
    static const GLenum bufs[3] = {GL_COLOR_ATTACHMENT0, GL_COLOR_ATTACHMENT1, GL_COLOR_ATTACHMENT2};
    int wantNormals = bWriteNormals && jkPlayer_enableSSAO && !std3D_pOffscreenCanvas && std3D_pFb && std3D_pFb->tex2;
    glDrawBuffers(wantNormals ? 3 : 2, bufs);
}

void std3D_generateFramebuffer(int32_t width, int32_t height, std3DFramebuffer* pFb)
{
    int bIsOffscreen = (pFb == &std3D_offscreenFb);

    memset(pFb, 0, sizeof(*pFb));

    pFb->w = width;
    pFb->h = height;

    glActiveTexture(GL_TEXTURE0);

    glGenFramebuffers(1, &pFb->fbo);
    glBindFramebuffer(GL_FRAMEBUFFER, pFb->fbo);

    // Main scene color buffer uses RGB10_A2 for 10-bit precision before gamma;
    // offscreen character preview keeps RGBA8 for smooth 8-bit menu alpha compositing.
    glGenTextures(1, &pFb->tex0);
    glBindTexture(GL_TEXTURE_2D, pFb->tex0);
    if (bIsOffscreen)
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    else
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGB10_A2, width, height, 0, GL_RGBA, GL_UNSIGNED_INT_2_10_10_10_REV, NULL);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, pFb->tex0, 0);

    // Emissive HDR buffer uses R11F_G11F_B10F (4 bytes/pixel vs 8 bytes/pixel RGBA16F).
    glGenTextures(1, &pFb->tex1);
    glBindTexture(GL_TEXTURE_2D, pFb->tex1);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_R11F_G11F_B10F, width, height, 0, GL_RGB, GL_UNSIGNED_INT_10F_11F_11F_REV, NULL);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT1, GL_TEXTURE_2D, pFb->tex1, 0);

    // Packed view-space XY normal attachment (GL_RG8, 2 bytes/pixel) when SSAO is active on main scene.
    if (!bIsOffscreen && jkPlayer_enableSSAO)
    {
        glGenTextures(1, &pFb->tex2);
        glBindTexture(GL_TEXTURE_2D, pFb->tex2);
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RG8, width, height, 0, GL_RG, GL_UNSIGNED_BYTE, NULL);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);
        glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT2, GL_TEXTURE_2D, pFb->tex2, 0);
    }

    // Sampleable depth+stencil texture replaces both the old depth RBO and the RGBA16F position G-buffer.
    glGenTextures(1, &pFb->depthTex);
    glBindTexture(GL_TEXTURE_2D, pFb->depthTex);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_DEPTH24_STENCIL8, width, height, 0, GL_DEPTH_STENCIL, GL_UNSIGNED_INT_24_8, NULL);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_COMPARE_MODE, GL_NONE);
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_DEPTH_STENCIL_ATTACHMENT, GL_TEXTURE_2D, pFb->depthTex, 0);

    if (glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
        stdPlatform_Printf("std3D: ERROR, Framebuffer is incomplete!\n");

    {
        static const GLenum bufs[3] = {GL_COLOR_ATTACHMENT0, GL_COLOR_ATTACHMENT1, GL_COLOR_ATTACHMENT2};
        glDrawBuffers((!bIsOffscreen && jkPlayer_enableSSAO && pFb->tex2) ? 3 : 2, bufs);
    }

    glBindFramebuffer(GL_FRAMEBUFFER, 0);

    if (!bIsOffscreen && jkPlayer_enableSSAO)
    {
        std3D_generateIntermediateFbo(width / 2, height / 2, &pFb->ssaoBlur1, STD3D_FBO_FMT_R8);
        std3D_generateIntermediateFbo(width / 2, height / 2, &pFb->ssaoBlurTemp, STD3D_FBO_FMT_R8);
        std3D_generateIntermediateFbo(width / 2, height / 2, &pFb->ssaoBlur2, STD3D_FBO_FMT_R8);
        pFb->enable_extra |= 2;
    }

    if (jkPlayer_enableBloom)
    {
        pFb->enable_extra |= 1;
        int32_t mipW = width / 2;
        int32_t mipH = height / 2;
        if (mipW < 1) mipW = 1;
        if (mipH < 1) mipH = 1;
        pFb->numBloomLevels = 0;
        for (int lvl = 0; lvl < STD3D_BLOOM_LEVELS; lvl++)
        {
            std3D_generateIntermediateFbo(mipW, mipH, &pFb->bloomMip[lvl], STD3D_FBO_FMT_R11G11B10F);
            pFb->numBloomLevels++;
            if (lvl >= 2 && (mipW <= 8 || mipH <= 8))
                break;
            mipW = (mipW > 1) ? (mipW / 2) : 1;
            mipH = (mipH > 1) ? (mipH / 2) : 1;
        }
    }

    pFb->main.fbo = pFb->fbo;
    pFb->main.tex = pFb->tex1;
    pFb->main.w = pFb->w;
    pFb->main.h = pFb->h;
    pFb->main.iw = pFb->w;
    pFb->main.ih = pFb->h;

    int presentW = 640, presentH = 480;
    stdDisplay_GetPresentSize(&presentW, &presentH);
    pFb->window.fbo = std3D_windowFbo;
    pFb->window.w = presentW;
    pFb->window.h = presentH;
    pFb->window.iw = presentW;
    pFb->window.ih = presentH;
}

void std3D_deleteFramebuffer(std3DFramebuffer* pFb)
{
    if (pFb->fbo)
        glDeleteFramebuffers(1, &pFb->fbo);
    if (pFb->tex0)
        glDeleteTextures(1, &pFb->tex0);
    if (pFb->tex1)
        glDeleteTextures(1, &pFb->tex1);
    if (pFb->tex2)
        glDeleteTextures(1, &pFb->tex2);
    if (pFb->depthTex)
        glDeleteTextures(1, &pFb->depthTex);
    std3D_deleteIntermediateFbo(&pFb->characterPreview);

    for (int lvl = 0; lvl < STD3D_BLOOM_LEVELS; lvl++)
    {
        std3D_deleteIntermediateFbo(&pFb->bloomMip[lvl]);
    }

    std3D_deleteIntermediateFbo(&pFb->ssaoBlur1);
    std3D_deleteIntermediateFbo(&pFb->ssaoBlurTemp);
    std3D_deleteIntermediateFbo(&pFb->ssaoBlur2);
    memset(pFb, 0, sizeof(*pFb));
}

void std3D_swapFramebuffers()
{
    if (std3D_activeFb == 2)
    {
        std3D_activeFb = 1;
        std3D_pFb = &std3D_framebuffers[0];
    }
    else
    {
        std3D_activeFb = 2;
        std3D_pFb = &std3D_framebuffers[1];
    }
}

GLuint std3D_loadProgramExt(const char* fpath_base, const char* frag_defines, int bind_attribs_mode)
{
    GLuint out;
    GLint link_ok = GL_FALSE;
    
    char* tmp_vert = (char*)malloc(strlen(fpath_base) + 32);
    char* tmp_frag = (char*)malloc(strlen(fpath_base) + 32);
    
    strcpy(tmp_vert, fpath_base);
    strcat(tmp_vert, "_v.glsl");
    
    strcpy(tmp_frag, fpath_base);
    strcat(tmp_frag, "_f.glsl");
    
    GLuint vs = load_shader_file_ext(tmp_vert, GL_VERTEX_SHADER, NULL);
    if (vs == 0)
    {
        free(tmp_vert);
        free(tmp_frag);
        return 0;
    }
    GLuint fs = load_shader_file_ext(tmp_frag, GL_FRAGMENT_SHADER, frag_defines);
    free(tmp_vert);
    free(tmp_frag);
    if (fs == 0)
    {
        glDeleteShader(vs);
        return 0;
    }
    
    out = glCreateProgram();
    glAttachShader(out, vs);
    glAttachShader(out, fs);
    if (bind_attribs_mode == STD3D_BIND_ATTRIBS_WORLD)
    {
        glBindAttribLocation(out, STD3D_DEFAULT_ATTR_COORD3D, "coord3d");
        glBindAttribLocation(out, STD3D_DEFAULT_ATTR_COLOR, "v_color");
        glBindAttribLocation(out, STD3D_DEFAULT_ATTR_LIGHT, "v_light");
        glBindAttribLocation(out, STD3D_DEFAULT_ATTR_UV, "v_uv");
    }
    else if (bind_attribs_mode == STD3D_BIND_ATTRIBS_POST)
    {
        glBindAttribLocation(out, STD3D_POST_ATTR_COORD2D, "coord3d");
        glBindAttribLocation(out, STD3D_POST_ATTR_UV, "v_uv");
        glBindAttribLocation(out, STD3D_POST_ATTR_COLOR, "v_color");
    }
    glLinkProgram(out);
    glDeleteShader(vs);
    glDeleteShader(fs);
    glGetProgramiv(out, GL_LINK_STATUS, &link_ok);
    if (!link_ok) 
    {
        print_log(out);
        glDeleteProgram(out);
        return 0;
    }
    
    return out;
}

GLuint std3D_loadProgram(const char* fpath_base)
{
    return std3D_loadProgramExt(fpath_base, NULL, 0);
}

GLint std3D_tryFindAttribute(GLuint program, const char* attribute_name)
{
    GLint out = glGetAttribLocation(program, attribute_name);
    if (out == -1) {
        stdPlatform_Printf("std3D: Could not bind attribute %s!\n", attribute_name);
    }
    return out;
}

GLint std3D_tryFindUniform(GLuint program, const char* uniform_name)
{
    GLint out = glGetUniformLocation(program, uniform_name);
    if (out == -1) {
        stdPlatform_Printf("std3D: Could not bind uniform %s!\n", uniform_name);
    }
    return out;
}

bool std3D_loadSimpleTexProgram(const char* fpath_base, std3DSimpleTexStage* pOut)
{
    if (!pOut) return false;
    if ((pOut->program = std3D_loadProgram(fpath_base)) == 0) return false;
    
    pOut->attribute_coord3d = std3D_tryFindAttribute(pOut->program, "coord3d");
    pOut->attribute_v_color = std3D_tryFindAttribute(pOut->program, "v_color");
    pOut->attribute_v_uv = std3D_tryFindAttribute(pOut->program, "v_uv");
    pOut->uniform_mvp = std3D_tryFindUniform(pOut->program, "mvp");
    pOut->uniform_iResolution = std3D_tryFindUniform(pOut->program, "iResolution");
    pOut->uniform_tex = std3D_tryFindUniform(pOut->program, "tex");
    pOut->uniform_tex2 = std3D_tryFindUniform(pOut->program, "tex2");
    pOut->uniform_tex3 = std3D_tryFindUniform(pOut->program, "tex3");

    pOut->uniform_param1 = std3D_tryFindUniform(pOut->program, "param1");
    pOut->uniform_param2 = std3D_tryFindUniform(pOut->program, "param2");
    pOut->uniform_param3 = std3D_tryFindUniform(pOut->program, "param3");

    return true;
}

static bool std3D_loadPostProgram(const char* fpath_base, const char* frag_defines, std3DSimpleTexStage* pOut)
{
    if (!pOut)
        return false;
    memset(pOut, 0, sizeof(*pOut));
    pOut->program = std3D_loadProgramExt(fpath_base, frag_defines, STD3D_BIND_ATTRIBS_POST);
    if (!pOut->program)
        return false;

    pOut->attribute_coord3d = STD3D_POST_ATTR_COORD2D;
    pOut->attribute_v_color = glGetAttribLocation(pOut->program, "v_color");
    pOut->attribute_v_uv = STD3D_POST_ATTR_UV;
    pOut->uniform_mvp = glGetUniformLocation(pOut->program, "mvp");
    pOut->uniform_iResolution = glGetUniformLocation(pOut->program, "iResolution");
    pOut->uniform_tex = glGetUniformLocation(pOut->program, "tex");
    pOut->uniform_tex2 = glGetUniformLocation(pOut->program, "tex2");
    pOut->uniform_tex3 = glGetUniformLocation(pOut->program, "tex3");
    pOut->uniform_param1 = glGetUniformLocation(pOut->program, "param1");
    pOut->uniform_param2 = glGetUniformLocation(pOut->program, "param2");
    pOut->uniform_param3 = glGetUniformLocation(pOut->program, "param3");

    // Static sampler unit bindings (and identity NDC MVP if a legacy *_v.glsl override is on disk) persist for program lifetime.
    glUseProgram(pOut->program);
    if (pOut->uniform_mvp >= 0)
    {
        static const float kIdentityPostMvp[16] = {
            1.0f, 0.0f,  0.0f, 0.0f,
            0.0f, 1.0f,  0.0f, 0.0f,
            0.0f, 0.0f,  1.0f, 0.0f,
            0.0f, 0.0f, -1.0f, 1.0f
        };
        glUniformMatrix4fv(pOut->uniform_mvp, 1, GL_FALSE, kIdentityPostMvp);
    }
    if (pOut->uniform_tex >= 0)
        glUniform1i(pOut->uniform_tex, 0);
    if (pOut->uniform_tex2 >= 0)
        glUniform1i(pOut->uniform_tex2, 1);
    if (pOut->uniform_tex3 >= 0)
        glUniform1i(pOut->uniform_tex3, 2);
    glUseProgram(0);

    return true;
}

static bool std3D_loadDefaultProgram(std3DDefaultProgram* pOut, const char* frag_defines)
{
    if (!pOut)
        return false;
    memset(pOut, 0, sizeof(*pOut));
    pOut->program = std3D_loadProgramExt("shaders/default", frag_defines, 1);
    if (!pOut->program)
        return false;

    pOut->uniform_mvp = std3D_tryFindUniform(pOut->program, "mvp");
    pOut->uniform_tex = std3D_tryFindUniform(pOut->program, "tex");
    pOut->uniform_texEmiss = std3D_tryFindUniform(pOut->program, "texEmiss");
    pOut->uniform_worldPalette = std3D_tryFindUniform(pOut->program, "worldPalette");
    pOut->uniform_worldPaletteLights = std3D_tryFindUniform(pOut->program, "worldPaletteLights");
    pOut->uniform_displacement_map = std3D_tryFindUniform(pOut->program, "displacement_map");
    pOut->uniform_tex_mode = std3D_tryFindUniform(pOut->program, "tex_mode");
    pOut->uniform_blend_mode = std3D_tryFindUniform(pOut->program, "blend_mode");
    pOut->uniform_tint = std3D_tryFindUniform(pOut->program, "colorEffects_tint");
    pOut->uniform_filter = std3D_tryFindUniform(pOut->program, "colorEffects_filter");
    pOut->uniform_fade = std3D_tryFindUniform(pOut->program, "colorEffects_fade");
    pOut->uniform_add = std3D_tryFindUniform(pOut->program, "colorEffects_add");
    pOut->uniform_emissiveFactor = std3D_tryFindUniform(pOut->program, "emissiveFactor");
    pOut->uniform_albedoFactor = std3D_tryFindUniform(pOut->program, "albedoFactor");
    pOut->uniform_light_mult = std3D_tryFindUniform(pOut->program, "light_mult");
    pOut->uniform_displacement_factor = std3D_tryFindUniform(pOut->program, "displacement_factor");
    pOut->uniform_iResolution = std3D_tryFindUniform(pOut->program, "iResolution");
    pOut->uniform_saberRgbEnabled = std3D_tryFindUniform(pOut->program, "saberRgbEnabled");
    pOut->uniform_saberRgbColor = std3D_tryFindUniform(pOut->program, "saberRgbColor");

    // Static texture unit bindings persist for the lifetime of the program.
    glUseProgram(pOut->program);
    glUniform1i(pOut->uniform_tex, 0);
    glUniform1i(pOut->uniform_worldPalette, 1);
    glUniform1i(pOut->uniform_worldPaletteLights, 2);
    glUniform1i(pOut->uniform_texEmiss, 3);
    glUniform1i(pOut->uniform_displacement_map, 4);
    glUseProgram(0);
    return true;
}

int init_resources()
{
    stdPlatform_Printf("std3D: OpenGL init...\n");

    std3D_bReinitHudElements = 1;

    memset(std3D_aUITextures, 0, sizeof(std3D_aUITextures));

    glGetIntegerv(GL_FRAMEBUFFER_BINDING, &std3D_windowFbo);

    int32_t tex_w = 640, tex_h = 480;
    stdDisplay_GetPresentSize(&tex_w, &tex_h);

    std3D_generateFramebuffer(tex_w, tex_h, &std3D_framebuffers[0]);
    std3D_generateFramebuffer(tex_w, tex_h, &std3D_framebuffers[1]);

    std3D_activeFb = 1;
    std3D_pFb = &std3D_framebuffers[0];
    
    if (!std3D_loadDefaultProgram(&std3D_progDefault, NULL)) return false;
    if (!std3D_loadDefaultProgram(&std3D_progDefaultAlphaDiscard, "#define ALPHA_DISCARD\n")) return false;
    if ((programMenu = std3D_loadProgram("shaders/menu")) == 0) return false;
    if (!std3D_loadSimpleTexProgram("shaders/ui", &std3D_uiProgram)) return false;
    if (!std3D_loadPostProgram("shaders/texfbo", NULL, &std3D_texFboStage)) return false;
    if (!std3D_loadPostProgram("shaders/texfbo", "#define TEXFBO_ADD_TEX2\n", &std3D_texFboAddStage)) return false;
    if (!std3D_loadPostProgram("shaders/blur", NULL, &std3D_blurGaussStage)) return false;
    if (!std3D_loadPostProgram("shaders/blur", "#define BLUR_KAWASE_DOWN\n", &std3D_blurKawaseDownStage)) return false;
    if (!std3D_loadPostProgram("shaders/blur", "#define BLUR_KAWASE_UP\n", &std3D_blurKawaseUpStage)) return false;
    if (!std3D_loadPostProgram("shaders/ssao", NULL, &std3D_ssaoStage)) return false;
    if (!std3D_loadPostProgram("shaders/ssao_mix", NULL, &std3D_ssaoMixStage)) return false;
    
    programMenu_attribute_coord3d = std3D_tryFindAttribute(programMenu, "coord3d");
    programMenu_attribute_v_color = std3D_tryFindAttribute(programMenu, "v_color");
    programMenu_attribute_v_uv = std3D_tryFindAttribute(programMenu, "v_uv");
    programMenu_uniform_mvp = std3D_tryFindUniform(programMenu, "mvp");
    programMenu_uniform_tex = std3D_tryFindUniform(programMenu, "tex");
    programMenu_uniform_displayPalette = std3D_tryFindUniform(programMenu, "displayPalette");
    // Added: Support both updated menu_f.glsl ("rgbaMode") and older extracted menu_f.glsl ("pngFontRendering").
    programMenu_uniform_rgbaMode = glGetUniformLocation(programMenu, "rgbaMode");
    if (programMenu_uniform_rgbaMode < 0)
        programMenu_uniform_rgbaMode = glGetUniformLocation(programMenu, "pngFontRendering");
    programMenu_uniform_menuBilinear = glGetUniformLocation(programMenu, "menuBilinear");
    
    // Blank texture
    glGenTextures(1, &blank_tex);
    blank_data = jkgm_alloc_aligned(0x400);
    memset(blank_data, 0x0, 0x400);
    
    glBindTexture(GL_TEXTURE_2D, blank_tex);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);
    glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGB8, 16, 16, 0, GL_RGB, GL_UNSIGNED_BYTE, blank_data);

    // Blank texture
    glGenTextures(1, &blank_tex_white);
    blank_data_white = jkgm_alloc_aligned(0x400);
    memset(blank_data_white, 0xFF, 0x400);
    
    glBindTexture(GL_TEXTURE_2D, blank_tex_white);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);
    glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGB8, 16, 16, 0, GL_RGB, GL_UNSIGNED_BYTE, blank_data_white);

    // World palette
    glGenTextures(1, &worldpal_texture);
    worldpal_data = jkgm_alloc_aligned(0x300);
    memset(worldpal_data, 0xFF, 0x300);
    
    glBindTexture(GL_TEXTURE_2D, worldpal_texture);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);
    glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    //glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
    //glPixelStorei(GL_PACK_ALIGNMENT, 1);
    
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGB8, 256, 1, 0, GL_RGB, GL_UNSIGNED_BYTE, worldpal_data);

    // World palette aLights
    glGenTextures(1, &worldpal_lights_texture);
    worldpal_lights_data = jkgm_alloc_aligned(0x4000);
    memset(worldpal_lights_data, 0xFF, 0x4000);
    
    glBindTexture(GL_TEXTURE_2D, worldpal_lights_texture);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);
    glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    //glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
    //glPixelStorei(GL_PACK_ALIGNMENT, 1);
    
    glTexImage2D(GL_TEXTURE_2D, 0, GL_R8, 256, 0x40, 0, GL_RED, GL_UNSIGNED_BYTE, worldpal_lights_data);
    
    
    // Display palette
    glGenTextures(1, &displaypal_texture);
    displaypal_data = jkgm_alloc_aligned(0x400);
    memset(displaypal_data, 0xFF, 0x300);
    
    glBindTexture(GL_TEXTURE_2D, displaypal_texture);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);
    glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    //glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
    //glPixelStorei(GL_PACK_ALIGNMENT, 1);
    
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGB8, 256, 1, 0, GL_RGB, GL_UNSIGNED_BYTE, displaypal_data);

    // Tiled random
    // FLEXTODO
    glGenTextures(1, &tiledrand_texture);
    if (tiledrand_data) {
        free(tiledrand_data);
    }
    tiledrand_data = (rdVector3*)malloc(3 * 4 * 4 * sizeof(float));
    memset(tiledrand_data, 0, 3 * 4 * 4 * sizeof(float));

    for (int i = 0; i < 4*4; i++)
    {
        tiledrand_data[i].x = (_frand() * 2.0) - 1.0;
        tiledrand_data[i].y = (_frand() * 2.0) - 1.0;
        tiledrand_data[i].z = 0.0;
        rdVector_Normalize3Acc(&tiledrand_data[i]);
    }

    glBindTexture(GL_TEXTURE_2D, tiledrand_texture);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_REPEAT);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_REPEAT);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);
    glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGB32F, 4, 4, 0, GL_RGB, GL_FLOAT, tiledrand_data);

    unsigned int vao;
    glGenVertexArrays( 1, &vao );
    glBindVertexArray( vao ); 

    world_data_all = (D3DVERTEX*)malloc(STD3D_MAX_VERTICES * sizeof(D3DVERTEX));
    world_data_elements = (GLushort*)malloc(sizeof(GLushort) * 3 * STD3D_MAX_TRIS);

    menu_data_all = (D3DVERTEX*)malloc(STD3D_MAX_UI_VERTICES * sizeof(D3DVERTEX));
    menu_data_elements = (GLushort*)malloc(sizeof(GLushort) * 3 * STD3D_MAX_UI_TRIS);

    glGenBuffers(1, &world_vbo_all);
    glGenBuffers(1, &world_ibo_triangle);

    glGenBuffers(1, &menu_vbo_all);
    glGenBuffers(1, &menu_ibo_triangle);

    // Static immutable NDC+UV oversized fullscreen triangle (clockwise winding to survive GL_FRONT cull,
    // with zero interior diagonal edge across the viewport).
    static const float kPostTriVerts[3 * 4] = {
        -1.0f, -1.0f, 0.0f, 0.0f,
        -1.0f,  3.0f, 0.0f, 2.0f,
         3.0f, -1.0f, 2.0f, 0.0f
    };
    glGenBuffers(1, &post_quad_vbo);
    glBindBuffer(GL_ARRAY_BUFFER, post_quad_vbo);
    glBufferData(GL_ARRAY_BUFFER, sizeof(kPostTriVerts), kPostTriVerts, GL_STATIC_DRAW);

    has_initted = true;
    return true;
}

int std3D_Startup()
{
    if (std3D_bInitted) {
        return 1;
    }

#ifdef TARGET_CAN_JKGM
    jkgm_startup();
#endif

    memset(&std3D_ui_colormap, 0, sizeof(std3D_ui_colormap));
    rdColormap_LoadEntry("misc\\cmp\\UIColormap.cmp", &std3D_ui_colormap);

    std3D_pSavedFb = NULL;
    std3D_pOffscreenCanvas = NULL;
    std3D_offscreenCanvasW = 0;
    std3D_offscreenCanvasH = 0;
    memset(&std3D_menuOffscreenComposite, 0, sizeof(std3D_menuOffscreenComposite));

    std3D_bReinitHudElements = 1;

    std3D_bInitted = 1;
    return 1;
}

void std3D_Shutdown()
{
    if (!std3D_bInitted) {
        return;
    }

    std3D_bReinitHudElements = 0;

    rdColormap_FreeEntry(&std3D_ui_colormap);
    std3D_bInitted = 0;
}

// Added: VBuffer GPU surface sync/release hooks
uint32_t std3D_SyncVBuffer(tVBuffer* pVBuf)
{
    if (Main_bHeadless || !pVBuf)
        return 0;

    const uint8_t* pPixels = (const uint8_t*)stdDisplay_VBufferGetPixels(pVBuf);
    int w = (int)pVBuf->format.width;
    int h = (int)pVBuf->format.height;
    if (!pPixels || w <= 0 || h <= 0)
        return 0;

    uint32_t bpp = pVBuf->format.format.bpp ? pVBuf->format.format.bpp : 8;
    uint32_t bytesPerPixel = (bpp == 16) ? 2 : 1;
    uint32_t rowPixels = pVBuf->format.rowSize / bytesPerPixel;
    if (rowPixels < (uint32_t)w)
        rowPixels = (uint32_t)w;

    GLint internalFmt = (bpp == 16) ? GL_RGB8 : GL_R8;
    GLenum uploadFmt = (bpp == 16) ? GL_RGB : GL_RED;
    GLenum uploadType = (bpp == 16) ? GL_UNSIGNED_SHORT_5_6_5_REV : GL_UNSIGNED_BYTE;

    GLuint texId = (GLuint)pVBuf->gpuHandle;
    if (texId == 0 || pVBuf->gpuWidth != (uint32_t)w || pVBuf->gpuHeight != (uint32_t)h)
    {
        if (texId == 0)
            glGenTextures(1, &texId);

        glBindTexture(GL_TEXTURE_2D, texId);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);

        glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
        glPixelStorei(GL_UNPACK_ROW_LENGTH, (GLint)rowPixels);
        glTexImage2D(GL_TEXTURE_2D, 0, internalFmt, w, h, 0, uploadFmt, uploadType, pPixels);
        glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
        glPixelStorei(GL_UNPACK_ALIGNMENT, 4);

        pVBuf->gpuHandle = (uintptr_t)texId;
        pVBuf->gpuWidth = (uint32_t)w;
        pVBuf->gpuHeight = (uint32_t)h;
        stdDisplay_VBufferClearDirty(pVBuf);
        return (uint32_t)texId;
    }

    if (pVBuf->bDirty || pVBuf->dirtyGen != pVBuf->gpuSyncedGen)
    {
        int dx = 0, dy = 0, dw = w, dh = h;
        if (pVBuf->bDirty && pVBuf->dirtyRect.width > 0 && pVBuf->dirtyRect.height > 0)
        {
            dx = pVBuf->dirtyRect.x;
            dy = pVBuf->dirtyRect.y;
            dw = pVBuf->dirtyRect.width;
            dh = pVBuf->dirtyRect.height;
            if (dx < 0) { dw += dx; dx = 0; }
            if (dy < 0) { dh += dy; dy = 0; }
            if (dx + dw > w) dw = w - dx;
            if (dy + dh > h) dh = h - dy;
        }

        if (dw > 0 && dh > 0)
        {
            const uint8_t* pSub = pPixels + (size_t)dy * pVBuf->format.rowSize + (size_t)dx * bytesPerPixel;
            glBindTexture(GL_TEXTURE_2D, texId);
            glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
            glPixelStorei(GL_UNPACK_ROW_LENGTH, (GLint)rowPixels);
            glTexSubImage2D(GL_TEXTURE_2D, 0, dx, dy, dw, dh, uploadFmt, uploadType, pSub);
            glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
            glPixelStorei(GL_UNPACK_ALIGNMENT, 4);
        }
        stdDisplay_VBufferClearDirty(pVBuf);
    }

    return (uint32_t)texId;
}

void std3D_ReleaseVBuffer(tVBuffer* pVBuf)
{
    if (!pVBuf)
        return;

    if (std3D_menuOffscreenComposite.bValid &&
        (pVBuf == std3D_menuOffscreenComposite.pDst || pVBuf == std3D_menuOffscreenComposite.pSrc))
    {
        memset(&std3D_menuOffscreenComposite, 0, sizeof(std3D_menuOffscreenComposite));
    }

    if (pVBuf->gpuHandle != 0 && has_initted && !Main_bHeadless)
    {
        GLuint texId = (GLuint)pVBuf->gpuHandle;
        glDeleteTextures(1, &texId);
    }

    pVBuf->gpuHandle = 0;
    pVBuf->gpuWidth = 0;
    pVBuf->gpuHeight = 0;
    pVBuf->gpuSyncedGen = 0;
}

const std3DCaps* std3D_GetCaps(void)
{
    static std3DCaps caps;
    if (Main_bHeadless)
    {
        caps.bHasOffscreenFbo = 0;
        caps.bHasShaderPalette = 0;
        caps.bHasRgbaTextures = 0;
        caps.bHasReadback = 0;
        caps.maxTexSize = 0;
        return &caps;
    }

    caps.bHasOffscreenFbo = 1;
    caps.bHasShaderPalette = 1;
    caps.bHasRgbaTextures = 1;
    caps.bHasReadback = 1;
    if (has_initted)
    {
        GLint maxTexSize = 4096;
        glGetIntegerv(GL_MAX_TEXTURE_SIZE, &maxTexSize);
        caps.maxTexSize = (maxTexSize > 0) ? (int)maxTexSize : 4096;
    }
    else if (caps.maxTexSize <= 0)
    {
        caps.maxTexSize = 4096;
    }
    return &caps;
}

int std3D_HasOffscreenCanvas(void)
{
    return std3D_GetCaps()->bHasOffscreenFbo;
}

void std3D_SetOffscreenCanvas(rdCanvas* pCanvas)
{
    std3D_pOffscreenCanvas = pCanvas;
    if (pCanvas)
    {
        int32_t w = pCanvas->widthMinusOne - pCanvas->xStart + 1;
        int32_t h = pCanvas->heightMinusOne - pCanvas->yStart + 1;
        std3D_offscreenCanvasW = (w > 0) ? w : 1;
        std3D_offscreenCanvasH = (h > 0) ? h : 1;
    }
    else
    {
        std3D_offscreenCanvasW = 0;
        std3D_offscreenCanvasH = 0;
    }
}

int std3D_RecordVBufferComposite(tVBuffer* pDst, tVBuffer* pSrc, int dstX, int dstY, const rdRect* pSrcRect)
{
    if (pDst != &Video_menuBuffer || !pSrc || !pSrcRect || pSrcRect->width <= 0 || pSrcRect->height <= 0)
        return 0;

    if (std3D_menuOffscreenComposite.bValid &&
        std3D_menuOffscreenComposite.pDst == pDst &&
        std3D_menuOffscreenComposite.pSrc == pSrc &&
        std3D_menuOffscreenComposite.dstRect.x == dstX &&
        std3D_menuOffscreenComposite.dstRect.y == dstY &&
        std3D_menuOffscreenComposite.dstRect.width == pSrcRect->width &&
        std3D_menuOffscreenComposite.dstRect.height == pSrcRect->height &&
        std3D_menuOffscreenComposite.srcRect.x == pSrcRect->x &&
        std3D_menuOffscreenComposite.srcRect.y == pSrcRect->y &&
        std3D_menuOffscreenComposite.srcRect.width == pSrcRect->width &&
        std3D_menuOffscreenComposite.srcRect.height == pSrcRect->height)
    {
        return 1;
    }

    std3D_menuOffscreenComposite.pDst = pDst;
    std3D_menuOffscreenComposite.pSrc = pSrc;
    std3D_menuOffscreenComposite.dstRect.x = dstX;
    std3D_menuOffscreenComposite.dstRect.y = dstY;
    std3D_menuOffscreenComposite.dstRect.width = pSrcRect->width;
    std3D_menuOffscreenComposite.dstRect.height = pSrcRect->height;
    std3D_menuOffscreenComposite.srcRect = *pSrcRect;
    std3D_menuOffscreenComposite.bValid = 1;
    return 0;
}

void std3D_InvalidateVBufferComposite(tVBuffer* pDst, const rdRect* pOverwriteRect)
{
    if (!std3D_menuOffscreenComposite.bValid || pDst != std3D_menuOffscreenComposite.pDst)
        return;

    if (!pOverwriteRect)
    {
        memset(&std3D_menuOffscreenComposite, 0, sizeof(std3D_menuOffscreenComposite));
        return;
    }

    const rdRect* pComp = &std3D_menuOffscreenComposite.dstRect;
    if (pOverwriteRect->x <= pComp->x &&
        pOverwriteRect->y <= pComp->y &&
        pOverwriteRect->x + pOverwriteRect->width >= pComp->x + pComp->width &&
        pOverwriteRect->y + pOverwriteRect->height >= pComp->y + pComp->height)
    {
        memset(&std3D_menuOffscreenComposite, 0, sizeof(std3D_menuOffscreenComposite));
    }
}

void std3D_FreeResources()
{
    std3D_PurgeEntireTextureCache();

    // Purge all cached UI/HUD/QuakeConsole stdBitmap textures so they re-upload cleanly in a recreated GL context.
    for (int i = 0; i < STD3D_MAX_TEXTURES; i++)
    {
        stdBitmap* tex = std3D_aUIBitmaps[i];
        if (!tex) continue;
        int texId = std3D_aUITextures[i];
        for (int j = 0; j < tex->numMips; j++)
        {
            if (tex->aTextureIds && tex->aTextureIds[j] == texId) {
                std3D_PurgeUIEntry(i, j);
                break;
            }
        }
        std3D_aUIBitmaps[i] = NULL;
        std3D_aUITextures[i] = 0;
    }

    std3D_ReleaseVBuffer(&Video_menuBuffer);
    std3D_ReleaseVBuffer(&Video_overlayMapBuffer);
#ifdef RDRASTER_SOFTWARE_RENDERER
    if (Video_pSwWorldBuffer)
        std3D_ReleaseVBuffer(Video_pSwWorldBuffer);
#endif

#ifdef STD3D_SUPPORTS_HD_ASSETS
    for (size_t i = 0; i < std3D_numPngBitmaps; i++)
    {
        stdBitmap* pBmp = std3D_aPngBitmaps[i];
        if (pBmp)
        {
            if (pBmp->pngTexId)
            {
                GLuint tex = (GLuint)pBmp->pngTexId;
                glDeleteTextures(1, &tex);
                pBmp->pngTexId = 0;
            }
            pBmp->bPngUploadFailed = 0;
        }
        std3D_aPngBitmaps[i] = NULL;
    }
    std3D_numPngBitmaps = 0;
#endif

    if (std3D_progDefault.program)
        glDeleteProgram(std3D_progDefault.program);
    if (std3D_progDefaultAlphaDiscard.program)
        glDeleteProgram(std3D_progDefaultAlphaDiscard.program);
    memset(&std3D_progDefault, 0, sizeof(std3D_progDefault));
    memset(&std3D_progDefaultAlphaDiscard, 0, sizeof(std3D_progDefaultAlphaDiscard));
    glDeleteProgram(programMenu);
    glDeleteProgram(std3D_uiProgram.program);
    if (std3D_texFboStage.program) glDeleteProgram(std3D_texFboStage.program);
    if (std3D_texFboAddStage.program) glDeleteProgram(std3D_texFboAddStage.program);
    if (std3D_blurGaussStage.program) glDeleteProgram(std3D_blurGaussStage.program);
    if (std3D_blurKawaseDownStage.program) glDeleteProgram(std3D_blurKawaseDownStage.program);
    if (std3D_blurKawaseUpStage.program) glDeleteProgram(std3D_blurKawaseUpStage.program);
    if (std3D_ssaoStage.program) glDeleteProgram(std3D_ssaoStage.program);
    if (std3D_ssaoMixStage.program) glDeleteProgram(std3D_ssaoMixStage.program);
    memset(&std3D_texFboStage, 0, sizeof(std3D_texFboStage));
    memset(&std3D_texFboAddStage, 0, sizeof(std3D_texFboAddStage));
    memset(&std3D_blurGaussStage, 0, sizeof(std3D_blurGaussStage));
    memset(&std3D_blurKawaseDownStage, 0, sizeof(std3D_blurKawaseDownStage));
    memset(&std3D_blurKawaseUpStage, 0, sizeof(std3D_blurKawaseUpStage));
    memset(&std3D_ssaoStage, 0, sizeof(std3D_ssaoStage));
    memset(&std3D_ssaoMixStage, 0, sizeof(std3D_ssaoMixStage));
    if (post_quad_vbo)
    {
        glDeleteBuffers(1, &post_quad_vbo);
        post_quad_vbo = 0;
    }
    std3D_deleteFramebuffer(&std3D_framebuffers[0]);
    std3D_deleteFramebuffer(&std3D_framebuffers[1]);
    std3D_deleteFramebuffer(&std3D_offscreenFb);
    memset(&std3D_offscreenFb, 0, sizeof(std3D_offscreenFb));
    std3D_pSavedFb = NULL;
    std3D_pOffscreenCanvas = NULL;
    std3D_offscreenCanvasW = 0;
    std3D_offscreenCanvasH = 0;
    memset(&std3D_menuOffscreenComposite, 0, sizeof(std3D_menuOffscreenComposite));
    glDeleteTextures(1, &blank_tex);
    glDeleteTextures(1, &blank_tex_white);
    glDeleteTextures(1, &worldpal_texture);
    glDeleteTextures(1, &worldpal_lights_texture);
    glDeleteTextures(1, &displaypal_texture);
    glDeleteTextures(1, &tiledrand_texture);
    if (blank_data)
        jkgm_aligned_free(blank_data);
    if (blank_data_white)
        jkgm_aligned_free(blank_data_white);
    if (worldpal_data)
        jkgm_aligned_free(worldpal_data);
    if (worldpal_lights_data)
        jkgm_aligned_free(worldpal_lights_data);
    if (displaypal_data)
        jkgm_aligned_free(displaypal_data);

    blank_data = NULL;
    blank_data_white = NULL;
    worldpal_data = NULL;
    worldpal_lights_data = NULL;
    displaypal_data = NULL;

    if (world_data_all)
        free(world_data_all);
    world_data_all = NULL;

    if (world_data_elements)
        free(world_data_elements);
    world_data_elements = NULL;

    if (menu_data_all)
        free(menu_data_all);
    menu_data_all = NULL;

    if (menu_data_elements)
        free(menu_data_elements);
    menu_data_elements = NULL;

    loaded_colormap = NULL;

    glDeleteBuffers(1, &world_vbo_all);
    glDeleteBuffers(1, &world_ibo_triangle);

    glDeleteBuffers(1, &menu_vbo_all);
    glDeleteBuffers(1, &menu_ibo_triangle);

    std3D_bReinitHudElements = 1;

    has_initted = false;
}

// Select the colormap appropriate for the current rendering context.
rdColormap* std3D_GetSceneColormap(void)
{
    if (std3D_pOffscreenCanvas && rdColormap_pCurMap)
        return rdColormap_pCurMap;

    if (sithWorld_g_pCurrentWorld)
        return sithWorld_g_pCurrentWorld->colormaps;

    return NULL;
}

// The high-water mark includes holes left by individual material releases.
static size_t std3D_occupiedTextureSlots;

#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)
static uint8_t std3D_pendingColormap[STD3D_MAX_TEXTURES];
static int std3D_hasPendingColormap;

// An indexed draw before palette setup can only use a provisional path
// match or original pixels. Retry at a scene boundary, outside draw lists.
static void std3D_RetryIndexedTextures(void)
{
    if (!std3D_hasPendingColormap || !jkPlayer_bEnableJkgm || !std3D_GetSceneColormap())
        return;

    for (size_t i = 0; i < std3D_loadedTexturesAmt; ++i)
        if (std3D_pendingColormap[i])
            std3D_PurgeTextureEntry((int)i);

    std3D_hasPendingColormap = 0;
}
#endif

size_t std3D_FindTextureCacheSlot(void)
{
    if (std3D_loadedTexturesAmt < STD3D_MAX_TEXTURES)
        return std3D_loadedTexturesAmt;

    for (size_t i = 0; i < STD3D_MAX_TEXTURES; ++i)
        if (!std3D_aLoadedSurfaces[i] && !std3D_aLoadedTextures[i])
            return i;

    return STD3D_MAX_TEXTURES;
}

void std3D_StoreTextureCacheSlot(size_t slot, rdDDrawSurface* surface, uint32_t id, const tVBuffer* source)
{
#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)
    std3D_pendingColormap[slot] = jkPlayer_bEnableJkgm && !source->format.format.is16bit
        && !std3D_GetSceneColormap();
    if (std3D_pendingColormap[slot])
        std3D_hasPendingColormap = 1;
#else
    (void)source;
#endif
    std3D_aLoadedSurfaces[slot] = surface;
    std3D_aLoadedTextures[slot] = id;
    if (slot == std3D_loadedTexturesAmt)
        ++std3D_loadedTexturesAmt;
    ++std3D_occupiedTextureSlots;
}

int std3D_CanPreloadTexture(void)
{
    // Leave room for one animated material on demand, including both
    // alpha and opaque surfaces for each of four resident mip levels.
    const size_t reserve = RDMATERIAL_MAX_TEXINFOS * 4u * 2u;
    return std3D_occupiedTextureSlots + reserve < STD3D_MAX_TEXTURES;
}

// Full indexed texture precaching after world initialization.
#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM) \
    && !defined(RDMATERIAL_LRU_LOAD_UNLOAD)

static int std3D_PreloadWorldMaterials(
    SithWorld* pWorld, size_t* uploaded)
{
    if (!pWorld || !pWorld->aMaterials)
        return 1;

    for (size_t i = 0; i < pWorld->numMaterials; i++)
    {
        rdMaterial* pMat = &pWorld->aMaterials[i];

        uint32_t numTexinfo = pMat->num_texinfo;
        if (numTexinfo > RDMATERIAL_MAX_TEXINFOS)
            numTexinfo = RDMATERIAL_MAX_TEXINFOS;

        for (uint32_t cel = 0; cel < numTexinfo; cel++)
        {
            rdTexinfo* pTexinfo = pMat->texinfos[cel];

            if (!pTexinfo
                || !(pTexinfo->header.texture_type & 8)
                || !pTexinfo->texture_ptr)
            {
                continue;
            }

            rdTexture* pTex = pTexinfo->texture_ptr;

            uint32_t numMips = pTex->num_mipmaps;
            if (numMips > 4)
                numMips = 4;

            for (uint32_t mip = 0; mip < numMips; mip++)
            {
                tVBuffer* vbuf = pTex->texture_struct[mip];

                // Only preload indexed textures.
                if (!vbuf || vbuf->format.format.is16bit)
                    continue;

                // Preserve textures already cached during model loading.
                if (pTex->alphaMats[mip].texture_loaded)
                    continue;

                if (!std3D_CanPreloadTexture())
                    return 0;

                // Use the normal material cache-loading path.
                if (!rdMaterial_AddToTextureCache(
                    pMat, pTex, (int)mip, 0, (int)cel)
                    || !pTex->alphaMats[mip].texture_loaded)
                {
                    return 0;
                }

                (*uploaded)++;
            }
        }
    }

    return 1;
}

// Precache indexed materials using the initialized scene colormap.
void std3D_PreloadIndexedWorldTextures(void)
{
    if (Main_bHeadless
        || !std3D_IsReady()
        || !jkPlayer_bEnableJkgm
        || !jkPlayer_bEnableTexturePrecache
        || std3D_pOffscreenCanvas
        || !sithWorld_g_pCurrentWorld
        || !std3D_GetSceneColormap())
    {
        return;
    }

#ifdef RDRASTER_SOFTWARE_RENDERER
    if (rdroid_bSoftwareRenderer)
        return;
#endif

    std3D_RetryIndexedTextures();

    // Measure precaching time independently.
    const uint64_t frequency = SDL_GetPerformanceFrequency();
    const uint64_t start = SDL_GetPerformanceCounter();

    size_t currentUploaded = 0;
    size_t staticUploaded = 0;

    int currentComplete = std3D_PreloadWorldMaterials(
        sithWorld_g_pCurrentWorld, &currentUploaded);

    int staticComplete = 0;

    // Prioritize current-world materials over static-world materials.
    if (currentComplete)
    {
        staticComplete = std3D_PreloadWorldMaterials(
            sithWorld_g_pStaticWorld, &staticUploaded);
    }

    const double elapsed = frequency
        ? (double)(SDL_GetPerformanceCounter() - start)
        * 1000.0 / (double)frequency
        : 0.0;

    jk_printf(
        "JKGM PRECACHE: current=%u static=%u "
        "total=%u cache=%u/%u cacheSpan=%u "
        "time=%.3f ms complete=%d/%d\n",
        (unsigned)currentUploaded,
        (unsigned)staticUploaded,
        (unsigned)(currentUploaded + staticUploaded),
        (unsigned)std3D_occupiedTextureSlots,
        (unsigned)STD3D_MAX_TEXTURES,
        (unsigned)std3D_loadedTexturesAmt,
        elapsed,
        currentComplete,
        staticComplete);
}

#endif

static void std3D_BindWorldVboAttribs(void)
{
    glBindBuffer(GL_ARRAY_BUFFER, world_vbo_all);
    glVertexAttribPointer(STD3D_DEFAULT_ATTR_COORD3D, 3, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, x));
    glVertexAttribPointer(STD3D_DEFAULT_ATTR_COLOR, 4, GL_UNSIGNED_BYTE, GL_TRUE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, color));
    glVertexAttribPointer(STD3D_DEFAULT_ATTR_LIGHT, 1, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, lightLevel));
    glVertexAttribPointer(STD3D_DEFAULT_ATTR_UV, 2, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, tu));
    glEnableVertexAttribArray(STD3D_DEFAULT_ATTR_COORD3D);
    glEnableVertexAttribArray(STD3D_DEFAULT_ATTR_COLOR);
    glEnableVertexAttribArray(STD3D_DEFAULT_ATTR_LIGHT);
    glEnableVertexAttribArray(STD3D_DEFAULT_ATTR_UV);
}

static void std3D_DisableWorldVboAttribs(void)
{
    glDisableVertexAttribArray(STD3D_DEFAULT_ATTR_UV);
    glDisableVertexAttribArray(STD3D_DEFAULT_ATTR_LIGHT);
    glDisableVertexAttribArray(STD3D_DEFAULT_ATTR_COLOR);
    glDisableVertexAttribArray(STD3D_DEFAULT_ATTR_COORD3D);
}

int std3D_StartScene()
{
    if (Main_bHeadless) return 1;

    ++std3D_frameCount;

    //printf("Begin draw\n");
    if (!has_initted)
    {
        if (!init_resources()) {
            stdPlatform_Printf("std3D: Failed to init resources, exiting...");
#ifdef OPENJKDF2_ENABLE_CAPTURE
            if (Window_bRenderProbe) fprintf(stderr,"RENDERPROBE_FAILED OpenGL resource initialization\n");
            else
#endif
            SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "Error", "Failed to init resources, exiting...", NULL);
            exit(-1);
        }
    }
    
    rendered_tris = 0;

    int presentW = 640, presentH = 480;
    stdDisplay_GetPresentSize(&presentW, &presentH);

    // Pure 2D menu/cutscene frames never render 3D geometry into std3D_pFb->fbo;
    // skip FBO swapping, MRT/depth clears, and world VBO attribute uploads.
    if (!jkGame_isDDraw && !std3D_pOffscreenCanvas)
    {
        std3D_bSceneFboActive = 0;
        if (std3D_pFb)
        {
            std3D_pFb->window.fbo = std3D_windowFbo;
            std3D_pFb->window.w = presentW;
            std3D_pFb->window.h = presentH;
            std3D_pFb->window.iw = presentW;
            std3D_pFb->window.ih = presentH;
        }
        if (memcmp(displaypal_data, stdDisplay_masterPalette, 0x300))
        {
            glBindTexture(GL_TEXTURE_2D, displaypal_texture);
            memcpy(displaypal_data, stdDisplay_masterPalette, 0x300);
            glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 256, 1, GL_RGB, GL_UNSIGNED_BYTE, displaypal_data);
        }
        return 1;
    }
    std3D_bSceneFboActive = 1;

    if (std3D_pOffscreenCanvas)
    {
        std3D_pSavedFb = std3D_pFb;
        std3D_pFb = &std3D_offscreenFb;
        std3D_pFb->characterPreviewReady = 0;

        double offscreenScale = ((double)presentH / 480.0) * (double)jkPlayer_ssaaMultiple;
        if (offscreenScale < 1.0)
            offscreenScale = 1.0;

        int32_t tex_w = (int32_t)((double)std3D_offscreenCanvasW * offscreenScale);
        int32_t tex_h = (int32_t)((double)std3D_offscreenCanvasH * offscreenScale);
        if (tex_w < 1) tex_w = 1;
        if (tex_h < 1) tex_h = 1;

        if (!std3D_pFb->fbo || tex_w != std3D_pFb->w || tex_h != std3D_pFb->h
            || (!(std3D_pFb->enable_extra & 1) && jkPlayer_enableBloom))
        {
            if (std3D_pFb->fbo)
                std3D_deleteFramebuffer(std3D_pFb);
            std3D_generateFramebuffer(tex_w, tex_h, std3D_pFb);
        }
    }
    else
    {
        std3D_swapFramebuffers();

        double supersample_level = jkPlayer_ssaaMultiple; // Can also be set lower
        int32_t base_w = presentW, base_h = presentH;
        Video_GetSceneRenderSize(&base_w, &base_h);
        int32_t tex_w = (int32_t)((double)base_w * supersample_level);
        int32_t tex_h = (int32_t)((double)base_h * supersample_level);

        if (tex_w != std3D_pFb->w || tex_h != std3D_pFb->h 
            || (!(std3D_pFb->enable_extra & 1) && jkPlayer_enableBloom)
            || (!(std3D_pFb->enable_extra & 2) && jkPlayer_enableSSAO))
        {
            std3D_deleteFramebuffer(std3D_pFb);
            std3D_generateFramebuffer(tex_w, tex_h, std3D_pFb);
        }

        // Always keep the window target dimensions synchronized even if the world FBO size did not change.
        std3D_pFb->window.fbo = std3D_windowFbo;
        std3D_pFb->window.w = presentW;
        std3D_pFb->window.h = presentH;
        std3D_pFb->window.iw = presentW;
        std3D_pFb->window.ih = presentH;
    }

    std3D_pFb->bWorldSsaoComputed = 0;
    std3D_pFb->bPovDrawnAfterClear = 0;

    glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->fbo);
    std3D_SetSceneDrawBuffers(1); // so the clear below covers tex2 when SSAO is active
    glEnable(GL_BLEND);
    glEnable(GL_DEPTH_TEST);
    glEnable(GL_CULL_FACE);
    glDepthFunc(GL_LESS);
    glDepthMask(GL_TRUE);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glBlendEquation(GL_FUNC_ADD);
    glCullFace(GL_FRONT);
    //glClampColor(GL_CLAMP_FRAGMENT_COLOR, GL_FALSE);

    // Technically this should be from Clear2
    // Preserve transparency around offscreen sub-canvas renders (e.g. character preview).
    glClearColor(0.0, 0.0, 0.0, std3D_pOffscreenCanvas ? 0.0 : 1.0);
    glClear(GL_COLOR_BUFFER_BIT|GL_DEPTH_BUFFER_BIT);
    
#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)
    std3D_RetryIndexedTextures();
#endif

    // Select the scene colormap before checking whether
    // it needs uploading, preserving offscreen rendering priority.
    rdColormap* colormap = std3D_GetSceneColormap();

    if (colormap && loaded_colormap != colormap)
    {
        glBindTexture(GL_TEXTURE_2D, worldpal_texture);
        memcpy(worldpal_data, colormap->colors, 0x300);
        glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0,
            256, 1, GL_RGB, GL_UNSIGNED_BYTE,
            worldpal_data);

        if (colormap->lightlevel)
        {
            glBindTexture(GL_TEXTURE_2D, worldpal_lights_texture);
            memcpy(worldpal_lights_data, colormap->lightlevel, 0x4000);
            glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0,
                256, 0x40, GL_RED, GL_UNSIGNED_BYTE,
                worldpal_lights_data);
        }

        loaded_colormap = colormap;
    }

    if (memcmp(displaypal_data, stdDisplay_masterPalette, 0x300))
    {
        glBindTexture(GL_TEXTURE_2D, displaypal_texture);
        memcpy(displaypal_data, stdDisplay_masterPalette, 0x300);
        glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 256, 1, GL_RGB, GL_UNSIGNED_BYTE, displaypal_data);
    }

#if 0
    // New random values
    glBindTexture(GL_TEXTURE_2D, tiledrand_texture);
    for (int i = 0; i < 4*4; i++)
    {
        tiledrand_data[i].x = (_frand() * 2.0) - 1.0;
        tiledrand_data[i].y = (_frand() * 2.0) - 1.0;
        tiledrand_data[i].z = 0.0;
        rdVector_Normalize3Acc(&tiledrand_data[i]);
        glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 4, 4, GL_RGB, GL_FLOAT, tiledrand_data);
    }
#endif

    // Describe our aVertices array to OpenGL
    glBindBuffer(GL_ARRAY_BUFFER, world_vbo_all);
    glBufferData(GL_ARRAY_BUFFER, 1 * sizeof(D3DVERTEX), GL_tmpVertices, GL_STREAM_DRAW);
    std3D_BindWorldVboAttribs();
    
    return 1;
}

int std3D_EndScene()
{
    if (Main_bHeadless) {
        last_tex = NULL;
        last_flags = 0;
        std3D_ResetRenderList();
        if (std3D_pOffscreenCanvas) {
            std3D_pFb = std3D_pSavedFb ? std3D_pSavedFb : &std3D_framebuffers[0];
            std3D_pSavedFb = NULL;
        }
        return 1;
    }

    if (std3D_bSceneFboActive)
    {
        std3D_DisableWorldVboAttribs();
        std3D_bSceneFboActive = 0;
    }

    last_tex = NULL;
    last_flags = 0;
    std3D_ResetRenderList();

    if (std3D_pOffscreenCanvas)
    {
        std3D_ResolveOffscreenFb(&std3D_offscreenFb, std3D_offscreenCanvasW);
#ifdef NO_JK_MMAP
        if (std3D_offscreenFb.characterPreviewReady && std3D_pOffscreenCanvas->pVBuffer)
            std3D_pOffscreenCanvas->pVBuffer->usageFlags |= STDVBUFFER_USAGE_OFFSCREEN_3D;
#endif
        std3D_pFb = std3D_pSavedFb ? std3D_pSavedFb : &std3D_framebuffers[0];
        std3D_pSavedFb = NULL;
    }

    return 1;
}

void std3D_ResetUIRenderList()
{
    rendered_tris += GL_tmpUITrisAmt;

    GL_tmpUIVerticesAmt = 0;
    GL_tmpUITrisAmt = 0;
    //GL_tmpLinesAmt = 0;
    
    //memset(GL_tmpTris, 0, sizeof(GL_tmpTris));
    //memset(GL_tmpVertices, 0, sizeof(GL_tmpVertices));
}

void std3D_ResetRenderList()
{
    rendered_tris += GL_tmpTrisAmt;

    GL_tmpVerticesAmt = 0;
    GL_tmpTrisAmt = 0;
    GL_tmpLinesAmt = 0;
    
    //memset(GL_tmpTris, 0, sizeof(GL_tmpTris));
    //memset(GL_tmpVertices, 0, sizeof(GL_tmpVertices));
}

int std3D_RenderListVerticesFinish()
{
    return 1;
}

static void std3D_DrawMenuSubrectRGBA(flex_t x, flex_t y, flex_t w, flex_t h, flex_t dstX, flex_t dstY, flex_t scale, uint8_t r, uint8_t g, uint8_t b, uint8_t a)
{
    double tex_w = Video_menuBuffer.format.width;
    double tex_h = Video_menuBuffer.format.height;
    if (tex_w < 1.0 || tex_h < 1.0)
        return;

    float w_dst = w;
    float h_dst = h;

    if (scale == 0.0)
    {
        int presentW = 640, presentH = 480;
        stdDisplay_GetPresentSize(&presentW, &presentH);
        int targetW = presentW;
        int targetH = presentH;
        if (jkGame_isDDraw && !jkCutscene_isRendering) {
            int vpX, vpY;
            Video_GetGameplayViewport(presentW, presentH, &vpX, &vpY, &targetW, &targetH);
        }

        w_dst = (w / tex_w) * (double)targetW;
        h_dst = (h / tex_h) * (double)targetH;

        dstX = (dstX / tex_w) * (double)targetW;
        dstY = (dstY / tex_h) * (double)targetH;

        scale = 1.0;
    }

    if (GL_tmpVerticesAmt + 4 > STD3D_MAX_VERTICES || GL_tmpTrisAmt + 2 > STD3D_MAX_TRIS)
        return;

    double u1 = (x / tex_w);
    double u2 = ((x+w) / tex_w);
    double v1 = (y / tex_h);
    double v2 = ((y+h) / tex_h);
    uint32_t color = ((uint32_t)r) | ((uint32_t)g << 8) | ((uint32_t)b << 16) | ((uint32_t)a << 24);

    GL_tmpVertices[GL_tmpVerticesAmt+0].x = dstX;
    GL_tmpVertices[GL_tmpVerticesAmt+0].y = dstY;
    GL_tmpVertices[GL_tmpVerticesAmt+0].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+0].tu = u1;
    GL_tmpVertices[GL_tmpVerticesAmt+0].tv = v1;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+0].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+0].color = color;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+0].nz = 0;
    
    GL_tmpVertices[GL_tmpVerticesAmt+1].x = dstX;
    GL_tmpVertices[GL_tmpVerticesAmt+1].y = dstY + (scale * h_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+1].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+1].tu = u1;
    GL_tmpVertices[GL_tmpVerticesAmt+1].tv = v2;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+1].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+1].color = color;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+1].nz = 0;
    
    GL_tmpVertices[GL_tmpVerticesAmt+2].x = dstX + (scale * w_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+2].y = dstY + (scale * h_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+2].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+2].tu = u2;
    GL_tmpVertices[GL_tmpVerticesAmt+2].tv = v2;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+2].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+2].color = color;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+2].nz = 0;
    
    GL_tmpVertices[GL_tmpVerticesAmt+3].x = dstX + (scale * w_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+3].y = dstY;
    GL_tmpVertices[GL_tmpVerticesAmt+3].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+3].tu = u2;
    GL_tmpVertices[GL_tmpVerticesAmt+3].tv = v1;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+3].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+3].color = color;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+3].nz = 0;
    
    GL_tmpTris[GL_tmpTrisAmt+0].v1 = GL_tmpVerticesAmt+1;
    GL_tmpTris[GL_tmpTrisAmt+0].v2 = GL_tmpVerticesAmt+0;
    GL_tmpTris[GL_tmpTrisAmt+0].v3 = GL_tmpVerticesAmt+2;
    
    GL_tmpTris[GL_tmpTrisAmt+1].v1 = GL_tmpVerticesAmt+0;
    GL_tmpTris[GL_tmpTrisAmt+1].v2 = GL_tmpVerticesAmt+3;
    GL_tmpTris[GL_tmpTrisAmt+1].v3 = GL_tmpVerticesAmt+2;
    
    GL_tmpVerticesAmt += 4;
    GL_tmpTrisAmt += 2;
}

void std3D_DrawMenuSubrect(flex_t x, flex_t y, flex_t w, flex_t h, flex_t dstX, flex_t dstY, flex_t scale)
{
    std3D_DrawMenuSubrectRGBA(x, y, w, h, dstX, dstY, scale, 255, 255, 255, 255);
}

static void std3D_MenuSubrectEmitCb(
    flex_t srcX, flex_t srcY, flex_t srcW, flex_t srcH,
    flex_t dstX, flex_t dstY, flex_t scale,
    uint8_t r, uint8_t g, uint8_t b, uint8_t a,
    void* userData
)
{
    (void)userData;
    std3D_DrawMenuSubrectRGBA(srcX, srcY, srcW, srcH, dstX, dstY, scale, r, g, b, a);
}

static rdDDrawSurface* test_idk = NULL;
void std3D_DrawSimpleTex(std3DSimpleTexStage* pStage, std3DIntermediateFbo* pFbo, GLuint texId, GLuint texId2, GLuint texId3, flex_t param1, flex_t param2, flex_t param3, int gen_mips);
void std3D_DrawMapOverlay();
void std3D_DrawUIRenderList();

#ifdef RDRASTER_SOFTWARE_RENDERER
// Present the software-rendered world buffer as a full-window quad, underneath the HUD/menu overlay.
// The software renderer draws the world at the full menu-buffer resolution into Video_pSwWorldBuffer
// (see the jkGame_Update software bracket, which redirects the camera canvas there). Here it is
// uploaded to a texture and stretched across the whole window through the menu shader — so the world
// fills the window rather than the 640x480 sub-rect the menu present samples. The menu shader
// discards palette index 0, so untouched pixels show the GL clear; the HUD menu quad, drawn after
// this in std3D_DrawMenu, composites on top.
static void std3D_PresentSWWorld(void)
{
    if (!Video_swWorldPresentPending)
        return;
    Video_swWorldPresentPending = 0;

    tVBuffer* pWorld = Video_pSwWorldBuffer;
    GLuint swWorldTexId = std3D_SyncVBuffer(pWorld);
    if (!swWorldTexId)
        return;

    int presentW = 640, presentH = 480;
    stdDisplay_GetPresentSize(&presentW, &presentH);

    glBindFramebuffer(GL_FRAMEBUFFER, std3D_windowFbo);
    glViewport(0, 0, presentW, presentH);
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glDepthMask(GL_TRUE);
    glCullFace(GL_FRONT);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glDepthFunc(GL_ALWAYS);
    glUseProgram(programMenu);

    // Software-rendered world frames must use the original palette shader path.
    if (programMenu_uniform_rgbaMode >= 0)
        glUniform1i(programMenu_uniform_rgbaMode, 0);
    if (programMenu_uniform_menuBilinear >= 0)
        glUniform1i(programMenu_uniform_menuBilinear, jkPlayer_bNearestGameplay ? 0 : 1);

    // Full-window quad sampling the entire world texture, same tv convention as the menu present
    // (screen top y=0 -> tv=0), so the top-down 8bpp buffer renders upright.
    GL_tmpVertices[0].x = 0.0;           GL_tmpVertices[0].y = 0.0;           GL_tmpVertices[0].tu = 0.0; GL_tmpVertices[0].tv = 0.0;
    GL_tmpVertices[1].x = 0.0;           GL_tmpVertices[1].y = presentH;      GL_tmpVertices[1].tu = 0.0; GL_tmpVertices[1].tv = 1.0;
    GL_tmpVertices[2].x = presentW;      GL_tmpVertices[2].y = presentH;      GL_tmpVertices[2].tu = 1.0; GL_tmpVertices[2].tv = 1.0;
    GL_tmpVertices[3].x = presentW;      GL_tmpVertices[3].y = 0.0;           GL_tmpVertices[3].tu = 1.0; GL_tmpVertices[3].tv = 0.0;
    for (int i = 0; i < 4; i++)
    {
        GL_tmpVertices[i].z = 0.0;
        *(uint32_t*)&GL_tmpVertices[i].nx = 0;
        *(uint32_t*)&GL_tmpVertices[i].nz = 0;
        GL_tmpVertices[i].color = 0xFFFFFFFF;
    }
    GL_tmpTris[0].v1 = 1; GL_tmpTris[0].v2 = 0; GL_tmpTris[0].v3 = 2;
    GL_tmpTris[1].v1 = 0; GL_tmpTris[1].v2 = 3; GL_tmpTris[1].v3 = 2;

    glActiveTexture(GL_TEXTURE0 + 0);
    glBindTexture(GL_TEXTURE_2D, swWorldTexId);
    glActiveTexture(GL_TEXTURE0 + 1);
    glBindTexture(GL_TEXTURE_2D, displaypal_texture);
    glActiveTexture(GL_TEXTURE0 + 0);
    glUniform1i(programMenu_uniform_tex, 0);
    glUniform1i(programMenu_uniform_displayPalette, 1);

    glBindBuffer(GL_ARRAY_BUFFER, menu_vbo_all);
    glBufferData(GL_ARRAY_BUFFER, 4 * sizeof(D3DVERTEX), GL_tmpVertices, GL_STREAM_DRAW);
    glVertexAttribPointer(programMenu_attribute_coord3d, 3, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, x));
    glVertexAttribPointer(programMenu_attribute_v_color, 4, GL_UNSIGNED_BYTE, GL_TRUE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, color));
    glVertexAttribPointer(programMenu_attribute_v_uv, 2, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, tu));
    glEnableVertexAttribArray(programMenu_attribute_coord3d);
    glEnableVertexAttribArray(programMenu_attribute_v_color);
    glEnableVertexAttribArray(programMenu_attribute_v_uv);

    {
        float scaleX = 1.0 / ((double)presentW / 2.0);
        float scaleY = 1.0 / ((double)presentH / 2.0);
        float width = presentW, height = presentH;
        float d3dmat[16] = {
            scaleX, 0, 0, 0,
            0, -scaleY, 0, 0,
            0, 0, 1, 0,
            -(width / 2) * scaleX, (height / 2) * scaleY, -1, 1
        };
        int vpX, vpY, vpW, vpH;
        Video_GetGameplayViewport(presentW, presentH, &vpX, &vpY, &vpW, &vpH);
        glUniformMatrix4fv(programMenu_uniform_mvp, 1, GL_FALSE, d3dmat);
        glViewport(vpX, presentH - (vpY + vpH), vpW, vpH);
    }

    menu_data_elements[0] = GL_tmpTris[0].v1;
    menu_data_elements[1] = GL_tmpTris[0].v2;
    menu_data_elements[2] = GL_tmpTris[0].v3;
    menu_data_elements[3] = GL_tmpTris[1].v1;
    menu_data_elements[4] = GL_tmpTris[1].v2;
    menu_data_elements[5] = GL_tmpTris[1].v3;
    glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, menu_ibo_triangle);
    glBufferData(GL_ELEMENT_ARRAY_BUFFER, 6 * sizeof(GLushort), menu_data_elements, GL_STREAM_DRAW);
    glDrawElements(GL_TRIANGLES, 6, GL_UNSIGNED_SHORT, 0);

    glDisableVertexAttribArray(programMenu_attribute_v_uv);
    glDisableVertexAttribArray(programMenu_attribute_v_color);
    glDisableVertexAttribArray(programMenu_attribute_coord3d);
}
#endif

#ifdef STD3D_SUPPORTS_HD_ASSETS
uint32_t std3D_EnsureBitmapPngLoaded(stdBitmap* pBmp)
{
    if (Main_bHeadless || !has_initted || !pBmp)
        return 0;
    if (pBmp->pngTexId)
        return pBmp->pngTexId;
    if (pBmp->bPngUploadFailed || !pBmp->pPngRgbaData || pBmp->pngWidth <= 0 || pBmp->pngHeight <= 0)
        return 0;

    int maxTexSize = std3D_GetCaps()->maxTexSize;
    if (maxTexSize > 0 && (pBmp->pngWidth > maxTexSize || pBmp->pngHeight > maxTexSize))
    {
        stdPlatform_Printf("std3D: PNG bitmap %dx%d exceeds GL_MAX_TEXTURE_SIZE (%d)\n", pBmp->pngWidth, pBmp->pngHeight, maxTexSize);
        pBmp->bPngUploadFailed = 1;
        jkGuiRend_NotifyPngUploadFailed(pBmp);
        return 0;
    }

    for (int i = 0; i < 16 && glGetError() != GL_NO_ERROR; i++) {}

    GLuint tex = 0;
    glGenTextures(1, &tex);
    if (!tex)
    {
        pBmp->bPngUploadFailed = 1;
        jkGuiRend_NotifyPngUploadFailed(pBmp);
        return 0;
    }

    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, tex);
    GLint filter = pBmp->bPngLinear ? GL_LINEAR : GL_NEAREST;
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, filter);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, filter);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);

    glPixelStorei(GL_UNPACK_ALIGNMENT, 4);
    glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, pBmp->pngWidth, pBmp->pngHeight, 0, GL_RGBA, GL_UNSIGNED_BYTE, pBmp->pPngRgbaData);

    if (glGetError() != GL_NO_ERROR)
    {
        glDeleteTextures(1, &tex);
        pBmp->bPngUploadFailed = 1;
        jkGuiRend_NotifyPngUploadFailed(pBmp);
        return 0;
    }

    pBmp->pngTexId = tex;
    int alreadyTracked = 0;
    for (size_t i = 0; i < std3D_numPngBitmaps; i++)
    {
        if (std3D_aPngBitmaps[i] == pBmp)
        {
            alreadyTracked = 1;
            break;
        }
    }
    if (!alreadyTracked && std3D_numPngBitmaps < STD3D_MAX_PNG_BITMAPS)
        std3D_aPngBitmaps[std3D_numPngBitmaps++] = pBmp;

    return tex;
}
#endif

#define STD3D_MENU_RGBA_BATCH_QUADS 256
typedef struct std3DMenuRgbaBatch
{
    GLuint curTex;
    int quadCount;
    float mvp[16];
    D3DVERTEX verts[STD3D_MENU_RGBA_BATCH_QUADS * 4];
    GLushort indices[STD3D_MENU_RGBA_BATCH_QUADS * 6];
} std3DMenuRgbaBatch;

static void std3D_FlushMenuRgbaBatch(std3DMenuRgbaBatch* pBatch)
{
    if (!pBatch || pBatch->quadCount <= 0)
        return;

    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, pBatch->curTex ? pBatch->curTex : blank_tex_white);
    glBindBuffer(GL_ARRAY_BUFFER, menu_vbo_all);
    glBufferData(GL_ARRAY_BUFFER, (GLsizeiptr)(pBatch->quadCount * 4 * sizeof(D3DVERTEX)), pBatch->verts, GL_STREAM_DRAW);
    glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, menu_ibo_triangle);
    glBufferData(GL_ELEMENT_ARRAY_BUFFER, (GLsizeiptr)(pBatch->quadCount * 6 * sizeof(GLushort)), pBatch->indices, GL_STREAM_DRAW);

    if (programMenu_uniform_rgbaMode >= 0)
    {
        glVertexAttribPointer(programMenu_attribute_coord3d, 3, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, x));
        glVertexAttribPointer(programMenu_attribute_v_color, 4, GL_UNSIGNED_BYTE, GL_TRUE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, color));
        glVertexAttribPointer(programMenu_attribute_v_uv, 2, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, tu));
        glDrawElements(GL_TRIANGLES, pBatch->quadCount * 6, GL_UNSIGNED_SHORT, 0);
    }
    else
    {
        // Fallback when a pre-#538 menu_f.glsl is extracted in the user's game folder
        glUseProgram(std3D_uiProgram.program);
        glUniformMatrix4fv(std3D_uiProgram.uniform_mvp, 1, GL_FALSE, pBatch->mvp);
        glUniform1i(std3D_uiProgram.uniform_tex, 0);
        glUniform1f(std3D_uiProgram.uniform_param1, 1.0f);
        glUniform1f(std3D_uiProgram.uniform_param3, 1.0f);

        glEnableVertexAttribArray(std3D_uiProgram.attribute_coord3d);
        glEnableVertexAttribArray(std3D_uiProgram.attribute_v_color);
        glEnableVertexAttribArray(std3D_uiProgram.attribute_v_uv);
        glVertexAttribPointer(std3D_uiProgram.attribute_coord3d, 3, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, x));
        glVertexAttribPointer(std3D_uiProgram.attribute_v_color, 4, GL_UNSIGNED_BYTE, GL_TRUE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, color));
        glVertexAttribPointer(std3D_uiProgram.attribute_v_uv, 2, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, tu));

        glDrawElements(GL_TRIANGLES, pBatch->quadCount * 6, GL_UNSIGNED_SHORT, 0);

        glDisableVertexAttribArray(std3D_uiProgram.attribute_v_uv);
        glDisableVertexAttribArray(std3D_uiProgram.attribute_v_color);
        glDisableVertexAttribArray(std3D_uiProgram.attribute_coord3d);
        glUseProgram(programMenu);
        glEnableVertexAttribArray(programMenu_attribute_coord3d);
        glEnableVertexAttribArray(programMenu_attribute_v_color);
        glEnableVertexAttribArray(programMenu_attribute_v_uv);
    }

    pBatch->quadCount = 0;
}

static void std3D_EmitMenuRgbaQuadCb(
    uint32_t texId,
    flex_t x0, flex_t y0, flex_t x1, flex_t y1,
    flex_t u0, flex_t v0, flex_t u1, flex_t v1,
    uint8_t r, uint8_t g, uint8_t b, uint8_t a,
    void* userData
)
{
    std3DMenuRgbaBatch* pBatch = (std3DMenuRgbaBatch*)userData;
    GLuint resolvedTex = texId ? (GLuint)texId : blank_tex_white;
    if (pBatch->quadCount > 0 && (pBatch->curTex != resolvedTex || pBatch->quadCount >= STD3D_MENU_RGBA_BATCH_QUADS))
        std3D_FlushMenuRgbaBatch(pBatch);

    pBatch->curTex = resolvedTex;
    int vOff = pBatch->quadCount * 4;
    int iOff = pBatch->quadCount * 6;
    uint32_t color = ((uint32_t)r) | ((uint32_t)g << 8) | ((uint32_t)b << 16) | ((uint32_t)a << 24);

    memset(&pBatch->verts[vOff], 0, sizeof(D3DVERTEX) * 4);
    pBatch->verts[vOff + 0].x = (float)x0; pBatch->verts[vOff + 0].y = (float)y0; pBatch->verts[vOff + 0].tu = (float)u0; pBatch->verts[vOff + 0].tv = (float)v0; pBatch->verts[vOff + 0].color = color;
    pBatch->verts[vOff + 1].x = (float)x0; pBatch->verts[vOff + 1].y = (float)y1; pBatch->verts[vOff + 1].tu = (float)u0; pBatch->verts[vOff + 1].tv = (float)v1; pBatch->verts[vOff + 1].color = color;
    pBatch->verts[vOff + 2].x = (float)x1; pBatch->verts[vOff + 2].y = (float)y1; pBatch->verts[vOff + 2].tu = (float)u1; pBatch->verts[vOff + 2].tv = (float)v1; pBatch->verts[vOff + 2].color = color;
    pBatch->verts[vOff + 3].x = (float)x1; pBatch->verts[vOff + 3].y = (float)y0; pBatch->verts[vOff + 3].tu = (float)u1; pBatch->verts[vOff + 3].tv = (float)v0; pBatch->verts[vOff + 3].color = color;

    pBatch->indices[iOff + 0] = (GLushort)(vOff + 1);
    pBatch->indices[iOff + 1] = (GLushort)(vOff + 0);
    pBatch->indices[iOff + 2] = (GLushort)(vOff + 2);
    pBatch->indices[iOff + 3] = (GLushort)(vOff + 0);
    pBatch->indices[iOff + 4] = (GLushort)(vOff + 3);
    pBatch->indices[iOff + 5] = (GLushort)(vOff + 2);
    pBatch->quadCount++;
}

void std3D_DrawMenu()
{
    if (Main_bHeadless) return;

    std3D_DrawSceneFbo();

    int rdsw_bWorldPresented = 0;
#ifdef RDRASTER_SOFTWARE_RENDERER
    rdsw_bWorldPresented = Video_swWorldPresentPending;
    std3D_PresentSWWorld();
#endif

    int presentW = 640, presentH = 480;
    stdDisplay_GetPresentSize(&presentW, &presentH);

    int vpX = 0, vpY = 0, vpW = presentW, vpH = presentH;
    if (jkGame_isDDraw && !jkCutscene_isRendering)
        Video_GetGameplayViewport(presentW, presentH, &vpX, &vpY, &vpW, &vpH);

    glBindFramebuffer(GL_FRAMEBUFFER, std3D_windowFbo);
    glViewport(vpX, presentH - (vpY + vpH), vpW, vpH);
    glDepthMask(GL_TRUE);
    glCullFace(GL_FRONT);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glDepthFunc(GL_ALWAYS);
    glUseProgram(programMenu);

    static std3DMenuRgbaBatch rgbaBatch;
    {
        float scaleX = 1.0f / ((float)vpW / 2.0f);
        float scaleY = 1.0f / ((float)vpH / 2.0f);
        float width = (float)vpW, height = (float)vpH;
        float d3dmat[16] = {
            scaleX, 0, 0, 0,
            0, -scaleY, 0, 0,
            0, 0, 1, 0,
            -(width / 2.0f) * scaleX, (height / 2.0f) * scaleY, -1, 1
        };
        memcpy(rgbaBatch.mvp, d3dmat, sizeof(d3dmat));
        glUniformMatrix4fv(programMenu_uniform_mvp, 1, GL_FALSE, d3dmat);
    }

    glUniform1i(programMenu_uniform_tex, 0);
    glUniform1i(programMenu_uniform_displayPalette, 1);

    glEnableVertexAttribArray(programMenu_attribute_coord3d);
    glEnableVertexAttribArray(programMenu_attribute_v_color);
    glEnableVertexAttribArray(programMenu_attribute_v_uv);

    int rgbaModeActive = 0;

    // 1. Optional HD PNG menu background + opaque panel backing rects (no-op for stock assets)
#ifdef STD3D_SUPPORTS_HD_ASSETS
    if (jkGuiRend_HasVisiblePngMenuBg())
    {
        // Emitting quads can flush the batch on texture changes
        // or when capacity is reached, so enable RGBA mode first.
        if (programMenu_uniform_rgbaMode >= 0 && !rgbaModeActive)
        {
            glUniform1i(programMenu_uniform_rgbaMode, 1);
            rgbaModeActive = 1;
        }
        rgbaBatch.curTex = 0;
        rgbaBatch.quadCount = 0;
        jkGuiRend_EmitMenuBackground(presentW, presentH, std3D_EmitMenuRgbaQuadCb, &rgbaBatch);
        std3D_FlushMenuRgbaBatch(&rgbaBatch);
    }
#endif

    // 2. Offscreen 3D sub-canvas composite (e.g. multiplayer character preview)
    if (!jkGame_isDDraw &&
        !jkCutscene_isRendering &&
        std3D_menuOffscreenComposite.bValid &&
        std3D_menuOffscreenComposite.pDst == &Video_menuBuffer &&
        std3D_menuOffscreenComposite.pSrc &&
#ifdef NO_JK_MMAP
        (std3D_menuOffscreenComposite.pSrc->usageFlags & STDVBUFFER_USAGE_OFFSCREEN_3D) &&
#endif
        std3D_offscreenFb.characterPreviewReady &&
        std3D_offscreenFb.characterPreview.tex)
    {
        const tVBuffer* pSrcVBuf = std3D_menuOffscreenComposite.pSrc;
        float srcW = pSrcVBuf->format.width > 0 ? (float)pSrcVBuf->format.width : 1.0f;
        float srcH = pSrcVBuf->format.height > 0 ? (float)pSrcVBuf->format.height : 1.0f;
        float u0 = (float)std3D_menuOffscreenComposite.srcRect.x / srcW;
        float v0 = 1.0f - ((float)std3D_menuOffscreenComposite.srcRect.y / srcH);
        float u1 = (float)(std3D_menuOffscreenComposite.srcRect.x + std3D_menuOffscreenComposite.srcRect.width) / srcW;
        float v1 = 1.0f - ((float)(std3D_menuOffscreenComposite.srcRect.y + std3D_menuOffscreenComposite.srcRect.height) / srcH);

        flex_t menuX, menuY, menuW, menuH;
        Video_GetMenuViewport(presentW, presentH, &menuX, &menuY, &menuW, &menuH);
        float scaleMenuX = (float)menuW / 640.0f;
        float scaleMenuY = (float)menuH / 480.0f;
        float x0 = (float)menuX + (float)std3D_menuOffscreenComposite.dstRect.x * scaleMenuX;
        float y0 = (float)menuY + (float)std3D_menuOffscreenComposite.dstRect.y * scaleMenuY;
        float x1 = x0 + (float)std3D_menuOffscreenComposite.dstRect.width * scaleMenuX;
        float y1 = y0 + (float)std3D_menuOffscreenComposite.dstRect.height * scaleMenuY;

        if (programMenu_uniform_rgbaMode >= 0 && !rgbaModeActive)
        {
            glUniform1i(programMenu_uniform_rgbaMode, 1);
            rgbaModeActive = 1;
        }
        rgbaBatch.curTex = 0;
        rgbaBatch.quadCount = 0;
        glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
        std3D_EmitMenuRgbaQuadCb(std3D_offscreenFb.characterPreview.tex, x0, y0, x1, y1, u0, v0, u1, v1, 255, 255, 255, 255, &rgbaBatch);
        std3D_FlushMenuRgbaBatch(&rgbaBatch);
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    }

    // 3. 8-bit paletted Video_menuBuffer layer (menus, cutscenes, or in-game HUD)
    int skipEmptyMenuBuffer = 0;
#ifdef NO_JK_MMAP
    if (Video_menuBuffer.usageFlags & STDVBUFFER_USAGE_ALL_ZERO)
        skipEmptyMenuBuffer = 1;
#endif
    GL_tmpVerticesAmt = 0;
    GL_tmpTrisAmt = 0;
    if (!skipEmptyMenuBuffer)
        Video_EmitMenuOrHudSubrects(presentW, presentH, 0, jkGame_isDDraw ? rdsw_bWorldPresented : 0, std3D_MenuSubrectEmitCb, NULL);

    if (GL_tmpTrisAmt > 0)
    {
        if (programMenu_uniform_rgbaMode >= 0 && rgbaModeActive)
        {
            glUniform1i(programMenu_uniform_rgbaMode, 0);
            rgbaModeActive = 0;
        }
        if (programMenu_uniform_menuBilinear >= 0)
        {
            int useBilinear = jkCutscene_isRendering ? !jkPlayer_bNearestCutscenes : !jkPlayer_bNearestMenuHud;
            glUniform1i(programMenu_uniform_menuBilinear, useBilinear);
        }

        glActiveTexture(GL_TEXTURE0 + 1);
        glBindTexture(GL_TEXTURE_2D, displaypal_texture);
        glActiveTexture(GL_TEXTURE0 + 0);
        GLuint menuTexId = std3D_SyncVBuffer(&Video_menuBuffer);
        glBindTexture(GL_TEXTURE_2D, menuTexId ? menuTexId : blank_tex);

        glBindBuffer(GL_ARRAY_BUFFER, menu_vbo_all);
        glBufferData(GL_ARRAY_BUFFER, GL_tmpVerticesAmt * sizeof(D3DVERTEX), GL_tmpVertices, GL_STREAM_DRAW);
        glVertexAttribPointer(programMenu_attribute_coord3d, 3, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, x));
        glVertexAttribPointer(programMenu_attribute_v_color, 4, GL_UNSIGNED_BYTE, GL_TRUE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, color));
        glVertexAttribPointer(programMenu_attribute_v_uv, 2, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, tu));

        for (size_t j = 0; j < GL_tmpTrisAmt; j++)
        {
            menu_data_elements[(j * 3) + 0] = GL_tmpTris[j].v1;
            menu_data_elements[(j * 3) + 1] = GL_tmpTris[j].v2;
            menu_data_elements[(j * 3) + 2] = GL_tmpTris[j].v3;
        }
        glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, menu_ibo_triangle);
        glBufferData(GL_ELEMENT_ARRAY_BUFFER, GL_tmpTrisAmt * 3 * sizeof(GLushort), menu_data_elements, GL_STREAM_DRAW);
        glDrawElements(GL_TRIANGLES, (GLsizei)(GL_tmpTrisAmt * 3), GL_UNSIGNED_SHORT, 0);
    }

    // 4. Retained HD PNG menu font glyphs (no-op for stock assets)
#ifdef STD3D_SUPPORTS_HD_ASSETS
    if (jkGuiRend_HasVisiblePngFontGlyphs())
    {
        // Emitting quads can flush the batch on texture changes
        // or when capacity is reached, so enable RGBA mode first.
        if (programMenu_uniform_rgbaMode >= 0 && !rgbaModeActive)
        {
            glUniform1i(programMenu_uniform_rgbaMode, 1);
            rgbaModeActive = 1;
        }
        rgbaBatch.curTex = 0;
        rgbaBatch.quadCount = 0;
        jkGuiRend_EmitPngFontGlyphs(presentW, presentH, std3D_EmitMenuRgbaQuadCb, &rgbaBatch);
        std3D_FlushMenuRgbaBatch(&rgbaBatch);
    }
#endif
    if (programMenu_uniform_rgbaMode >= 0 && rgbaModeActive)
        glUniform1i(programMenu_uniform_rgbaMode, 0);

    glDisableVertexAttribArray(programMenu_attribute_v_uv);
    glDisableVertexAttribArray(programMenu_attribute_v_color);
    glDisableVertexAttribArray(programMenu_attribute_coord3d);

    std3D_DrawMapOverlay();
    std3D_DrawUIRenderList();

    last_flags = 0;
}

void std3D_DrawMapOverlay()
{
    if (Main_bHeadless || !jkGame_isDDraw || !sithOverlayMap_bMapVisible)
        return;

    glBindFramebuffer(GL_FRAMEBUFFER, std3D_windowFbo);
    glDepthMask(GL_TRUE);
    glCullFace(GL_FRONT);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glDepthFunc(GL_ALWAYS);
    glUseProgram(programMenu);
    if (programMenu_uniform_rgbaMode >= 0)
        glUniform1i(programMenu_uniform_rgbaMode, 0);
    if (programMenu_uniform_menuBilinear >= 0)
        glUniform1i(programMenu_uniform_menuBilinear, jkPlayer_bNearestMenuHud ? 0 : 1);

    float menu_w = Video_menuBuffer.format.width;
    float menu_h = Video_menuBuffer.format.height;

    GL_tmpVerticesAmt = 0;
    GL_tmpTrisAmt = 0;

    // Main View
    std3D_DrawMenuSubrect(0, 0, menu_w, menu_h, 0, 0, 0.0);

    glActiveTexture(GL_TEXTURE0 + 4);
    glBindTexture(GL_TEXTURE_2D, blank_tex);
    glActiveTexture(GL_TEXTURE0 + 3);
    glBindTexture(GL_TEXTURE_2D, blank_tex);
    glActiveTexture(GL_TEXTURE0 + 2);
    glBindTexture(GL_TEXTURE_2D, blank_tex);
    glActiveTexture(GL_TEXTURE0 + 1);
    glBindTexture(GL_TEXTURE_2D, blank_tex);
    glActiveTexture(GL_TEXTURE0 + 0);
    glBindTexture(GL_TEXTURE_2D, blank_tex);
    
    glActiveTexture(GL_TEXTURE0 + 0);
    GLuint overlayTexId = std3D_SyncVBuffer(&Video_overlayMapBuffer);
    if (!overlayTexId)
        return;
    glBindTexture(GL_TEXTURE_2D, overlayTexId);

    glActiveTexture(GL_TEXTURE0 + 1);
    glBindTexture(GL_TEXTURE_2D, displaypal_texture);

    glActiveTexture(GL_TEXTURE0 + 0);
    glUniform1i(programMenu_uniform_tex, 0);
    glUniform1i(programMenu_uniform_displayPalette, 1);
    if (programMenu_uniform_menuBilinear >= 0)
    {
        int useBilinear = jkCutscene_isRendering ? !jkPlayer_bNearestCutscenes : !jkPlayer_bNearestMenuHud;
        glUniform1i(programMenu_uniform_menuBilinear, useBilinear);
    }

    D3DVERTEX* vertexes = GL_tmpVertices;
    glBindBuffer(GL_ARRAY_BUFFER, menu_vbo_all);
    glBufferData(GL_ARRAY_BUFFER, GL_tmpVerticesAmt * sizeof(D3DVERTEX), GL_tmpVertices, GL_STREAM_DRAW);
    glVertexAttribPointer(
        programMenu_attribute_coord3d, // attribute
        3,                 // number of elements per vertex, here (x,y,z)
        GL_FLOAT,          // the type of each element
        GL_FALSE,          // normalize fixed-point data?
        sizeof(D3DVERTEX),                 // data stride
        (GLvoid*)offsetof(D3DVERTEX, x)                  // offset of first element
    );
    
    glVertexAttribPointer(
        programMenu_attribute_v_color, // attribute
        4,                 // number of elements per vertex, here (R,G,B,A)
        GL_UNSIGNED_BYTE,  // the type of each element
        GL_TRUE,          // normalize fixed-point data?
        sizeof(D3DVERTEX),                 // no extra data between each position
        (GLvoid*)offsetof(D3DVERTEX, color) // offset of first element
    );

    glVertexAttribPointer(
        programMenu_attribute_v_uv,    // attribute
        2,                 // number of elements per vertex, here (U,V)
        GL_FLOAT,          // the type of each element
        GL_FALSE,          // take our values as-is
        sizeof(D3DVERTEX),                 // no extra data between each position
        (GLvoid*)offsetof(D3DVERTEX, tu)                  // offset of first element
    );

    glEnableVertexAttribArray(programMenu_attribute_coord3d);
    glEnableVertexAttribArray(programMenu_attribute_v_color);
    glEnableVertexAttribArray(programMenu_attribute_v_uv);


    {

    float maxX, maxY, scaleX, scaleY, width, height;
    int presentW = 640, presentH = 480;
    stdDisplay_GetPresentSize(&presentW, &presentH);
    int vpX = 0, vpY = 0, vpW = presentW, vpH = presentH;
    if (jkGame_isDDraw && !jkCutscene_isRendering) {
        Video_GetGameplayViewport(presentW, presentH, &vpX, &vpY, &vpW, &vpH);
    }

    scaleX = 1.0/((double)vpW / 2.0);
    scaleY = 1.0/((double)vpH / 2.0);
    maxX = 1.0;
    maxY = 1.0;
    width = vpW;
    height = vpH;
    
    float d3dmat[16] = {
       maxX*scaleX,      0,                                          0,      0, // right
       0,                                       -maxY*scaleY,               0,      0, // up
       0,                                       0,                                          1,     0, // forward
       -(width/2)*scaleX,  (height/2)*scaleY,     -1,      1  // pos
    };
    
    glUniformMatrix4fv(programMenu_uniform_mvp, 1, GL_FALSE, d3dmat);
    glViewport(vpX, presentH - (vpY + vpH), vpW, vpH);

    }
    
    rdTri* tris = GL_tmpTris;
    
    rdDDrawSurface* last_tex = (rdDDrawSurface*)(intptr_t)-1;
    int last_tex_idx = 0;
    //GLushort* data_elements = malloc(sizeof(GLushort) * 3 * GL_tmpTrisAmt);
    for (int j = 0; j < GL_tmpTrisAmt; j++)
    {
        menu_data_elements[(j*3)+0] = tris[j].v1;
        menu_data_elements[(j*3)+1] = tris[j].v2;
        menu_data_elements[(j*3)+2] = tris[j].v3;
    }

    glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, menu_ibo_triangle);
    glBufferData(GL_ELEMENT_ARRAY_BUFFER, GL_tmpTrisAmt * 3 * sizeof(GLushort), menu_data_elements, GL_STREAM_DRAW);

    // Perf: draw the count just uploaded. Asking GL for the buffer's size makes the
    // CPU wait for the GPU, every frame.
    glDrawElements(GL_TRIANGLES, (GLsizei)(GL_tmpTrisAmt * 3), GL_UNSIGNED_SHORT, 0);

    glDisableVertexAttribArray(programMenu_attribute_v_uv);
    glDisableVertexAttribArray(programMenu_attribute_v_color);
    glDisableVertexAttribArray(programMenu_attribute_coord3d);
}

void std3D_DrawUIBitmapRGBA(stdBitmap* pBmp, int mipIdx, flex_t dstX, flex_t dstY, rdRect* srcRect, flex_t scaleX, flex_t scaleY, int bAlphaOverwrite, uint8_t color_r, uint8_t color_g, uint8_t color_b, uint8_t color_a)
{
    float internalWidth = Video_menuBuffer.format.width;
    float internalHeight = Video_menuBuffer.format.height;

    if (!pBmp) return;
    if (!pBmp->abLoadedToGPU[mipIdx]) {
        std3D_AddBitmapToTextureCache(pBmp, mipIdx, !(pBmp->palFmt & 1), 0);
    }

    int presentW = 640, presentH = 480;
    stdDisplay_GetPresentSize(&presentW, &presentH);
    int targetW = presentW;
    int targetH = presentH;
    if (jkGame_isDDraw) {
        int vpX, vpY;
        Video_GetGameplayViewport(presentW, presentH, &vpX, &vpY, &targetW, &targetH);
    }

    double scaleX_ = (double)targetW/(double)internalWidth;
    double scaleY_ = (double)targetH/(double)internalHeight;

    dstX *= scaleX_;
    dstY *= scaleY_;

    double tex_w = pBmp->mipSurfaces[0]->format.width;
    double tex_h = pBmp->mipSurfaces[0]->format.height;

    double w = tex_w;
    double h = tex_h;
    double x = 0;
    double y = 0;

    if (srcRect) {
        x = srcRect->x;
        y = srcRect->y;
        w = srcRect->width;
        h = srcRect->height;
    }

    float w_dst = w;
    float h_dst = h;

    if (scaleX == 0.0 && scaleY == 0.0)
    {
        w_dst = (w / tex_w) * (double)targetW;
        h_dst = (h / tex_h) * (double)targetH;

        dstX = (dstX / tex_w) * (double)targetW;
        dstY = (dstY / tex_h) * (double)targetH;

        scaleX = 1.0;
        scaleY = 1.0;
    }

    double dstScaleX = scaleX * scaleX_;
    double dstScaleY = scaleY * scaleY_;

    double u1 = (x / tex_w);
    double u2 = ((x+w) / tex_w);
    double v1 = (y / tex_h);
    double v2 = ((y+h) / tex_h);

    uint32_t color = 0;

    color |= (color_r << 0);
    color |= (color_g << 8);
    color |= (color_b << 16);
    color |= (color_a << 24);

    if (GL_tmpUIVerticesAmt + 4 > STD3D_MAX_UI_VERTICES) {
        return;
    }
    if (GL_tmpUITrisAmt + 2 > STD3D_MAX_UI_TRIS) {
        return;
    }

    if (dstY + (dstScaleY * h_dst) < 0.0 || dstX + (dstScaleX * w_dst) < 0.0) {
        return;
    }
    if (dstY > targetH || dstX > targetW) {
        return;
    }

    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].x = dstX;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].y = dstY;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].z = 0.0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].tu = u1;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].tv = v1;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].nx = 0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].color = color;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].nz = 0;
    
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].x = dstX;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].y = dstY + (dstScaleY * h_dst);
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].z = 0.0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].tu = u1;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].tv = v2;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].nx = 0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].color = color;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].nz = 0;
    
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].x = dstX + (dstScaleX * w_dst);
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].y = dstY + (dstScaleY * h_dst);
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].z = 0.0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].tu = u2;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].tv = v2;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].nx = 0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].color = color;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].nz = 0;
    
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].x = dstX + (dstScaleX * w_dst);
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].y = dstY;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].z = 0.0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].tu = u2;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].tv = v1;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].nx = 0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].color = color;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].nz = 0;
    
    GL_tmpUITris[GL_tmpUITrisAmt+0].v1 = GL_tmpUIVerticesAmt+1;
    GL_tmpUITris[GL_tmpUITrisAmt+0].v2 = GL_tmpUIVerticesAmt+0;
    GL_tmpUITris[GL_tmpUITrisAmt+0].v3 = GL_tmpUIVerticesAmt+2;
    GL_tmpUITris[GL_tmpUITrisAmt+0].flags = bAlphaOverwrite;
    GL_tmpUITris[GL_tmpUITrisAmt+0].texture = pBmp->aTextureIds[mipIdx];
    
    GL_tmpUITris[GL_tmpUITrisAmt+1].v1 = GL_tmpUIVerticesAmt+0;
    GL_tmpUITris[GL_tmpUITrisAmt+1].v2 = GL_tmpUIVerticesAmt+3;
    GL_tmpUITris[GL_tmpUITrisAmt+1].v3 = GL_tmpUIVerticesAmt+2;
    GL_tmpUITris[GL_tmpUITrisAmt+1].flags = bAlphaOverwrite;
    GL_tmpUITris[GL_tmpUITrisAmt+1].texture = pBmp->aTextureIds[mipIdx];
    
    GL_tmpUIVerticesAmt += 4;
    GL_tmpUITrisAmt += 2;
}

void std3D_DrawUIBitmap(stdBitmap* pBmp, int mipIdx, flex_t dstX, flex_t dstY, rdRect* srcRect, flex_t scale, int bAlphaOverwrite)
{
    std3D_DrawUIBitmapRGBA(pBmp, mipIdx, dstX, dstY, srcRect, scale, scale, bAlphaOverwrite, 0xFF, 0xFF, 0xFF, 0xFF);
}

void std3D_DrawUIClearedRect(uint8_t palIdx, rdRect* dstRect)
{
    if (!displaypal_data) return;
    uint32_t color = 0;
    uint8_t color_r = ((uint8_t*)displaypal_data)[(palIdx*3) + 0];
    uint8_t color_g = ((uint8_t*)displaypal_data)[(palIdx*3) + 1];
    uint8_t color_b = ((uint8_t*)displaypal_data)[(palIdx*3) + 2];

    std3D_DrawUIClearedRectRGBA(color_r, color_g, color_b, 0xFF, dstRect);
}

void std3D_DrawUIClearedRectRGBA(uint8_t color_r, uint8_t color_g, uint8_t color_b, uint8_t color_a, rdRect* dstRect)
{
    if (!has_initted) return;
    if (!dstRect) return;
    double dstX = dstRect->x;
    double dstY = dstRect->y;

    float internalWidth = Video_menuBuffer.format.width;
    float internalHeight = Video_menuBuffer.format.height;
    if (!internalWidth || !internalHeight) return;

    int presentW = 640, presentH = 480;
    stdDisplay_GetPresentSize(&presentW, &presentH);
    int targetW = presentW;
    int targetH = presentH;
    if (jkGame_isDDraw) {
        int vpX, vpY;
        Video_GetGameplayViewport(presentW, presentH, &vpX, &vpY, &targetW, &targetH);
    }

    double scaleX = (double)targetW/(double)internalWidth;
    double scaleY = (double)targetH/(double)internalHeight;

    dstX *= scaleX;
    dstY *= scaleY;

    double tex_w = dstRect->width;
    double tex_h = dstRect->height;
    if (!tex_w || !tex_h) return;

    double w = tex_w;
    double h = tex_h;
    double x = 0;
    double y = 0;

    float w_dst = w;
    float h_dst = h;
    double scale = 1.0;

    double dstScaleX = scale;
    double dstScaleY = scale;
    dstScaleX *= scaleX;
    dstScaleY *= scaleY;

    double u1 = (x / tex_w);
    double u2 = ((x+w) / tex_w);
    double v1 = (y / tex_h);
    double v2 = ((y+h) / tex_h);

    uint32_t color = 0;

    color |= (color_r << 0);
    color |= (color_g << 8);
    color |= (color_b << 16);
    color |= (color_a << 24);
    if (GL_tmpUIVerticesAmt + 4 > STD3D_MAX_UI_VERTICES) {
        return;
    }
    if (GL_tmpUITrisAmt + 2 > STD3D_MAX_UI_TRIS) {
        return;
    }

    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].x = dstX;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].y = dstY;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].z = 0.0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].tu = u1;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].tv = v1;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].nx = 0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].color = color;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+0].nz = 0;
    
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].x = dstX;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].y = dstY + (dstScaleY * h_dst);
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].z = 0.0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].tu = u1;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].tv = v2;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].nx = 0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].color = color;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+1].nz = 0;
    
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].x = dstX + (dstScaleX * w_dst);
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].y = dstY + (dstScaleY * h_dst);
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].z = 0.0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].tu = u2;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].tv = v2;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].nx = 0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].color = color;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+2].nz = 0;
    
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].x = dstX + (dstScaleX * w_dst);
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].y = dstY;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].z = 0.0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].tu = u2;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].tv = v1;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].nx = 0;
    GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].color = color;
    *(uint32_t*)&GL_tmpUIVertices[GL_tmpUIVerticesAmt+3].nz = 0;
    
    GL_tmpUITris[GL_tmpUITrisAmt+0].v1 = GL_tmpUIVerticesAmt+1;
    GL_tmpUITris[GL_tmpUITrisAmt+0].v2 = GL_tmpUIVerticesAmt+0;
    GL_tmpUITris[GL_tmpUITrisAmt+0].v3 = GL_tmpUIVerticesAmt+2;
    GL_tmpUITris[GL_tmpUITrisAmt+0].flags = 0;
    GL_tmpUITris[GL_tmpUITrisAmt+0].texture = blank_tex_white;
    
    GL_tmpUITris[GL_tmpUITrisAmt+1].v1 = GL_tmpUIVerticesAmt+0;
    GL_tmpUITris[GL_tmpUITrisAmt+1].v2 = GL_tmpUIVerticesAmt+3;
    GL_tmpUITris[GL_tmpUITrisAmt+1].v3 = GL_tmpUIVerticesAmt+2;
    GL_tmpUITris[GL_tmpUITrisAmt+1].flags = 0;
    GL_tmpUITris[GL_tmpUITrisAmt+1].texture = blank_tex_white;
    
    GL_tmpUIVerticesAmt += 4;
    GL_tmpUITrisAmt += 2;
}

void std3D_DrawUIRenderList()
{
    if (Main_bHeadless) return;
    if (!GL_tmpUITrisAmt) return;

    //glFlush();

    //printf("Draw render list\n");
    glBindFramebuffer(GL_FRAMEBUFFER, std3D_windowFbo);
    glDepthMask(GL_TRUE);
    glCullFace(GL_FRONT);
    glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
    glDepthFunc(GL_ALWAYS);
    glUseProgram(std3D_uiProgram.program); // TODO: simpler shader
    
    last_ui_tex = 0;
    last_ui_flags = -1;

    // Generate aVertices list
    D3DVERTEX* vertexes = GL_tmpUIVertices;

    float maxX, maxY, scaleX, scaleY, width, height;

    int presentW = 640, presentH = 480;
    stdDisplay_GetPresentSize(&presentW, &presentH);
    int vpX = 0, vpY = 0, vpW = presentW, vpH = presentH;
    if (jkGame_isDDraw) {
        Video_GetGameplayViewport(presentW, presentH, &vpX, &vpY, &vpW, &vpH);
    }

    float internalWidth = vpW;
    float internalHeight = vpH;

    maxX = 1.0;
    maxY = 1.0;
    scaleX = 1.0/((double)internalWidth / 2.0);
    scaleY = 1.0/((double)internalHeight / 2.0);
    width = vpW;
    height = vpH;

    // JKDF2's vertical FOV is fixed with their projection, for whatever reason. 
    // This ends up resulting in the view looking squished vertically at wide/ultrawide aspect ratios.
    // To compensate, we zoom the y axis here.
    // I also went ahead and fixed vertical displays in the same way because it seems to look better.
    float zoom_yaspect = 1.0;
    float zoom_xaspect = 1.0;
    
    float shift_add_x = 0;
    float shift_add_y = 0;
    
    glUniform1i(std3D_uiProgram.uniform_tex, 0);
    glUniform1i(std3D_uiProgram.uniform_tex2, 1);
    glUniform1i(std3D_uiProgram.uniform_tex3, 2);

    glActiveTexture(GL_TEXTURE0 + 0);
    glBindTexture(GL_TEXTURE_2D, blank_tex_white);
    
    {
    
    float d3dmat[16] = {
       maxX*scaleX,      0,                                          0,      0, // right
       0,                                       -maxY*scaleY,               0,      0, // up
       0,                                       0,                                          1,     0, // forward
       -(width/2)*scaleX,  (height/2)*scaleY,     -1,      1  // pos
    };
    
    glUniformMatrix4fv(std3D_uiProgram.uniform_mvp, 1, GL_FALSE, d3dmat);
    glViewport(vpX, presentH - (vpY + vpH), vpW, vpH);
    glUniform2f(std3D_uiProgram.uniform_iResolution, internalWidth, internalHeight);

    float param1 = 1.0;
    float param2 = 1.0;

    glUniform1f(std3D_uiProgram.uniform_param1, param1);
    glUniform1f(std3D_uiProgram.uniform_param2, param2);
    glUniform1f(std3D_uiProgram.uniform_param3, jkPlayer_gamma);
    
    }

    rdUITri* tris = GL_tmpUITris;
    glEnableVertexAttribArray(std3D_uiProgram.attribute_coord3d);
    glEnableVertexAttribArray(std3D_uiProgram.attribute_v_color);
    glEnableVertexAttribArray(std3D_uiProgram.attribute_v_uv);

    glBindBuffer(GL_ARRAY_BUFFER, menu_vbo_all);
    glBufferData(GL_ARRAY_BUFFER, GL_tmpUIVerticesAmt * sizeof(D3DVERTEX), GL_tmpUIVertices, GL_STREAM_DRAW);
    glVertexAttribPointer(
        std3D_uiProgram.attribute_coord3d, // attribute
        3,                 // number of elements per vertex, here (x,y,z)
        GL_FLOAT,          // the type of each element
        GL_FALSE,          // normalize fixed-point data?
        sizeof(D3DVERTEX),                 // data stride
        (GLvoid*)offsetof(D3DVERTEX, x)                  // offset of first element
    );
    
    glVertexAttribPointer(
        std3D_uiProgram.attribute_v_color, // attribute
        4,                 // number of elements per vertex, here (R,G,B,A)
        GL_UNSIGNED_BYTE,  // the type of each element
        GL_TRUE,          // normalize fixed-point data?
        sizeof(D3DVERTEX),                 // no extra data between each position
        (GLvoid*)offsetof(D3DVERTEX, color) // offset of first element
    );

    /*glVertexAttribPointer(
        std3D_uiProgram.attribute_v_light, // attribute
        1,                 // number of elements per vertex, here (L)
        GL_FLOAT,  // the type of each element
        GL_FALSE,          // normalize fixed-point data?
        sizeof(D3DVERTEX),                 // no extra data between each position
        (GLvoid*)offsetof(D3DVERTEX, lightLevel) // offset of first element
    );*/

    glVertexAttribPointer(
        std3D_uiProgram.attribute_v_uv,    // attribute
        2,                 // number of elements per vertex, here (U,V)
        GL_FLOAT,          // the type of each element
        GL_FALSE,          // take our values as-is
        sizeof(D3DVERTEX),                 // no extra data between each position
        (GLvoid*)offsetof(D3DVERTEX, tu)                  // offset of first element
    );
    
    //glEnableVertexAttribArray(attribute_v_norm);

    int last_flags = 0;
    int last_tex_idx = 0;
    //GLushort* menu_data_elements = malloc(sizeof(GLushort) * 3 * GL_tmpTrisAmt);
    for (int j = 0; j < GL_tmpUITrisAmt; j++)
    {
        menu_data_elements[(j*3)+0] = tris[j].v1;
        menu_data_elements[(j*3)+1] = tris[j].v2;
        menu_data_elements[(j*3)+2] = tris[j].v3;
    }

    glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, menu_ibo_triangle);
    glBufferData(GL_ELEMENT_ARRAY_BUFFER, GL_tmpUITrisAmt * 3 * sizeof(GLushort), menu_data_elements, GL_STREAM_DRAW);
    
    int do_batch = 0;

    int tex_id = tris[0].texture;
    GLint uiFilter = jkPlayer_bNearestMenuHud ? GL_NEAREST : GL_LINEAR;
    glActiveTexture(GL_TEXTURE0 + 0);
    if (tex_id == 0)
        glBindTexture(GL_TEXTURE_2D, blank_tex_white);
    else {
        glBindTexture(GL_TEXTURE_2D, tex_id);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, uiFilter);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, uiFilter);
    }

    if (tris[0].flags) {
        glUniform1f(std3D_uiProgram.uniform_param1, 1.0);
    }
    else {
        glUniform1f(std3D_uiProgram.uniform_param1, 0.0);
    }
    
    for (int j = 0; j < GL_tmpUITrisAmt; j++)
    {
        if (tris[j].texture != last_ui_tex || tris[j].flags != last_ui_flags)
        {
            do_batch = 1;
        }
        
        if (do_batch)
        {
            int num_tris_batch = j - last_tex_idx;

            if (num_tris_batch)
            {
                //printf("batch %u~%u\n", last_tex_idx, j);
                glDrawElements(GL_TRIANGLES, num_tris_batch * 3, GL_UNSIGNED_SHORT, (GLvoid*)((intptr_t)&menu_data_elements[last_tex_idx * 3] - (intptr_t)&menu_data_elements[0]));
            }

            int tex_id = tris[j].texture;
            glActiveTexture(GL_TEXTURE0 + 0);
            if (tex_id == 0)
                glBindTexture(GL_TEXTURE_2D, blank_tex_white);
            else {
                glBindTexture(GL_TEXTURE_2D, tex_id);
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, uiFilter);
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, uiFilter);
            }

            if (tris[j].flags) {
                glUniform1f(std3D_uiProgram.uniform_param1, 1.0);
            }
            else {
                glUniform1f(std3D_uiProgram.uniform_param1, 0.0);
            }
            
            last_ui_tex = tris[j].texture;
            last_ui_flags = tris[j].flags;
            last_tex_idx = j;

            do_batch = 0;
        }
        //printf("tri %u: %u,%u,%u\n", j, tris[j].v1, tris[j].v2, tris[j].v3);
        
        
        /*int vert = tris[j].v1;
        stdPlatform_Printf("%u: %f %f %f, %f %f %f, %f %f\n", vert, vertexes[vert].x, vertexes[vert].y, vertexes[vert].z,
                                      vertexes[vert].nx, vertexes[vert].ny, vertexes[vert].nz,
                                      vertexes[vert].tu, vertexes[vert].tv);
        
        vert = tris[j].v2;
        stdPlatform_Printf("%u: %f %f %f, %f %f %f, %f %f\n", vert, vertexes[vert].x, vertexes[vert].y, vertexes[vert].z,
                                      vertexes[vert].nx, vertexes[vert].ny, vertexes[vert].nz,
                                      vertexes[vert].tu, vertexes[vert].tv);
        
        vert = tris[j].v3;
        stdPlatform_Printf("%u: %f %f %f, %f %f %f, %f %f\n", vert, vertexes[vert].x, vertexes[vert].y, vertexes[vert].z,
                                      vertexes[vert].nx, vertexes[vert].ny, vertexes[vert].nz,
                                      vertexes[vert].tu, vertexes[vert].tv);*/
    }
    
    int remaining_batch = GL_tmpUITrisAmt - last_tex_idx;

    if (remaining_batch)
    {
        glDrawElements(GL_TRIANGLES, remaining_batch * 3, GL_UNSIGNED_SHORT, (GLvoid*)((intptr_t)&menu_data_elements[last_tex_idx * 3] - (intptr_t)&menu_data_elements[0]));
    }

    // Done drawing    
    glBindTexture(GL_TEXTURE_2D, blank_tex_white);

    glDisableVertexAttribArray(std3D_uiProgram.attribute_coord3d);
    glDisableVertexAttribArray(std3D_uiProgram.attribute_v_color);
    glDisableVertexAttribArray(std3D_uiProgram.attribute_v_uv);
    
    std3D_ResetUIRenderList();
}

static inline void std3D_BeginPostQuad(void)
{
    glBindBuffer(GL_ARRAY_BUFFER, post_quad_vbo);
    glVertexAttribPointer(STD3D_POST_ATTR_COORD2D, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), (GLvoid*)0);
    glVertexAttribPointer(STD3D_POST_ATTR_UV, 2, GL_FLOAT, GL_FALSE, 4 * sizeof(float), (GLvoid*)(2 * sizeof(float)));
    glVertexAttrib4f(STD3D_POST_ATTR_COLOR, 1.0f, 1.0f, 1.0f, 1.0f);
    glEnableVertexAttribArray(STD3D_POST_ATTR_COORD2D);
    glEnableVertexAttribArray(STD3D_POST_ATTR_UV);
}

static inline void std3D_EndPostQuad(void)
{
    glDisableVertexAttribArray(STD3D_POST_ATTR_UV);
    glDisableVertexAttribArray(STD3D_POST_ATTR_COORD2D);
}

static void std3D_DrawPostPass(const std3DSimpleTexStage* pStage, std3DIntermediateFbo* pFbo, GLuint texId, GLuint texId2, GLuint texId3, flex_t param1, flex_t param2, flex_t param3)
{
    glBindFramebuffer(GL_FRAMEBUFFER, pFbo->fbo);
    if (std3D_pFb && pFbo == &std3D_pFb->window)
    {
        int presentW = 640, presentH = 480, vpX = 0, vpY = 0, vpW = 640, vpH = 480;
        stdDisplay_GetPresentSize(&presentW, &presentH);
        Video_GetGameplayViewport(presentW, presentH, &vpX, &vpY, &vpW, &vpH);
        glViewport(vpX, presentH - (vpY + vpH), vpW, vpH);
    }
    else
    {
        glViewport(0, 0, pFbo->w, pFbo->h);
    }

    glUseProgram(pStage->program);

    if (pStage->uniform_tex3 >= 0)
    {
        glActiveTexture(GL_TEXTURE0 + 2);
        glBindTexture(GL_TEXTURE_2D, texId3 ? texId3 : blank_tex);
    }
    if (pStage->uniform_tex2 >= 0)
    {
        glActiveTexture(GL_TEXTURE0 + 1);
        glBindTexture(GL_TEXTURE_2D, texId2 ? texId2 : blank_tex);
    }
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, texId);

    if (pStage->uniform_iResolution >= 0)
        glUniform2f(pStage->uniform_iResolution, (float)pFbo->iw, (float)pFbo->ih);
    if (pStage->uniform_param1 >= 0)
        glUniform1f(pStage->uniform_param1, (float)param1);
    if (pStage->uniform_param2 >= 0)
        glUniform1f(pStage->uniform_param2, (float)param2);
    if (pStage->uniform_param3 >= 0)
        glUniform1f(pStage->uniform_param3, (float)param3);

    glDrawArrays(GL_TRIANGLES, 0, 3);
}

void std3D_DrawSimpleTex(std3DSimpleTexStage* pStage, std3DIntermediateFbo* pFbo, GLuint texId, GLuint texId2, GLuint texId3, flex_t param1, flex_t param2, flex_t param3, int gen_mips)
{
    (void)gen_mips;
    glDepthFunc(GL_ALWAYS);
    std3D_BeginPostQuad();
    std3D_DrawPostPass(pStage, pFbo, texId, texId2, texId3, param1, param2, param3);
    std3D_EndPostQuad();
}

static int std3D_ShouldDrawSSAO(const std3DFramebuffer* pFb)
{
    if (!pFb || !jkPlayer_enableSSAO || !(pFb->enable_extra & 2) || !pFb->depthTex || !pFb->tex2)
        return 0;

    float add_luma = (((float)rdroid_curColorEffects.add.x / 255.0f) * 0.2125f)
                     + (((float)rdroid_curColorEffects.add.y / 255.0f) * 0.7154f)
                     + (((float)rdroid_curColorEffects.add.z / 255.0f) * 0.0721f);
    if (add_luma >= 0.7f)
        return 0;

    return 1;
}

// Evaluate multi-resolution Dual Kawase bloom pyramid into pFb->bloomMip[0].tex.
// Assumes std3D_BeginPostQuad() is already active and GL_DEPTH_TEST / glDepthMask are disabled.
static GLuint std3D_RunBloomPyramid(std3DFramebuffer* pFb)
{
    static const float kBloomWeights[STD3D_BLOOM_LEVELS] = {1.00f, 0.85f, 0.75f, 0.65f, 0.50f, 0.35f};
    int nLevels = pFb ? pFb->numBloomLevels : 0;
    if (nLevels <= 0)
        return 0;

    glDisable(GL_BLEND);

    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, pFb->tex1);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);

    // 1. Progressive 5-tap Dual Kawase 4x4 tent downsample chain across all active pyramid octaves.
    for (int lvl = 0; lvl < nLevels; lvl++)
    {
        GLuint srcTex = (lvl == 0) ? pFb->tex1 : pFb->bloomMip[lvl - 1].tex;
        int32_t srcW = (lvl == 0) ? pFb->w : pFb->bloomMip[lvl - 1].w;
        int32_t srcH = (lvl == 0) ? pFb->h : pFb->bloomMip[lvl - 1].h;
        float halfTexelX = 0.5f / (float)(srcW > 0 ? srcW : 1);
        float halfTexelY = 0.5f / (float)(srcH > 0 ? srcH : 1);
        float scale = (nLevels == 1) ? kBloomWeights[0] : 1.0f;
        std3D_DrawPostPass(&std3D_blurKawaseDownStage, &pFb->bloomMip[lvl], srcTex, 0, 0, halfTexelX, halfTexelY, scale);
    }

    if (nLevels == 1)
        return pFb->bloomMip[0].tex;

    // 2. Progressive 8-tap Dual Kawase tent upsample-combine directly onto bloomMip[lvl]
    // using hardware GL_ONE / GL_CONSTANT_COLOR blending (avoids bloomTemp[] FBOs and second texture reads).
    glEnable(GL_BLEND);
    glBlendEquation(GL_FUNC_ADD);
    glBlendFunc(GL_ONE, GL_CONSTANT_COLOR);

    for (int lvl = nLevels - 2; lvl >= 0; lvl--)
    {
        const std3DIntermediateFbo* pCoarse = &pFb->bloomMip[lvl + 1];
        float halfTexelX = 0.5f / (float)(pCoarse->w > 0 ? pCoarse->w : 1);
        float halfTexelY = 0.5f / (float)(pCoarse->h > 0 ? pCoarse->h : 1);
        float coarseScale = (lvl == nLevels - 2) ? kBloomWeights[lvl + 1] : 1.0f;
        float fineWeight = kBloomWeights[lvl];
        glBlendColor(fineWeight, fineWeight, fineWeight, 1.0f);
        std3D_DrawPostPass(&std3D_blurKawaseUpStage, &pFb->bloomMip[lvl], pCoarse->tex, 0, 0, halfTexelX, halfTexelY, coarseScale);
    }

    return pFb->bloomMip[0].tex;
}

// Added: resolve an offscreen sub-canvas FBO (albedo + emissive + optional bloom) into pFb->characterPreview
// with premultiplied alpha so it can be composited cleanly onto any menu background.
static void std3D_ResolveOffscreenFb(std3DFramebuffer* pFb, int32_t logicalW)
{
    (void)logicalW;
    if (!pFb || !pFb->fbo || pFb->w <= 0 || pFb->h <= 0)
        return;

    pFb->characterPreviewReady = 0;
    std3DIntermediateFbo* preview = &pFb->characterPreview;
    if (!preview->fbo || preview->w != pFb->w || preview->h != pFb->h)
    {
        if (preview->fbo)
            std3D_deleteIntermediateFbo(preview);

        std3D_generateIntermediateFbo(pFb->w, pFb->h, preview, STD3D_FBO_FMT_RGBA8);
        glBindFramebuffer(GL_FRAMEBUFFER, preview->fbo);
        if (!preview->fbo || !preview->tex || glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
        {
            std3D_deleteIntermediateFbo(preview);
            memset(preview, 0, sizeof(*preview));
            glBindFramebuffer(GL_FRAMEBUFFER, 0);
            return;
        }
    }

    glDisable(GL_DEPTH_TEST);
    glDepthMask(GL_FALSE);
    glDepthFunc(GL_ALWAYS);
    std3D_BeginPostQuad();

    int draw_bloom = jkPlayer_enableBloom && (pFb->enable_extra & 1);
    GLuint bloomTex = draw_bloom ? std3D_RunBloomPyramid(pFb) : 0;

    glEnable(GL_BLEND);
    glBlendEquation(GL_FUNC_ADD);
    glBindFramebuffer(GL_FRAMEBUFFER, preview->fbo);
    glViewport(0, 0, preview->w, preview->h);

    glClearColor(0.0f, 0.0f, 0.0f, 0.0f);
    glClear(GL_COLOR_BUFFER_BIT);

    GLint gameplayFilter = jkPlayer_bNearestGameplay ? GL_NEAREST : GL_LINEAR;
    glBlendFuncSeparate(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA, GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, pFb->tex0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, gameplayFilter);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, gameplayFilter);
    std3D_DrawPostPass(&std3D_texFboStage, preview, pFb->tex0, 0, 0, 1.0f, 1.0f, jkPlayer_gamma);

    glBlendFuncSeparate(GL_ONE, GL_ONE, GL_ZERO, GL_ONE);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, pFb->tex1);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, gameplayFilter);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, gameplayFilter);
    if (bloomTex)
        std3D_DrawPostPass(&std3D_texFboAddStage, preview, pFb->tex1, bloomTex, 0, 1.0f, 1.25f, jkPlayer_gamma);
    else
        std3D_DrawPostPass(&std3D_texFboStage, preview, pFb->tex1, 0, 0, 1.0f, 1.0f, jkPlayer_gamma);

    std3D_EndPostQuad();
    glDepthMask(GL_TRUE);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    pFb->characterPreviewReady = 1;
}

void std3D_DrawSceneFbo()
{
    glDisable(GL_DEPTH_TEST);
    glDepthMask(GL_FALSE);
    glBlendEquation(GL_FUNC_ADD);

    int presentW = 640, presentH = 480;
    stdDisplay_GetPresentSize(&presentW, &presentH);
    std3DIntermediateFbo* sceneOutput = &std3D_pFb->window;
    glBindFramebuffer(GL_FRAMEBUFFER, sceneOutput->fbo);
    glViewport(0, 0, presentW, presentH);
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);

    if (!jkGame_isDDraw)
    {
        glEnable(GL_BLEND);
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
        glDepthMask(GL_TRUE);
        return;
    }

    int draw_ssao = std3D_ShouldDrawSSAO(std3D_pFb);
    int draw_bloom = jkPlayer_enableBloom && (std3D_pFb->enable_extra & 1);

#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) {
        std3D_probeDrawBloom = draw_bloom;
        std3D_probeDrawSSAO = draw_ssao;
    }
#endif

    GLint gameplayFilter = jkPlayer_bNearestGameplay ? GL_NEAREST : GL_LINEAR;
    glDepthFunc(GL_ALWAYS);
    std3D_BeginPostQuad();

    if (!draw_ssao)
    {
        glDisable(GL_BLEND);
        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, std3D_pFb->tex0);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, gameplayFilter);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, gameplayFilter);
        std3D_DrawPostPass(&std3D_texFboStage, sceneOutput, std3D_pFb->tex0, 0, 0, 1.0f, 1.0f, jkPlayer_gamma);
    }
    else
    {
        float invFullW = 1.0f / (float)(std3D_pFb->w > 0 ? std3D_pFb->w : 1);
        float invFullH = 1.0f / (float)(std3D_pFb->h > 0 ? std3D_pFb->h : 1);
        if (!std3D_pFb->bWorldSsaoComputed)
        {
            glDisable(GL_BLEND);
            std3D_DrawPostPass(&std3D_ssaoStage, &std3D_pFb->ssaoBlur1, std3D_pFb->depthTex, std3D_pFb->tex2, tiledrand_texture, invFullW, 0.0f, invFullH);
        }
        else if (std3D_pFb->bPovDrawnAfterClear)
        {
            // Overlay POV weapon SSAO onto the pre-Z-clear world SSAO buffer where depthTex < 0.5.
            glEnable(GL_BLEND);
            glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
            std3D_DrawPostPass(&std3D_ssaoStage, &std3D_pFb->ssaoBlur1, std3D_pFb->depthTex, std3D_pFb->tex2, tiledrand_texture, invFullW, 1.0f, invFullH);
        }

        // 2-pass separable 9-tap H + V Gaussian blur on half-res R8 SSAO buffer
        glDisable(GL_BLEND);
        float invBlurW = 1.0f / (float)(std3D_pFb->ssaoBlurTemp.iw > 0 ? std3D_pFb->ssaoBlurTemp.iw : 1);
        float invBlurH = 1.0f / (float)(std3D_pFb->ssaoBlur2.ih > 0 ? std3D_pFb->ssaoBlur2.ih : 1);
        std3D_DrawPostPass(&std3D_blurGaussStage, &std3D_pFb->ssaoBlurTemp, std3D_pFb->ssaoBlur1.tex, 0, 0, invBlurW, 0.0f, 1.0f);
        std3D_DrawPostPass(&std3D_blurGaussStage, &std3D_pFb->ssaoBlur2, std3D_pFb->ssaoBlurTemp.tex, 0, 0, 0.0f, invBlurH, 1.0f);

        glActiveTexture(GL_TEXTURE0 + 1);
        glBindTexture(GL_TEXTURE_2D, std3D_pFb->tex0);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, gameplayFilter);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, gameplayFilter);
        std3D_DrawPostPass(&std3D_ssaoMixStage, sceneOutput, std3D_pFb->ssaoBlur2.tex, std3D_pFb->tex0, 0, 0.0f, 0.0f, jkPlayer_gamma);
    }

    GLuint bloomTex = draw_bloom ? std3D_RunBloomPyramid(std3D_pFb) : 0;

    glEnable(GL_BLEND);
    glBlendFunc(GL_ONE, GL_ONE);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, std3D_pFb->tex1);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, gameplayFilter);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, gameplayFilter);
    if (bloomTex)
        std3D_DrawPostPass(&std3D_texFboAddStage, sceneOutput, std3D_pFb->tex1, bloomTex, 0, 1.0f, 1.25f, jkPlayer_gamma);
    else
        std3D_DrawPostPass(&std3D_texFboStage, sceneOutput, std3D_pFb->tex1, 0, 0, 1.0f, 1.0f, jkPlayer_gamma);

    std3D_EndPostQuad();
    glDepthMask(GL_TRUE);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
}

static void std3D_BindTexUnits(rdDDrawSurface* tex)
{
    if (!tex)
    {
        glActiveTexture(GL_TEXTURE0 + 3);
        glBindTexture(GL_TEXTURE_2D, blank_tex);
        glActiveTexture(GL_TEXTURE0 + 4);
        glBindTexture(GL_TEXTURE_2D, blank_tex);
        glActiveTexture(GL_TEXTURE0 + 0);
        glBindTexture(GL_TEXTURE_2D, blank_tex_white);
        return;
    }

    glActiveTexture(GL_TEXTURE0 + 3);
    glBindTexture(GL_TEXTURE_2D, tex->emissive_texture_id ? tex->emissive_texture_id : blank_tex);
    glActiveTexture(GL_TEXTURE0 + 4);
    glBindTexture(GL_TEXTURE_2D, tex->displacement_texture_id ? tex->displacement_texture_id : blank_tex);
    glActiveTexture(GL_TEXTURE0 + 0);
    glBindTexture(GL_TEXTURE_2D, tex->texture_id ? tex->texture_id : blank_tex_white);
}

static void std3D_ApplyTexUniforms(const std3DDefaultProgram* pProg, const rdDDrawSurface* tex)
{
    if (!tex)
    {
        glUniform3f(pProg->uniform_emissiveFactor, 0.0f, 0.0f, 0.0f);
        glUniform4f(pProg->uniform_albedoFactor, 1.0f, 1.0f, 1.0f, 1.0f);
        glUniform1f(pProg->uniform_displacement_factor, 0.0f);
        glUniform1i(pProg->uniform_tex_mode, TEX_MODE_TEST);
        return;
    }

    float emissive_mult = (jkPlayer_enableBloom && !std3D_pOffscreenCanvas) ? 1.0f : 5.0f;
    glUniform3f(pProg->uniform_emissiveFactor,
        tex->emissive_factor[0] * emissive_mult,
        tex->emissive_factor[1] * emissive_mult,
        tex->emissive_factor[2] * emissive_mult);
    glUniform4f(pProg->uniform_albedoFactor,
        tex->albedo_factor[0],
        tex->albedo_factor[1],
        tex->albedo_factor[2],
        tex->albedo_factor[3]);
    glUniform1f(pProg->uniform_displacement_factor, tex->displacement_factor);

    int tex_mode;
    if (tex->texture_id == 0)
        tex_mode = TEX_MODE_TEST;
    else if (!jkPlayer_enableTextureFilter)
        tex_mode = tex->is_16bit ? TEX_MODE_16BPP : TEX_MODE_WORLDPAL;
    else
        tex_mode = tex->is_16bit ? TEX_MODE_BILINEAR_16BPP : TEX_MODE_BILINEAR;
    glUniform1i(pProg->uniform_tex_mode, tex_mode);
}

static void std3D_UploadSceneUniforms(const std3DDefaultProgram* pProg, const float d3dmat[16], float width, float height)
{
    glUniformMatrix4fv(pProg->uniform_mvp, 1, GL_FALSE, d3dmat);
    glUniform2f(pProg->uniform_iResolution, width, height);
    glUniform3f(pProg->uniform_tint, rdroid_curColorEffects.tint.x, rdroid_curColorEffects.tint.y, rdroid_curColorEffects.tint.z);
    if (rdroid_curColorEffects.filter.x || rdroid_curColorEffects.filter.y || rdroid_curColorEffects.filter.z)
        glUniform3f(pProg->uniform_filter,
            rdroid_curColorEffects.filter.x ? 1.0f : 0.25f,
            rdroid_curColorEffects.filter.y ? 1.0f : 0.25f,
            rdroid_curColorEffects.filter.z ? 1.0f : 0.25f);
    else
        glUniform3f(pProg->uniform_filter, 1.0f, 1.0f, 1.0f);
    glUniform1f(pProg->uniform_fade, rdroid_curColorEffects.fade);
    glUniform3f(pProg->uniform_add,
        (float)rdroid_curColorEffects.add.x / 255.0f,
        (float)rdroid_curColorEffects.add.y / 255.0f,
        (float)rdroid_curColorEffects.add.z / 255.0f);
    glUniform1f(pProg->uniform_light_mult, std3D_pOffscreenCanvas ? 0.85f : (jkPlayer_enableBloom ? 0.9f : 0.85f));
    glUniform3f(pProg->uniform_saberRgbColor, jkSaber_rgbRed, jkSaber_rgbGreen, jkSaber_rgbBlue);
}

static inline int std3D_BatchNeedsAlphaDiscard(const rdDDrawSurface* tex, int flags)
{
    // Fragment discard is only needed for depth-writing alpha-cutout / transparent draws.
    return ((flags & 0x1000) != 0) && (((flags & 0x600) != 0) || (tex != NULL && tex->has_alpha));
}

static inline int std3D_BatchNeedsBlend(const rdDDrawSurface* tex, int flags)
{
    return ((flags & 0x600) != 0) || (tex != NULL && tex->has_alpha);
}

static inline int std3D_BlendModeForFlags(int flags)
{
    if (flags & 0x600)
        return (flags & 0x200) ? D3DBLEND_INVSRCALPHA : D3DBLEND_SRCALPHA;
    return D3DBLEND_ONE;
}

void std3D_DrawRenderList()
{
    if (Main_bHeadless) return;
    if (!GL_tmpTrisAmt)
    {
        std3D_ResetRenderList();
        return;
    }

    if (std3D_pFb->bWorldSsaoComputed)
        std3D_pFb->bPovDrawnAfterClear = 1;

    glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->fbo);
    glEnable(GL_DEPTH_TEST);

    D3DVERTEX* vertexes = GL_tmpVertices;

    int surfW = 640, surfH = 480;
    Video_GetActiveCanvasSurfaceSize(&surfW, &surfH);
    float internalWidth = (float)surfW;
    float internalHeight = (float)surfH;

    if (std3D_pOffscreenCanvas) {
        internalWidth = (float)std3D_offscreenCanvasW;
        internalHeight = (float)std3D_offscreenCanvasH;
    }

    double scaleX = 1.0 / ((double)internalWidth / 2.0);
    double scaleY = 1.0 / ((double)internalHeight / 2.0);
    float width = (float)std3D_pFb->w;
    float height = (float)std3D_pFb->h;

    float shift_add_x = 0.0f;
    float shift_add_y = 0.0f;
    if (std3D_pOffscreenCanvas) {
        shift_add_x = -(float)(std3D_pOffscreenCanvas->xStart * scaleX);
        shift_add_y = (float)(std3D_pOffscreenCanvas->yStart * scaleY);
    }

    float d3dmat[16] = {
        (float)scaleX, 0.0f, 0.0f, 0.0f,
        0.0f, (float)(-scaleY), 0.0f, 0.0f,
        0.0f, 0.0f, 1.0f, 0.0f,
        (float)(-(internalWidth / 2.0f) * scaleX + shift_add_x),
        (float)((internalHeight / 2.0f) * scaleY + shift_add_y),
        (float)((!rdCamera_g_pCurCamera || rdCamera_g_pCurCamera->projectType == rdCameraProjectType_Perspective) ? -1.0f : 1.0f),
        1.0f
    };

    glViewport(0, 0, (GLsizei)width, (GLsizei)height);

    glBindBuffer(GL_ARRAY_BUFFER, world_vbo_all);
    glBufferData(GL_ARRAY_BUFFER, GL_tmpVerticesAmt * sizeof(D3DVERTEX), vertexes, GL_STREAM_DRAW);

    glActiveTexture(GL_TEXTURE0 + 4);
    glBindTexture(GL_TEXTURE_2D, blank_tex);
    glActiveTexture(GL_TEXTURE0 + 3);
    glBindTexture(GL_TEXTURE_2D, blank_tex);
    glActiveTexture(GL_TEXTURE0 + 2);
    glBindTexture(GL_TEXTURE_2D, worldpal_lights_texture);
    glActiveTexture(GL_TEXTURE0 + 1);
    glBindTexture(GL_TEXTURE_2D, worldpal_texture);
    glActiveTexture(GL_TEXTURE0 + 0);
    glBindTexture(GL_TEXTURE_2D, blank_tex_white);

    rdTri* tris = GL_tmpTris;
    for (size_t j = 0; j < GL_tmpTrisAmt; j++)
    {
        world_data_elements[(j * 3) + 0] = tris[j].v1;
        world_data_elements[(j * 3) + 1] = tris[j].v2;
        world_data_elements[(j * 3) + 2] = tris[j].v3;
    }

    glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, world_ibo_triangle);
    glBufferData(GL_ELEMENT_ARRAY_BUFFER, GL_tmpTrisAmt * 3 * sizeof(GLushort), world_data_elements, GL_STREAM_DRAW);

    const std3DDefaultProgram* pCurProg = NULL;
    int progSceneSynced[2] = {0, 0};
    rdDDrawSurface* curTex = NULL;
    int hasBoundTex = 0;
    int curFlags = 0;
    int hasBoundFlags = 0;
    int curBlendEnabled = -1;
    int curWriteNormals = -1;
    size_t batchStart = 0;

    for (size_t j = 0; j <= GL_tmpTrisAmt; j++)
    {
        if (j > 0 && (j == GL_tmpTrisAmt || tris[j].texture != curTex || tris[j].flags != curFlags))
        {
            size_t num_tris_batch = j - batchStart;
            if (num_tris_batch > 0)
            {
                glDrawElements(GL_TRIANGLES, (GLsizei)(num_tris_batch * 3), GL_UNSIGNED_SHORT,
                    (GLvoid*)(batchStart * 3 * sizeof(GLushort)));
            }
            if (j == GL_tmpTrisAmt)
                break;
            batchStart = j;
        }

        if (j > batchStart)
            continue;

        rdDDrawSurface* tex = tris[j].texture;
        int flags = tris[j].flags;
        test_idk = tex;

        int useAlphaDiscard = std3D_BatchNeedsAlphaDiscard(tex, flags);
        const std3DDefaultProgram* pWantProg = useAlphaDiscard ? &std3D_progDefaultAlphaDiscard : &std3D_progDefault;
        int progChanged = (pWantProg != pCurProg);
        if (progChanged)
        {
            pCurProg = pWantProg;
            glUseProgram(pCurProg->program);
            if (!progSceneSynced[useAlphaDiscard])
            {
                std3D_UploadSceneUniforms(pCurProg, d3dmat, width, height);
                progSceneSynced[useAlphaDiscard] = 1;
            }
        }

        if (!hasBoundTex || tex != curTex)
        {
            std3D_BindTexUnits(tex);
            std3D_ApplyTexUniforms(pCurProg, tex);
        }
        else if (progChanged)
        {
            std3D_ApplyTexUniforms(pCurProg, tex);
        }

        int changedFlags = hasBoundFlags ? (curFlags ^ flags) : ~0;

        if (progChanged || (changedFlags & RD_TRI_FLAG_SABER_RGB))
        {
            glUniform1i(pCurProg->uniform_saberRgbEnabled, (flags & RD_TRI_FLAG_SABER_RGB) ? 1 : 0);
        }

        if (progChanged || (changedFlags & 0x600))
        {
            glUniform1i(pCurProg->uniform_blend_mode, std3D_BlendModeForFlags(flags));
        }

        int wantBlend = std3D_BatchNeedsBlend(tex, flags);
        int blendJustEnabled = (wantBlend && curBlendEnabled != 1);
        if (wantBlend != curBlendEnabled)
        {
            if (wantBlend)
                glEnable(GL_BLEND);
            else
                glDisable(GL_BLEND);
            curBlendEnabled = wantBlend;
        }
        if (wantBlend && (!hasBoundFlags || (changedFlags & 0x600) || blendJustEnabled))
        {
            if (flags & 0x600)
                glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
            else
                glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
        }

        if (!hasBoundFlags || (changedFlags & 0x800))
        {
            glDepthFunc((flags & 0x800) ? GL_LESS : GL_ALWAYS);
        }

        int writeDepth = (flags & 0x1000) != 0;
        if (!hasBoundFlags || (changedFlags & 0x1000))
        {
            glDepthMask(writeDepth ? GL_TRUE : GL_FALSE);
        }
        if (writeDepth != curWriteNormals)
        {
            std3D_SetSceneDrawBuffers(writeDepth);
            curWriteNormals = writeDepth;
        }

        if (!hasBoundFlags || (changedFlags & 0x10000))
        {
            glCullFace((flags & 0x10000) ? GL_BACK : GL_FRONT);
        }

        curTex = tex;
        curFlags = flags;
        hasBoundTex = 1;
        hasBoundFlags = 1;
    }

    last_tex = curTex;
    last_flags = curFlags;

    glEnable(GL_BLEND);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glDepthMask(GL_TRUE);
    std3D_SetSceneDrawBuffers(1);
    glBindTexture(GL_TEXTURE_2D, worldpal_texture);
    glCullFace(GL_FRONT);

    std3D_ResetRenderList();
}

int std3D_SetCurrentPalette(rdColor24 *a1, int a2)
{
    return 1;
}

void std3D_GetValidDimension(unsigned int inW, unsigned int inH, unsigned int *outW, unsigned int *outH)
{
    // TODO hack for JKE? I don't know what they're doing
    *outW = inW > 256 ? 256 : inW;
    *outH = inH > 256 ? 256 : inH;
}

int std3D_DrawOverlay()
{
    return 1;
}

void std3D_UnloadAllTextures()
{
#ifndef SDL2_RENDER
    if (!Main_bHeadless) {
        glDeleteTextures(std3D_loadedTexturesAmt, std3D_aLoadedTextures);
    }
    std3D_loadedTexturesAmt = 0;
    std3D_occupiedTextureSlots = 0;
#else
    std3D_UpdateSettings();
#endif
}

void std3D_AddRenderListTris(rdTri *tris, unsigned int num_tris)
{
    if (Main_bHeadless) return;

    if (GL_tmpTrisAmt + num_tris > STD3D_MAX_TRIS)
    {
        return;
    }
    
    memcpy(&GL_tmpTris[GL_tmpTrisAmt], tris, sizeof(rdTri) * num_tris);
    
    GL_tmpTrisAmt += num_tris;
}

void std3D_AddRenderListLines(rdLine* lines, uint32_t num_lines)
{
    if (Main_bHeadless) return;

    if (GL_tmpLinesAmt + num_lines > STD3D_MAX_VERTICES)
    {
        return;
    }
    
    memcpy(&GL_tmpLines[GL_tmpLinesAmt], lines, sizeof(rdLine) * num_lines);
    GL_tmpLinesAmt += num_lines;
}

int std3D_AddRenderListVertices(D3DVERTEX *aVertices, int count)
{
    if (Main_bHeadless) return 1;

    if (GL_tmpVerticesAmt + count >= STD3D_MAX_VERTICES)
    {
        return 0;
    }
    
    memcpy(&GL_tmpVertices[GL_tmpVerticesAmt], aVertices, sizeof(D3DVERTEX) * count);
    
    GL_tmpVerticesAmt += count;
    
    return 1;
}

void std3D_AddRenderListUITris(rdUITri *tris, unsigned int num_tris)
{
    if (Main_bHeadless) return;

    if (GL_tmpUITrisAmt + num_tris > STD3D_MAX_TRIS)
    {
        return;
    }
    
    memcpy(&GL_tmpUITris[GL_tmpUITrisAmt], tris, sizeof(rdUITri) * num_tris);
    
    GL_tmpUITrisAmt += num_tris;
}

int std3D_ClearZBuffer()
{
    // Headless startup does not initialize a framebuffer or retain a GL context.
    if (Main_bHeadless) return 1;

#ifdef RDRASTER_SW_ZBUFFER
    // the software rasterizer keeps its own depth buffer; clear it on the same hook JK uses
    // (scene start + the POV weapon's clear) so the software path stays in lockstep with the HW one.
    rdZRaster_ClearZBuffer();
#endif
    if (!has_initted || !std3D_pFb || !std3D_pFb->fbo)
        return 1;

    // jkPlayer_DrawPov clears Z after sithDrawScene so the POV weapon renders in front of walls.
    // Evaluate world SSAO from depthTex before clearing Z so the single depth texture serves both
    // the 3D world and the POV weapon without a separate position G-buffer.
    if (std3D_bSceneFboActive && !std3D_pOffscreenCanvas && rdroid_curAcceleration > 0)
    {
        if (GL_tmpTrisAmt > 0)
            std3D_DrawRenderList();

        if (rendered_tris > 0 && !std3D_pFb->bWorldSsaoComputed && std3D_ShouldDrawSSAO(std3D_pFb))
        {
            glDisable(GL_BLEND);
            glDisable(GL_DEPTH_TEST);
            glDepthMask(GL_FALSE);
            glCullFace(GL_FRONT);
            std3D_DisableWorldVboAttribs();
            float invFullW = 1.0f / (float)(std3D_pFb->w > 0 ? std3D_pFb->w : 1);
            float invFullH = 1.0f / (float)(std3D_pFb->h > 0 ? std3D_pFb->h : 1);
            std3D_DrawSimpleTex(&std3D_ssaoStage, &std3D_pFb->ssaoBlur1, std3D_pFb->depthTex, std3D_pFb->tex2, tiledrand_texture, invFullW, 0.0f, invFullH, 0);

            std3D_BindWorldVboAttribs();

            glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->fbo);
            std3D_SetSceneDrawBuffers(1);
            glViewport(0, 0, std3D_pFb->w, std3D_pFb->h);
            glEnable(GL_DEPTH_TEST);
            glEnable(GL_CULL_FACE);
            glCullFace(GL_FRONT);
            glDepthFunc(GL_LESS);
            glEnable(GL_BLEND);
            glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);

            std3D_pFb->bWorldSsaoComputed = 1;
            std3D_pFb->bPovDrawnAfterClear = 0;
        }
    }

    glDepthMask(GL_TRUE);
    glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->fbo);
    glClear(GL_DEPTH_BUFFER_BIT);
    return 1;
}

int std3D_AddToTextureCache(tVBuffer *vbuf, rdDDrawSurface *texture, int is_alpha_tex, int no_alpha)
{
    if (Main_bHeadless) return 1;
    if (!has_initted) return 0;
    if (!vbuf || !texture) return 1;
    if (texture->texture_loaded) return 1;

    const size_t slot = std3D_FindTextureCacheSlot();
    if (slot >= STD3D_MAX_TEXTURES) {
        stdPlatform_Printf("ERROR: Texture cache exhausted!! Ask ShinyQuagsire to increase the size.\n");
        return 1;
    }
    //printf("Add to texture cache\n");

    uint8_t* image_8bpp = (uint8_t*)stdDisplay_VBufferGetPixels(vbuf);
    uint16_t* image_16bpp = (uint16_t*)image_8bpp;
    if (!image_8bpp)
        return 1;
    GLuint image_texture;
    glGenTextures(1, &image_texture);
    uint8_t* pal = (uint8_t*)vbuf->palette;
    
    uint32_t width, height;
    width = vbuf->format.width;
    height = vbuf->format.height;
    uint32_t rowPixels = vbuf->format.rowSize / (vbuf->format.format.is16bit ? 2 : 1);
    if (rowPixels < width)
        rowPixels = width;

    glBindTexture(GL_TEXTURE_2D, image_texture);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_REPEAT);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_REPEAT);
    glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
    glPixelStorei(GL_UNPACK_ROW_LENGTH, (GLint)rowPixels);
    //glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
    //glPixelStorei(GL_PACK_ALIGNMENT, 1);

    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);

    if (jkPlayer_enableTextureFilter && texture->is_16bit)
    {
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    }
    else
    {
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    }

    if (vbuf->format.format.is16bit)
    {
        texture->is_16bit = 1;
        texture->has_alpha = is_alpha_tex ? 1 : 0;
#if 1
        if (!is_alpha_tex)
            glTexImage2D(GL_TEXTURE_2D, 0, GL_RGB8, width, height, 0,  GL_RGB, GL_UNSIGNED_SHORT_5_6_5_REV, image_8bpp);
        else
            glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, width, height, 0,  GL_RGBA, GL_UNSIGNED_SHORT_1_5_5_5_REV, image_8bpp);
#endif

#ifdef __NOTDEF_FORMAT_CONVERSION
        void* image_data = malloc(width*height*4);
    
        for (int j = 0; j < height; j++)
        {
            for (int i = 0; i < width; i++)
            {
                uint32_t index = (i*height) + j;
                uint32_t val_rgba = 0x00000000;
                
                uint16_t val = image_16bpp[index];
                if (!is_alpha_tex) // RGB565
                {
                    uint8_t val_a1 = 1;
                    uint8_t val_r5 = (val >> 11) & 0x1F;
                    uint8_t val_g6 = (val >> 5) & 0x3F;
                    uint8_t val_b5 = (val >> 0) & 0x1F;

                    uint8_t val_a8 = val_a1 ? 0xFF : 0x0;
                    uint8_t val_r8 = ( val_r5 * 527 + 23 ) >> 6;
                    uint8_t val_g8 = ( val_g6 * 259 + 33 ) >> 6;
                    uint8_t val_b8 = ( val_b5 * 527 + 23 ) >> 6;

#ifdef __NOTDEF_TRANSPARENT_BLACK
                    uint8_t transparent_r8 = (vbuf->transparent_color >> 16) & 0xFF;
                    uint8_t transparent_g8 = (vbuf->transparent_color >> 8) & 0xFF;
                    uint8_t transparent_b8 = (vbuf->transparent_color >> 0) & 0xFF;

                    if (val_r8 == transparent_r8 && val_g8 == transparent_g8 && val_b8 == transparent_b8) {
                        val_a1 = 0;
                    }
#endif // __NOTDEF_TRANSPARENT_BLACK

                    val_rgba |= (val_a8 << 24);
                    val_rgba |= (val_b8 << 16);
                    val_rgba |= (val_g8 << 8);
                    val_rgba |= (val_r8 << 0);
                }
                else // RGB1555
                {
                    uint8_t val_a1 = (val >> 15);
                    uint8_t val_r5 = (val >> 10) & 0x1F;
                    uint8_t val_g5 = (val >> 5) & 0x1F;
                    uint8_t val_b5 = (val >> 0) & 0x1F;

                    uint8_t val_a8 = val_a1 ? 0xFF : 0x0;
                    uint8_t val_r8 = val_a8 ? (( val_r5 * 527 + 23 ) >> 6) : 0;
                    uint8_t val_g8 = val_a8 ? (( val_g5 * 527 + 23 ) >> 6) : 0;
                    uint8_t val_b8 = val_a8 ? (( val_b5 * 527 + 23 ) >> 6) : 0;

                    val_rgba |= (val_a8 << 24);
                    val_rgba |= (val_b8 << 16);
                    val_rgba |= (val_g8 << 8);
                    val_rgba |= (val_r8 << 0);
                }
                    
                *(uint32_t*)(image_data + index*4) = val_rgba;
            }
        }
        
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, width, height, 0, GL_BGRA, GL_UNSIGNED_BYTE, image_data);

        texture->pDataDepthConverted = image_data;
#endif // __NOTDEF_FORMAT_CONVERSION
    }
    else {
#if 0
        void* image_data = malloc(width*height*4);
    
        for (int j = 0; j < height; j++)
        {
            for (int i = 0; i < width; i++)
            {
                uint32_t index = (i*height) + j;
                uint32_t val_rgba = 0xFF000000;
                
                if (pal)
                {
                    uint8_t val = image_8bpp[index];
                    val_rgba |= (pal[(val * 3) + 2] << 16);
                    val_rgba |= (pal[(val * 3) + 1] << 8);
                    val_rgba |= (pal[(val * 3) + 0] << 0);
                }
                else
                {
                    uint8_t val = image_8bpp[index];
                    rdColor24* pal_master = (rdColor24*)sithWorld_g_pCurrentWorld->colormaps->colors;//stdDisplay_gammaPalette;
                    rdColor24* color = &pal_master[val];
                    val_rgba |= (color->r << 16);
                    val_rgba |= (color->g << 8);
                    val_rgba |= (color->b << 0);
                }
                
                *(uint32_t*)(image_data + index*4) = val_rgba;
            }
        }
        
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, image_data);

        texture->pDataDepthConverted = image_data;
#endif
        texture->is_16bit = 0;
        texture->has_alpha = 0;
        glTexImage2D(GL_TEXTURE_2D, 0, GL_R8, width, height, 0, GL_RED, GL_UNSIGNED_BYTE, image_8bpp);

        texture->pDataDepthConverted = NULL;
    }
    glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    glPixelStorei(GL_UNPACK_ALIGNMENT, 4);

    
    std3D_StoreTextureCacheSlot(slot, texture, image_texture, vbuf);
    /*ext->surfacebuf = image_data;
    ext->surfacetex = image_texture;
    ext->surfacepaltex = pal_texture;*/
    
    texture->texture_id = image_texture;
    texture->emissive_texture_id = 0;
    texture->displacement_texture_id = 0;
    texture->texture_loaded = 1;
    texture->emissive_factor[0] = 0.0;
    texture->emissive_factor[1] = 0.0;
    texture->emissive_factor[2] = 0.0;
    texture->albedo_factor[0] = 1.0;
    texture->albedo_factor[1] = 1.0;
    texture->albedo_factor[2] = 1.0;
    texture->albedo_factor[3] = 1.0;
    texture->displacement_factor = 0.0;
    texture->albedo_data = NULL;
    texture->displacement_data = NULL;
    texture->emissive_data = NULL;

    glBindTexture(GL_TEXTURE_2D, blank_tex);
    
    return 1;
}

int std3D_GetBitmapCacheIdx()
{
    for (int i = 0; i < STD3D_MAX_TEXTURES; i++)
    {
        if (!std3D_aUIBitmaps[i]) {
            return i;
        }
    }
    return -1;
}

int std3D_AddBitmapToTextureCache(stdBitmap *texture, int mipIdx, int is_alpha_tex, int no_alpha)
{
    if (Main_bHeadless) return 1;
    if (!has_initted) return 0;
    if (!texture) return 1;
    if (mipIdx >= texture->numMips) return 1;
    if (!texture->abLoadedToGPU || texture->abLoadedToGPU[mipIdx]) return 1;

    tVBuffer *vbuf = texture->mipSurfaces[mipIdx];
     if (!vbuf) return 1;

    int cacheIdx = std3D_GetBitmapCacheIdx();
    if (cacheIdx < 0) {
        stdPlatform_Printf("ERROR: Texture cache exhausted!! Ask ShinyQuagsire to increase the size.\n");
        return 1;
    }
    //printf("Add to texture cache\n");
    
    uint8_t* image_8bpp = (uint8_t*)stdDisplay_VBufferGetPixels(vbuf);
    uint16_t* image_16bpp = (uint16_t*)image_8bpp;
    if (!image_8bpp)
        return 1;
    GLuint image_texture;
    glGenTextures(1, &image_texture);
    uint8_t* pal = (uint8_t*)vbuf->palette;
    
    uint32_t width, height;
    width = vbuf->format.width;
    height = vbuf->format.height;

    glBindTexture(GL_TEXTURE_2D, image_texture);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    //glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
    //glPixelStorei(GL_PACK_ALIGNMENT, 1);

    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);

    /*if (jkPlayer_enableTextureFilter && texture->is_16bit)
    {
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    }
    else*/
    {
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    }

    if (vbuf->format.format.is16bit || texture->format.bpp == 16)
    {
        texture->is_16bit = 1;

#if 0
        if (!is_alpha_tex)
            glTexImage2D(GL_TEXTURE_2D, 0, GL_RGB8, width, height, 0,  GL_RGB, GL_UNSIGNED_SHORT_5_6_5, image_8bpp);
        else
            glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, width, height, 0,  GL_RGBA, GL_UNSIGNED_SHORT_5_5_5_1, image_8bpp);
#endif
        uint32_t tex_width, tex_height, tex_row_stride;
        uint32_t row_stride = vbuf->format.rowSize / 2;
        tex_width = width;//vbuf->format.rowSize / 2;
        tex_height = height;
        tex_row_stride = width;

        void* image_data = malloc(tex_width*tex_height*4);
        memset(image_data, 0, tex_width*tex_height*4);
    
        //uint32_t index = 0;
        for (int j = 0; j < height; j++)
        {
            for (int i = 0; i < width; i++)
            {
                uint32_t index = (j*row_stride) + i;
                uint32_t tex_index = (j*tex_row_stride) + i;
                uint32_t val_rgba = 0x00000000;
                
                uint16_t val = image_16bpp[index];
                if (vbuf->format.format.r_bits == 5 && vbuf->format.format.g_bits == 6 && vbuf->format.format.b_bits == 5) // RGB565
                {
                    uint8_t val_a1 = 1;
                    uint8_t val_r5 = (val >> 11) & 0x1F;
                    uint8_t val_g6 = (val >> 5) & 0x3F;
                    uint8_t val_b5 = (val >> 0) & 0x1F;

                    uint8_t val_a8 = val_a1 ? 0xFF : 0x0;
                    uint8_t val_r8 = ( val_r5 * 527 + 23 ) >> 6;
                    uint8_t val_g8 = ( val_g6 * 259 + 33 ) >> 6;
                    uint8_t val_b8 = ( val_b5 * 527 + 23 ) >> 6;

                    //uint8_t transparent_r8 = (vbuf->transparent_color >> 16) & 0xFF;
                    //uint8_t transparent_g8 = (vbuf->transparent_color >> 8) & 0xFF;
                    //uint8_t transparent_b8 = (vbuf->transparent_color >> 0) & 0xFF;

                    uint8_t transparent_r5 = (vbuf->transparent_color >> 11) & 0x1F;
                    uint8_t transparent_g6 = (vbuf->transparent_color >> 5) & 0x3F;
                    uint8_t transparent_b5 = (vbuf->transparent_color >> 0) & 0x1F;

                    uint8_t transparent_r8 = ( transparent_r5 * 527 + 23 ) >> 6;
                    uint8_t transparent_g8 = ( transparent_g6 * 259 + 33 ) >> 6;
                    uint8_t transparent_b8 = ( transparent_b5 * 527 + 23 ) >> 6;

                    //
                    if (vbuf->transparent_color && val_r5 == transparent_r5 && val_g6 == transparent_g6 && val_b5 == transparent_b5) {
                        val_a8 = 0;
                        val_r8 = 0;
                        val_g8 = 0;
                        val_b8 = 0;
                    }

                    val_rgba |= (val_a8 << 24);
                    val_rgba |= (val_b8 << 16);
                    val_rgba |= (val_g8 << 8);
                    val_rgba |= (val_r8 << 0);

#if 0
                    val_rgba = 0xFF000000;
                    val_rgba |= (transparent_b8 << 16);
                    val_rgba |= (transparent_g8 << 8);
                    val_rgba |= (transparent_r8 << 0);
#endif
                }
                else if (vbuf->format.format.r_bits == 5 && vbuf->format.format.g_bits == 5 && vbuf->format.format.b_bits == 5) // RGB1555
                {
                    uint8_t val_a1 = (val >> 15);
                    uint8_t val_r5 = (val >> 10) & 0x1F;
                    uint8_t val_g5 = (val >> 5) & 0x1F;
                    uint8_t val_b5 = (val >> 0) & 0x1F;

                    uint8_t val_a8 = val_a1 ? 0xFF : 0x0;
                    uint8_t val_r8 = val_a8 ? (( val_r5 * 527 + 23 ) >> 6) : 0;
                    uint8_t val_g8 = val_a8 ? (( val_g5 * 527 + 23 ) >> 6) : 0;
                    uint8_t val_b8 = val_a8 ? (( val_b5 * 527 + 23 ) >> 6) : 0;

                    uint8_t transparent_a1 = (vbuf->transparent_color >> 15) & 0x1;
                    uint8_t transparent_r5 = (vbuf->transparent_color >> 10) & 0x1F;
                    uint8_t transparent_g5 = (vbuf->transparent_color >> 5) & 0x1F;
                    uint8_t transparent_b5 = (vbuf->transparent_color >> 0) & 0x1F;

                    uint8_t transparent_r8 = ( transparent_r5 * 527 + 23 ) >> 6;
                    uint8_t transparent_g8 = ( transparent_g5 * 527 + 23 ) >> 6;
                    uint8_t transparent_b8 = ( transparent_b5 * 527 + 23 ) >> 6;

#if 0
                    //vbuf->transparent_color && 
                    if (val_a1 == transparent_a1 && val_r5 == transparent_r5 && val_g5 == transparent_g5 && val_b5 == transparent_b5) {
                        val_a8 = 0;
                        //val_r8 = 0;
                        //val_g8 = 0;
                        //val_b8 = 0;
                    }
#endif

                    val_rgba |= (val_a8 << 24);
                    val_rgba |= (val_b8 << 16);
                    val_rgba |= (val_g8 << 8);
                    val_rgba |= (val_r8 << 0);
#if 0
                    val_rgba = 0xFF000000;
                    val_rgba |= (transparent_b8 << 16);
                    val_rgba |= (transparent_g8 << 8);
                    val_rgba |= (transparent_r8 << 0);
#endif
                }
                else {
                    stdPlatform_Printf("wtf is this %u %u %u %u\n", vbuf->format.format.unk_40, vbuf->format.format.r_bits, vbuf->format.format.g_bits, vbuf->format.format.b_bits);
                }
                    
                ((uint32_t*)image_data)[tex_index] = val_rgba;
            }
        }
        
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, tex_width, tex_height, 0, GL_RGBA, GL_UNSIGNED_BYTE, image_data);

        texture->paDataDepthConverted[mipIdx] = image_data;
    }
    else {
        texture->is_16bit = 0;
#if 1
        uint32_t tex_width, tex_height, tex_row_stride;
        uint32_t row_stride = vbuf->format.rowSize;
        tex_width = width;//vbuf->format.rowSize / 2;
        tex_height = height;
        tex_row_stride = width;

        void* image_data = malloc(tex_width*tex_height*4);
        memset(image_data, 0, tex_width*tex_height*4);

        void* palette_data = texture->palette;//displaypal_data;

        if (!palette_data) 
        {
            palette_data = std3D_ui_colormap.colors;//jkGui_stdBitmaps[2]->palette;
            pal = NULL;//palette_data;
        }
        else {
            pal = NULL;//texture->palette;
        }
    
        for (int j = 0; j < height; j++)
        {
            for (int i = 0; i < width; i++)
            {
                uint32_t index = (j*row_stride) + i;
                uint32_t tex_index = (j*tex_row_stride) + i;
                uint32_t val_rgba = 0x00000000;
                
                if (pal)
                {
                    uint8_t val = image_8bpp[index];
                    val_rgba |= (pal[(val * 3) + 2] << 16);
                    val_rgba |= (pal[(val * 3) + 1] << 8);
                    val_rgba |= (pal[(val * 3) + 0] << 0);
                    val_rgba |= (0xFF << 24);

                    if (!val) {
                        val_rgba = 0;
                    }
                }
                else
                {
                    uint8_t val = image_8bpp[index];
#if 0
                    if (sithWorld_g_pCurrentWorld && sithWorld_g_pCurrentWorld->colormaps && sithWorld_g_pCurrentWorld->colormaps->colors)
                    {
                        rdColor24* pal_master = (rdColor24*)sithWorld_g_pCurrentWorld->colormaps->colors;//stdDisplay_gammaPalette;
                        rdColor24* color = &pal_master[val];
                        val_rgba |= (color->r << 16);
                        val_rgba |= (color->g << 8);
                        val_rgba |= (color->b << 0);
                        val_rgba |= (0xFF << 24);
                        stdPlatform_Printf("%x %x\n", val_rgba, val);
                    }
                    else {
                        val_rgba = 0xFFFFFFFF; // HACK
                    }
#endif

                    if (palette_data)
                    {
                        uint8_t color_r = ((uint8_t*)palette_data)[(val*3) + 0];
                        uint8_t color_g = ((uint8_t*)palette_data)[(val*3) + 1];
                        uint8_t color_b = ((uint8_t*)palette_data)[(val*3) + 2];

                        val_rgba |= (0xFF << 24);
                        val_rgba |= (color_b << 16);
                        val_rgba |= (color_g << 8);
                        val_rgba |= (color_r << 0);
                    }
                    else {
                        val_rgba = 0xFFFFFF00; // HACK
                    }
                    

                    if (!val) {
                        val_rgba = 0;
                    }
                }
                
                ((uint32_t*)image_data)[tex_index] = val_rgba;
            }
        }
        
        glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, image_data);

        texture->paDataDepthConverted[mipIdx] = image_data;
#endif
        //glTexImage2D(GL_TEXTURE_2D, 0, GL_R8, width, height, 0, GL_RED, GL_UNSIGNED_BYTE, image_8bpp);
    }
    
    std3D_aUIBitmaps[cacheIdx] = texture;
    std3D_aUITextures[cacheIdx] = image_texture;
    std3D_loadedUITexturesAmt++;
    /*ext->surfacebuf = image_data;
    ext->surfacetex = image_texture;
    ext->surfacepaltex = pal_texture;*/
    
    texture->aTextureIds[mipIdx] = image_texture;
    texture->abLoadedToGPU[mipIdx] = 1;

    glBindTexture(GL_TEXTURE_2D, blank_tex);
    
    return 1;
}

void std3D_UpdateFrameCount(rdDDrawSurface *pTexture) {
    //pTexture->frameNum = std3D_frameCount; // lol LEC bug
    std3D_RemoveTextureFromCacheList(pTexture);
    std3D_AddTextureToCacheList(pTexture);
    pTexture->frameNum = std3D_frameCount;
}
void std3D_RemoveTextureFromCacheList(rdDDrawSurface *surface) {
}
void std3D_AddTextureToCacheList(rdDDrawSurface *surface) {
}

// Added helpers
void std3D_UpdateSettings()
{
    jk_printf("Updating texture cache...\n");
    for (int i = 0; i < STD3D_MAX_TEXTURES; i++)
    {
        rdDDrawSurface* tex = std3D_aLoadedSurfaces[i];
        if (!tex) continue;

        if (!std3D_aLoadedTextures[i]) continue;
        glBindTexture(GL_TEXTURE_2D, std3D_aLoadedTextures[i]);

        if (jkPlayer_enableTextureFilter && tex->is_16bit)
        {
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        }
        else
        {
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        }

        if (tex->emissive_texture_id != 0) {
            glBindTexture(GL_TEXTURE_2D, tex->emissive_texture_id);
            
            if (jkPlayer_enableTextureFilter)
            {
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
            }
            else
            {
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
            }
        }

        if (tex->displacement_texture_id != 0) {
            glBindTexture(GL_TEXTURE_2D, tex->displacement_texture_id);
            
            if (jkPlayer_enableTextureFilter)
            {
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
            }
            else
            {
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
                glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
            }
        }
    }

#if 0
    for (int i = 0; i < STD3D_MAX_TEXTURES; i++)
    {
        if (!std3D_aUITextures[i]) continue;
        glBindTexture(GL_TEXTURE_2D, std3D_aUITextures[i]);

        if (jkPlayer_enableTextureFilter)
        {
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        }
        else
        {
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
            glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        }
        
    }
#endif

    glBindTexture(GL_TEXTURE_2D, blank_tex);
}

// Added
// Probe capture occurs after the final composite/HUD draw and before swap. The
// scene FBO alone cannot establish bloom or SSAO output.
#ifdef OPENJKDF2_ENABLE_CAPTURE
int std3D_RenderProbeCapture(const char* path, int requestedW, int requestedH, int frame)
{
#if defined(TARGET_CAN_JKGM) && !defined(TARGET_IOS) && !defined(TARGET_ANDROID) && !defined(ARCH_WASM)
    SDL_Window* probeWindow = SDL_GL_GetCurrentWindow();
    if (!Window_bRenderProbe || !probeWindow) return 0;
    int w = 0, h = 0, windowW = 0, windowH = 0;
    SDL_GetWindowSizeInPixels(probeWindow, &w, &h);
    SDL_GetWindowSize(probeWindow, &windowW, &windowH);
    if (!Window_bRenderProbe || w < 1 || h < 1 || w > 4096 || h > 2160) return 0;
    char infoPath[800];
    if (snprintf(infoPath, sizeof(infoPath), "%s.txt", path) >= sizeof(infoPath)) return 0;
    FILE* info = stdCapture_CreateOutput(infoPath);
    if (!info) return 0;
    uint8_t* pixels = malloc((size_t)w * (size_t)h * 3);
    if (!pixels) { fclose(info); remove(infoPath); return 0; }

    unsigned int priorError, captureError;
    int readOk = std3D_ReadbackRgb(std3D_windowFbo, w, h, pixels, (size_t)w * (size_t)h * 3, 1,
        &priorError, &captureError);

    int infoOk = fprintf(info, "capture=post-composite-back-buffer-before-swap\nframe=%d\nrequested_width=%d\nrequested_height=%d\ndrawable_width=%d\ndrawable_height=%d\nwindow_width=%d\nwindow_height=%d\nscene_fbo_width=%d\nscene_fbo_height=%d\nscene_fbo_extra=%d\nbloom=%d\nssao=%d\nssaa=%.9g\ntexture_filter=%d\ngamma=%.9g\nwindow_flags=%llu\ngl_vendor=%s\ngl_renderer=%s\ngl_version=%s\nprior_gl_error=%u\ncapture_gl_error=%u\n",
        frame, requestedW, requestedH, w, h, windowW, windowH,
        std3D_pFb ? std3D_pFb->w : 0, std3D_pFb ? std3D_pFb->h : 0,
        std3D_pFb ? std3D_pFb->enable_extra : 0, jkPlayer_enableBloom, jkPlayer_enableSSAO,
        (double)jkPlayer_ssaaMultiple, jkPlayer_enableTextureFilter, (double)jkPlayer_gamma,
        (unsigned long long)SDL_GetWindowFlags(probeWindow),
        (const char*)glGetString(GL_VENDOR), (const char*)glGetString(GL_RENDERER),
        (const char*)glGetString(GL_VERSION), (unsigned)priorError, (unsigned)captureError) >= 0;
    if (fprintf(info, "draw_bloom=%d\ndraw_ssao=%d\nsoftware_renderer=%d\n", std3D_probeDrawBloom, std3D_probeDrawSSAO,
#ifdef RDRASTER_SOFTWARE_RENDERER
        rdroid_bSoftwareRenderer
#else
        0
#endif
    ) < 0) infoOk = 0;
    infoOk = RenderProbe_CloseOutput(info, infoOk);
    if (!infoOk || !readOk) {
        free(pixels);
        remove(infoPath);
        return 0;
    }
    FILE* image = stdCapture_CreateOutput(path);
    int ok = image && RenderProbe_WritePng(image, w, h, pixels);
    free(pixels);
    if (!ok) {
        if (image) remove(path);
        remove(infoPath);
        return 0;
    }
    printf("RENDERPROBE_CAPTURE frame=%d drawable=%dx%d scene_fbo=%dx%d bloom=%d ssao=%d ssaa=%.9g file=%s\n", frame, w, h,
        std3D_pFb ? std3D_pFb->w : 0, std3D_pFb ? std3D_pFb->h : 0,
        jkPlayer_enableBloom, jkPlayer_enableSSAO, (double)jkPlayer_ssaaMultiple, path);
    fflush(stdout);
    return ok;
#else
    return 0;
#endif
}

#endif

#ifdef TARGET_CAN_JKGM
// Added: PNG encoding takes ~90 ms at 1440p and froze the game, so it runs on a thread
typedef struct std3D_ScreenshotJob
{
    char aPath[128];
    int w, h;
    uint8_t* pData;
} std3D_ScreenshotJob;

static int std3D_ScreenshotThread(void* pArg)
{
    std3D_ScreenshotJob* pJob = (std3D_ScreenshotJob*)pArg;
    jkgm_write_png(pJob->aPath, pJob->w, pJob->h, pJob->pData);
    free(pJob->pData);
    free(pJob);
    return 0;
}
#endif

// Fixed: read the composited window (HUD, messages, console), not the 3D scene FBO.
// Call between std3D_DrawMenu and the buffer swap (jkGame_ScreenshotFlush does).
void std3D_Screenshot(const char* pFpath)
{
#ifdef TARGET_CAN_JKGM
    int w = 0, h = 0;
    stdDisplay_GetPresentSize(&w, &h);
    size_t bytes;
    if (!std3D_ReadbackSize(w, h, &bytes)) return;

    std3D_ScreenshotJob* pJob = (std3D_ScreenshotJob*)malloc(sizeof(std3D_ScreenshotJob));
    uint8_t* data = (uint8_t*)malloc(bytes);
    if (!pJob || !data) { free(pJob); free(data); return; }
    if (!std3D_ReadbackRgb(std3D_windowFbo, w, h, data, bytes, 0, NULL, NULL)) {
        free(pJob); free(data); return;
    }

    stdString_SafeStrCopy(pJob->aPath, pFpath, sizeof(pJob->aPath));
    pJob->w = w;
    pJob->h = h;
    pJob->pData = data;
    SDL_Thread* pThread = SDL_CreateThread(std3D_ScreenshotThread, "std3D_Screenshot", pJob);
    if (pThread)
        SDL_DetachThread(pThread);
    else
        std3D_ScreenshotThread(pJob);
#endif
}

// Render-thread capture of the composed back buffer before presentation. PPM
// writing has a checked, exclusive-file contract unlike the legacy PNG helper.
#ifdef OPENJKDF2_ENABLE_CAPTURE
int std3D_CaptureInspectionFrame(void)
{
    extern SDL_Window* displayWindow;
    if (!stdCapture_IsActive() || !displayWindow || !std3D_pFb) return 0;
    int w = 0, h = 0;
    stdDisplay_GetPresentSize(&w, &h);
    if (w != stdCapture_request.width || h != stdCapture_request.height) return 0;
    size_t bytes;
    if (!std3D_ReadbackSize(w, h, &bytes)) return 0;
    uint8_t* data = (uint8_t*)malloc(bytes);
    if (!data) return 0;
    int ok = std3D_ReadbackRgb(std3D_windowFbo, w, h, data, bytes, 1, NULL, NULL);
    if (ok) ok = stdCapture_WriteRgb(data, w, h);
    free(data);
    return ok;
}

#endif

#ifdef RDRASTER_SOFTWARE_RENDERER
// Capture the presented WINDOW framebuffer (what the user actually sees, including the software
// world present + HUD overlay). The ordinary screenshot also reads the finished window.
// Used for headless verification of the software-renderer full-window present.
void std3D_ScreenshotWindow(const char* pFpath)
{
#ifdef TARGET_CAN_JKGM
    int w = 0, h = 0;
    stdDisplay_GetPresentSize(&w, &h);
    size_t bytes;
    if (!std3D_ReadbackSize(w, h, &bytes)) return;
    uint8_t* data = (uint8_t*)malloc(bytes);
    if (!data) return;
    if (!std3D_ReadbackRgb(std3D_windowFbo, w, h, data, bytes, 0, NULL, NULL)) {
        free(data); return;
    }
    // jkgm_write_png already emits rows bottom-to-top, matching glReadPixels' bottom-left origin, so
    // pass the raw buffer (no manual flip) — exactly like std3D_Screenshot.
    jkgm_write_png(pFpath, w, h, data);
    free(data);
#endif
}
#endif

int std3D_HasAlpha()
{
    return 1;
}

int std3D_HasModulateAlpha()
{
    return 1;
}

int std3D_HasAlphaFlatStippled()
{
    return 1;
}

void std3D_PurgeBitmapRefs(stdBitmap *pBitmap)
{
    if (!pBitmap)
        return;

#ifdef STD3D_SUPPORTS_HD_ASSETS
    if (pBitmap->pngTexId)
    {
        if (has_initted && !Main_bHeadless)
        {
            GLuint tex = (GLuint)pBitmap->pngTexId;
            glDeleteTextures(1, &tex);
        }
        pBitmap->pngTexId = 0;
    }
    for (size_t i = 0; i < std3D_numPngBitmaps; i++)
    {
        if (std3D_aPngBitmaps[i] == pBitmap)
        {
            std3D_aPngBitmaps[i] = std3D_aPngBitmaps[--std3D_numPngBitmaps];
            std3D_aPngBitmaps[std3D_numPngBitmaps] = NULL;
            break;
        }
    }
#endif

    for (int i = 0; i < STD3D_MAX_TEXTURES; i++)
    {
        int texId = std3D_aUITextures[i];
        stdBitmap* tex = std3D_aUIBitmaps[i];
        if (!tex) continue;
        if (tex != pBitmap) continue;

        for (int j = 0; j < tex->numMips; j++)
        {
            if (tex->aTextureIds[j] == texId) {
                std3D_PurgeUIEntry(i, j);
                break;
            }
        }
    }
}

void std3D_PurgeSurfaceRefs(rdDDrawSurface *texture)
{
    for (int i = 0; i < STD3D_MAX_TEXTURES; i++)
    {
        rdDDrawSurface* tex = std3D_aLoadedSurfaces[i];
        if (!tex) continue;
        if (tex != texture) continue;

        std3D_PurgeTextureEntry(i);
    }
}

// Release shared JKGM textures without invalidating
// other surfaces that reference the same GPU texture.
static void std3D_ReleaseSurfaceTexture(GLuint texture_id)
{
    if (!texture_id)
        return;

#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM) && !defined(RDMATERIAL_LRU_LOAD_UNLOAD)
    if (jkgm_ReleaseGpuTexture(texture_id))
        return;
#endif

    glDeleteTextures(1, &texture_id);
}

void std3D_PurgeTextureEntry(int i) {
#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)
    std3D_pendingColormap[i] = 0;
#endif
    if (std3D_aLoadedTextures[i]) {
        std3D_ReleaseSurfaceTexture(std3D_aLoadedTextures[i]);
        std3D_aLoadedTextures[i] = 0;
    }

    rdDDrawSurface* tex = std3D_aLoadedSurfaces[i];
    if (!tex) return;

    if (tex->pDataDepthConverted != NULL) {
        free(tex->pDataDepthConverted);
        tex->pDataDepthConverted = NULL;
    }

    if (tex->albedo_data != NULL) {
        //jkgm_aligned_free(tex->albedo_data);
        tex->albedo_data = NULL;
    }

    if (tex->emissive_data != NULL) {
        //jkgm_aligned_free(tex->emissive_data);
        tex->emissive_data = NULL;
    }

    if (tex->displacement_data != NULL) {
        //jkgm_aligned_free(tex->displacement_data);
        tex->displacement_data = NULL;
    }

    if (tex->emissive_texture_id != 0) {
        std3D_ReleaseSurfaceTexture(tex->emissive_texture_id);
        tex->emissive_texture_id = 0;
    }

    if (tex->displacement_texture_id != 0) {
        std3D_ReleaseSurfaceTexture(tex->displacement_texture_id);
        tex->displacement_texture_id = 0;
    }

    tex->emissive_factor[0] = 0.0;
    tex->emissive_factor[1] = 0.0;
    tex->emissive_factor[2] = 0.0;
    tex->albedo_factor[0] = 1.0;
    tex->albedo_factor[1] = 1.0;
    tex->albedo_factor[2] = 1.0;
    tex->albedo_factor[3] = 1.0;
    tex->displacement_factor = 0.0;

    tex->texture_loaded = 0;
    tex->texture_id = 0;
    tex->has_alpha = 0;

    std3D_aLoadedSurfaces[i] = NULL;
    --std3D_occupiedTextureSlots;
}

void std3D_PurgeUIEntry(int i, int idx) {
    if (std3D_aUITextures[i]) {
        glDeleteTextures(1, &std3D_aUITextures[i]);
        std3D_aUITextures[i] = 0;
    }

    stdBitmap* tex = std3D_aUIBitmaps[i];
    if (!tex) return;

    tex->abLoadedToGPU[idx] = 0;
    tex->aTextureIds[idx] = 0;
    free(tex->paDataDepthConverted[idx]);
    tex->paDataDepthConverted[idx] = NULL;

    std3D_aUIBitmaps[i] = NULL;
    std3D_loadedUITexturesAmt--;
}

// From https://github.com/smlu/OpenJones3D/blob/main/Libs/std/Win95/std3D.c
int std3D_PurgeTextureCache(size_t size)
{
    size_t purgedBytes = 0;
    for ( rdDDrawSurface* pCacheTexture = std3D_pFirstTexCache; pCacheTexture && pCacheTexture->frameNum != std3D_frameCount; pCacheTexture = pCacheTexture->pNextCachedTexture )
    {
        if ( pCacheTexture->textureSize == size )
        {
            //IDirect3DTexture2_Release(pCacheTexture->pD3DCachedTex);
            std3D_PurgeSurfaceRefs(pCacheTexture);
            //pCacheTexture->pD3DCachedTex = NULL;
            std3D_RemoveTextureFromCacheList(pCacheTexture);
            return 1;
        }
    }

    rdDDrawSurface* pNextCachedTexture = NULL;
    for ( rdDDrawSurface* pCacheTexture = std3D_pFirstTexCache; pCacheTexture && purgedBytes < size; pCacheTexture = pNextCachedTexture )
    {
        pNextCachedTexture = pCacheTexture->pNextCachedTexture;
        if ( pCacheTexture->frameNum != std3D_frameCount )
        {
            //if ( pCacheTexture->pD3DCachedTex ) { // Added: Added check for null pointer
                //IDirect3DTexture2_Release(pCacheTexture->pD3DCachedTex);
                std3D_PurgeSurfaceRefs(pCacheTexture);
            //}
            //pCacheTexture->pD3DCachedTex = NULL;
            purgedBytes += pCacheTexture->textureSize;
            std3D_RemoveTextureFromCacheList(pCacheTexture);
        }
    }

    return purgedBytes != 0;
}

void std3D_PurgeEntireTextureCache()
{
    // Added: a new world's colormap can sit where the old one's was, so the
    // pointer check in std3D_StartScene would keep the old world's palette
    // (a level loaded after another, a palette switched back and forth).
    loaded_colormap = NULL;

    if (Main_bHeadless) {
        std3D_loadedTexturesAmt = 0;
        std3D_occupiedTextureSlots = 0;
        return;
    }

    if (!std3D_loadedTexturesAmt) {
        jk_printf("Skipping texture cache purge, nothing loaded.\n");
        return;
    }

    jk_printf("Purging texture cache... %x\n", std3D_loadedTexturesAmt);
    for (int i = 0; i < std3D_loadedTexturesAmt; i++)
    {
        std3D_PurgeTextureEntry(i);
    }
    std3D_loadedTexturesAmt = 0;
    std3D_occupiedTextureSlots = 0;
}

void std3D_InitializeViewport(rdRect *viewRect)
{
    signed int v1; // ebx
    signed int height; // ebp

    float viewXMax_2; // [esp+14h] [ebp+4h]
    float viewRectYMax; // [esp+14h] [ebp+4h]

    std3D_rectViewIdk.x = viewRect->x;
    v1 = viewRect->width;
    std3D_rectViewIdk.y = viewRect->y;
    std3D_rectViewIdk.width = v1;
    height = viewRect->height;
    memset(std3D_aViewIdk, 0, sizeof(std3D_aViewIdk));
    std3D_aViewIdk[0] = (float)std3D_rectViewIdk.x;
    std3D_aViewIdk[1] = (float)std3D_rectViewIdk.y;
    std3D_rectViewIdk.height = height;
    std3D_aViewTris[0].v1 = 0;
    std3D_aViewTris[0].v2 = 1;
    viewXMax_2 = (float)(v1 + std3D_rectViewIdk.x);
    std3D_aViewIdk[8] = viewXMax_2;
    std3D_aViewIdk[9] = std3D_aViewIdk[1];
    std3D_aViewIdk[16] = viewXMax_2;
    viewRectYMax = (float)(height + std3D_rectViewIdk.y);
    std3D_aViewTris[0].texture = 0;
    std3D_aViewIdk[17] = viewRectYMax;
    std3D_aViewIdk[25] = viewRectYMax;
    std3D_aViewIdk[24] = std3D_aViewIdk[0];
    std3D_aViewTris[0].v3 = 2;
    std3D_aViewTris[0].flags = 0x8200;
    std3D_aViewTris[1].v1 = 0;
    std3D_aViewTris[1].v2 = 2;
    std3D_aViewTris[1].v3 = 3;
    std3D_aViewTris[1].texture = 0;
    std3D_aViewTris[1].flags = 0x8200;
}

int std3D_GetValidDimensions(int a1, int a2, int a3, int a4)
{
    int result; // eax

    std3D_gpuMaxTexSizeMaybe = a1;
    result = a4;
    std3D_dword_53D66C = a2;
    std3D_dword_53D670 = a3;
    std3D_dword_53D674 = a4;
    return result;
}

int std3D_FindClosestDevice(uint32_t index, int a2)
{
    return 0;
}

int std3D_SetRenderList(intptr_t a1)
{
    std3D_renderList = a1;
    return std3D_CreateExecuteBuffer();
}

intptr_t std3D_GetRenderList()
{
    return std3D_renderList;
}

int std3D_CreateExecuteBuffer()
{
    return 1;
}

int std3D_IsReady()
{
    return has_initted;
}
