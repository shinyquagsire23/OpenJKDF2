#include "Platform/std3D.h"

#include "Raster/rdCache.h"
#include "Raster/rdZRaster.h"
#include "Win95/stdDisplay.h"
#include "Win95/Window.h"
#include "Win95/Video.h"
#include "World/sithWorld.h"
#include "Engine/rdColormap.h"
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

typedef struct std3DIntermediateFbo
{
    GLuint fbo;
    GLuint tex;

    GLuint rbo;
    int32_t w;
    int32_t h;

    int32_t iw;
    int32_t ih;
} std3DIntermediateFbo;

typedef struct std3DFramebuffer
{
    GLuint fbo;
    GLuint tex0;
    GLuint tex1;
    GLuint tex2;
    GLuint tex3;

    std3DIntermediateFbo window;
    std3DIntermediateFbo main;

    // Added: Processed multiplayer character preview framebuffer.
    std3DIntermediateFbo characterPreview;
    int characterPreviewReady;

    int enable_extra;
    std3DIntermediateFbo blur1;
    std3DIntermediateFbo blur2;
    std3DIntermediateFbo blur3;
    std3DIntermediateFbo blur4;
    //std3DIntermediateFbo blurBlend;

    std3DIntermediateFbo ssaoBlur1;
    std3DIntermediateFbo ssaoBlur2;
    //std3DIntermediateFbo ssaoBlur3;

    GLuint rbo;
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

int init_once = 0;
GLuint programDefault, programMenu;
GLint attribute_coord3d, attribute_v_color, attribute_v_light, attribute_v_uv, attribute_v_norm;
GLint uniform_mvp, uniform_tex, uniform_texEmiss, uniform_displacement_map, uniform_tex_mode, uniform_blend_mode, uniform_worldPalette, uniform_worldPaletteLights;
GLint uniform_tint, uniform_filter, uniform_fade, uniform_add, uniform_emissiveFactor, uniform_albedoFactor;
GLint uniform_light_mult, uniform_displacement_factor, uniform_iResolution;

// Added: Custom RGB lightsaber shader uniforms.
static GLint uniform_saberRgbEnabled = -1;
static GLint uniform_saberRgbColor = -1;

// RGB state defined in jkSaber.c.
extern float jkSaber_rgbRed;
extern float jkSaber_rgbGreen;
extern float jkSaber_rgbBlue;

GLint programMenu_attribute_coord3d, programMenu_attribute_v_color, programMenu_attribute_v_uv, programMenu_attribute_v_norm;
GLint programMenu_uniform_mvp, programMenu_uniform_tex, programMenu_uniform_displayPalette;

// PNG menu background support
static GLint programMenu_uniform_pngBackground;
static GLint programMenu_uniform_pngMask;
static GLint programMenu_uniform_usePngBackground;
static GLint programMenu_uniform_pngUvScale;
static GLint programMenu_uniform_pngFullscreen;
static GLint programMenu_uniform_pngCropScale;
static GLint programMenu_uniform_pngCharacterPreview;
// Added: PNG font replacement - RGBA font rendering shader mode.
static GLint programMenu_uniform_pngFontRendering;
static GLint programMenu_uniform_menuBilinear;

std3DSimpleTexStage std3D_uiProgram;
std3DSimpleTexStage std3D_texFboStage;
std3DSimpleTexStage std3D_blurStage;
std3DSimpleTexStage std3D_ssaoStage;
std3DSimpleTexStage std3D_ssaoMixStage;

GLuint blank_tex, blank_tex_white;

// PNG menu background support
static GLuint std3D_pngMenuTexture = 0;
static int std3D_pngMenuWidth = 0;
static int std3D_pngMenuHeight = 0;
static char std3D_pngMenuCurrentPath[256] = { 0 };
static GLuint std3D_pngMenuMaskTexture = 0;

#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)

// Added: PNG font replacement - maximum registered font atlases.
#define STD3D_MAX_PNG_FONT_ATLASES 64

// Added: PNG font replacement - registered replacement atlas information.
typedef struct std3DPngFontAtlas
{
    const tVBuffer* originalBitmap;
    char pngPath[256];
    int originalWidth;
    int originalHeight;
    int scale;
    GLuint textureId;
    int uploadFailed;  // Added: PNG font replacement - prevent repeated failed uploads.
} std3DPngFontAtlas;

// Added: PNG font replacement - atlas registry.
static std3DPngFontAtlas std3D_pngFontAtlases[STD3D_MAX_PNG_FONT_ATLASES];
static int std3D_pngFontAtlasCount = 0;
// Added: PNG font replacement - maximum tracked glyphs.
#define STD3D_MAX_PNG_FONT_GLYPHS 8192

// Added: PNG font replacement - individual glyph rendering information.
typedef struct std3DPngFontGlyph
{
    const tVBuffer* originalBitmap;

    int sourceX;
    int sourceY;
    int sourceWidth;
    int sourceHeight;

    int destX;
    int destY;
    int destWidth;
    int destHeight;

    int active;
} std3DPngFontGlyph;

// Added: PNG font replacement - tracked glyph registry.
static std3DPngFontGlyph std3D_pngFontGlyphs[STD3D_MAX_PNG_FONT_GLYPHS];
static int std3D_pngFontGlyphCount = 0;

// Added: PNG font replacement - maximum glyphs per rendering batch.
#define STD3D_MAX_PNG_FONT_BATCH_GLYPHS 256

// Added: PNG font replacement - temporary batch geometry.
static D3DVERTEX std3D_pngFontBatchVertices[
    STD3D_MAX_PNG_FONT_BATCH_GLYPHS * 4
];

static GLushort std3D_pngFontBatchIndices[
    STD3D_MAX_PNG_FONT_BATCH_GLYPHS * 6
];

#endif // SDL2_RENDER && TARGET_CAN_JKGM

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

void std3D_generateIntermediateFbo(int32_t width, int32_t height, std3DIntermediateFbo* pFbo, int isFloat)
{
    if (width < 1) width = 1;
    if (height < 1) height = 1;

    // Generate the framebuffer
    memset(pFbo, 0, sizeof(*pFbo));

    pFbo->w = width;
    pFbo->h = height;
    pFbo->iw = width;
    pFbo->ih = height;

    glActiveTexture(GL_TEXTURE0);

    glGenFramebuffers(1, &pFbo->fbo);
    glBindFramebuffer(GL_FRAMEBUFFER, pFbo->fbo);
    
    // Set up our framebuffer texture
    glGenTextures(1, &pFbo->tex);
    glBindTexture(GL_TEXTURE_2D, pFbo->tex);
    glTexImage2D(GL_TEXTURE_2D, 0, isFloat ? GL_RGBA16F : GL_RGBA8, width, height, 0, GL_RGBA, isFloat ? GL_FLOAT : GL_UNSIGNED_BYTE, NULL);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 1);
    glGenerateMipmap(GL_TEXTURE_2D);
    
    // Attach fbTex to our currently bound framebuffer fb
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, pFbo->tex, 0);

    // Set up our render buffer
    glGenRenderbuffers(1, &pFbo->rbo);
    glBindRenderbuffer(GL_RENDERBUFFER, pFbo->rbo);
    glRenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH24_STENCIL8, width, height);
    glBindRenderbuffer(GL_RENDERBUFFER, 0);
    
    // Bind it to our framebuffer fb
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_STENCIL_ATTACHMENT, GL_RENDERBUFFER, pFbo->rbo);
    if(glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
        stdPlatform_Printf("std3D: ERROR, Framebuffer is incomplete!\n");
    glBindFramebuffer(GL_FRAMEBUFFER, 0);
}

void std3D_deleteIntermediateFbo(std3DIntermediateFbo* pFbo)
{
    glDeleteFramebuffers(1, &pFbo->fbo);
    glDeleteTextures(1, &pFbo->tex);
    glDeleteRenderbuffers(1, &pFbo->rbo);
}

static void std3D_SetSceneDrawBuffers()
{
    static const GLenum bufs[4] = {GL_COLOR_ATTACHMENT0, GL_COLOR_ATTACHMENT1, GL_COLOR_ATTACHMENT2, GL_COLOR_ATTACHMENT3};
    glDrawBuffers(jkPlayer_enableSSAO ? 4 : 2, bufs);
}

void std3D_generateFramebuffer(int32_t width, int32_t height, std3DFramebuffer* pFb)
{
    // Generate the framebuffer
    memset(pFb, 0, sizeof(*pFb));

    pFb->w = width;
    pFb->h = height;

    glActiveTexture(GL_TEXTURE0);

    glGenFramebuffers(1, &pFb->fbo);
    glBindFramebuffer(GL_FRAMEBUFFER, pFb->fbo);
    
    // Set up our framebuffer texture
    glGenTextures(1, &pFb->tex0);
    glBindTexture(GL_TEXTURE_2D, pFb->tex0);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    
    // Attach fbTex to our currently bound framebuffer fb
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, pFb->tex0, 0);

    // Set up our emissive fb texture
    glGenTextures(1, &pFb->tex1);
    glBindTexture(GL_TEXTURE_2D, pFb->tex1);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA16F, width, height, 0, GL_RGBA, GL_FLOAT, NULL);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 1);
    glGenerateMipmap(GL_TEXTURE_2D);
    //glGenerateMipmap(GL_TEXTURE_2D);
    
    // Attach fbTex to our currently bound framebuffer fb
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT1, GL_TEXTURE_2D, pFb->tex1, 0);

    // Set up our position fb texture
    glGenTextures(1, &pFb->tex2);
    glBindTexture(GL_TEXTURE_2D, pFb->tex2);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA16F, width, height, 0, GL_RGBA, GL_FLOAT, NULL);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);

    // Attach fbTex to our currently bound framebuffer fb
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT2, GL_TEXTURE_2D, pFb->tex2, 0);

    // Set up our normal fb texture
    glGenTextures(1, &pFb->tex3);
    glBindTexture(GL_TEXTURE_2D, pFb->tex3);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA16F, width, height, 0, GL_RGBA, GL_FLOAT, NULL);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    
    // Attach fbTex to our currently bound framebuffer fb
    glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT3, GL_TEXTURE_2D, pFb->tex3, 0);

    // Set up our render buffer
    glGenRenderbuffers(1, &pFb->rbo);
    glBindRenderbuffer(GL_RENDERBUFFER, pFb->rbo);
    glRenderbufferStorage(GL_RENDERBUFFER, GL_DEPTH24_STENCIL8, width, height);
    glBindRenderbuffer(GL_RENDERBUFFER, 0);
    
    // Bind it to our framebuffer fb
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_DEPTH_STENCIL_ATTACHMENT, GL_RENDERBUFFER, pFb->rbo);
    if(glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
        stdPlatform_Printf("std3D: ERROR, Framebuffer is incomplete!\n");

    std3D_SetSceneDrawBuffers();

    glBindFramebuffer(GL_FRAMEBUFFER, 0);

    if (jkPlayer_enableSSAO)
    {
        std3D_generateIntermediateFbo(width, height, &pFb->ssaoBlur1, 0);
        std3D_generateIntermediateFbo(pFb->ssaoBlur1.w/2, pFb->ssaoBlur1.h/2, &pFb->ssaoBlur2, 0);
        //std3D_generateIntermediateFbo(pFb->ssaoBlur2.w/2, pFb->ssaoBlur2.h/2, &pFb->ssaoBlur3, 0);

        pFb->enable_extra |= 2;
    }

    if (jkPlayer_enableBloom)
    {
        pFb->enable_extra |= 1;
        std3D_generateIntermediateFbo(width, height, &pFb->blur1, 1);
        //std3D_generateIntermediateFbo(width, height, &pFb->blurBlend, 1);
        std3D_generateIntermediateFbo(pFb->blur1.w/4, pFb->blur1.h/4, &pFb->blur2, 1);
        std3D_generateIntermediateFbo(pFb->blur2.w/4, pFb->blur2.h/4, &pFb->blur3, 1);
        std3D_generateIntermediateFbo(pFb->blur3.w/4, pFb->blur3.h/4, &pFb->blur4, 1);

        /*pFb->blur1.iw = width;
        pFb->blur1.ih = height;
        pFb->blur2.iw = width;
        pFb->blur2.ih = height;
        pFb->blur3.iw = width;
        pFb->blur3.ih = height;
        pFb->blur4.iw = width;
        pFb->blur4.ih = height;*/
    }

    pFb->main.fbo = pFb->fbo;
    pFb->main.tex = pFb->tex1;
    pFb->main.rbo = pFb->rbo;
    pFb->main.w = pFb->w;
    pFb->main.h = pFb->h;
    pFb->main.iw = pFb->w;
    pFb->main.ih = pFb->h;

    pFb->window.fbo = std3D_windowFbo;
    pFb->window.w = Window_xSize;
    pFb->window.h = Window_ySize;
    pFb->window.iw = Window_xSize;
    pFb->window.ih = Window_ySize;
}

void std3D_deleteFramebuffer(std3DFramebuffer* pFb)
{
    glDeleteFramebuffers(1, &pFb->fbo);
    glDeleteTextures(1, &pFb->tex0);
    glDeleteTextures(1, &pFb->tex1);
    glDeleteTextures(1, &pFb->tex2);
    glDeleteTextures(1, &pFb->tex3);
    glDeleteRenderbuffers(1, &pFb->rbo);
    std3D_deleteIntermediateFbo(&pFb->characterPreview);  // Added: Release the processed multiplayer character preview framebuffer.

    std3D_deleteIntermediateFbo(&pFb->blur1);
    std3D_deleteIntermediateFbo(&pFb->blur2);
    std3D_deleteIntermediateFbo(&pFb->blur3);
    std3D_deleteIntermediateFbo(&pFb->blur4);
    //std3D_deleteIntermediateFbo(&pFb->blurBlend);

    std3D_deleteIntermediateFbo(&pFb->ssaoBlur1);
    std3D_deleteIntermediateFbo(&pFb->ssaoBlur2);
    //std3D_deleteIntermediateFbo(&pFb->ssaoBlur3);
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

GLuint std3D_loadProgram(const char* fpath_base)
{
    GLuint out;
    GLint link_ok = GL_FALSE;
    
    char* tmp_vert = (char*)malloc(strlen(fpath_base) + 32);
    char* tmp_frag = (char*)malloc(strlen(fpath_base) + 32);
    
    strcpy(tmp_vert, fpath_base);
    strcat(tmp_vert, "_v.glsl");
    
    strcpy(tmp_frag, fpath_base);
    strcat(tmp_frag, "_f.glsl");
    
    GLuint vs, fs;
    if ((vs = load_shader_file(tmp_vert, GL_VERTEX_SHADER))   == 0) return 0;
    if ((fs = load_shader_file(tmp_frag, GL_FRAGMENT_SHADER)) == 0) return 0;
    
    free(tmp_vert);
    free(tmp_frag);
    
    out = glCreateProgram();
    glAttachShader(out, vs);
    glAttachShader(out, fs);
    glLinkProgram(out);
    glGetProgramiv(out, GL_LINK_STATUS, &link_ok);
    if (!link_ok) 
    {
        print_log(out);
        return 0;
    }
    
    return out;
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

int init_resources()
{
    stdPlatform_Printf("std3D: OpenGL init...\n");

    std3D_bReinitHudElements = 1;

    memset(std3D_aUITextures, 0, sizeof(std3D_aUITextures));

    glGetIntegerv(GL_FRAMEBUFFER_BINDING, &std3D_windowFbo);

    int32_t tex_w = Window_xSize;
    int32_t tex_h = Window_ySize;

    std3D_generateFramebuffer(tex_w, tex_h, &std3D_framebuffers[0]);
    std3D_generateFramebuffer(tex_w, tex_h, &std3D_framebuffers[1]);

    std3D_activeFb = 1;
    std3D_pFb = &std3D_framebuffers[0];
    
    if ((programDefault = std3D_loadProgram("shaders/default")) == 0) return false;
    if ((programMenu = std3D_loadProgram("shaders/menu")) == 0) return false;
    if (!std3D_loadSimpleTexProgram("shaders/ui", &std3D_uiProgram)) return false;
    if (!std3D_loadSimpleTexProgram("shaders/texfbo", &std3D_texFboStage)) return false;
    if (!std3D_loadSimpleTexProgram("shaders/blur", &std3D_blurStage)) return false;
    if (!std3D_loadSimpleTexProgram("shaders/ssao", &std3D_ssaoStage)) return false;
    if (!std3D_loadSimpleTexProgram("shaders/ssao_mix", &std3D_ssaoMixStage)) return false;

    // Attributes/uniforms
    attribute_coord3d = std3D_tryFindAttribute(programDefault, "coord3d");
    attribute_v_color = std3D_tryFindAttribute(programDefault, "v_color");
    attribute_v_light = std3D_tryFindAttribute(programDefault, "v_light");
    attribute_v_uv = std3D_tryFindAttribute(programDefault, "v_uv");
    uniform_mvp = std3D_tryFindUniform(programDefault, "mvp");
    uniform_tex = std3D_tryFindUniform(programDefault, "tex");
    uniform_texEmiss = std3D_tryFindUniform(programDefault, "texEmiss");
    uniform_worldPalette = std3D_tryFindUniform(programDefault, "worldPalette");
    uniform_worldPaletteLights = std3D_tryFindUniform(programDefault, "worldPaletteLights");
    uniform_displacement_map = std3D_tryFindUniform(programDefault, "displacement_map");
    uniform_tex_mode = std3D_tryFindUniform(programDefault, "tex_mode");
    uniform_blend_mode = std3D_tryFindUniform(programDefault, "blend_mode");
    uniform_tint = std3D_tryFindUniform(programDefault, "colorEffects_tint");
    uniform_filter = std3D_tryFindUniform(programDefault, "colorEffects_filter");
    uniform_fade = std3D_tryFindUniform(programDefault, "colorEffects_fade");
    uniform_add = std3D_tryFindUniform(programDefault, "colorEffects_add");
    uniform_emissiveFactor = std3D_tryFindUniform(programDefault, "emissiveFactor");
    uniform_albedoFactor = std3D_tryFindUniform(programDefault, "albedoFactor");
    uniform_light_mult = std3D_tryFindUniform(programDefault, "light_mult");
    uniform_displacement_factor = std3D_tryFindUniform(programDefault, "displacement_factor");
    uniform_iResolution = std3D_tryFindUniform(programDefault, "iResolution");

    uniform_saberRgbEnabled = std3D_tryFindUniform(
        programDefault, "saberRgbEnabled"
    );

    uniform_saberRgbColor = std3D_tryFindUniform(
        programDefault, "saberRgbColor"
    );
    
    programMenu_attribute_coord3d = std3D_tryFindAttribute(programMenu, "coord3d");
    programMenu_attribute_v_color = std3D_tryFindAttribute(programMenu, "v_color");
    programMenu_attribute_v_uv = std3D_tryFindAttribute(programMenu, "v_uv");
    programMenu_uniform_mvp = std3D_tryFindUniform(programMenu, "mvp");
    programMenu_uniform_tex = std3D_tryFindUniform(programMenu, "tex");
    programMenu_uniform_displayPalette = std3D_tryFindUniform(programMenu, "displayPalette");

    // PNG menu background support
    programMenu_uniform_pngBackground =
        std3D_tryFindUniform(programMenu, "pngMenuBackground");

    programMenu_uniform_pngMask =
        std3D_tryFindUniform(programMenu, "pngMenuMask");

    programMenu_uniform_usePngBackground =
        std3D_tryFindUniform(programMenu, "usePngMenuBackground");

    programMenu_uniform_pngUvScale =
        std3D_tryFindUniform(programMenu, "pngMenuUvScale");

    programMenu_uniform_pngFullscreen =
        std3D_tryFindUniform(programMenu, "pngMenuFullscreen");

    programMenu_uniform_pngCropScale =
        std3D_tryFindUniform(programMenu, "pngMenuCropScale");

    programMenu_uniform_pngCharacterPreview =
        std3D_tryFindUniform(programMenu, "pngMenuCharacterPreview");

    // Added: PNG font replacement - locate RGBA font rendering uniform.
    programMenu_uniform_pngFontRendering =
        std3D_tryFindUniform(programMenu, "pngFontRendering");
    programMenu_uniform_menuBilinear =
        std3D_tryFindUniform(programMenu, "menuBilinear");
    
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

int std3D_HasOffscreenCanvas(void)
{
    return 1;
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

void std3D_RecordVBufferComposite(tVBuffer* pDst, tVBuffer* pSrc, int dstX, int dstY, const rdRect* pSrcRect)
{
    if (pDst != &Video_menuBuffer || !pSrc || !pSrcRect || pSrcRect->width <= 0 || pSrcRect->height <= 0)
        return;

    std3D_menuOffscreenComposite.pDst = pDst;
    std3D_menuOffscreenComposite.pSrc = pSrc;
    std3D_menuOffscreenComposite.dstRect.x = dstX;
    std3D_menuOffscreenComposite.dstRect.y = dstY;
    std3D_menuOffscreenComposite.dstRect.width = pSrcRect->width;
    std3D_menuOffscreenComposite.dstRect.height = pSrcRect->height;
    std3D_menuOffscreenComposite.srcRect = *pSrcRect;
    std3D_menuOffscreenComposite.bValid = 1;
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

#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)
    // Added: PNG font replacement - release GPU atlases during graphics cleanup.
    for (int i = 0; i < std3D_pngFontAtlasCount; i++)
    {
        std3DPngFontAtlas* atlas = &std3D_pngFontAtlases[i];

        if (atlas->textureId != 0)
        {
            glDeleteTextures(1, &atlas->textureId);
            atlas->textureId = 0;
        }

        // Added: PNG font replacement - permit uploads after graphics recreation.
        atlas->uploadFailed = 0;
    }
#endif // SDL2_RENDER && TARGET_CAN_JKGM

    if (std3D_pngMenuTexture)
    {
        glDeleteTextures(1, &std3D_pngMenuTexture);
        std3D_pngMenuTexture = 0;
    }

    if (std3D_pngMenuMaskTexture)
    {
        glDeleteTextures(1, &std3D_pngMenuMaskTexture);
        std3D_pngMenuMaskTexture = 0;
    }

    std3D_pngMenuWidth = 0;
    std3D_pngMenuHeight = 0;
    std3D_pngMenuCurrentPath[0] = '\0';

    glDeleteProgram(programDefault);
    glDeleteProgram(programMenu);
    glDeleteProgram(std3D_uiProgram.program);
    glDeleteProgram(std3D_texFboStage.program);
    glDeleteProgram(std3D_blurStage.program);
    glDeleteProgram(std3D_ssaoStage.program);
    glDeleteProgram(std3D_ssaoMixStage.program);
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

    if (std3D_pOffscreenCanvas)
    {
        std3D_pSavedFb = std3D_pFb;
        std3D_pFb = &std3D_offscreenFb;
        std3D_pFb->characterPreviewReady = 0;

        double offscreenScale = ((double)Window_ySize / 480.0) * (double)jkPlayer_ssaaMultiple;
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
        int32_t base_w = (Window_resW > 0 && Window_resH > 0) ? Window_resW : Window_xSize;
        int32_t base_h = (Window_resW > 0 && Window_resH > 0) ? Window_resH : Window_ySize;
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
        std3D_pFb->window.w = Window_xSize;
        std3D_pFb->window.h = Window_ySize;
        std3D_pFb->window.iw = Window_xSize;
        std3D_pFb->window.ih = Window_ySize;
    }

    glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->fbo);
    std3D_SetSceneDrawBuffers(); // so the clear below covers tex2-3 when SSAO was just turned on
    glEnable(GL_BLEND);
    glEnable(GL_DEPTH_TEST);
    glEnable(GL_CULL_FACE);
    glDepthFunc(GL_LESS);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glBlendEquation(GL_FUNC_ADD);
    glCullFace(GL_FRONT);
    //glClampColor(GL_CLAMP_FRAGMENT_COLOR, GL_FALSE);

    // Technically this should be from Clear2
    // Preserve transparency around offscreen sub-canvas renders (e.g. character preview).
    glClearColor(0.0, 0.0, 0.0, std3D_pOffscreenCanvas ? 0.0 : 1.0);
    glClear(GL_COLOR_BUFFER_BIT|GL_DEPTH_BUFFER_BIT);
    
    if (std3D_pOffscreenCanvas && rdColormap_pCurMap && loaded_colormap != rdColormap_pCurMap)
    {
        glBindTexture(GL_TEXTURE_2D, worldpal_texture);
        memcpy(worldpal_data, rdColormap_pCurMap->colors, 0x300);
        glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 256, 1, GL_RGB, GL_UNSIGNED_BYTE, worldpal_data);
    
        if (rdColormap_pCurMap->lightlevel)
        {
            glBindTexture(GL_TEXTURE_2D, worldpal_lights_texture);
            memcpy(worldpal_lights_data, rdColormap_pCurMap->lightlevel, 0x4000);
            glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 256, 0x40, GL_RED, GL_UNSIGNED_BYTE, worldpal_lights_data);
        }

        loaded_colormap = rdColormap_pCurMap;
    }
    else if (sithWorld_g_pCurrentWorld && sithWorld_g_pCurrentWorld->colormaps && loaded_colormap != sithWorld_g_pCurrentWorld->colormaps)
    {
        glBindTexture(GL_TEXTURE_2D, worldpal_texture);
        memcpy(worldpal_data, sithWorld_g_pCurrentWorld->colormaps->colors, 0x300);
        glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 256, 1, GL_RGB, GL_UNSIGNED_BYTE, worldpal_data);
    
        if (sithWorld_g_pCurrentWorld->colormaps->lightlevel)
        {
            glBindTexture(GL_TEXTURE_2D, worldpal_lights_texture);
            memcpy(worldpal_lights_data, sithWorld_g_pCurrentWorld->colormaps->lightlevel, 0x4000);
            glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 256, 0x40, GL_RED, GL_UNSIGNED_BYTE, worldpal_lights_data);
        }

        loaded_colormap = sithWorld_g_pCurrentWorld->colormaps;
    }
    else if (rdColormap_pCurMap && loaded_colormap != rdColormap_pCurMap)
    {
        glBindTexture(GL_TEXTURE_2D, worldpal_texture);
        memcpy(worldpal_data, rdColormap_pCurMap->colors, 0x300);
        glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 256, 1, GL_RGB, GL_UNSIGNED_BYTE, worldpal_data);

        if (rdColormap_pCurMap->lightlevel)
        {
            glBindTexture(GL_TEXTURE_2D, worldpal_lights_texture);
            memcpy(worldpal_lights_data, rdColormap_pCurMap->lightlevel, 0x4000);
            glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 256, 0x40, GL_RED, GL_UNSIGNED_BYTE, worldpal_lights_data);
        }

        loaded_colormap = rdColormap_pCurMap;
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

    // Describe our aVertices array to OpenGL (it can't guess its format automatically)
    glBindBuffer(GL_ARRAY_BUFFER, world_vbo_all);
    glBufferData(GL_ARRAY_BUFFER, 1 * sizeof(D3DVERTEX), GL_tmpVertices, GL_STREAM_DRAW);
    glVertexAttribPointer(
        attribute_coord3d, // attribute
        3,                 // number of elements per vertex, here (x,y,z)
        GL_FLOAT,          // the type of each element
        GL_FALSE,          // normalize fixed-point data?
        sizeof(D3DVERTEX),                 // data stride
        (GLvoid*)offsetof(D3DVERTEX, x)                  // offset of first element
    );
    
    glVertexAttribPointer(
        attribute_v_color, // attribute
        4,                 // number of elements per vertex, here (R,G,B,A)
        GL_UNSIGNED_BYTE,  // the type of each element
        GL_TRUE,          // normalize fixed-point data?
        sizeof(D3DVERTEX),                 // no extra data between each position
        (GLvoid*)offsetof(D3DVERTEX, color) // offset of first element
    );

    glVertexAttribPointer(
        attribute_v_light, // attribute
        1,                 // number of elements per vertex, here (L)
        GL_FLOAT,  // the type of each element
        GL_FALSE,          // normalize fixed-point data?
        sizeof(D3DVERTEX),                 // no extra data between each position
        (GLvoid*)offsetof(D3DVERTEX, lightLevel) // offset of first element
    );

    glVertexAttribPointer(
        attribute_v_uv,    // attribute
        2,                 // number of elements per vertex, here (U,V)
        GL_FLOAT,          // the type of each element
        GL_FALSE,          // take our values as-is
        sizeof(D3DVERTEX),                 // no extra data between each position
        (GLvoid*)offsetof(D3DVERTEX, tu)                  // offset of first element
    );

    glEnableVertexAttribArray(attribute_coord3d);
    glEnableVertexAttribArray(attribute_v_color);
    glEnableVertexAttribArray(attribute_v_light);
    glEnableVertexAttribArray(attribute_v_uv);
    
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

    glDisableVertexAttribArray(attribute_v_uv);
    glDisableVertexAttribArray(attribute_v_light);
    glDisableVertexAttribArray(attribute_v_color);
    glDisableVertexAttribArray(attribute_coord3d);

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

static void std3D_GetLetterboxViewport(int* outX, int* outY, int* outW, int* outH);

void std3D_DrawMenuSubrect(flex_t x, flex_t y, flex_t w, flex_t h, flex_t dstX, flex_t dstY, flex_t scale)
{
    //double tex_w = (double)Window_xSize;
    //double tex_h = (double)Window_ySize;
    double tex_w = Video_menuBuffer.format.width;
    double tex_h = Video_menuBuffer.format.height;

    float w_dst = w;
    float h_dst = h;

    if (scale == 0.0)
    {
        int targetW = Window_xSize;
        int targetH = Window_ySize;
        if (jkGame_isDDraw && !jkCutscene_isRendering) {
            int vpX, vpY;
            std3D_GetLetterboxViewport(&vpX, &vpY, &targetW, &targetH);
        }

        w_dst = (w / tex_w) * (double)targetW;
        h_dst = (h / tex_h) * (double)targetH;

        dstX = (dstX / tex_w) * (double)targetW;
        dstY = (dstY / tex_h) * (double)targetH;

        scale = 1.0;
    }

    double u1 = (x / tex_w);
    double u2 = ((x+w) / tex_w);
    double v1 = (y / tex_h);
    double v2 = ((y+h) / tex_h);

    GL_tmpVertices[GL_tmpVerticesAmt+0].x = dstX;
    GL_tmpVertices[GL_tmpVerticesAmt+0].y = dstY;
    GL_tmpVertices[GL_tmpVerticesAmt+0].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+0].tu = u1;
    GL_tmpVertices[GL_tmpVerticesAmt+0].tv = v1;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+0].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+0].color = 0xFFFFFFFF;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+0].nz = 0;
    
    GL_tmpVertices[GL_tmpVerticesAmt+1].x = dstX;
    GL_tmpVertices[GL_tmpVerticesAmt+1].y = dstY + (scale * h_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+1].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+1].tu = u1;
    GL_tmpVertices[GL_tmpVerticesAmt+1].tv = v2;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+1].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+1].color = 0xFFFFFFFF;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+1].nz = 0;
    
    GL_tmpVertices[GL_tmpVerticesAmt+2].x = dstX + (scale * w_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+2].y = dstY + (scale * h_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+2].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+2].tu = u2;
    GL_tmpVertices[GL_tmpVerticesAmt+2].tv = v2;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+2].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+2].color = 0xFFFFFFFF;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+2].nz = 0;
    
    GL_tmpVertices[GL_tmpVerticesAmt+3].x = dstX + (scale * w_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+3].y = dstY;
    GL_tmpVertices[GL_tmpVerticesAmt+3].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+3].tu = u2;
    GL_tmpVertices[GL_tmpVerticesAmt+3].tv = v1;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+3].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+3].color = 0xFFFFFFFF;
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

void std3D_DrawMenuSubrect2(flex_t x, flex_t y, flex_t w, flex_t h, flex_t dstX, flex_t dstY, flex_t scale)
{
    //double tex_w = (double)Window_xSize;
    //double tex_h = (double)Window_ySize;
    double tex_w = Video_menuBuffer.format.width;
    double tex_h = Video_menuBuffer.format.height;

    float w_dst = w;
    float h_dst = h;

    if (scale == 0.0)
    {
        int targetW = Window_xSize;
        int targetH = Window_ySize;
        if (jkGame_isDDraw && !jkCutscene_isRendering) {
            int vpX, vpY;
            std3D_GetLetterboxViewport(&vpX, &vpY, &targetW, &targetH);
        }

        w_dst = (w / tex_w) * (double)targetW;
        h_dst = (h / tex_h) * (double)targetH;

        dstX = (dstX / tex_w) * (double)targetW;
        dstY = (dstY / tex_h) * (double)targetH;

        scale = 1.0;
    }

    double u1 = (x / tex_w);
    double u2 = ((x+w) / tex_w);
    double v1 = (y / tex_h);
    double v2 = ((y+h) / tex_h);

    GL_tmpVertices[GL_tmpVerticesAmt+0].x = dstX;
    GL_tmpVertices[GL_tmpVerticesAmt+0].y = dstY;
    GL_tmpVertices[GL_tmpVerticesAmt+0].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+0].tu = u1;
    GL_tmpVertices[GL_tmpVerticesAmt+0].tv = v1;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+0].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+0].color = 0x000000FF;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+0].nz = 0;
    
    GL_tmpVertices[GL_tmpVerticesAmt+1].x = dstX;
    GL_tmpVertices[GL_tmpVerticesAmt+1].y = dstY + (scale * h_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+1].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+1].tu = u1;
    GL_tmpVertices[GL_tmpVerticesAmt+1].tv = v2;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+1].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+1].color = 0x000000FF;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+1].nz = 0;
    
    GL_tmpVertices[GL_tmpVerticesAmt+2].x = dstX + (scale * w_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+2].y = dstY + (scale * h_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+2].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+2].tu = u2;
    GL_tmpVertices[GL_tmpVerticesAmt+2].tv = v2;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+2].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+2].color = 0x000000FF;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+2].nz = 0;
    
    GL_tmpVertices[GL_tmpVerticesAmt+3].x = dstX + (scale * w_dst);
    GL_tmpVertices[GL_tmpVerticesAmt+3].y = dstY;
    GL_tmpVertices[GL_tmpVerticesAmt+3].z = 0.0;
    GL_tmpVertices[GL_tmpVerticesAmt+3].tu = u2;
    GL_tmpVertices[GL_tmpVerticesAmt+3].tv = v1;
    *(uint32_t*)&GL_tmpVertices[GL_tmpVerticesAmt+3].nx = 0;
    GL_tmpVertices[GL_tmpVerticesAmt+3].color = 0x000000FF;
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

static rdDDrawSurface* test_idk = NULL;
void std3D_DrawSimpleTex(std3DSimpleTexStage* pStage, std3DIntermediateFbo* pFbo, GLuint texId, GLuint texId2, GLuint texId3, flex_t param1, flex_t param2, flex_t param3, int gen_mips);
void std3D_DrawMapOverlay();
void std3D_DrawUIRenderList();

static void std3D_GetLetterboxViewport(int* outX, int* outY, int* outW, int* outH)
{
    int vpX = 0, vpY = 0, vpW = Window_xSize, vpH = Window_ySize;
    if (Window_resW > 0 && Window_resH > 0 && Window_xSize > 0 && Window_ySize > 0)
    {
        double targetAspect = (double)Window_resW / (double)Window_resH;
        double winAspect = (double)Window_xSize / (double)Window_ySize;
        double aspectDiff = winAspect - targetAspect;
        if (aspectDiff < 0.0) aspectDiff = -aspectDiff;
        if (aspectDiff > 0.005)
        {
            if (winAspect > targetAspect)
            {
                vpH = Window_ySize;
                vpW = (int)((double)Window_ySize * targetAspect + 0.5);
                if (vpW > Window_xSize) vpW = Window_xSize;
                vpX = (Window_xSize - vpW) / 2;
                vpY = 0;
            }
            else
            {
                vpW = Window_xSize;
                vpH = (int)((double)Window_xSize / targetAspect + 0.5);
                if (vpH > Window_ySize) vpH = Window_ySize;
                vpX = 0;
                vpY = (Window_ySize - vpH) / 2;
            }
        }
    }
    *outX = vpX;
    *outY = vpY;
    *outW = vpW;
    *outH = vpH;
}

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

    glBindFramebuffer(GL_FRAMEBUFFER, std3D_windowFbo);
    glViewport(0, 0, Window_xSize, Window_ySize);
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glDepthMask(GL_TRUE);
    glCullFace(GL_FRONT);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glDepthFunc(GL_ALWAYS);
    glUseProgram(programMenu);

    // Software-rendered world frames must use the original palette shader path.
    glUniform1i(programMenu_uniform_pngFullscreen, 0);
    glUniform1i(programMenu_uniform_usePngBackground, 0);
    if (programMenu_uniform_menuBilinear >= 0)
        glUniform1i(programMenu_uniform_menuBilinear, jkPlayer_bNearestGameplay ? 0 : 1);

    // Full-window quad sampling the entire world texture, same tv convention as the menu present
    // (screen top y=0 -> tv=0), so the top-down 8bpp buffer renders upright.
    GL_tmpVertices[0].x = 0.0;           GL_tmpVertices[0].y = 0.0;           GL_tmpVertices[0].tu = 0.0; GL_tmpVertices[0].tv = 0.0;
    GL_tmpVertices[1].x = 0.0;           GL_tmpVertices[1].y = Window_ySize;  GL_tmpVertices[1].tu = 0.0; GL_tmpVertices[1].tv = 1.0;
    GL_tmpVertices[2].x = Window_xSize;  GL_tmpVertices[2].y = Window_ySize;  GL_tmpVertices[2].tu = 1.0; GL_tmpVertices[2].tv = 1.0;
    GL_tmpVertices[3].x = Window_xSize;  GL_tmpVertices[3].y = 0.0;           GL_tmpVertices[3].tu = 1.0; GL_tmpVertices[3].tv = 0.0;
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
        float scaleX = 1.0 / ((double)Window_xSize / 2.0);
        float scaleY = 1.0 / ((double)Window_ySize / 2.0);
        float width = Window_xSize, height = Window_ySize;
        float d3dmat[16] = {
            scaleX, 0, 0, 0,
            0, -scaleY, 0, 0,
            0, 0, 1, 0,
            -(width / 2) * scaleX, (height / 2) * scaleY, -1, 1
        };
        int vpX, vpY, vpW, vpH;
        std3D_GetLetterboxViewport(&vpX, &vpY, &vpW, &vpH);
        glUniformMatrix4fv(programMenu_uniform_mvp, 1, GL_FALSE, d3dmat);
        glViewport(vpX, vpY, vpW, vpH);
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

// PNG menu background support
static void std3D_UpdatePngMenuMask(void)
{
#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)
    const uint8_t* mask = jkGuiRend_PngMaskGetData();

    if (!mask)
        return;

    if (!std3D_pngMenuMaskTexture)
    {
        glGenTextures(1, &std3D_pngMenuMaskTexture);

        if (!std3D_pngMenuMaskTexture)
            return;

        glBindTexture(GL_TEXTURE_2D, std3D_pngMenuMaskTexture);

        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    }
    else
    {
        glBindTexture(GL_TEXTURE_2D, std3D_pngMenuMaskTexture);
    }

    GLint oldUnpackAlignment = 4;
    glGetIntegerv(GL_UNPACK_ALIGNMENT, &oldUnpackAlignment);
    glPixelStorei(GL_UNPACK_ALIGNMENT, 1);

    glTexImage2D(
        GL_TEXTURE_2D,
        0,
        GL_R8,
        640,
        480,
        0,
        GL_RED,
        GL_UNSIGNED_BYTE,
        mask
    );

    glPixelStorei(GL_UNPACK_ALIGNMENT, oldUnpackAlignment);
#endif
}

#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)

// Added: PNG font replacement - validate optional high-resolution atlas.
static int std3D_ValidatePngFontAtlas(
    const char* pngPath,
    int originalWidth,
    int originalHeight
)
{
    if (!pngPath || originalWidth <= 0 || originalHeight <= 0)
        return 0;

    int width = 0;
    int height = 0;
    int hasAlpha = 0;
    unsigned char* pixels = NULL;

    // Added: PNG font replacement - decode atlas using existing PNG loader.
    if (!jkgm_loadPngImage(
        pngPath,
        &width,
        &height,
        &hasAlpha,
        &pixels,
        0))
    {
        return 0;
    }

    int valid = 0;

    // Added: PNG font replacement - require transparent RGBA artwork
    // and an integer upscale of the original font atlas.
    if (pixels && hasAlpha)
    {
        for (int scale = 2; scale <= 4; scale++)
        {
            if ((long long)width == (long long)originalWidth * scale &&
                (long long)height == (long long)originalHeight * scale)
            {
                valid = scale;
                break;
            }
        }
    }

    // Added: PNG font replacement - release decoded image data.
    if (pixels)
        jkgm_aligned_free(pixels);

    return valid;
}

// Added: PNG font replacement - register validated replacement atlas.
int std3D_RegisterPngFontAtlas(
    const char* pngPath,
    const tVBuffer* originalBitmap,
    int originalWidth,
    int originalHeight
)
{
    // Added: PNG font replacement - reject invalid registration.
    if (!pngPath || !originalBitmap ||
        originalWidth <= 0 || originalHeight <= 0)
    {
        return 0;
    }

    // Added: PNG font replacement - avoid duplicate registrations.
    for (int i = 0; i < std3D_pngFontAtlasCount; i++)
    {
        if (std3D_pngFontAtlases[i].originalBitmap == originalBitmap)
        {
            return std3D_pngFontAtlases[i].scale;
        }
    }

    // Added: PNG font replacement - enforce registry capacity.
    if (std3D_pngFontAtlasCount >= STD3D_MAX_PNG_FONT_ATLASES)
        return 0;

    int scale = std3D_ValidatePngFontAtlas(
        pngPath,
        originalWidth,
        originalHeight
    );

    // Added: PNG font replacement - preserve original SFT fallback.
    if (scale <= 0)
        return 0;

    // Added: PNG font replacement - initialize registry entry.
    std3DPngFontAtlas* atlas =
        &std3D_pngFontAtlases[std3D_pngFontAtlasCount];

    memset(atlas, 0, sizeof(*atlas));

    atlas->originalBitmap = originalBitmap;
    atlas->originalWidth = originalWidth;
    atlas->originalHeight = originalHeight;
    atlas->scale = scale;
    atlas->textureId = 0;

    // Added: PNG font replacement - retain replacement filename.
    stdString_snprintf(
        atlas->pngPath,
        sizeof(atlas->pngPath),
        "%s",
        pngPath
    );

    std3D_pngFontAtlasCount++;

    stdPlatform_Printf(
        "PNG font replacement registered: %s (%dx)\n",
        atlas->pngPath,
        atlas->scale
    );

    return scale;
}

// Added: PNG font replacement - remove atlas registration when font is freed.
void std3D_UnregisterPngFontAtlas(const tVBuffer* originalBitmap)
{
    if (!originalBitmap)
        return;

    // Added: PNG font replacement - invalidate glyphs referencing a freed atlas.
    for (int i = 0; i < std3D_pngFontGlyphCount; i++)
    {
        std3DPngFontGlyph* glyph = &std3D_pngFontGlyphs[i];

        if (glyph->originalBitmap == originalBitmap)
        {
            glyph->active = 0;
            glyph->originalBitmap = NULL;
        }
    }

    for (int i = 0; i < std3D_pngFontAtlasCount; i++)
    {
        std3DPngFontAtlas* atlas = &std3D_pngFontAtlases[i];

        if (atlas->originalBitmap != originalBitmap)
            continue;

        // Added: PNG font replacement - release the atlas GPU texture.
        if (atlas->textureId != 0)
        {
            glDeleteTextures(1, &atlas->textureId);
            atlas->textureId = 0;
        }

        // Added: PNG font replacement - compact registry after removal.
        for (int j = i; j < std3D_pngFontAtlasCount - 1; j++)
        {
            std3D_pngFontAtlases[j] = std3D_pngFontAtlases[j + 1];
        }

        std3D_pngFontAtlasCount--;

        // Added: PNG font replacement - clear unused final entry.
        memset(
            &std3D_pngFontAtlases[std3D_pngFontAtlasCount],
            0,
            sizeof(std3DPngFontAtlas)
        );

        return;
    }
}

// Added: PNG font replacement - detect registered glyph atlas.
int std3D_HasPngFontAtlas(const tVBuffer* originalBitmap)
{
    if (!originalBitmap)
        return 0;

    for (int i = 0; i < std3D_pngFontAtlasCount; i++)
    {
        if (std3D_pngFontAtlases[i].originalBitmap == originalBitmap)
            return 1;
    }

    return 0;
}

// Added: PNG font replacement - check whether GPU atlas is ready.
int std3D_IsPngFontAtlasReady(const tVBuffer* originalBitmap)
{
    if (!originalBitmap)
        return 0;

    for (int i = 0; i < std3D_pngFontAtlasCount; i++)
    {
        const std3DPngFontAtlas* atlas = &std3D_pngFontAtlases[i];

        if (atlas->originalBitmap == originalBitmap)
            return atlas->textureId != 0;
    }

    return 0;
}

// Added: PNG font replacement - check whether menu overlay rendering is supported.
int std3D_CanRenderPngMenuFonts(void)
{
    return jkGuiRend_IsMenuActive() &&
        !jkCutscene_isRendering &&
        !jkGame_isDDraw;
}

// Added: PNG font replacement - record glyph for GPU rendering.
int std3D_RecordPngFontGlyph(
    const tVBuffer* originalBitmap,
    int destX,
    int destY,
    const rdRect* sourceRect
)
{
    if (!originalBitmap || !sourceRect)
        return 0;

    if (sourceRect->width <= 0 || sourceRect->height <= 0)
        return 0;

    // Added: PNG font replacement - reject out-of-bounds glyph rectangles.
    if (sourceRect->x < 0 ||
        sourceRect->y < 0 ||
        (long long)sourceRect->x + sourceRect->width >
        originalBitmap->format.width ||
        (long long)sourceRect->y + sourceRect->height >
        originalBitmap->format.height)
    {
        return 0;
    }

    if (!std3D_HasPngFontAtlas(originalBitmap))
        return 0;

    // Added: PNG font replacement - reuse invalidated glyph slots.
    std3DPngFontGlyph* glyph = NULL;

    for (int i = 0; i < std3D_pngFontGlyphCount; i++)
    {
        if (!std3D_pngFontGlyphs[i].active)
        {
            glyph = &std3D_pngFontGlyphs[i];
            break;
        }
    }

    // Added: PNG font replacement - allocate a new slot if needed.
    if (!glyph)
    {
        if (std3D_pngFontGlyphCount >= STD3D_MAX_PNG_FONT_GLYPHS)
            return 0;

        glyph = &std3D_pngFontGlyphs[std3D_pngFontGlyphCount++];
    }

    glyph->originalBitmap = originalBitmap;

    glyph->sourceX = sourceRect->x;
    glyph->sourceY = sourceRect->y;
    glyph->sourceWidth = sourceRect->width;
    glyph->sourceHeight = sourceRect->height;

    glyph->destX = destX;
    glyph->destY = destY;
    glyph->destWidth = sourceRect->width;
    glyph->destHeight = sourceRect->height;

    glyph->active = 1;

    // Added: PNG font replacement - confirm glyph was recorded.
    return 1;
}

// Added: PNG font replacement - find uploaded atlas for a glyph.
static std3DPngFontAtlas* std3D_FindPngFontAtlas(
    const tVBuffer* originalBitmap
)
{
    if (!originalBitmap)
        return NULL;

    for (int i = 0; i < std3D_pngFontAtlasCount; i++)
    {
        std3DPngFontAtlas* atlas = &std3D_pngFontAtlases[i];

        if (atlas->originalBitmap == originalBitmap &&
            atlas->textureId != 0)
        {
            return atlas;
        }
    }

    return NULL;
}

// Added: PNG font replacement - construct a screen-space glyph quad.
static void std3D_BuildPngFontGlyphQuad(
    const std3DPngFontGlyph* glyph,
    const std3DPngFontAtlas* atlas,
    float menuX,
    float menuScale,
    D3DVERTEX vertices[4]
)
{
    if (!glyph || !atlas || !vertices)
        return;

    // Added: PNG font replacement - convert SFT coordinates to PNG UVs.
    float u0 = (float)glyph->sourceX / atlas->originalWidth;
    float v0 = (float)glyph->sourceY / atlas->originalHeight;

    float u1 = (float)(glyph->sourceX + glyph->sourceWidth)
        / atlas->originalWidth;

    float v1 = (float)(glyph->sourceY + glyph->sourceHeight)
        / atlas->originalHeight;

    // Added: PNG font replacement - match original menu positioning.
    float x0 = menuX + glyph->destX * menuScale;
    float y0 = glyph->destY * menuScale;

    float x1 = x0 + glyph->destWidth * menuScale;
    float y1 = y0 + glyph->destHeight * menuScale;

    memset(vertices, 0, sizeof(D3DVERTEX) * 4);

    // Top-left
    vertices[0].x = x0;
    vertices[0].y = y0;
    vertices[0].tu = u0;
    vertices[0].tv = v0;

    // Bottom-left
    vertices[1].x = x0;
    vertices[1].y = y1;
    vertices[1].tu = u0;
    vertices[1].tv = v1;

    // Bottom-right
    vertices[2].x = x1;
    vertices[2].y = y1;
    vertices[2].tu = u1;
    vertices[2].tv = v1;

    // Top-right
    vertices[3].x = x1;
    vertices[3].y = y0;
    vertices[3].tu = u1;
    vertices[3].tv = v0;

    // Added: PNG font replacement - preserve full opacity and vertex color.
    for (int i = 0; i < 4; i++)
    {
        vertices[i].z = 0.0f;
        vertices[i].color = 0xFFFFFFFF;
    }
}

// Added: PNG font replacement - upload and draw a batch of glyphs.
static void std3D_DrawPngFontBatch(
    GLuint textureId,
    int glyphCount
)
{
    if (!textureId || glyphCount <= 0)
        return;

    // Added: PNG font replacement - upload batched glyph vertices.
    glBufferData(
        GL_ARRAY_BUFFER,
        glyphCount * 4 * sizeof(D3DVERTEX),
        std3D_pngFontBatchVertices,
        GL_STREAM_DRAW
    );

    // Added: PNG font replacement - upload batched glyph indices.
    glBufferData(
        GL_ELEMENT_ARRAY_BUFFER,
        glyphCount * 6 * sizeof(GLushort),
        std3D_pngFontBatchIndices,
        GL_STREAM_DRAW
    );

    // Added: PNG font replacement - select the batch atlas.
    glBindTexture(GL_TEXTURE_2D, textureId);

    // Added: PNG font replacement - draw all glyphs in the batch.
    glDrawElements(
        GL_TRIANGLES,
        glyphCount * 6,
        GL_UNSIGNED_SHORT,
        0
    );
}

// Added: PNG font replacement - render glyphs in ordered atlas batches.
static void std3D_DrawPngFontGlyphs(
    float menuX,
    float menuScale
)
{
    if (std3D_pngFontGlyphCount <= 0)
        return;

    GLuint batchTexture = 0;
    int batchGlyphCount = 0;
    int renderingStarted = 0;

    for (int i = 0; i < std3D_pngFontGlyphCount; i++)
    {
        std3DPngFontGlyph* glyph = &std3D_pngFontGlyphs[i];

        if (!glyph->active)
            continue;

        std3DPngFontAtlas* atlas =
            std3D_FindPngFontAtlas(glyph->originalBitmap);

        if (!atlas || !atlas->textureId)
            continue;

        // Added: PNG font replacement - configure rendering once per pass.
        if (!renderingStarted)
        {
            glBindBuffer(GL_ARRAY_BUFFER, menu_vbo_all);
            glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, menu_ibo_triangle);

            glVertexAttribPointer(
                programMenu_attribute_coord3d,
                3, GL_FLOAT, GL_FALSE,
                sizeof(D3DVERTEX),
                (GLvoid*)offsetof(D3DVERTEX, x)
            );

            glVertexAttribPointer(
                programMenu_attribute_v_color,
                4, GL_UNSIGNED_BYTE, GL_TRUE,
                sizeof(D3DVERTEX),
                (GLvoid*)offsetof(D3DVERTEX, color)
            );

            glVertexAttribPointer(
                programMenu_attribute_v_uv,
                2, GL_FLOAT, GL_FALSE,
                sizeof(D3DVERTEX),
                (GLvoid*)offsetof(D3DVERTEX, tu)
            );

            glUniform1i(programMenu_uniform_pngFontRendering, 1);
            glActiveTexture(GL_TEXTURE0);

            renderingStarted = 1;
        }

        // Added: PNG font replacement - flush on atlas change or capacity.
        if (batchGlyphCount > 0 &&
            (batchTexture != atlas->textureId ||
                batchGlyphCount >= STD3D_MAX_PNG_FONT_BATCH_GLYPHS))
        {
            std3D_DrawPngFontBatch(
                batchTexture,
                batchGlyphCount
            );

            batchGlyphCount = 0;
        }

        batchTexture = atlas->textureId;

        // Added: PNG font replacement - calculate batch geometry offsets.
        int vertexOffset = batchGlyphCount * 4;
        int indexOffset = batchGlyphCount * 6;

        // Added: PNG font replacement - append glyph geometry.
        std3D_BuildPngFontGlyphQuad(
            glyph,
            atlas,
            menuX,
            menuScale,
            &std3D_pngFontBatchVertices[vertexOffset]
        );

        // Added: PNG font replacement - preserve original triangle winding.
        std3D_pngFontBatchIndices[indexOffset + 0] =
            (GLushort)(vertexOffset + 1);

        std3D_pngFontBatchIndices[indexOffset + 1] =
            (GLushort)(vertexOffset + 0);

        std3D_pngFontBatchIndices[indexOffset + 2] =
            (GLushort)(vertexOffset + 2);

        std3D_pngFontBatchIndices[indexOffset + 3] =
            (GLushort)(vertexOffset + 0);

        std3D_pngFontBatchIndices[indexOffset + 4] =
            (GLushort)(vertexOffset + 3);

        std3D_pngFontBatchIndices[indexOffset + 5] =
            (GLushort)(vertexOffset + 2);

        batchGlyphCount++;
    }

    // Added: PNG font replacement - draw the remaining glyph batch.
    if (batchGlyphCount > 0)
    {
        std3D_DrawPngFontBatch(
            batchTexture,
            batchGlyphCount
        );
    }

    // Added: PNG font replacement - restore original menu rendering state.
    if (renderingStarted)
    {
        glBindTexture(GL_TEXTURE_2D, (GLuint)Video_menuBuffer.gpuHandle);
        glUniform1i(programMenu_uniform_pngFontRendering, 0);
    }
}

// Added: PNG font replacement - clear tracked glyphs.
void std3D_ClearPngFontGlyphs(void)
{
    std3D_pngFontGlyphCount = 0;
}

// Added: PNG font replacement - invalidate glyphs in a redrawn region.
void std3D_InvalidatePngFontGlyphs(const rdRect* rect)
{
    if (!rect || rect->width <= 0 || rect->height <= 0)
        return;

    const int left = rect->x;
    const int top = rect->y;
    const int right = left + rect->width;
    const int bottom = top + rect->height;

    for (int i = 0; i < std3D_pngFontGlyphCount; i++)
    {
        std3DPngFontGlyph* glyph = &std3D_pngFontGlyphs[i];

        if (!glyph->active)
            continue;

        const int glyphRight = glyph->destX + glyph->destWidth;
        const int glyphBottom = glyph->destY + glyph->destHeight;

        // Added: PNG font replacement - detect overlapping rectangles.
        if (glyph->destX < right &&
            glyphRight > left &&
            glyph->destY < bottom &&
            glyphBottom > top)
        {
            glyph->active = 0;
        }
    }
}

#endif // SDL2_RENDER && TARGET_CAN_JKGM

// PNG menu background support
static void std3D_LoadPngMenuBackground(void)
{
#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)
    const char* bmPath = jkGuiRend_PngGetBackgroundPath();

    char pngPath[256] = { 0 };

    if (bmPath && bmPath[0])
    {
        const char* filename = strrchr(bmPath, '\\');

        if (!filename)
            filename = strrchr(bmPath, '/');

        filename = filename ? filename + 1 : bmPath;

        snprintf(
            pngPath,
            sizeof(pngPath),
            "RESOURCE/ui/bm/%s",
            filename
        );

        char* extension = strrchr(pngPath, '.');

        if (extension &&
            (extension[1] == 'b' || extension[1] == 'B') &&
            (extension[2] == 'm' || extension[2] == 'M') &&
            extension[3] == '\0')
        {
            strcpy(extension, ".png");
        }
        else
        {
            pngPath[0] = '\0';
        }
    }

    // Keep the existing texture when the background has not changed.
    if (strcmp(std3D_pngMenuCurrentPath, pngPath) == 0)
        return;

    // Release the previous menu background.
    if (std3D_pngMenuTexture)
    {
        glDeleteTextures(1, &std3D_pngMenuTexture);
        std3D_pngMenuTexture = 0;
    }

    std3D_pngMenuWidth = 0;
    std3D_pngMenuHeight = 0;

    strcpy(std3D_pngMenuCurrentPath, pngPath);

    // No supported background or filename.
    if (!pngPath[0])
        return;

    int width = 0;
    int height = 0;
    int hasAlpha = 0;
    unsigned char* pixels = NULL;

    if (!jkgm_loadPngImage(
        pngPath,
        &width,
        &height,
        &hasAlpha,
        &pixels,
        0
    ))
    {
        // The original BM remains active when no PNG is available.
        return;
    }

    if (!pixels || width <= 0 || height <= 0)
    {
        jkgm_aligned_free(pixels);
        return;
    }

    glGenTextures(1, &std3D_pngMenuTexture);

    if (!std3D_pngMenuTexture)
    {
        jkgm_aligned_free(pixels);
        return;
    }

    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, std3D_pngMenuTexture);

    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);

    GLint oldUnpackAlignment = 4;
    glGetIntegerv(GL_UNPACK_ALIGNMENT, &oldUnpackAlignment);
    glPixelStorei(GL_UNPACK_ALIGNMENT, 1);

    GLenum format = hasAlpha ? GL_RGBA : GL_RGB;

    glTexImage2D(
        GL_TEXTURE_2D,
        0,
        format,
        width,
        height,
        0,
        format,
        GL_UNSIGNED_BYTE,
        pixels
    );

    glPixelStorei(GL_UNPACK_ALIGNMENT, oldUnpackAlignment);

    std3D_pngMenuWidth = width;
    std3D_pngMenuHeight = height;

    jkgm_aligned_free(pixels);

    stdPlatform_Printf(
        "PNG menu background loaded: %s (%dx%d)\n",
        pngPath,
        width,
        height
    );
#endif
}

#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)

// Added: PNG font replacement - upload registered atlases to OpenGL.
static void std3D_UploadPngFontAtlases(void)
{
    GLint maxTextureSize = 0;

    for (int i = 0; i < std3D_pngFontAtlasCount; i++)
    {
        std3DPngFontAtlas* atlas = &std3D_pngFontAtlases[i];

        // Added: PNG font replacement - skip uploaded or failed atlases.
        if (atlas->textureId != 0 || atlas->uploadFailed)
            continue;

        // Added: PNG font replacement - query hardware texture limits.
        if (maxTextureSize == 0)
        {
            glGetIntegerv(GL_MAX_TEXTURE_SIZE, &maxTextureSize);

            if (maxTextureSize <= 0)
                return;
        }

        // Added: PNG font replacement - reject unsupported atlas dimensions.
        if ((long long)atlas->originalWidth * atlas->scale > maxTextureSize ||
            (long long)atlas->originalHeight * atlas->scale > maxTextureSize)
        {
            stdPlatform_Printf(
                "PNG font exceeds GPU texture limit: %s (maximum %d)\n",
                atlas->pngPath,
                maxTextureSize
            );

            atlas->uploadFailed = 1;
            continue;
        }

        int width = 0;
        int height = 0;
        int hasAlpha = 0;
        unsigned char* pixels = NULL;

        // Added: PNG font replacement - decode registered PNG artwork.
        if (!jkgm_loadPngImage(
            atlas->pngPath,
            &width,
            &height,
            &hasAlpha,
            &pixels,
            0))
        {
            stdPlatform_Printf(
                "PNG font decode failed: %s\n",
                atlas->pngPath
            );

            atlas->uploadFailed = 1;
            continue;
        }

        // Added: PNG font replacement - revalidate dimensions before upload.
        if (!pixels || !hasAlpha ||
            (long long)width != (long long)atlas->originalWidth * atlas->scale ||
            (long long)height != (long long)atlas->originalHeight * atlas->scale)
        {
            if (pixels)
                jkgm_aligned_free(pixels);

            stdPlatform_Printf(
                "PNG font validation failed: %s\n",
                atlas->pngPath
            );

            atlas->uploadFailed = 1;
            continue;
        }

        // Added: PNG font replacement - clear previous OpenGL errors.
        // Limit attempts to avoid an indefinite loop.
        for (int errorIndex = 0; errorIndex < 16; errorIndex++)
        {
            if (glGetError() == GL_NO_ERROR)
                break;
        }

        GLuint texture = 0;
        glGenTextures(1, &texture);

        if (!texture)
        {
            jkgm_aligned_free(pixels);

            stdPlatform_Printf(
                "PNG font texture creation failed: %s\n",
                atlas->pngPath
            );

            atlas->uploadFailed = 1;
            continue;
        }

        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, texture);

        // Added: PNG font replacement - preserve high-resolution artwork.
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);

        GLint oldUnpackAlignment = 4;
        glGetIntegerv(GL_UNPACK_ALIGNMENT, &oldUnpackAlignment);
        glPixelStorei(GL_UNPACK_ALIGNMENT, 1);

        glTexImage2D(
            GL_TEXTURE_2D,
            0,
            GL_RGBA,
            width,
            height,
            0,
            GL_RGBA,
            GL_UNSIGNED_BYTE,
            pixels
        );

        glPixelStorei(GL_UNPACK_ALIGNMENT, oldUnpackAlignment);

        // Added: PNG font replacement - release decoded CPU pixels.
        jkgm_aligned_free(pixels);

        // Added: PNG font replacement - verify successful GPU upload.
        GLenum uploadError = glGetError();

        if (uploadError != GL_NO_ERROR)
        {
            glDeleteTextures(1, &texture);

            stdPlatform_Printf(
                "PNG font texture upload failed: %s (GL error 0x%04X)\n",
                atlas->pngPath,
                (unsigned int)uploadError
            );

            atlas->uploadFailed = 1;
            continue;
        }

        // Added: PNG font replacement - mark only successful uploads as ready.
        atlas->textureId = texture;

        stdPlatform_Printf(
            "PNG font texture uploaded: %s (%dx%d)\n",
            atlas->pngPath,
            width,
            height
        );
    }
}

#endif // SDL2_RENDER && TARGET_CAN_JKGM

void std3D_DrawMenu()
{
    if (Main_bHeadless) return;

#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)
    // Added: PNG font replacement - upload atlases with active GL context.
    std3D_UploadPngFontAtlases();
#endif

    // PNG menu background support
    if (jkGuiRend_IsMenuActive() &&
        !jkCutscene_isRendering)
    {
        std3D_LoadPngMenuBackground();

        if (std3D_pngMenuTexture)
            std3D_UpdatePngMenuMask();
    }

    //printf("Draw menu\n");
    std3D_DrawSceneFbo();
    //glFlush();

    // When the software renderer presented the world this frame, its buffer already contains the HUD
    // (Video_swCompositeOverlaysIntoWorld folded it in), so the in-game menu-overlay quad is skipped.
    int rdsw_bWorldPresented = 0;
#ifdef RDRASTER_SOFTWARE_RENDERER
    rdsw_bWorldPresented = Video_swWorldPresentPending; // capture before PresentSWWorld clears it
    // Draw the full-window software world (world + composited HUD) as the single frame.
    std3D_PresentSWWorld();
#endif

    glBindFramebuffer(GL_FRAMEBUFFER, std3D_windowFbo);
    glDepthMask(GL_TRUE);
    glCullFace(GL_FRONT);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glDepthFunc(GL_ALWAYS);
    glUseProgram(programMenu);
    if (programMenu_uniform_menuBilinear >= 0)
        glUniform1i(programMenu_uniform_menuBilinear, jkPlayer_bNearestMenuHud ? 0 : 1);

    // PNG menu background support
    glUniform1i(programMenu_uniform_usePngBackground, 0);
    glUniform1i(programMenu_uniform_pngFullscreen, 0);
    glUniform1i(programMenu_uniform_pngCharacterPreview, 0);
    // Added: PNG font replacement - default to original menu rendering.
    glUniform1i(programMenu_uniform_pngFontRendering, 0);
    
    float menu_w, menu_h, menu_u, menu_v, menu_x;
    menu_w = (double)Window_xSize;
    menu_h = (double)Window_ySize;
    menu_u = 1.0;
    menu_v = 1.0;
    menu_x = 0.0;
    
    int bFixHudScale = 0;

    double fake_windowW = (double)Window_xSize;
    double fake_windowH = (double)Window_ySize;

    if (!jkGame_isDDraw && !jkCutscene_isRendering)
    {
        // Stretch screen
        menu_u = (1.0 / Video_menuBuffer.format.width) * 640.0;
        menu_v = (1.0 / Video_menuBuffer.format.height) * 480.0;

        // Keep 4:3 aspect
        menu_x = (menu_w - (menu_h * (640.0 / 480.0))) / 2.0;
        menu_w = (menu_h * (640.0 / 480.0));
    }
    else if (jkCutscene_isRendering) {
        bFixHudScale = 1;

        menu_w = Video_menuBuffer.format.width;
        menu_h = Video_menuBuffer.format.height;

        // For ultrawide screens, limit the width to 16:9
        if (Window_xSize > Window_ySize && ((double)Window_xSize / (double)Window_ySize) > (Main_bMotsCompat ? (16.0/9.0) : (21.0/9.0))) {
            fake_windowW = fake_windowH * (16.0/9.0);
        }

        // Keep 4:3 aspect
        menu_x = (menu_w - (menu_h * (640.0 / 480.0))) / 2.0;

    }
    else
    {
        bFixHudScale = 0;

        int vpX = 0, vpY = 0, vpW = Window_xSize, vpH = Window_ySize;
        std3D_GetLetterboxViewport(&vpX, &vpY, &vpW, &vpH);
        menu_w = (float)vpW;
        menu_h = (float)vpH;
    }

    if (!bFixHudScale)
    {
        GL_tmpVertices[0].x = menu_x;
        GL_tmpVertices[0].y = 0.0;
        GL_tmpVertices[0].z = 0.0;
        GL_tmpVertices[0].tu = 0.0;
        GL_tmpVertices[0].tv = 0.0;
        *(uint32_t*)&GL_tmpVertices[0].nx = 0;
        GL_tmpVertices[0].color = 0xFFFFFFFF;
        *(uint32_t*)&GL_tmpVertices[0].nz = 0;
        
        GL_tmpVertices[1].x = menu_x;
        GL_tmpVertices[1].y = menu_h;
        GL_tmpVertices[1].z = 0.0;
        GL_tmpVertices[1].tu = 0.0;
        GL_tmpVertices[1].tv = menu_v;
        *(uint32_t*)&GL_tmpVertices[1].nx = 0;
        GL_tmpVertices[1].color = 0xFFFFFFFF;
        *(uint32_t*)&GL_tmpVertices[1].nz = 0;
        
        GL_tmpVertices[2].x = menu_x + menu_w;
        GL_tmpVertices[2].y = menu_h;
        GL_tmpVertices[2].z = 0.0;
        GL_tmpVertices[2].tu = menu_u;
        GL_tmpVertices[2].tv = menu_v;
        *(uint32_t*)&GL_tmpVertices[2].nx = 0;
        GL_tmpVertices[2].color = 0xFFFFFFFF;
        *(uint32_t*)&GL_tmpVertices[2].nz = 0;
        
        GL_tmpVertices[3].x = menu_x + menu_w;
        GL_tmpVertices[3].y = 0.0;
        GL_tmpVertices[3].z = 0.0;
        GL_tmpVertices[3].tu = menu_u;
        GL_tmpVertices[3].tv = 0.0;
        *(uint32_t*)&GL_tmpVertices[3].nx = 0;
        GL_tmpVertices[3].color = 0xFFFFFFFF;
        *(uint32_t*)&GL_tmpVertices[3].nz = 0;
        
        GL_tmpTris[0].v1 = 1;
        GL_tmpTris[0].v2 = 0;
        GL_tmpTris[0].v3 = 2;
        
        GL_tmpTris[1].v1 = 0;
        GL_tmpTris[1].v2 = 3;
        GL_tmpTris[1].v3 = 2;

        // The software renderer already folded the HUD into the world buffer it just presented, so
        // suppress this redundant in-game menu-overlay quad (else the HUD would be drawn twice).
        GL_tmpVerticesAmt = rdsw_bWorldPresented ? 0 : 4;
        GL_tmpTrisAmt = rdsw_bWorldPresented ? 0 : 2;
    }
    else if (jkCutscene_isRendering)
    {
        GL_tmpVerticesAmt = 0;
        GL_tmpTrisAmt = 0;

        glBlendFunc(GL_SRC_ALPHA, GL_SRC_ALPHA);

        int video_height = Main_bMotsCompat ? 350 : 300;
        int subs_y = 350;
        int subs_h = 130;
        if (Main_bMotsCompat) {
            subs_y = 400;
            subs_h = 80;
        }

        float partial_menu_w = (menu_h * (640.0 / 480.0));
        float upscale = fake_windowW/640.0;
        float upscale2 = (fake_windowH - (50 + video_height * upscale))/((double)subs_h);
        float upscale3 = 1.0;//Window_ySize/480.0;

        if (upscale2 < 1.0) {
            upscale2 = 1.0;
            if (fake_windowH > 480.0) {
                upscale2 = 2.0;
            }
        }
        if (upscale2 > upscale) {
            upscale2 = upscale;
        }

        float shift_y = ((double)Window_ySize - fake_windowH) / 2.0;
        float shift_x = ((double)Window_xSize - fake_windowW) / 2.0;

        float sub_width = 640*upscale2;
        float sub_x = (fake_windowW - sub_width) / 2.0;

        float pause_width = 640*upscale3;
        float pause_x = (fake_windowW - pause_width) / 2.0;

        //printf("%f %f, %f %f %f, %d %d\n", sub_x, pause_x, upscale, upscale2, upscale3, Window_xSize, Window_ySize);

        // Main View
        std3D_DrawMenuSubrect(0, 50, 640, video_height, shift_x + 0, shift_y + 50, upscale);

        // Subtitles
        if (jkCutscene_dword_55B750) {
            

            // Some monitors might not have a bottom black bar, so draw an outline
            std3D_DrawMenuSubrect2(0, subs_y, 640, subs_h, shift_x + sub_x-2, shift_y + fake_windowH - (subs_h*upscale2), upscale2);
            std3D_DrawMenuSubrect2(0, subs_y, 640, subs_h, shift_x + sub_x+2, shift_y + fake_windowH - (subs_h*upscale2), upscale2);
            std3D_DrawMenuSubrect2(0, subs_y, 640, subs_h, shift_x + sub_x, shift_y + fake_windowH - (subs_h*upscale2) - 2, upscale2);
            std3D_DrawMenuSubrect2(0, subs_y, 640, subs_h, shift_x + sub_x, shift_y + fake_windowH - (subs_h*upscale2) + 2, upscale2);

            //std3D_DrawMenuSubrect2(0, subs_y, 640, subs_h, shift_x + sub_x-2, shift_y + fake_windowH - (subs_h*upscale2) -2, upscale2);
            //std3D_DrawMenuSubrect2(0, subs_y, 640, subs_h, shift_x + sub_x+2, shift_y + fake_windowH - (subs_h*upscale2) +2, upscale2);
            //std3D_DrawMenuSubrect2(0, subs_y, 640, subs_h, shift_x + sub_x+2, shift_y + fake_windowH - (subs_h*upscale2) - 2, upscale2);
            //std3D_DrawMenuSubrect2(0, subs_y, 640, subs_h, shift_x + sub_x-2, shift_y + fake_windowH - (subs_h*upscale2) + 2, upscale2);

            std3D_DrawMenuSubrect(0, subs_y, 640, subs_h, shift_x + sub_x, shift_y + fake_windowH - (subs_h*upscale2), upscale2);
        }

        // Paused
        std3D_DrawMenuSubrect(0, 10, 640, 40, shift_x + pause_x, shift_y + 0*upscale, upscale3);
    }
    else
    {
        GL_tmpVerticesAmt = 0;
        GL_tmpTrisAmt = 0;

        // Main View
        std3D_DrawMenuSubrect(0, 128, menu_w, menu_h-256, 0, 128, 0.0);

        int hudVpX, hudVpY, hudVpW, hudVpH;
        std3D_GetLetterboxViewport(&hudVpX, &hudVpY, &hudVpW, &hudVpH);
        float hudScale = hudVpH / 480.0;

        // Left and Right HUD
        std3D_DrawMenuSubrect(0, menu_h - 64, 64, 64, 0, hudVpH - 64*hudScale, hudScale);
        std3D_DrawMenuSubrect(menu_w - 64, menu_h - 64, 64, 64, hudVpW - 64*hudScale, hudVpH - 64*hudScale, hudScale);

        // Items
        std3D_DrawMenuSubrect((menu_w / 2) - 128, menu_h - 64, 256, 64, (hudVpW / 2) - (128*hudScale), hudVpH - 64*hudScale, hudScale);

        // Text
        float textScale = hudScale;
        if (jkDev_BMFontHeight > 11) {
            textScale *= 11.0 / (float)jkDev_BMFontHeight;
        }
        float textWidth = menu_w - (48*2);
        float textHeight = jkDev_BMFontHeight * 5.5;
        float destTextWidth = textWidth * textScale;
        std3D_DrawMenuSubrect(48, 0, menu_w - (48*2), textHeight, (hudVpW / 2) - (destTextWidth / 2), 0, textScale);

        // Active forcepowers/items
        std3D_DrawMenuSubrect(menu_w - 48, 0, 48, 128, hudVpW - (48*hudScale), 0, hudScale);
    }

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
    GLuint menuTexId = std3D_SyncVBuffer(&Video_menuBuffer);
    glBindTexture(GL_TEXTURE_2D, menuTexId ? menuTexId : blank_tex);

    //GLushort data_elements[32 * 3];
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

    // PNG menu background support
    glUniform1i(programMenu_uniform_pngBackground, 2);
    glUniform1i(programMenu_uniform_pngMask, 3);
    glUniform2f(
        programMenu_uniform_pngUvScale,
        (float)Video_menuBuffer.format.width / 640.0f,
        (float)Video_menuBuffer.format.height / 480.0f
    );

    int usePngMenuBackground =
        jkGuiRend_IsMenuActive() &&
        !jkCutscene_isRendering &&
        GL_tmpTrisAmt > 0 &&
        std3D_pngMenuTexture != 0 &&
        std3D_pngMenuMaskTexture != 0;

    glUniform1i(
        programMenu_uniform_usePngBackground,
        usePngMenuBackground
    );

    if (usePngMenuBackground)
    {
        glActiveTexture(GL_TEXTURE2);
        glBindTexture(GL_TEXTURE_2D, std3D_pngMenuTexture);

        glActiveTexture(GL_TEXTURE3);
        glBindTexture(GL_TEXTURE_2D, std3D_pngMenuMaskTexture);

        glActiveTexture(GL_TEXTURE0);
    }

    glEnableVertexAttribArray(programMenu_attribute_coord3d);
    glEnableVertexAttribArray(programMenu_attribute_v_color);
    glEnableVertexAttribArray(programMenu_attribute_v_uv);

    {

    float maxX, maxY, scaleX, scaleY, width, height;
    int vpX = 0, vpY = 0, vpW = Window_xSize, vpH = Window_ySize;
    if (jkGame_isDDraw && !jkCutscene_isRendering) {
        std3D_GetLetterboxViewport(&vpX, &vpY, &vpW, &vpH);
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
    glViewport(vpX, vpY, vpW, vpH);

    }

    // Draw the PNG fullscreen, scaling to screen height and cropping horizontally.
    if (usePngMenuBackground &&
        std3D_pngMenuWidth > 0 &&
        std3D_pngMenuHeight > 0)
    {
        float screenAspect =
            (float)Window_xSize / (float)Window_ySize;

        float pngAspect =
            (float)std3D_pngMenuWidth / (float)std3D_pngMenuHeight;

        // Identify traditional 4:3 PNGs so they remain centered.
        int isTraditionalPng = pngAspect <= (4.0f / 3.0f + 0.01f);

        // Preserve height-based scaling for widescreen PNGs.
        // This keeps the central 4:3 artwork aligned with the GUI
        // while allowing additional artwork to extend horizontally.
        float cropX = screenAspect / pngAspect;
        float cropY = 1.0f;

        // Center traditional 4:3 PNGs without stretching or cropping.
        // Clear the background to black for centered traditional PNGs.
        if (isTraditionalPng && screenAspect > (4.0f / 3.0f))
        {
            GLfloat previousClearColor[4];
            glGetFloatv(GL_COLOR_CLEAR_VALUE, previousClearColor);

            glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);

            glClearColor(
                previousClearColor[0],
                previousClearColor[1],
                previousClearColor[2],
                previousClearColor[3]
            );
        }
        float pngLeft = 0.0f;
        float pngRight = (float)Window_xSize;

        if (isTraditionalPng && screenAspect > (4.0f / 3.0f))
        {
            float pngDisplayWidth = (float)Window_ySize * (4.0f / 3.0f);

            pngLeft = ((float)Window_xSize - pngDisplayWidth) * 0.5f;
            pngRight = pngLeft + pngDisplayWidth;

            cropX = 1.0f;
            cropY = 1.0f;
        }

        D3DVERTEX fullscreenVertices[4] = { 0 };

        fullscreenVertices[0].x = pngLeft;
        fullscreenVertices[0].y = 0.0f;
        fullscreenVertices[0].tu = 0.0f;
        fullscreenVertices[0].tv = 0.0f;

        fullscreenVertices[1].x = pngLeft;
        fullscreenVertices[1].y = (float)Window_ySize;
        fullscreenVertices[1].tu = 0.0f;
        fullscreenVertices[1].tv = 1.0f;

        fullscreenVertices[2].x = pngRight;
        fullscreenVertices[2].y = (float)Window_ySize;
        fullscreenVertices[2].tu = 1.0f;
        fullscreenVertices[2].tv = 1.0f;

        fullscreenVertices[3].x = pngRight;
        fullscreenVertices[3].y = 0.0f;
        fullscreenVertices[3].tu = 1.0f;
        fullscreenVertices[3].tv = 0.0f;

        for (int i = 0; i < 4; i++)
        {
            fullscreenVertices[i].color = 0xFFFFFFFF;
        }

        const GLushort fullscreenIndices[6] = {
            1, 0, 2,
            0, 3, 2
        };

        glUniform1i(programMenu_uniform_usePngBackground, 0);
        glUniform1i(programMenu_uniform_pngFullscreen, 1);
        glUniform2f(programMenu_uniform_pngCropScale, cropX, cropY);

        glActiveTexture(GL_TEXTURE2);
        glBindTexture(GL_TEXTURE_2D, std3D_pngMenuTexture);
        glActiveTexture(GL_TEXTURE0);

        glBindBuffer(GL_ARRAY_BUFFER, menu_vbo_all);
        glBufferData(
            GL_ARRAY_BUFFER,
            sizeof(fullscreenVertices),
            fullscreenVertices,
            GL_STREAM_DRAW
        );

        glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, menu_ibo_triangle);
        glBufferData(
            GL_ELEMENT_ARRAY_BUFFER,
            sizeof(fullscreenIndices),
            fullscreenIndices,
            GL_STREAM_DRAW
        );

        // Configure vertex attributes for the fullscreen quad.
        glVertexAttribPointer(
            programMenu_attribute_coord3d,
            3, GL_FLOAT, GL_FALSE,
            sizeof(D3DVERTEX),
            (GLvoid*)offsetof(D3DVERTEX, x)
        );

        glVertexAttribPointer(
            programMenu_attribute_v_color,
            4, GL_UNSIGNED_BYTE, GL_TRUE,
            sizeof(D3DVERTEX),
            (GLvoid*)offsetof(D3DVERTEX, color)
        );

        glVertexAttribPointer(
            programMenu_attribute_v_uv,
            2, GL_FLOAT, GL_FALSE,
            sizeof(D3DVERTEX),
            (GLvoid*)offsetof(D3DVERTEX, tu)
        );

        glDrawElements(GL_TRIANGLES, 6, GL_UNSIGNED_SHORT, 0);

        // Restore the original GUI rendering mode.
        glUniform1i(programMenu_uniform_pngFullscreen, 0);
        glUniform1i(
            programMenu_uniform_usePngBackground,
            usePngMenuBackground
        );
    }

    // Added: composite any offscreen 3D sub-canvas blitted into Video_menuBuffer (e.g. character preview)
    // over both PNG and paletted .BM menu backgrounds before the 2D GUI layer draws on top.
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
        float v0 = (float)std3D_menuOffscreenComposite.srcRect.y / srcH;
        float u1 = (float)(std3D_menuOffscreenComposite.srcRect.x + std3D_menuOffscreenComposite.srcRect.width) / srcW;
        float v1 = (float)(std3D_menuOffscreenComposite.srcRect.y + std3D_menuOffscreenComposite.srcRect.height) / srcH;

        float scaleMenuX = menu_w / 640.0f;
        float scaleMenuY = menu_h / 480.0f;
        float x0 = menu_x + (float)std3D_menuOffscreenComposite.dstRect.x * scaleMenuX;
        float y0 = (float)std3D_menuOffscreenComposite.dstRect.y * scaleMenuY;
        float x1 = x0 + (float)std3D_menuOffscreenComposite.dstRect.width * scaleMenuX;
        float y1 = y0 + (float)std3D_menuOffscreenComposite.dstRect.height * scaleMenuY;

        D3DVERTEX compVertices[4] = { 0 };
        compVertices[0].x = x0; compVertices[0].y = y0; compVertices[0].tu = u0; compVertices[0].tv = v0; compVertices[0].color = 0xFFFFFFFF;
        compVertices[1].x = x0; compVertices[1].y = y1; compVertices[1].tu = u0; compVertices[1].tv = v1; compVertices[1].color = 0xFFFFFFFF;
        compVertices[2].x = x1; compVertices[2].y = y1; compVertices[2].tu = u1; compVertices[2].tv = v1; compVertices[2].color = 0xFFFFFFFF;
        compVertices[3].x = x1; compVertices[3].y = y0; compVertices[3].tu = u1; compVertices[3].tv = v0; compVertices[3].color = 0xFFFFFFFF;

        const GLushort compIndices[6] = { 1, 0, 2, 0, 3, 2 };

        glUniform1i(programMenu_uniform_usePngBackground, 0);
        glUniform1i(programMenu_uniform_pngFullscreen, 0);
        glUniform1i(programMenu_uniform_pngCharacterPreview, 1);

        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, std3D_offscreenFb.characterPreview.tex);
        glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);

        glBindBuffer(GL_ARRAY_BUFFER, menu_vbo_all);
        glBufferData(GL_ARRAY_BUFFER, sizeof(compVertices), compVertices, GL_STREAM_DRAW);
        glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, menu_ibo_triangle);
        glBufferData(GL_ELEMENT_ARRAY_BUFFER, sizeof(compIndices), compIndices, GL_STREAM_DRAW);

        glVertexAttribPointer(programMenu_attribute_coord3d, 3, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, x));
        glVertexAttribPointer(programMenu_attribute_v_color, 4, GL_UNSIGNED_BYTE, GL_TRUE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, color));
        glVertexAttribPointer(programMenu_attribute_v_uv, 2, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, tu));

        glDrawElements(GL_TRIANGLES, 6, GL_UNSIGNED_SHORT, 0);

        glBindTexture(GL_TEXTURE_2D, menuTexId ? menuTexId : blank_tex);
        glUniform1i(programMenu_uniform_pngCharacterPreview, 0);
        glUniform1i(programMenu_uniform_usePngBackground, usePngMenuBackground);
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    }

    glBindBuffer(GL_ARRAY_BUFFER, menu_vbo_all);
    glBufferData(GL_ARRAY_BUFFER, GL_tmpVerticesAmt * sizeof(D3DVERTEX), GL_tmpVertices, GL_STREAM_DRAW);
    glVertexAttribPointer(programMenu_attribute_coord3d, 3, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, x));
    glVertexAttribPointer(programMenu_attribute_v_color, 4, GL_UNSIGNED_BYTE, GL_TRUE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, color));
    glVertexAttribPointer(programMenu_attribute_v_uv, 2, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, tu));
    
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

#if defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM)
    // Added: PNG font replacement - render GPU glyphs over the menu.
    if (std3D_CanRenderPngMenuFonts() &&
        GL_tmpTrisAmt > 0)
    {
        float pngFontScale = menu_h / 480.0f;

        std3D_DrawPngFontGlyphs(
            menu_x,
            pngFontScale
        );
    }
#endif

    glUniform1i(programMenu_uniform_usePngBackground, 0);

    if (usePngMenuBackground)
    {
        glActiveTexture(GL_TEXTURE2);
        glBindTexture(GL_TEXTURE_2D, 0);

        glActiveTexture(GL_TEXTURE3);
        glBindTexture(GL_TEXTURE_2D, 0);

        glActiveTexture(GL_TEXTURE0);
    }

    glDisableVertexAttribArray(programMenu_attribute_v_uv);
    glDisableVertexAttribArray(programMenu_attribute_v_color);
    glDisableVertexAttribArray(programMenu_attribute_coord3d);

    std3D_DrawMapOverlay();
    std3D_DrawUIRenderList();

    last_flags = 0;
}

void std3D_DrawMapOverlay()
{
    if (Main_bHeadless) return;

    //glFlush();

    glBindFramebuffer(GL_FRAMEBUFFER, std3D_windowFbo);
    glDepthMask(GL_TRUE);
    glCullFace(GL_FRONT);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    glDepthFunc(GL_ALWAYS);
    glUseProgram(programMenu);
    if (programMenu_uniform_menuBilinear >= 0)
        glUniform1i(programMenu_uniform_menuBilinear, jkPlayer_bNearestMenuHud ? 0 : 1);
    
    float menu_w = (double)Window_xSize;
    float menu_h = (double)Window_ySize;

    if (!jkGame_isDDraw)
    {
        return;
    }

    menu_w = Video_menuBuffer.format.width;
    menu_h = Video_menuBuffer.format.height;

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
    int vpX = 0, vpY = 0, vpW = Window_xSize, vpH = Window_ySize;
    if (jkGame_isDDraw && !jkCutscene_isRendering) {
        std3D_GetLetterboxViewport(&vpX, &vpY, &vpW, &vpH);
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
    glViewport(vpX, vpY, vpW, vpH);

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

    int targetW = Window_xSize;
    int targetH = Window_ySize;
    if (jkGame_isDDraw) {
        int vpX, vpY;
        std3D_GetLetterboxViewport(&vpX, &vpY, &targetW, &targetH);
    }

    double scaleX_ = (double)targetW/(double)internalWidth;
    double scaleY_ = (double)targetH/(double)internalHeight;

    dstX *= scaleX_;
    dstY *= scaleY_;

    //double tex_w = (double)Window_xSize;
    //double tex_h = (double)Window_ySize;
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

    int targetW = Window_xSize;
    int targetH = Window_ySize;
    if (jkGame_isDDraw) {
        int vpX, vpY;
        std3D_GetLetterboxViewport(&vpX, &vpY, &targetW, &targetH);
    }

    double scaleX = (double)targetW/(double)internalWidth;
    double scaleY = (double)targetH/(double)internalHeight;

    dstX *= scaleX;
    dstY *= scaleY;

    //double tex_w = (double)Window_xSize;
    //double tex_h = (double)Window_ySize;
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

    int vpX = 0, vpY = 0, vpW = Window_xSize, vpH = Window_ySize;
    if (jkGame_isDDraw) {
        std3D_GetLetterboxViewport(&vpX, &vpY, &vpW, &vpH);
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
    glViewport(vpX, vpY, vpW, vpH);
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

void std3D_DrawSimpleTex(std3DSimpleTexStage* pStage, std3DIntermediateFbo* pFbo, GLuint texId, GLuint texId2, GLuint texId3, flex_t param1, flex_t param2, flex_t param3, int gen_mips)
{
    glBindFramebuffer(GL_FRAMEBUFFER, pFbo->fbo);
    glDepthFunc(GL_ALWAYS);
    glUseProgram(pStage->program);
    
    float menu_w, menu_h, menu_u, menu_v, menu_x;
    menu_w = (double)pFbo->w;
    menu_h = (double)pFbo->h;
    menu_u = 1.0;
    menu_v = 1.0;
    menu_x = 0.0;

    GL_tmpVertices[0].x = menu_x;
    GL_tmpVertices[0].y = 0.0;
    GL_tmpVertices[0].z = 0.0;
    GL_tmpVertices[0].tu = 0.0;
    GL_tmpVertices[0].tv = menu_v;
    *(uint32_t*)&GL_tmpVertices[0].nx = 0;
    GL_tmpVertices[0].color = 0xFFFFFFFF;
    *(uint32_t*)&GL_tmpVertices[0].nz = 0;
    
    GL_tmpVertices[1].x = menu_x;
    GL_tmpVertices[1].y = menu_h;
    GL_tmpVertices[1].z = 0.0;
    GL_tmpVertices[1].tu = 0.0;
    GL_tmpVertices[1].tv = 0.0;
    *(uint32_t*)&GL_tmpVertices[1].nx = 0;
    GL_tmpVertices[1].color = 0xFFFFFFFF;
    *(uint32_t*)&GL_tmpVertices[1].nz = 0;
    
    GL_tmpVertices[2].x = menu_x + menu_w;
    GL_tmpVertices[2].y = menu_h;
    GL_tmpVertices[2].z = 0.0;
    GL_tmpVertices[2].tu = menu_u;
    GL_tmpVertices[2].tv = 0.0;
    *(uint32_t*)&GL_tmpVertices[2].nx = 0;
    GL_tmpVertices[2].color = 0xFFFFFFFF;
    *(uint32_t*)&GL_tmpVertices[2].nz = 0;
    
    GL_tmpVertices[3].x = menu_x + menu_w;
    GL_tmpVertices[3].y = 0.0;
    GL_tmpVertices[3].z = 0.0;
    GL_tmpVertices[3].tu = menu_u;
    GL_tmpVertices[3].tv = menu_v;
    *(uint32_t*)&GL_tmpVertices[3].nx = 0;
    GL_tmpVertices[3].color = 0xFFFFFFFF;
    *(uint32_t*)&GL_tmpVertices[3].nz = 0;
    
    GL_tmpTris[0].v1 = 1;
    GL_tmpTris[0].v2 = 0;
    GL_tmpTris[0].v3 = 2;
    
    GL_tmpTris[1].v1 = 0;
    GL_tmpTris[1].v2 = 3;
    GL_tmpTris[1].v3 = 2;
    
    GL_tmpVerticesAmt = 4;
    GL_tmpTrisAmt = 2;
    
    glActiveTexture(GL_TEXTURE0 + 0);
    glBindTexture(GL_TEXTURE_2D, texId);
    if (gen_mips)
        glGenerateMipmap(GL_TEXTURE_2D);
    glActiveTexture(GL_TEXTURE0 + 1);
    glBindTexture(GL_TEXTURE_2D, texId2 ? texId2 : blank_tex);
    if (texId2 && gen_mips)
        glGenerateMipmap(GL_TEXTURE_2D);
    glActiveTexture(GL_TEXTURE0 + 2);
    glBindTexture(GL_TEXTURE_2D, texId3 ? texId3 : blank_tex);
    if (texId3 && gen_mips)
        glGenerateMipmap(GL_TEXTURE_2D);

    GLushort data_elements[32 * 3];

    D3DVERTEX* vertexes = GL_tmpVertices;
    
    glUniform1i(pStage->uniform_tex, 0);
    glUniform1i(pStage->uniform_tex2, 1);
    glUniform1i(pStage->uniform_tex3, 2);
    
    {

    float maxX, maxY, scaleX, scaleY, width, height;

    scaleX = 1.0/((double)pFbo->w / 2.0);
    scaleY = 1.0/((double)pFbo->h / 2.0);
    maxX = 1.0;
    maxY = 1.0;
    width = pFbo->w;
    height = pFbo->h;
    
    float d3dmat[16] = {
       maxX*scaleX,      0,                                          0,      0, // right
       0,                                       -maxY*scaleY,               0,      0, // up
       0,                                       0,                                          1,     0, // forward
       -(width/2)*scaleX,  (height/2)*scaleY,     -1,      1  // pos
    };
    
    glUniformMatrix4fv(pStage->uniform_mvp, 1, GL_FALSE, d3dmat);
    if (pFbo == &std3D_pFb->window) {
        int vpX, vpY, vpW, vpH;
        std3D_GetLetterboxViewport(&vpX, &vpY, &vpW, &vpH);
        glViewport(vpX, vpY, vpW, vpH);
    }
    else {
        glViewport(0, 0, width, height);
    }
    glUniform2f(pStage->uniform_iResolution, pFbo->iw, pFbo->ih);

    glUniform1f(pStage->uniform_param1, param1);
    glUniform1f(pStage->uniform_param2, param2);
    glUniform1f(pStage->uniform_param3, param3);

    }
    
    rdTri* tris = GL_tmpTris;
    glBindBuffer(GL_ARRAY_BUFFER, menu_vbo_all);
    glBufferData(GL_ARRAY_BUFFER, GL_tmpVerticesAmt * sizeof(D3DVERTEX), GL_tmpVertices, GL_STREAM_DRAW);

    if (pStage->attribute_coord3d >= 0) {
        glVertexAttribPointer(pStage->attribute_coord3d, 3, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, x));
        glEnableVertexAttribArray(pStage->attribute_coord3d);
    }
    if (pStage->attribute_v_color >= 0) {
        glVertexAttribPointer(pStage->attribute_v_color, 4, GL_UNSIGNED_BYTE, GL_TRUE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, color));
        glEnableVertexAttribArray(pStage->attribute_v_color);
    }
    if (pStage->attribute_v_uv >= 0) {
        glVertexAttribPointer(pStage->attribute_v_uv, 2, GL_FLOAT, GL_FALSE, sizeof(D3DVERTEX), (GLvoid*)offsetof(D3DVERTEX, tu));
        glEnableVertexAttribArray(pStage->attribute_v_uv);
    }
    
    rdDDrawSurface* last_tex = (rdDDrawSurface*)(intptr_t)-1;
    int last_tex_idx = 0;
    //GLushort* data_elements = malloc(sizeof(GLushort) * 3 * GL_tmpTrisAmt);
    for (int j = 0; j < GL_tmpTrisAmt; j++)
    {
        data_elements[(j*3)+0] = tris[j].v1;
        data_elements[(j*3)+1] = tris[j].v2;
        data_elements[(j*3)+2] = tris[j].v3;
    }

    glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, menu_ibo_triangle);
    glBufferData(GL_ELEMENT_ARRAY_BUFFER, GL_tmpTrisAmt * 3 * sizeof(GLushort), data_elements, GL_STREAM_DRAW);

    // Perf: draw the count just uploaded. Asking GL for the buffer's size makes the
    // CPU wait for the GPU, every frame.
    glDrawElements(GL_TRIANGLES, (GLsizei)(GL_tmpTrisAmt * 3), GL_UNSIGNED_SHORT, 0);

    if (pStage->attribute_v_uv >= 0) glDisableVertexAttribArray(pStage->attribute_v_uv);
    if (pStage->attribute_v_color >= 0) glDisableVertexAttribArray(pStage->attribute_v_color);
    if (pStage->attribute_coord3d >= 0) glDisableVertexAttribArray(pStage->attribute_coord3d);
    
    //free(data_elements);
        
    //glBindTexture(GL_TEXTURE_2D, 0);
}

// Added: resolve an offscreen sub-canvas FBO (albedo + emissive + optional bloom) into pFb->characterPreview
// with premultiplied alpha so it can be composited cleanly onto any menu background.
static void std3D_ResolveOffscreenFb(std3DFramebuffer* pFb, int32_t logicalW)
{
    if (!pFb || !pFb->fbo || pFb->w <= 0 || pFb->h <= 0)
        return;

    pFb->characterPreviewReady = 0;
    std3DIntermediateFbo* preview = &pFb->characterPreview;
    if (!preview->fbo || preview->w != pFb->w || preview->h != pFb->h)
    {
        if (preview->fbo)
            std3D_deleteIntermediateFbo(preview);

        std3D_generateIntermediateFbo(pFb->w, pFb->h, preview, 0);
        glBindFramebuffer(GL_FRAMEBUFFER, preview->fbo);
        if (!preview->fbo || !preview->tex || glCheckFramebufferStatus(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE)
        {
            std3D_deleteIntermediateFbo(preview);
            memset(preview, 0, sizeof(*preview));
            glBindFramebuffer(GL_FRAMEBUFFER, 0);
            return;
        }
    }

    glEnable(GL_BLEND);
    glBlendEquation(GL_FUNC_ADD);
    glBindFramebuffer(GL_FRAMEBUFFER, preview->fbo);
    glViewport(0, 0, preview->w, preview->h);

    GLfloat oldClearColor[4];
    glGetFloatv(GL_COLOR_CLEAR_VALUE, oldClearColor);
    glClearColor(0.0f, 0.0f, 0.0f, 0.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glClearColor(oldClearColor[0], oldClearColor[1], oldClearColor[2], oldClearColor[3]);

    int draw_bloom = jkPlayer_enableBloom && (pFb->enable_extra & 1);
    if (draw_bloom)
    {
        glBindFramebuffer(GL_FRAMEBUFFER, pFb->blur1.fbo);
        glClear(GL_COLOR_BUFFER_BIT);
        glBindFramebuffer(GL_FRAMEBUFFER, pFb->blur2.fbo);
        glClear(GL_COLOR_BUFFER_BIT);
        glBindFramebuffer(GL_FRAMEBUFFER, pFb->blur3.fbo);
        glClear(GL_COLOR_BUFFER_BIT);
        glBindFramebuffer(GL_FRAMEBUFFER, pFb->blur4.fbo);
        glClear(GL_COLOR_BUFFER_BIT);
    }

    GLint gameplayFilter = jkPlayer_bNearestGameplay ? GL_NEAREST : GL_LINEAR;
    glBlendFuncSeparate(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA, GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
    glActiveTexture(GL_TEXTURE0);
    glBindTexture(GL_TEXTURE_2D, pFb->tex0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, gameplayFilter);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, gameplayFilter);
    std3D_DrawSimpleTex(&std3D_texFboStage, preview, pFb->tex0, 0, 0, 1.0, 1.0, jkPlayer_gamma, 0);

    float rad_scale = (logicalW > 0) ? ((float)pFb->w / (float)logicalW) : 1.0f;
    if (!draw_bloom)
    {
        glBlendFuncSeparate(GL_SRC_ALPHA, GL_ONE, GL_ZERO, GL_ONE);
        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, pFb->tex1);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, gameplayFilter);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, gameplayFilter);
        std3D_DrawSimpleTex(&std3D_texFboStage, preview, pFb->tex1, 0, 0, 1.0, 1.0, jkPlayer_gamma, 0);
    }
    else
    {
        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, pFb->tex1);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);

        std3D_DrawSimpleTex(&std3D_blurStage, &pFb->blur1, pFb->tex1, 0, 0, 16.0, 3.0, 2.0 * rad_scale, 1);
        std3D_DrawSimpleTex(&std3D_blurStage, &pFb->blur2, pFb->blur1.tex, 0, 0, 16.0, 3.0, 2.0 * rad_scale, 1);
        std3D_DrawSimpleTex(&std3D_blurStage, &pFb->blur3, pFb->blur2.tex, 0, 0, 16.0, 3.0, 2.0 * rad_scale, 1);
        std3D_DrawSimpleTex(&std3D_blurStage, &pFb->blur4, pFb->blur3.tex, 0, 0, 16.0, 3.0, 2.0 * rad_scale, 1);

        float bloom_intensity = 1.0f;
        glBlendFuncSeparate(GL_SRC_ALPHA, GL_ONE, GL_ZERO, GL_ONE);
        std3D_DrawSimpleTex(&std3D_texFboStage, preview, pFb->tex1, 0, 0, 1.0, 1.5, jkPlayer_gamma, 0);
        std3D_DrawSimpleTex(&std3D_texFboStage, preview, pFb->blur1.tex, 0, 0, 1.0, bloom_intensity * 1.5, jkPlayer_gamma, 0);
        std3D_DrawSimpleTex(&std3D_texFboStage, preview, pFb->blur2.tex, 0, 0, 1.0, bloom_intensity * 1.0, jkPlayer_gamma, 0);
        std3D_DrawSimpleTex(&std3D_texFboStage, preview, pFb->blur3.tex, 0, 0, 1.0, bloom_intensity * 1.0, jkPlayer_gamma, 0);
        std3D_DrawSimpleTex(&std3D_texFboStage, preview, pFb->blur4.tex, 0, 0, 1.0, bloom_intensity * 0.8, jkPlayer_gamma, 0);
    }

    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    GL_tmpVerticesAmt = 0;
    GL_tmpTrisAmt = 0;
    pFb->characterPreviewReady = 1;
}

void std3D_DrawSceneFbo()
{
    glEnable(GL_BLEND);
    glBlendEquation(GL_FUNC_ADD);

    std3DIntermediateFbo* sceneOutput = &std3D_pFb->window;
    glBindFramebuffer(GL_FRAMEBUFFER, sceneOutput->fbo);
    glViewport(0, 0, Window_xSize, Window_ySize);
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);

    if (!jkGame_isDDraw)
    {
        return;
    }

    static float frameNum = 1.0;
    //frameNum += (rand() % 16);

    int draw_ssao = jkPlayer_enableSSAO;
    int draw_bloom = jkPlayer_enableBloom;

    float add_luma = (((float)rdroid_curColorEffects.add.x / 255.0f) * 0.2125)
                     + (((float)rdroid_curColorEffects.add.y / 255.0f)* 0.7154)
                     + (((float)rdroid_curColorEffects.add.z / 255.0f) * 0.0721); // FLEXTODO

    // HACK: Force blinding shouldn't show the SSAO
    if (add_luma >= 0.7) {
        draw_ssao = 0;
    }

#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (Window_bRenderProbe) {
        std3D_probeDrawBloom = draw_bloom;
        std3D_probeDrawSSAO = draw_ssao;
    }
#endif

    if (draw_bloom)
    {
        glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->blur1.fbo);
        glClear( GL_COLOR_BUFFER_BIT );
        glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->blur2.fbo);
        glClear( GL_COLOR_BUFFER_BIT );
        glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->blur3.fbo);
        glClear( GL_COLOR_BUFFER_BIT );
        glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->blur4.fbo);
        glClear( GL_COLOR_BUFFER_BIT );
    }

    // Clear SSAO stuff
    if (draw_ssao)
    {
        glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->ssaoBlur1.fbo);
        glClear( GL_COLOR_BUFFER_BIT );
        glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->ssaoBlur2.fbo);
        glClear( GL_COLOR_BUFFER_BIT );
    }

    float rad_scale = (float)std3D_pFb->w / 640.0;

    if (!draw_ssao)
    {
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);

        GLint gameplayFilter = jkPlayer_bNearestGameplay ? GL_NEAREST : GL_LINEAR;
        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, std3D_pFb->tex0);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, gameplayFilter);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, gameplayFilter);
        std3D_DrawSimpleTex(&std3D_texFboStage, sceneOutput, std3D_pFb->tex0, 0, 0, 1.0, 1.0, jkPlayer_gamma, 0);
    }
    else
    {
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
        
        std3D_DrawSimpleTex(&std3D_ssaoStage, &std3D_pFb->ssaoBlur1, std3D_pFb->tex2, std3D_pFb->tex3, tiledrand_texture, frameNum, 0.0, 0.0, 0);
        std3D_DrawSimpleTex(&std3D_blurStage, &std3D_pFb->ssaoBlur2, std3D_pFb->ssaoBlur1.tex, 0, 0, 14.0, 3.0, 1.0 * rad_scale, 1);

        glBlendFunc(GL_SRC_ALPHA, GL_SRC_ALPHA);
        GLint gameplayFilter = jkPlayer_bNearestGameplay ? GL_NEAREST : GL_LINEAR;
        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, std3D_pFb->tex0);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, gameplayFilter);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, gameplayFilter);
        std3D_DrawSimpleTex(&std3D_ssaoMixStage, sceneOutput, std3D_pFb->ssaoBlur2.tex, std3D_pFb->tex0, 0, 0.0, 0.0, jkPlayer_gamma, 0);
    }

    glBlendFunc(GL_SRC_ALPHA, GL_SRC_ALPHA);

    if (!draw_bloom)
    {
        GLint gameplayFilter = jkPlayer_bNearestGameplay ? GL_NEAREST : GL_LINEAR;
        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, std3D_pFb->tex1);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, gameplayFilter);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, gameplayFilter);
        std3D_DrawSimpleTex(&std3D_texFboStage, sceneOutput, std3D_pFb->tex1, 0, 0, 1.0, 1.0, jkPlayer_gamma, 0);
    }

    if (draw_bloom)
    {
        glActiveTexture(GL_TEXTURE0);
        glBindTexture(GL_TEXTURE_2D, std3D_pFb->tex1);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
        glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
        
        std3D_DrawSimpleTex(&std3D_blurStage, &std3D_pFb->blur1, std3D_pFb->tex1, 0, 0, 16.0, 3.0, 2.0 * rad_scale, 1);
        std3D_DrawSimpleTex(&std3D_blurStage, &std3D_pFb->blur2, std3D_pFb->blur1.tex, 0, 0, 16.0, 3.0, 2.0 * rad_scale, 1);
        std3D_DrawSimpleTex(&std3D_blurStage, &std3D_pFb->blur3, std3D_pFb->blur2.tex, 0, 0, 16.0, 3.0, 2.0 * rad_scale, 1);
        std3D_DrawSimpleTex(&std3D_blurStage, &std3D_pFb->blur4, std3D_pFb->blur3.tex, 0, 0, 16.0, 3.0, 2.0 * rad_scale, 1);

        float bloom_intensity = 1.0;
        glBlendFunc(GL_SRC_ALPHA, GL_SRC_ALPHA);
        std3D_DrawSimpleTex(&std3D_texFboStage, sceneOutput, std3D_pFb->tex1, 0, 0, 1.0, 1.5, jkPlayer_gamma, 0);
        std3D_DrawSimpleTex(&std3D_texFboStage, sceneOutput, std3D_pFb->blur1.tex, 0, 0, 1.0, bloom_intensity * 1.5, jkPlayer_gamma, 0);
        std3D_DrawSimpleTex(&std3D_texFboStage, sceneOutput, std3D_pFb->blur2.tex, 0, 0, 1.0, bloom_intensity * 1.0, jkPlayer_gamma, 0);
        std3D_DrawSimpleTex(&std3D_texFboStage, sceneOutput, std3D_pFb->blur3.tex, 0, 0, 1.0, bloom_intensity * 1.0, jkPlayer_gamma, 0);
        std3D_DrawSimpleTex(&std3D_texFboStage, sceneOutput, std3D_pFb->blur4.tex, 0, 0, 1.0, bloom_intensity * 0.8, jkPlayer_gamma, 0);
    }
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
}

void std3D_DoTex(rdDDrawSurface* tex, rdTri* tri, int tris_left)
{
    if (!tex) {
        glActiveTexture(GL_TEXTURE0 + 3);
        glBindTexture(GL_TEXTURE_2D, blank_tex); // emissive
        glActiveTexture(GL_TEXTURE0 + 4);
        glBindTexture(GL_TEXTURE_2D, blank_tex); // displace

        glActiveTexture(GL_TEXTURE0 + 0);
        glBindTexture(GL_TEXTURE_2D, blank_tex_white);
        glUniform1i(uniform_tex_mode, TEX_MODE_TEST);
        glUniform1i(uniform_blend_mode, 2);
        return;
    }
    int tex_id = tex->texture_id;
    glActiveTexture(GL_TEXTURE0 + 0);
    if (tex_id == 0)
        glBindTexture(GL_TEXTURE_2D, blank_tex_white);
    else
        glBindTexture(GL_TEXTURE_2D, tex_id);

    int emiss_tex_id = tex->emissive_texture_id;
    glActiveTexture(GL_TEXTURE0 + 3);
    if (emiss_tex_id == 0) {
        glBindTexture(GL_TEXTURE_2D, blank_tex);
    }
    else {
        //printf("emissive tex id %x\n", emiss_tex_id);
        glBindTexture(GL_TEXTURE_2D, emiss_tex_id);

        // HACK
        if (tri[0].flags & 0x600) {
            //glUniform1i(uniform_blend_mode, 6);
            //last_flags |= 0x200;
        }

        
        for (int i = 0; i < tris_left; i++) {
            if (tri[i].texture != tex) break;
            if (tri[i].flags & 0x600) {
                //tri[i].flags |= 0x200;
            }
        }
    }

    int displace_tex_id = tex->displacement_texture_id;
    glActiveTexture(GL_TEXTURE0 + 4);
    if (displace_tex_id == 0) {
        glBindTexture(GL_TEXTURE_2D, blank_tex);
    }
    else {
        glBindTexture(GL_TEXTURE_2D, displace_tex_id);
    }
    //if (tex->emissive_factor[0] != 0.0 || tex->emissive_factor[1] != 0.0 || tex->emissive_factor[2] != 0.0)
    //    stdPlatform_Printf("%f %f %f\n", tex->emissive_factor[0], tex->emissive_factor[1], tex->emissive_factor[2]);
    // Added: Preserve fullbright emissive intensity in offscreen sub-canvas
    // previews regardless of the bloom setting.
    float emissive_mult =
        (jkPlayer_enableBloom && !std3D_pOffscreenCanvas)
        ? 1.0f
        : 5.0f;
    glUniform3f(uniform_emissiveFactor, tex->emissive_factor[0] * emissive_mult, tex->emissive_factor[1] * emissive_mult, tex->emissive_factor[2] * emissive_mult);
    glUniform4f(uniform_albedoFactor, tex->albedo_factor[0], tex->albedo_factor[1], tex->albedo_factor[2], tex->albedo_factor[3]);
    if (tex->displacement_factor) {
        //printf("%f\n", tex->displacement_factor);
        //tex->displacement_factor = -0.4;
    }
    glUniform1f(uniform_displacement_factor, tex->displacement_factor);
    glActiveTexture(GL_TEXTURE0 + 0);

    if (!jkPlayer_enableTextureFilter)
        glUniform1i(uniform_tex_mode, tex->is_16bit ? TEX_MODE_16BPP : TEX_MODE_WORLDPAL);
    else
        glUniform1i(uniform_tex_mode, tex->is_16bit ? TEX_MODE_BILINEAR_16BPP : TEX_MODE_BILINEAR);
    
     glActiveTexture(GL_TEXTURE0 + 0);

    if (tex_id == 0)
        glUniform1i(uniform_tex_mode, TEX_MODE_TEST);
}

void std3D_DrawRenderList()
{
    if (Main_bHeadless) return;

    //printf("Draw render list\n");
    glBindFramebuffer(GL_FRAMEBUFFER, std3D_pFb->fbo);
    glUseProgram(programDefault);

    std3D_SetSceneDrawBuffers();
    
    last_tex = NULL;

    // Generate aVertices list
    D3DVERTEX* vertexes = GL_tmpVertices;

    float maxX, maxY, scaleX, scaleY, width, height;

    float internalWidth = Video_menuBuffer.format.width;
    float internalHeight = Video_menuBuffer.format.height;

    if (std3D_pOffscreenCanvas) {
        internalWidth = (float)std3D_offscreenCanvasW;
        internalHeight = (float)std3D_offscreenCanvasH;
    }

    maxX = 1.0;
    maxY = 1.0;
    scaleX = 1.0/((double)internalWidth / 2.0);
    scaleY = 1.0/((double)internalHeight / 2.0);
    width = std3D_pFb->w;
    height = std3D_pFb->h;

    float zoom_yaspect = 1.0;
    float zoom_xaspect = 1.0;
    
    float shift_add_x = 0;
    float shift_add_y = 0;

    if (std3D_pOffscreenCanvas) {
        shift_add_x = -(float)(std3D_pOffscreenCanvas->xStart * scaleX * zoom_xaspect);
        shift_add_y = (float)(std3D_pOffscreenCanvas->yStart * scaleY * zoom_yaspect);
    }

    glBindBuffer(GL_ARRAY_BUFFER, world_vbo_all);
    glBufferData(GL_ARRAY_BUFFER, GL_tmpVerticesAmt * sizeof(D3DVERTEX), vertexes, GL_STREAM_DRAW);
    
    glUniform1i(uniform_tex_mode, TEX_MODE_TEST);
    glUniform1i(uniform_blend_mode, 2);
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
    
    glUniform1i(uniform_tex, 0);
    glUniform1i(uniform_worldPalette, 1);
    glUniform1i(uniform_worldPaletteLights, 2);
    glUniform1i(uniform_texEmiss, 3);
    glUniform1i(uniform_displacement_map, 4);
    
    {
    
    float d3dmat[16] = {
       (float)(maxX*scaleX*zoom_xaspect),      0,                                          0,      0, // right
       0,                                       (float)(-maxY*scaleY*zoom_yaspect),               0,      0, // up
       0,                                       0,                                          1,     0, // forward
       (float)(-(internalWidth/2)*scaleX*zoom_xaspect + shift_add_x),  (float)((internalHeight/2)*scaleY*zoom_yaspect + shift_add_y),     (float)((!rdCamera_g_pCurCamera || rdCamera_g_pCurCamera->projectType == rdCameraProjectType_Perspective) ? -1 : 1),      1  // pos
    };
    
    glUniformMatrix4fv(uniform_mvp, 1, GL_FALSE, d3dmat);
    glViewport(0, 0, width, height);
    
    }

    glUniform2f(uniform_iResolution, width, height);

    //rdroid_curColorEffects.tint.x = 0.0;
    //rdroid_curColorEffects.tint.y = 0.5;
    //rdroid_curColorEffects.tint.z = 0.5;

#if 0
    //if (rdroid_curColorEffects.filter.x || rdroid_curColorEffects.filter.y || rdroid_curColorEffects.filter.z)
    //if (rdroid_curColorEffects.tint.x || rdroid_curColorEffects.tint.y || rdroid_curColorEffects.tint.z)
    if (rdroid_curColorEffects.add.x || rdroid_curColorEffects.add.y || rdroid_curColorEffects.add.z)
    {
        stdPlatform_Printf("a %f %f %f ", rdroid_curColorEffects.tint.x, rdroid_curColorEffects.tint.y, rdroid_curColorEffects.tint.z);
        stdPlatform_Printf("%d %d %d ", rdroid_curColorEffects.filter.x, rdroid_curColorEffects.filter.y, rdroid_curColorEffects.filter.z);
        stdPlatform_Printf("%d %d %d ", rdroid_curColorEffects.add.x, rdroid_curColorEffects.add.y, rdroid_curColorEffects.add.z);
        stdPlatform_Printf("%f\n", rdroid_curColorEffects.fade);
    }
#endif

    glUniform3f(uniform_tint, rdroid_curColorEffects.tint.x, rdroid_curColorEffects.tint.y, rdroid_curColorEffects.tint.z);
    if (rdroid_curColorEffects.filter.x || rdroid_curColorEffects.filter.y || rdroid_curColorEffects.filter.z)
        glUniform3f(uniform_filter, rdroid_curColorEffects.filter.x ? 1.0 : 0.25, rdroid_curColorEffects.filter.y ? 1.0 : 0.25, rdroid_curColorEffects.filter.z ? 1.0 : 0.25);
    else
        glUniform3f(uniform_filter, 1.0, 1.0, 1.0);
    glUniform1f(uniform_fade, rdroid_curColorEffects.fade);
    glUniform3f(uniform_add, (float)rdroid_curColorEffects.add.x / 255.0f, (float)rdroid_curColorEffects.add.y / 255.0f, (float)rdroid_curColorEffects.add.z / 255.0f);
    glUniform3f(uniform_emissiveFactor, 0.0, 0.0, 0.0);
    glUniform4f(uniform_albedoFactor, 1.0, 1.0, 1.0, 1.0);
    glUniform1f(uniform_light_mult, std3D_pOffscreenCanvas ? 0.85 : (jkPlayer_enableBloom ? 0.9 : 0.85));
    glUniform1f(uniform_displacement_factor, 1.0);

    rdTri* tris = GL_tmpTris;
    rdLine* lines = GL_tmpLines;
    
    //glEnableVertexAttribArray(attribute_v_norm);

    int last_tex_idx = 0;
    //GLushort* world_data_elements = malloc(sizeof(GLushort) * 3 * GL_tmpTrisAmt);
    for (int j = 0; j < GL_tmpTrisAmt; j++)
    {
        world_data_elements[(j*3)+0] = tris[j].v1;
        world_data_elements[(j*3)+1] = tris[j].v2;
        world_data_elements[(j*3)+2] = tris[j].v3;
    }

    glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, world_ibo_triangle);
    glBufferData(GL_ELEMENT_ARRAY_BUFFER, GL_tmpTrisAmt * 3 * sizeof(GLushort), world_data_elements, GL_STREAM_DRAW);
    
    int do_batch = 0;
    
    //glDepthFunc(GL_LESS);
    //glDepthMask(GL_TRUE);
    //glCullFace(GL_FRONT);

    if (last_tex) {
        std3D_DoTex(last_tex, &tris[0], GL_tmpTrisAmt);
    }

    last_flags = tris[0].flags;

    // Added: Set custom RGB state for the first triangle batch.
    glUniform1i(
        uniform_saberRgbEnabled,
        (last_flags& RD_TRI_FLAG_SABER_RGB) ? 1 : 0
    );

    glUniform3f(
        uniform_saberRgbColor,
        jkSaber_rgbRed,
        jkSaber_rgbGreen,
        jkSaber_rgbBlue
    );

    if (last_flags & 0x800) {
        glDepthFunc(GL_LESS);
        //glClear(GL_DEPTH_BUFFER_BIT);
    }
    else {
        glDepthFunc(GL_ALWAYS);
    }

    if (last_flags & 0x600) {
        
        if (last_flags & 0x200) {
            glUniform1i(uniform_blend_mode, D3DBLEND_INVSRCALPHA);
            glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
        }
        else {
            glUniform1i(uniform_blend_mode, D3DBLEND_SRCALPHA);
            glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
        }
    }
    else {
        glUniform1i(uniform_blend_mode, D3DBLEND_ONE);
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
    }

    if (last_flags & 0x1000)
    {
        glDepthMask(GL_TRUE);
    }
    else
    {
        glDepthMask(GL_FALSE);
    }

    if (last_flags & 0x10000) {
        glCullFace(GL_BACK);
    }
    else
    {
        glCullFace(GL_FRONT);
    }
    
    for (int j = 0; j < GL_tmpTrisAmt; j++)
    {
        if (tris[j].texture != last_tex || tris[j].flags != last_flags)
        {
            do_batch = 1;
        }
        
        if (do_batch)
        {
            int num_tris_batch = j - last_tex_idx;
            rdDDrawSurface* tex = tris[j].texture;


            
            test_idk = tex;

            if (num_tris_batch)
            {
                //printf("batch %u~%u\n", last_tex_idx, j);
                glDrawElements(GL_TRIANGLES, num_tris_batch * 3, GL_UNSIGNED_SHORT, (GLvoid*)((intptr_t)&world_data_elements[last_tex_idx * 3] - (intptr_t)&world_data_elements[0]));
            }

            if (j == 0 || tex != last_tex)
                std3D_DoTex(tex, &tris[j], GL_tmpTrisAmt-j);
            
            int changed_flags = (last_flags ^ tris[j].flags);

            // Added: Switch RGB override when entering or leaving a saber batch.
            if (changed_flags & RD_TRI_FLAG_SABER_RGB)
            {
                glUniform1i(
                    uniform_saberRgbEnabled,
                    (tris[j].flags & RD_TRI_FLAG_SABER_RGB) ? 1 : 0
                );
            }

            if (changed_flags & 0x600)
            {
                if (tris[j].flags & 0x600) {
                    
                    if (tris[j].flags & 0x200) {
                        glUniform1i(uniform_blend_mode, D3DBLEND_INVSRCALPHA);
                        glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
                    }
                    else {
                        //printf ("flags %x\n", tris[j].flags);
                        glUniform1i(uniform_blend_mode, D3DBLEND_SRCALPHA);
                        glBlendFunc(GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
                    }
                }
                else {
                    glUniform1i(uniform_blend_mode, D3DBLEND_ONE);
                    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
                }
            }
            
            if (changed_flags & 0x1800)
            {
                if (tris[j].flags & 0x800)
                {
                    glDepthFunc(GL_LESS);
                }
                else
                {
                    glDepthFunc(GL_ALWAYS);
                    //glClear(GL_DEPTH_BUFFER_BIT);
                }
                
                if (tris[j].flags & 0x1000)
                {
                    glDepthMask(GL_TRUE);
                }
                else
                {
                    glDepthMask(GL_FALSE);
                }
            }

            if (changed_flags & 0x10000)
            {
                if (tris[j].flags & 0x10000) {
                    glCullFace(GL_BACK);
                }
                else
                {
                    glCullFace(GL_FRONT);
                }
            }
            
            last_tex = tris[j].texture;
            last_flags = tris[j].flags;
            last_tex_idx = j;

            do_batch = 0;
        }
        //printf("tri %u: %u,%u,%u, flags %x\n", j, tris[j].v1, tris[j].v2, tris[j].v3, tris[j].flags);
        
        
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
    
    int remaining_batch = GL_tmpTrisAmt - last_tex_idx;

    if (remaining_batch)
    {
        glDrawElements(GL_TRIANGLES, remaining_batch * 3, GL_UNSIGNED_SHORT, (GLvoid*)((intptr_t)&world_data_elements[last_tex_idx * 3] - (intptr_t)&world_data_elements[0]));
    }

    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);

    
    
#if 0
    // Draw all lines
    world_data_elements = malloc(sizeof(GLushort) * 2 * GL_tmpLinesAmt);
    for (int j = 0; j < GL_tmpLinesAmt; j++)
    {
        world_data_elements[(j*2)+0] = lines[j].v1;
        world_data_elements[(j*2)+1] = lines[j].v2;
    }
    
    glBindBuffer(GL_ELEMENT_ARRAY_BUFFER, world_ibo_triangle);
    glBufferData(GL_ELEMENT_ARRAY_BUFFER, GL_tmpLinesAmt * 2 * sizeof(GLushort), world_data_elements, GL_STREAM_DRAW);

    // Perf: draw the count just uploaded rather than asking GL for the buffer's size (a GPU wait).
    glDrawElements(GL_LINES, (GLsizei)(GL_tmpLinesAmt * 2), GL_UNSIGNED_SHORT, 0);
#endif
        
    // Done drawing    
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

    // Added: when the list is full, reuse a slot std3D_PurgeTextureEntry emptied. A material freed
    // on its own (the character screen's model, each time you change skin) leaves a hole, and the
    // count only goes back to 0 when a level loads, so going through a few hundred skins filled it.
    size_t slot = std3D_loadedTexturesAmt;
    if (slot >= STD3D_MAX_TEXTURES) {
        for (slot = 0; slot < STD3D_MAX_TEXTURES; slot++) {
            if (!std3D_aLoadedSurfaces[slot] && !std3D_aLoadedTextures[slot]) break;
        }
    }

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
        glTexImage2D(GL_TEXTURE_2D, 0, GL_R8, width, height, 0, GL_RED, GL_UNSIGNED_BYTE, image_8bpp);

        texture->pDataDepthConverted = NULL;
    }
    glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    glPixelStorei(GL_UNPACK_ALIGNMENT, 4);

    
    std3D_aLoadedSurfaces[slot] = texture;
    std3D_aLoadedTextures[slot] = image_texture;
    if (slot == std3D_loadedTexturesAmt) std3D_loadedTexturesAmt++;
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
    int w = Window_xSize, h = Window_ySize;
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
    int w = Window_xSize, h = Window_ySize;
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
    int w = Window_xSize, h = Window_ySize;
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

void std3D_PurgeTextureEntry(int i) {
    if (std3D_aLoadedTextures[i]) {
        glDeleteTextures(1, &std3D_aLoadedTextures[i]);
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
        glDeleteTextures(1, &tex->emissive_texture_id);
        tex->emissive_texture_id = 0;
    }

    if (tex->displacement_texture_id != 0) {
        glDeleteTextures(1, &tex->displacement_texture_id);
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

    std3D_aLoadedSurfaces[i] = NULL;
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
