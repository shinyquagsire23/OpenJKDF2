#ifndef _PLATFORM_GL_JKGM_H
#define _PLATFORM_GL_JKGM_H

#include "types.h"
#include <stdbool.h>   // Added: PNG menu background support

#ifdef __cplusplus
extern "C" {
#endif

// Added: PNG menu background support
bool jkgm_loadPngImage(
    const char* name,
    int* outWidth,
    int* outHeight,
    int* outHasAlpha,
    unsigned char** outData,
    int flip_bgr
);

// Added: PNG resource priority support.
bool jkgm_loadPngResource(
    const char* originalPath,
    const char* replacementPath,
    int* outWidth,
    int* outHeight,
    int* outHasAlpha,
    unsigned char** outData,
    int flip_bgr
);

void* jkgm_alloc_aligned(size_t amt);
void jkgm_aligned_free(void* p);

#ifdef SDL2_RENDER
#if defined(TARGET_CAN_JKGM)
void jkgm_startup();
void jkgm_populate_cache();
void jkgm_populate_shortcuts(tVBuffer *vbuf, rdDDrawSurface *texture, rdMaterial* material, int is_alpha_tex, int mipmap_level, int cel);
int jkgm_std3D_AddToTextureCache(tVBuffer *vbuf, rdDDrawSurface *texture, int is_alpha_tex, int no_alpha, rdMaterial* material, rdTexture* pRdTexture, int cel);
void jkgm_free_cache_entry(jkgm_cache_entry_t* entry);
void jkgm_write_png(const char *pFname, int width, int height, uint8_t* paFramebuffer);

#endif // ARCH_WASM
#endif //SDL2_RENDER

#ifdef __cplusplus
}
#endif

#endif // _PLATFORM_GL_JKGM_H