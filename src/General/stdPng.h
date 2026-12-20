#ifndef _GENERAL_STDPNG_H
#define _GENERAL_STDPNG_H

#include "types.h"

#ifdef __cplusplus
extern "C" {
#endif

// Added: Platform-neutral PNG image decode helpers (shared by UI, fonts, and jkgm)
void* stdPng_AllocAligned(size_t amt);
void stdPng_FreeAligned(void* p);

int stdPng_LoadFromPath(
    const char* name,
    int* outWidth,
    int* outHeight,
    int* outHasAlpha,
    uint8_t** outData,
    int flipBgr
);

int stdPng_LoadAsRgba(
    const char* name,
    int* outWidth,
    int* outHeight,
    int* outHasAlpha,
    uint8_t** outRgbaData
);

// Added: Priority-aware PNG replacement loading.
int stdPng_LoadReplacementAsRgba(
    const char* originalPath,
    const char* replacementPath,
    int* outWidth,
    int* outHeight,
    int* outHasAlpha,
    uint8_t** outRgbaData
);

#ifdef __cplusplus
}
#endif

#endif // _GENERAL_STDPNG_H
