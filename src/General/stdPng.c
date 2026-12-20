#include "General/stdPng.h"

#include "stdPlatform.h"
#include "Win95/std.h"
#include "General/stdString.h"

#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#ifdef STD3D_SUPPORTS_HD_ASSETS
#include <stdio.h>
#include <png.h>
#include "Main/jkRes.h"
#include "external/fcaseopen/fcaseopen.h"
#endif

void* stdPng_AllocAligned(size_t amt)
{
    void* buffer = NULL;
    if (!amt)
        amt = 1;

#ifdef PLAT_MACOS
    int pagesize = getpagesize();
    if (posix_memalign(&buffer, (size_t)pagesize, amt) != 0)
        return NULL;
#elif defined(WIN64_MINGW) && !defined(RENDER_GL11)
    buffer = _aligned_malloc(amt, 0x1000);
#else
    buffer = malloc(amt);
#endif
    return buffer;
}

void stdPng_FreeAligned(void* p)
{
    if (!p)
        return;

#if defined(WIN64_MINGW) && !defined(RENDER_GL11)
    _aligned_free(p);
#else
    free(p);
#endif
}

#ifdef STD3D_SUPPORTS_HD_ASSETS
typedef struct stdPngReadStream
{
    FILE* fp;
    stdFile_t hsFile;
    stdFile_t resFile;
} stdPngReadStream;

static void stdPng_ReadCallback(png_structp png_ptr, png_bytep data, png_size_t length)
{
    stdPngReadStream* stream = (stdPngReadStream*)png_get_io_ptr(png_ptr);
    if (!stream)
    {
        png_error(png_ptr, "Null PNG read stream");
        return;
    }

    size_t got = 0;
    if (stream->fp)
        got = fread(data, 1, length, stream->fp);
    else if (stream->resFile)
        got = jkRes_FileRead(stream->resFile, data, length);
    else if (stream->hsFile && std_g_pHS && std_g_pHS->fileRead)
        got = (size_t)std_g_pHS->fileRead(stream->hsFile, data, length);

    if (got != length)
        png_error(png_ptr, "Short read in PNG stream");
}

static void stdPng_CloseStream(stdPngReadStream* stream)
{
    if (!stream)
        return;
    if (stream->fp)
    {
        fclose(stream->fp);
        stream->fp = NULL;
    }
    if (stream->resFile)
    {
        jkRes_FileClose(stream->resFile);
        stream->resFile = 0;
    }
    if (stream->hsFile && std_g_pHS && std_g_pHS->fileClose)
    {
        std_g_pHS->fileClose(stream->hsFile);
        stream->hsFile = 0;
    }
}

#if !defined(_WIN32)
#include <dirent.h>

typedef struct stdPngDirCacheEntry
{
    const char* prefix;
    size_t prefixLen;
    int state; // -1 = unchecked, 0 = missing, 1 = exists
    char resolvedDir[128];
} stdPngDirCacheEntry;

static stdPngDirCacheEntry stdPng_aLooseDirCache[] = {
    { "RESOURCE/ui/bm/",  15, -1, {0} },
    { "RESOURCE/ui/sft/", 16, -1, {0} },
};

static FILE* stdPng_TryOpenLooseCached(const char* name, int* outHandled)
{
    *outHandled = 0;
    for (size_t i = 0; i < sizeof(stdPng_aLooseDirCache) / sizeof(stdPng_aLooseDirCache[0]); i++)
    {
        stdPngDirCacheEntry* entry = &stdPng_aLooseDirCache[i];
        if (__strnicmp(name, entry->prefix, entry->prefixLen) != 0)
            continue;

        *outHandled = 1;
        if (entry->state < 0)
        {
            char dirTmp[64];
            char resolvedTmp[128];
            memcpy(dirTmp, entry->prefix, entry->prefixLen - 1);
            dirTmp[entry->prefixLen - 1] = '\0';
            entry->state = 0;
            if (casepath(dirTmp, resolvedTmp))
            {
                DIR* d = opendir(resolvedTmp);
                if (d)
                {
                    closedir(d);
                    stdString_SafeStrCopy(entry->resolvedDir, resolvedTmp, sizeof(entry->resolvedDir));
                    entry->state = 1;
                }
            }
        }

        if (entry->state == 0)
            return NULL;

        const char* subPath = name + entry->prefixLen;
        char candidate[384];
        stdString_snprintf(candidate, sizeof(candidate), "%s/%s", entry->resolvedDir, subPath);
        return fcaseopen(candidate, "rb");
    }
    return NULL;
}
#endif

static int stdPng_OpenStream(stdPngReadStream* stream, const char* name)
{
    stream->fp = NULL;
    stream->hsFile = 0;
    stream->resFile = 0;

#if !defined(_WIN32)
    int handled = 0;
    stream->fp = stdPng_TryOpenLooseCached(name, &handled);
    if (!handled)
        stream->fp = fcaseopen(name, "rb");
#else
    stream->fp = fcaseopen(name, "rb");
#endif

    if (!stream->fp && std_g_pHS && std_g_pHS->fileOpen)
    {
        const char* relPath = name;
        if (!__strnicmp(relPath, "RESOURCE/", 9) || !__strnicmp(relPath, "RESOURCE\\", 9))
            relPath += 9;
        stream->hsFile = std_g_pHS->fileOpen(relPath, "rb");
    }

    return (stream->fp != NULL || stream->hsFile != 0);
}
#endif

int stdPng_LoadFromPath(
    const char* name,
    int* outWidth,
    int* outHeight,
    int* outHasAlpha,
    uint8_t** outData,
    int flipBgr
)
{
    if (outWidth) *outWidth = 0;
    if (outHeight) *outHeight = 0;
    if (outHasAlpha) *outHasAlpha = 0;
    if (outData) *outData = NULL;

#ifdef STD3D_SUPPORTS_HD_ASSETS
    if (!name || !name[0] || !outWidth || !outHeight || !outHasAlpha || !outData)
        return 0;

    stdPngReadStream stream;
    if (!stdPng_OpenStream(&stream, name))
        return 0;

    png_structp png_ptr = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png_ptr)
    {
        stdPng_CloseStream(&stream);
        return 0;
    }

    png_infop info_ptr = png_create_info_struct(png_ptr);
    if (!info_ptr)
    {
        png_destroy_read_struct(&png_ptr, NULL, NULL);
        stdPng_CloseStream(&stream);
        return 0;
    }

    if (setjmp(png_jmpbuf(png_ptr)))
    {
        stdPlatform_Printf("stdPng: Failed to read `%s`\n", name);
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        stdPng_CloseStream(&stream);
        return 0;
    }

    png_set_read_fn(png_ptr, &stream, stdPng_ReadCallback);
    png_set_sig_bytes(png_ptr, 0);
    png_read_png(
        png_ptr,
        info_ptr,
        PNG_TRANSFORM_STRIP_16 | PNG_TRANSFORM_PACKING | PNG_TRANSFORM_EXPAND | (flipBgr ? PNG_TRANSFORM_BGR : 0),
        NULL
    );

    png_uint_32 width = 0, height = 0;
    int bit_depth = 0, color_type = 0, interlace_type = 0;
    png_get_IHDR(png_ptr, info_ptr, &width, &height, &bit_depth, &color_type, &interlace_type, NULL, NULL);
    if (!width || !height)
    {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        stdPng_CloseStream(&stream);
        return 0;
    }

    size_t row_bytes = png_get_rowbytes(png_ptr, info_ptr);
    uint8_t* buf = (uint8_t*)stdPng_AllocAligned(row_bytes * height);
    if (!buf)
    {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        stdPng_CloseStream(&stream);
        return 0;
    }

    png_bytepp row_pointers = png_get_rows(png_ptr, info_ptr);
    for (png_uint_32 i = 0; i < height; i++)
    {
        memcpy(buf + (row_bytes * i), row_pointers[i], row_bytes);
    }

    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    stdPng_CloseStream(&stream);

    *outWidth = (int)width;
    *outHeight = (int)height;
    *outHasAlpha = !!(color_type & PNG_COLOR_MASK_ALPHA);
    *outData = buf;
    return 1;
#else
    (void)name;
    (void)flipBgr;
    return 0;
#endif
}

// Added: Share RGBA decoding between ordinary and priority-aware PNGs.
static int stdPng_LoadAsRgbaInternal(
    const char* originalPath,
    const char* name,
    int* outWidth,
    int* outHeight,
    int* outHasAlpha,
    uint8_t** outRgbaData
)
{
    if (outWidth) *outWidth = 0;
    if (outHeight) *outHeight = 0;
    if (outHasAlpha) *outHasAlpha = 0;
    if (outRgbaData) *outRgbaData = NULL;

#ifdef STD3D_SUPPORTS_HD_ASSETS
    if (!name || !name[0] || !outWidth || !outHeight || !outHasAlpha || !outRgbaData)
        return 0;

    stdPngReadStream stream = {0};
    if (originalPath)
    {
        // Added: Respect the original resource loading priority.
        stream.resFile = jkRes_OpenReplacement(originalPath, name);
        if (!stream.resFile)
            return 0;
    }
    else if (!stdPng_OpenStream(&stream, name))
    {
        return 0;
    }

    png_structp png_ptr = png_create_read_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png_ptr)
    {
        stdPng_CloseStream(&stream);
        return 0;
    }

    png_infop info_ptr = png_create_info_struct(png_ptr);
    if (!info_ptr)
    {
        png_destroy_read_struct(&png_ptr, NULL, NULL);
        stdPng_CloseStream(&stream);
        return 0;
    }

    uint8_t* volatile rgba = NULL;
    png_bytep* volatile row_ptrs = NULL;

    if (setjmp(png_jmpbuf(png_ptr)))
    {
        stdPlatform_Printf("stdPng: Failed to read `%s`\n", name);
        if (row_ptrs) free((void*)row_ptrs);
        if (rgba) STD_FREE((void*)rgba);
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        stdPng_CloseStream(&stream);
        return 0;
    }

    png_set_read_fn(png_ptr, &stream, stdPng_ReadCallback);
    png_set_sig_bytes(png_ptr, 0);
    png_read_info(png_ptr, info_ptr);

    png_uint_32 width = 0, height = 0;
    int bit_depth = 0, color_type = 0, interlace_type = 0;
    png_get_IHDR(png_ptr, info_ptr, &width, &height, &bit_depth, &color_type, &interlace_type, NULL, NULL);
    if (!width || !height || width > 16384 || height > 16384)
    {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        stdPng_CloseStream(&stream);
        return 0;
    }

    int hasAlpha = !!(color_type & PNG_COLOR_MASK_ALPHA);
    if (bit_depth == 16)
        png_set_strip_16(png_ptr);
    if (color_type == PNG_COLOR_TYPE_PALETTE)
        png_set_palette_to_rgb(png_ptr);
    if (color_type == PNG_COLOR_TYPE_GRAY && bit_depth < 8)
        png_set_expand_gray_1_2_4_to_8(png_ptr);
    if (png_get_valid(png_ptr, info_ptr, PNG_INFO_tRNS))
    {
        png_set_tRNS_to_alpha(png_ptr);
        hasAlpha = 1;
    }
    if (color_type == PNG_COLOR_TYPE_GRAY || color_type == PNG_COLOR_TYPE_GRAY_ALPHA)
        png_set_gray_to_rgb(png_ptr);
    if (!hasAlpha)
        png_set_filler(png_ptr, 0xFF, PNG_FILLER_AFTER);

    png_read_update_info(png_ptr, info_ptr);

    size_t rowBytes = png_get_rowbytes(png_ptr, info_ptr);
    size_t expectedRowBytes = (size_t)width * 4;
    if (rowBytes != expectedRowBytes)
    {
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        stdPng_CloseStream(&stream);
        return 0;
    }

    rgba = (uint8_t*)STD_ALLOC(expectedRowBytes * (size_t)height);
    row_ptrs = (png_bytep*)malloc(sizeof(png_bytep) * (size_t)height);
    if (!rgba || !row_ptrs)
    {
        if (row_ptrs) free((void*)row_ptrs);
        if (rgba) STD_FREE((void*)rgba);
        png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
        stdPng_CloseStream(&stream);
        return 0;
    }

    for (png_uint_32 y = 0; y < height; y++)
        row_ptrs[y] = (png_bytep)(rgba + (size_t)y * expectedRowBytes);

    png_read_image(png_ptr, (png_bytepp)row_ptrs);
    free((void*)row_ptrs);
    row_ptrs = NULL;

    png_destroy_read_struct(&png_ptr, &info_ptr, NULL);
    stdPng_CloseStream(&stream);

    *outWidth = (int)width;
    *outHeight = (int)height;
    *outHasAlpha = hasAlpha;
    *outRgbaData = (uint8_t*)rgba;
    return 1;
#else
    (void)originalPath;
    (void)name;
    return 0;
#endif
}

int stdPng_LoadAsRgba(
    const char* name,
    int* outWidth,
    int* outHeight,
    int* outHasAlpha,
    uint8_t** outRgbaData
)
{
    return stdPng_LoadAsRgbaInternal(
        NULL,
        name,
        outWidth,
        outHeight,
        outHasAlpha,
        outRgbaData
    );
}

// Added: Load PNG artwork only when its resource priority permits replacement.
int stdPng_LoadReplacementAsRgba(
    const char* originalPath,
    const char* replacementPath,
    int* outWidth,
    int* outHeight,
    int* outHasAlpha,
    uint8_t** outRgbaData
)
{
    if (!originalPath || !originalPath[0])
    {
        if (outWidth) *outWidth = 0;
        if (outHeight) *outHeight = 0;
        if (outHasAlpha) *outHasAlpha = 0;
        if (outRgbaData) *outRgbaData = NULL;
        return 0;
    }

    return stdPng_LoadAsRgbaInternal(
        originalPath,
        replacementPath,
        outWidth,
        outHeight,
        outHasAlpha,
        outRgbaData
    );
}
