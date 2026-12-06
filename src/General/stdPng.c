#include "General/stdPng.h"

#include "stdPlatform.h"
#include "Win95/std.h"
#include "General/stdString.h"

#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#if defined(SDL2_RENDER) && !defined(ARCH_WASM)
#include <stdio.h>
#include <png.h>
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

#if defined(SDL2_RENDER) && !defined(ARCH_WASM)
typedef struct stdPngReadStream
{
    FILE* fp;
    stdFile_t hsFile;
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
    if (stream->hsFile && std_g_pHS && std_g_pHS->fileClose)
    {
        std_g_pHS->fileClose(stream->hsFile);
        stream->hsFile = 0;
    }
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

#if defined(SDL2_RENDER) && !defined(ARCH_WASM)
    if (!name || !name[0] || !outWidth || !outHeight || !outHasAlpha || !outData)
        return 0;

    stdPngReadStream stream;
    stream.fp = fcaseopen(name, "rb");
    stream.hsFile = 0;

    if (!stream.fp && std_g_pHS && std_g_pHS->fileOpen)
    {
        const char* relPath = name;
        if (!__strnicmp(relPath, "RESOURCE/", 9) || !__strnicmp(relPath, "RESOURCE\\", 9))
            relPath += 9;
        stream.hsFile = std_g_pHS->fileOpen(relPath, "rb");
    }

    if (!stream.fp && !stream.hsFile)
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

int stdPng_LoadAsRgba(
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

    int w = 0, h = 0, hasAlpha = 0;
    uint8_t* raw = NULL;
    if (!stdPng_LoadFromPath(name, &w, &h, &hasAlpha, &raw, 0))
        return 0;

    if (!raw || w <= 0 || h <= 0)
    {
        stdPng_FreeAligned(raw);
        return 0;
    }

    size_t pixelCount = (size_t)w * (size_t)h;
    uint8_t* rgba = (uint8_t*)STD_ALLOC(pixelCount * 4);
    if (!rgba)
    {
        stdPng_FreeAligned(raw);
        return 0;
    }

    if (hasAlpha)
    {
        memcpy(rgba, raw, pixelCount * 4);
    }
    else
    {
        for (size_t i = 0; i < pixelCount; i++)
        {
            rgba[i * 4 + 0] = raw[i * 3 + 0];
            rgba[i * 4 + 1] = raw[i * 3 + 1];
            rgba[i * 4 + 2] = raw[i * 3 + 2];
            rgba[i * 4 + 3] = 0xFF;
        }
    }

    stdPng_FreeAligned(raw);
    *outWidth = w;
    *outHeight = h;
    *outHasAlpha = hasAlpha;
    *outRgbaData = rgba;
    return 1;
}
