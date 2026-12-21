// Asset-free check. From the repository root:
// cc -std=c99 -O2 -Isrc tests/test_rdZRaster565.c -o test565 && ./test565
#include "Raster/rdZRaster565.h"
#include <stdio.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "Failed at line %d: %s\n", __LINE__, #x); return 1; } } while (0)

int main(void)
{
    static rdZRaster565 cache;
    uint8_t palette[256][3] = {0};
    const uint8_t mip[] = {0xaa, 0x00,0xf8, 0xe0,0x07, 0xcc,0xcc,
                                 0x1f,0x00, 0x00,0x00, 0xdd,0xdd};
    const uint8_t* row = mip + 1;
    const uint32_t opaque = 0x10000u;
    palette[2][0] = palette[3][1] = palette[4][2] = 255;
    rdZRaster565_SetPalette(&cache, palette);
    CHECK(rdZRaster565_Texel(&cache, row, 0, opaque) == 2);
    CHECK(rdZRaster565_Texel(&cache, row, 1, opaque) == 3);
    CHECK(rdZRaster565_Texel(&cache, row, 1, 0x07e0) == 0);
    CHECK(rdZRaster565_Texel(&cache, row + 6, 0, opaque) == 4);
    CHECK(rdZRaster565_Texel(&cache, row + 6, 1, opaque) == 1);
    CHECK(rdZRaster565_Texel(&cache, row + 6, 1, 0) == 0);
    CHECK(rdZRaster565_Texel(NULL, row, 0, opaque) == 0);
    CHECK(rdZRaster565_Texel(NULL, row, 1, opaque) == 0xf8);
    palette[2][0] = 0;
    palette[255][0] = 255;
    rdZRaster565_SetPalette(&cache, palette);
    CHECK(cache.index[0xf800] == 0);
    CHECK(rdZRaster565_Texel(&cache, row, 0, opaque) == 255);
    rdZRaster565_SetPalette(&cache, palette);
    CHECK(cache.index[0xf800] == 255);
    for (unsigned i = 0; i < 65536; ++i)
    {
        uint8_t pixel[2] = {(uint8_t)i, (uint8_t)(i >> 8)};
        CHECK(rdZRaster565_Texel(&cache, pixel, 0, opaque) != 0);
        CHECK(rdZRaster565_Texel(&cache, pixel, 0, i) == 0);
    }
    puts("PASS: RGB565 palette refresh, keys, padded rows and indexed fallback");
    return 0;
}
