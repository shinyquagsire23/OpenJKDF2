// Added: accept RGB565 source texels on the indexed software target.
// The existing light and transparency tables still operate on palette indices.
#ifndef RDZRASTER565_H
#define RDZRASTER565_H

#include <stdint.h>
#include <string.h>

typedef struct rdZRaster565
{
    uint8_t index[65536];
    uint8_t palette[256 * 3];  // packed rdColor24
} rdZRaster565;

// Compare once on the first RGB565 face of a frame. A level can replace
// the palette in place. A static zero-initialized cache also handles all-black.
static inline void rdZRaster565_SetPalette(rdZRaster565* cache, const void* colors)
{
    if (memcmp(cache->palette, colors, sizeof(cache->palette)) != 0)
    {
        memcpy(cache->palette, colors, sizeof(cache->palette));
        memset(cache->index, 0, sizeof(cache->index));
    }
}

// Look up only colors that reach a visible span. Zero denotes an uncached
// color and is reserved for a masked texel in the scanline loop.
static uint8_t rdZRaster565_Map(rdZRaster565* cache, unsigned rgb)
{
    int r = ((rgb >> 11) * 255 + 15) / 31;
    int g = (((rgb >> 5) & 63) * 255 + 31) / 63;
    int b = ((rgb & 31) * 255 + 15) / 31;
    int best = 1;
    int distance = 3 * 255 * 255 + 1;
    for (int i = 1; i < 256; ++i)
    {
        const uint8_t* p = &cache->palette[i * 3];
        int dr = r - p[0], dg = g - p[1], db = b - p[2];
        int d = dr * dr + dg * dg + db * db;
        if (d < distance)
        {
            best = i;
            distance = d;
            if (d == 0)
                break;
        }
    }
    cache->index[rgb] = (uint8_t)best;
    return (uint8_t)best;
}

static inline uint8_t rdZRaster565_Texel(rdZRaster565* cache, const uint8_t* row,
                                         unsigned u, uint32_t colorKey)
{
    if (!cache)
        return row[u];
    // Source rows can have padding. Read the little-endian MAT without
    // assuming that the beginning of a row is word aligned.
    const uint8_t* p = row + 2 * u;
    unsigned rgb = p[0] | ((unsigned)p[1] << 8);
    if (rgb == colorKey)
        return 0;
    uint8_t index = cache->index[rgb];
    return index ? index : rdZRaster565_Map(cache, rgb);
}
#endif

