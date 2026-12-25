#include "stdFont.h"

#include <string.h>
#include "stdPlatform.h"
#include "Gui/jkGUIRend.h"
#include "General/stdBitmap.h"
#include "General/stdString.h"
#include "Win95/stdDisplay.h"
#include "Win95/std.h"
#include "Platform/std3D.h"
#include "World/jkPlayer.h"
#include "jk.h"
#include "stdFontUnicode.h"

// Added: PNG font replacement - shared glyph rendering helper.
static int stdFont_CopyGlyph(
    tVBuffer* dest,
    stdFont* font,
    unsigned int x,
    int y,
    rdRect* rect,
    int alpha
);

static void stdFont_UnicodeDrawGPU(stdFont *font, flex_t x, flex_t y,
                                   rdRect *rect, flex_t scale, int alpha)
{
    rdRect mapped = *rect;
    stdBitmap *bitmap = stdFontUnicode_Map(font, &mapped);
    if (bitmap) std3D_DrawUIBitmap(bitmap, 0, x, y, &mapped, scale, alpha);
}

#define INT_FLOAT_SCALED(x, s) ((int)((flex_t)(x) * (flex_t)(s))) // FLEXTODO

#ifdef STD3D_SUPPORTS_HD_ASSETS

// Added: PNG font replacement - construct optional PNG atlas filename and attach to font->pBitmap.
static void stdFont_RegisterPngReplacement(stdFont* font, const char* fpath)
{
    if (!font || !font->pBitmap || !fpath)
        return;

    if (!font->pBitmap->mipSurfaces || !font->pBitmap->mipSurfaces[0])
        return;

    char pngPath[256];
    const char* filename = fpath;

    for (const char* p = fpath; *p; p++)
    {
        if (*p == '\\' || *p == '/')
            filename = p + 1;
    }

    size_t len = strlen(filename);
    if (len < 5 || len >= 200)
        return;

    if (__strcmpi(filename + len - 4, ".sft") != 0)
        return;

    char baseName[200];
    memcpy(baseName, filename, len - 4);
    baseName[len - 4] = '\0';

    stdString_snprintf(
        pngPath,
        sizeof(pngPath),
        "RESOURCE/ui/sft/%s.png",
        baseName
    );

    stdBitmap_AttachPngFontAtlas(font->pBitmap, pngPath);
}

#endif // STD3D_SUPPORTS_HD_ASSETS

// Un-inlined: Find the charset containing a character, falling back to the font's default character.
// Returns the charset, or NULL if not found. *pChar may be changed to the default character on fallback.
static stdFontCharset* stdFont_FindCharset(stdFont *font, uint16_t *pChar)
{
    stdFontCharset *charset = &font->charsetHead;
    while ( charset )
    {
        if ( *pChar >= charset->charFirst && *pChar <= charset->charLast )
            return charset;
        charset = charset->previous;
    }
    // Fallback to default character
    *pChar = font->field_28;
    charset = &font->charsetHead;
    while ( charset )
    {
        if ( *pChar >= charset->charFirst && *pChar <= charset->charLast )
            return charset;
        charset = charset->previous;
    }
    return NULL;
}

stdFont* stdFont_Load(char *fpath, int a2, int a3)
{
    stdFont *result; // eax
    stdFile_t fd; // ebx
    int16_t charLast; // bp
    unsigned int totalAlloc; // esi
    stdFont *fontAlloc; // edx
    stdFont *fontAlloc_; // ebp
    const char *fname; // eax
    stdFontEntry *pEntries; // edx
    int charMin; // ecx
    uint16_t charMax; // ax
    int16_t charLast_1; // bx
    stdFontCharset *lastCharset; // esi
    stdFontCharset *i; // ecx
    int v16; // edi
    stdFontCharset *charset; // eax
    size_t entries_readsize; // esi
    stdBitmap *bitmap; // eax
    stdFontCharset *v20; // esi
    stdFontCharset *v21; // edi
    int marginY; // [esp+14h] [ebp-40h]
    int marginX; // [esp+18h] [ebp-3Ch]
    int16_t header_field_10; // [esp+1Ch] [ebp-38h]
    int16_t charFirst; // [esp+20h] [ebp-34h]
    int16_t charFirsta; // [esp+20h] [ebp-34h]
    stdFontExtHeader extHeader; // [esp+24h] [ebp-30h] BYREF
    stdFontHeader header; // [esp+2Ch] [ebp-28h] BYREF
    int fpatha; // [esp+58h] [ebp+4h]

    fd = std_g_pHS->fileOpen(fpath, "rb");

    if (!fd) {
        return NULL;
    }

    if ( std_g_pHS->fileRead(fd, &header, 0x28) != 40 )
        goto LABEL_28;
    if ( _memcmp(&header, "SFNT", 4u) )
        return 0;
    if ( header.version != 10 )
        return 0;
    if ( std_g_pHS->fileRead(fd, &extHeader, 4) != 4 )
        goto LABEL_28;
    charLast = extHeader.characterLast;
    charFirst = extHeader.characterFirst;
    header_field_10 = header.field_10;
    marginX = header.marginX;
    totalAlloc = sizeof(stdFontEntry) * (extHeader.characterLast - extHeader.characterFirst) + sizeof(stdFont);
    marginY = header.marginY;
    fontAlloc = (stdFont *)STD_ALLOC(totalAlloc);
    if ( fontAlloc )
    {
        _memset(fontAlloc, 0, totalAlloc);
        fontAlloc->charsetHead.pEntries = &fontAlloc->charsetHead.entries;
        fontAlloc->marginY = marginY;
        fontAlloc->marginX = marginX;
        fontAlloc->charsetHead.charLast = charLast;
        fontAlloc->field_28 = header_field_10;
        fontAlloc->charsetHead.charFirst = charFirst;
        fontAlloc_ = fontAlloc;
    }
    else
    {
        fontAlloc_ = 0;
    }
    fname = stdFileFromPath(fpath);

    // TODO: maybe Jones/MoTS had pHashtbl changes here to avoid copies of fonts?
#ifdef SITH_DEBUG_STRUCT_NAMES
    stdString_SafeStrCopy(fontAlloc_->name, fname, 32);
#endif
    pEntries = fontAlloc_->charsetHead.pEntries;
    charMin = fontAlloc_->charsetHead.charFirst;
    charMax = fontAlloc_->charsetHead.charLast;
    if ( std_g_pHS->fileRead(fd, pEntries, sizeof(stdFontEntry) * (charMax - charMin + 1)) != sizeof(stdFontEntry) * (charMax - charMin + 1) )
        goto LABEL_28;
    fpatha = 1;
    if ( header.numCharsets > 1 )
    {
        while ( std_g_pHS->fileRead(fd, &extHeader, 4) == 4 )
        {
            charLast_1 = extHeader.characterLast;
            charFirsta = extHeader.characterFirst;
            lastCharset = &fontAlloc_->charsetHead;
            for ( i = fontAlloc_->charsetHead.previous; i; i = i->previous )
                lastCharset = i;
            v16 = sizeof(stdFontEntry) * (extHeader.characterLast - extHeader.characterFirst + 1) + (sizeof(stdFontCharset*) + sizeof(uint16_t)*2 + sizeof(stdFontEntry*));
            charset = (stdFontCharset *)STD_ALLOC(v16*2);
            if ( charset )
            {
                lastCharset->previous = charset;
                _memset(charset, 0, v16);
                charset->pEntries = &charset->entries;
                charset->charFirst = charFirsta;
                charset->charLast = charLast_1;
            }
            if ( !charset )
            {
                std_g_pHS->fileClose(fd);
                return 0;
            }
            entries_readsize = sizeof(stdFontEntry) * (charset->charLast - charset->charFirst + 1);
            if ( std_g_pHS->fileRead(fd, charset->pEntries, entries_readsize) != entries_readsize )
            {
                break;
            }
            if ( ++fpatha >= header.numCharsets )
                goto LABEL_21;
        }
LABEL_28:
        std_g_pHS->fileClose(fd);
        return 0;
    }
LABEL_21:
    bitmap = stdBitmap_LoadFromFile(fd, a2, a3);
    fontAlloc_->pBitmap = bitmap;
    if ( bitmap )
    {
#ifndef OPTIMIZE_AWAY_UNUSED_FIELDS
        stdString_SafeStrCopy((char *)bitmap->fpath, "FONTSTRIP", 32);
#endif
        std_g_pHS->fileClose(fd);
        result = fontAlloc_;
    }
    else
    {
        v20 = fontAlloc_->charsetHead.previous;
        STD_FREE(fontAlloc_);
        if ( v20 )
        {
            do
            {
                v21 = v20->previous;
                STD_FREE(v20);
                v20 = v21;
            }
            while ( v21 );
        }
        result = 0;
    }
    fontAlloc_->monospaceW = 0; // Added

#ifdef STD3D_SUPPORTS_HD_ASSETS
    // Added: PNG font replacement - attach optional HD PNG atlas after SFT loading.
    if (result)
        stdFont_RegisterPngReplacement(result, fpath);
#endif

    if (result) stdFontUnicode_Extend(result);
    return result;
}

unsigned int stdFont_Draw1(tVBuffer *vbuf, stdFont *font, unsigned int blit_x, int blit_y, int a5, const char16_t *a6, int alpha_maybe)
{
    unsigned int v8; // edx
    unsigned int v9; // esi
    const char16_t *v10; // ebx
    char16_t v11; // ax
    int v12; // ecx
    int v13; // eax
    uint16_t v14; // cx
    stdFontCharset *v15; // eax
    signed int v16; // ecx
    int v18; // [esp+10h] [ebp-14h]
    rdRect a5a; // [esp+14h] [ebp-10h] BYREF
    tVBuffer *a2a; // [esp+2Ch] [ebp+8h]

    v8 = blit_x;
    v9 = blit_x;
    v18 = 0;
    a2a = *font->pBitmap->mipSurfaces;
    a5a.y = 0;
    a5a.height = stdFont_GetHeight(font);
    if ( a5 >= (int)(vbuf->format.width - blit_x) )
        a5 = vbuf->format.width - blit_x;
    v10 = a6;
    v11 = *a6;
    if ( *a6 )
    {
        while ( 1 )
        {
            if ( v18 )
                return v9 - v8;
            if ( v11 == 9 )
            {
                v12 = 16;
                if ( 8 * font->marginX >= 16 )
                    v12 = 8 * font->marginX;
                v9 = blit_x + v12 * ((int)(v12 + v9 - v8) / v12);
                goto LABEL_27;
            }
            if ( _iswspace(v11) )
                break;
            v14 = *v10;
            v15 = &font->charsetHead;
            if ( font != (stdFont *)-48 )
            {
                do
                {
                    if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                        break;
                    v15 = v15->previous;
                }
                while ( v15 );
                if ( v15 )
                    goto LABEL_22;
            }
            v14 = font->field_28;
            v15 = &font->charsetHead;
            a5a.x = 0;
            a5a.width = 0;
            if ( font == (stdFont *)-48 )
                goto LABEL_21;
            do
            {
                if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                    break;
                v15 = v15->previous;
            }
            while ( v15 );
            if ( v15 )
            {
LABEL_22:
                a5a.x = v15->pEntries[v14 - v15->charFirst].glyphTexX;
                v16 = v15->pEntries[v14 - v15->charFirst].glyphWidth;
                a5a.width = v16;
            }
            else
            {
LABEL_21:
                v16 = 0;
                a5a.x = 0;
                a5a.width = 0;
            }
            if ( (int)(v9 + v16) < (int)(blit_x + a5) )
            {
                stdFont_CopyGlyph(vbuf, font, v9, blit_y, &a5a, alpha_maybe);
                v13 = a5a.width + font->marginY;
                goto LABEL_26;
            }
            v18 = 1;
LABEL_27:
            v11 = v10[1];
            v8 = blit_x;
            ++v10;
            if ( !v11 )
                return v9 - v8;
        }
        v13 = font->marginX;
LABEL_26:
        v9 += v13;
        goto LABEL_27;
    }
    return v9 - v8;
}

void stdFont_Draw2(tVBuffer *a1, stdFont *a2, unsigned int a3, int a4, rdRect *a5, const char16_t *a6, int a7)
{
    const char16_t *v8; // ebx
    unsigned int v9; // edi
    tVBuffer *v10; // ebp
    const char16_t *v11; // eax
    int v12; // ecx
    int v13; // eax
    uint16_t v14; // cx
    stdFontCharset *v15; // eax
    int v16; // eax
    signed int v17; // eax
    int v18; // [esp+10h] [ebp-18h] BYREF
    const char16_t *v19; // [esp+14h] [ebp-14h]
    rdRect rect; // [esp+18h] [ebp-10h] BYREF
    tVBuffer *a2a; // [esp+30h] [ebp+8h]
    int a6a; // [esp+40h] [ebp+18h]

    v8 = a6;
    v9 = a3;
    v10 = *a2->pBitmap->mipSurfaces;
    rect.y = 0;
    a2a = v10;
    rect.height = stdFont_GetHeight(a2);
    if ( a6 )
    {
        do
        {
            v11 = stdFont_sub_4352C0(v8, a2, v9, a5, &v18);
            v19 = v11;
            a6a = 0;
            if ( v18 > 0 )
            {
                do
                {
                    if ( *v8 == 9 )
                    {
                        v12 = 16;
                        if ( 8 * a2->marginX >= 16 )
                            v12 = 8 * a2->marginX;
                        v9 = a3 + v12 * ((int)(v9 + v12 - a3) / v12);
                    }
                    else
                    {
                        if ( _iswspace(*v8) )
                        {
                            v13 = a2->marginX;
                        }
                        else
                        {
                            v14 = *v8;
                            v15 = &a2->charsetHead;
                            if ( a2 != (stdFont *)-48 )
                            {
                                do
                                {
                                    if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                                        break;
                                    v15 = v15->previous;
                                }
                                while ( v15 );
                                if ( v15 )
                                    goto LABEL_20;
                            }
                            v14 = a2->field_28;
                            rect.x = 0;
                            rect.width = 0;
                            v15 = &a2->charsetHead;
                            if ( a2 == (stdFont *)-48 )
                                goto LABEL_19;
                            do
                            {
                                if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                                    break;
                                v15 = v15->previous;
                            }
                            while ( v15 );
                            if ( v15 )
                            {
LABEL_20:
                                v10 = a2a;
                                rect.x = v15->pEntries[v14 - v15->charFirst].glyphTexX;
                                rect.width = v15->pEntries[v14 - v15->charFirst].glyphWidth;
                            }
                            else
                            {
LABEL_19:
                                rect.x = 0;
                                rect.width = 0;
                            }
                            v16 = a5->y + a5->height;
                            rect.height = v10->format.height;
                            v17 = v16 - a4;
                            if ( rect.height >= v17 )
                                rect.height = v17;
                            stdFont_CopyGlyph(a1, a2, v9, a4, &rect, a7);
                            v13 = rect.width + a2->marginY;
                        }
                        v9 += v13;
                    }
                    ++v8;
                    ++a6a;
                }
                while ( a6a < v18 );
                v11 = v19;
            }
            if ( v11 )
            {
                v9 = a3;
                a4 += stdFont_GetHeight(a2) + a2->marginY;
            }
            v8 = v11;
        }
        while ( v11 );
    }
}

void stdFont_Draw3(tVBuffer *paintSurface, stdFont *font, int a3, rdRect *a4, int a5, const char16_t *a6, int a7)
{
    char v7; // bl
    int v8; // esi
    rdRect *v10; // ebp
    tVBuffer *v11; // eax
    const char16_t *v12; // ecx
    const char16_t *v13; // eax
    int v14; // eax
    const char16_t *v15; // eax
    const char16_t *v16; // ebx
    const char16_t *v17; // ecx
    int v18; // esi
    int v19; // ecx
    char16_t v20; // cx
    stdFontCharset *v21; // eax
    signed int v22; // ecx
    int v23; // ebx
    unsigned int v24; // esi
    int v25; // ecx
    stdFontCharset *v26; // eax
    char16_t v27; // cx
    signed int v28; // eax
    tVBuffer *vbuf2; // [esp+10h] [ebp-18h]
    const char16_t *v30; // [esp+14h] [ebp-14h]
    rdRect rect; // [esp+18h] [ebp-10h] BYREF
    int tmp;

    v7 = a5;
    v8 = 0;
    if ( a5 )
    {
        v10 = a4;
        v11 = *font->pBitmap->mipSurfaces;
        v12 = a6;
        rect.y = 0;
        vbuf2 = v11;
        rect.height = stdFont_GetHeight(font);
        if ( (a5 & 2) == 0 )
            goto LABEL_9;
        v13 = a6;
        if ( a6 )
        {
            do
            {
                v13 = stdFont_sub_4352C0(v13, font, v10->x, v10, &tmp);
                ++v8;
            }
            while ( v13 );
            v12 = a6;
        }
        v14 = v10->y + (v10->height - v8 * (stdFont_GetHeight(font) + font->marginY)) / 2;
        a3 = v14;
        if ( (v7 & 1) != 0 )
        {
LABEL_9:
            if ( v12 )
            {
                while ( 1 )
                {
                    int font_ = 0;
                    v15 = stdFont_sub_4352C0(v12, font, v10->x, v10, &font_);
                    v16 = a6;
                    v17 = v15;
                    v18 = 0;
                    v30 = v15;
                    a5 = 0;
                    if ( font_ > 0 )
                    {
                        do
                        {
                            if ( *v16 == 9 )
                            {
                                v19 = 16;
                                if ( 8 * font->marginX >= 16 )
                                    v19 = 8 * font->marginX;
                                v18 = v19 * ((v19 + v18) / v19);
                            }
                            else if ( _iswspace(*v16) )
                            {
                                v18 += font->marginX;
                            }
                            else
                            {
                                v20 = *v16;
                                v21 = &font->charsetHead;
                                if ( font != (stdFont *)-48 )
                                {
                                    do
                                    {
                                        if ( v20 >= v21->charFirst && v20 <= v21->charLast )
                                            break;
                                        v21 = v21->previous;
                                    }
                                    while ( v21 );
                                    if ( v21 )
                                        goto LABEL_30;
                                }
                                v20 = font->field_28;
                                rect.x = 0;
                                rect.width = 0;
                                v21 = &font->charsetHead;
                                if ( font == (stdFont *)-48 )
                                    goto LABEL_29;
                                do
                                {
                                    if ( v20 >= v21->charFirst && v20 <= v21->charLast )
                                        break;
                                    v21 = v21->previous;
                                }
                                while ( v21 );
                                if ( v21 )
                                {
LABEL_30:
                                    v10 = a4;
                                    rect.x = v21->pEntries[v20 - v21->charFirst].glyphTexX;
                                    v22 = v21->pEntries[v20 - v21->charFirst].glyphWidth;
                                    rect.width = v22;
                                }
                                else
                                {
LABEL_29:
                                    v22 = 0;
                                    rect.x = 0;
                                    rect.width = 0;
                                }
                                v18 += v22 + font->marginY;
                            }
                            ++v16;
                            ++a5;
                        }
                        while ( a5 < font_ );
                        v17 = v30;
                    }
                    v23 = 0;
                    v24 = v10->x + (v10->width - v18) / 2;
                    if ( font_ > 0 )
                    {
                        do
                        {
                            if ( *a6 == 9 )
                            {
                                v25 = 16;
                                if ( 8 * font->marginX >= 16 )
                                    v25 = 8 * font->marginX;
                                v24 = v25 * ((int)(v25 + v24) / v25);
                            }
                            else if ( _iswspace(*a6) )
                            {
                                v24 += font->marginX;
                            }
                            else
                            {
                                v26 = &font->charsetHead;
                                v27 = *a6;
                                if ( font != (stdFont *)-48 )
                                {
                                    do
                                    {
                                        if ( v27 >= v26->charFirst && v27 <= v26->charLast )
                                            break;
                                        v26 = v26->previous;
                                    }
                                    while ( v26 );
                                    if ( v26 )
                                        goto LABEL_52;
                                }
                                v27 = font->field_28;
                                rect.x = 0;
                                rect.width = 0;
                                v26 = &font->charsetHead;
                                if ( font == (stdFont *)-48 )
                                    goto LABEL_51;
                                do
                                {
                                    if ( v27 >= v26->charFirst && v27 <= v26->charLast )
                                        break;
                                    v26 = v26->previous;
                                }
                                while ( v26 );
                                if ( v26 )
                                {
LABEL_52:
                                    v10 = a4;
                                    rect.x = v26->pEntries[v27 - v26->charFirst].glyphTexX;
                                    rect.width = v26->pEntries[v27 - v26->charFirst].glyphWidth;
                                }
                                else
                                {
LABEL_51:
                                    rect.x = 0;
                                    rect.width = 0;
                                }
                                v28 = v10->y + v10->height - a3;
                                rect.height = vbuf2->format.height;
                                if (rect.height >= v28 )
                                    rect.height = v28;
                                stdFont_CopyGlyph(paintSurface, font, v24, a3, &rect, a7);
                                v24 += rect.width + font->marginY;
                            }
                            ++v23;
                            ++a6;
                        }
                        while ( v23 < font_ );
                        v17 = v30;
                    }
                    if ( v17 )
                        a3 += stdFont_GetHeight(font) + font->marginY;
                    a6 = v17;
                    if ( !v17 )
                        break;
                    v12 = a6;
                }
            }
        }
        else
        {
            stdFont_Draw2(paintSurface, font, v10->x, v14, v10, v12, a7);
        }
    }
    else
    {
        stdFont_Draw2(paintSurface, font, a4->x, a3, a4, a6, a7);
    }
}

// Fit-to-box rendering for translated menu labels. The original draw path
// remains in use when its wrapping and alignment fit the control.
static int stdFont_FitAdvance(stdFont *font, char16_t ch, int x, int *texX, int *glyphWidth)
{
    *texX = *glyphWidth = 0;
    if (ch == '\t')
    {
        int tab = 8 * font->marginX;
        if (tab < 16) tab = 16;
        return tab - x % tab;
    }
    if (_iswspace(ch))
        return font->marginX;

    uint16_t lookup = ch;
    stdFontCharset *charset = stdFont_FindCharset(font, &lookup);
    if (charset)
    {
        stdFontEntry *glyph = &charset->pEntries[lookup - charset->charFirst];
        *texX = glyph->glyphTexX;
        *glyphWidth = glyph->glyphWidth;
    }
    return *glyphWidth + font->marginY;
}

static int stdFont_FitLineWidth(stdFont *font, const char16_t *text, int count)
{
    int width = 0;
    for (int i = 0; i < count; ++i)
    {
        int texX, glyphWidth;
        width += stdFont_FitAdvance(font, text[i], width, &texX, &glyphWidth);
    }
    return width;
}

// Use the engine's existing word wrapping, in unscaled font coordinates.
// Check width explicitly too: the legacy wrapper can return an entire
// overlong word, which otherwise escapes the button horizontally.
static int stdFont_FitMeasure(stdFont *font, const char16_t *text, rdRect *layout,
                              int *lineCount)
{
    int lines = 0;
    int height = stdFont_GetHeight(font);
    int step = height + font->marginY;
    const char16_t *p = text;
    while (p)
    {
        int count = 0;
        const char16_t *next = stdFont_sub_4352C0(p, font, layout->x, layout, &count);
        if (next == p || count < 0 || stdFont_FitLineWidth(font, p, count) > layout->width)
            return 0;
        ++lines;
        if ((long long)(lines - 1) * step + height > layout->height)
            return 0;
        p = next;
    }
    *lineCount = lines;
    return 1;
}

// Nearest-neighbour downsampling of the original SFT glyph (not a different
// font). Preserve the same transparent pixels as stdDisplay_VBufferCopy.
// HD replacement atlases keep their own texture and use scaled quads instead.
static void stdFont_FitBlit(tVBuffer *dest, stdFont *font, const rdRect *src,
                            const rdRect *dst)
{
    rdRect mapped = *src;
    stdBitmap *bitmap = stdFontUnicode_Map(font, &mapped);
    if (!bitmap) return;
    src = &mapped;
    tVBuffer *source = bitmap->mipSurfaces[0];
    if (src->width <= 0 || src->height <= 0 || dst->width <= 0 || dst->height <= 0 ||
        src->x < 0 || src->y < 0 ||
        src->x + src->width > source->format.width ||
        src->y + src->height > source->format.height)
        return;
#ifdef STD3D_SUPPORTS_HD_ASSETS
    if (dst->x >= 0 && dst->y >= 0 &&
        dst->x + dst->width <= dest->format.width &&
        dst->y + dst->height <= dest->format.height &&
        jkGuiRend_RecordMenuFontGlyphScaled(dest, bitmap, dst, src))
        return;
#endif
    const uint8_t *srcPixels = (const uint8_t *)stdDisplay_VBufferGetPixels(source);
    uint8_t *dstPixels = (uint8_t *)stdDisplay_VBufferGetPixels(dest);
    int bpp = dest->format.format.bpp;
    if (!srcPixels || !dstPixels || source->format.format.bpp != bpp ||
        (bpp != 8 && bpp != 16))
    {
        // Legacy/unmapped surfaces: use the platform blitter to retain its
        // format conversion and transparency behaviour.
        for (int y = 0; y < dst->height; ++y)
            for (int x = 0; x < dst->width; ++x)
            {
                int dx = dst->x + x, dy = dst->y + y;
                if (dx < 0 || dy < 0 || dx >= dest->format.width || dy >= dest->format.height)
                    continue;
                rdRect pixel = {
                    src->x + ((2 * x + 1) * src->width) / (2 * dst->width),
                    src->y + ((2 * y + 1) * src->height) / (2 * dst->height), 1, 1
                };
                stdDisplay_VBufferCopy(dest, source, dx, dy, &pixel, 1);
            }
        return;
    }

    int x0 = dst->x < 0 ? -dst->x : 0;
    int y0 = dst->y < 0 ? -dst->y : 0;
    int x1 = dst->width, y1 = dst->height;
    if (dst->x + x1 > dest->format.width) x1 = dest->format.width - dst->x;
    if (dst->y + y1 > dest->format.height) y1 = dest->format.height - dst->y;
    if (x0 >= x1 || y0 >= y1)
        return;
    for (int y = y0; y < y1; ++y)
    {
        int sy = src->y + ((2 * y + 1) * src->height) / (2 * dst->height);
        const uint8_t *srow = srcPixels + (size_t)sy * source->format.rowSize;
        uint8_t *drow = dstPixels + (size_t)(dst->y + y) * dest->format.rowSize;
        for (int x = x0; x < x1; ++x)
        {
            int sx = src->x + ((2 * x + 1) * src->width) / (2 * dst->width);
            int dx = dst->x + x;
            if (bpp == 8)
            {
                uint8_t pixel = srow[sx];
                if (pixel)
                    stdPlatform_WriteByte16(drow + dx, pixel);
            }
            else
            {
                uint16_t pixel = ((const uint16_t *)srow)[sx];
                if (pixel != (uint16_t)source->transparent_color)
                    ((uint16_t *)drow)[dx] = pixel;
            }
        }
    }
#ifdef NO_JK_MMAP
#ifdef STDVBUFFER_USAGE_ALL_ZERO
    dest->usageFlags &= ~STDVBUFFER_USAGE_ALL_ZERO;
#endif
#endif
    stdDisplay_VBufferMarkDirty(dest, dst);
}

void stdFont_Draw3Fit(tVBuffer *dest, stdFont *font, rdRect *box, int flags, const char16_t *text)
{
    int height = stdFont_GetHeight(font);
    if (!dest || !box || !text || !*text || height <= 0 || box->width <= 0 || box->height <= 0)
        return;

    int lines = 0;
    int step = height + font->marginY;
    // Keep regular English/short translations pixel-identical when they fit.
    if (stdFont_FitMeasure(font, text, box, &lines) &&
        (!(flags & 2) || (long long)lines * step <= box->height + 1LL))
    {
        stdFont_Draw3(dest, font, box->y, box, flags, text, 1);
        return;
    }

    // Find the largest fitting percentage; never enlarge. Evaluate wrapping
    // in the corresponding virtual (unscaled) rectangle, not by char count.
    int lo = 1, hi = 100, scale = 0, fittedLines = 0;
    rdRect layout = {0, 0, 0, 0};
    while (lo <= hi)
    {
        int mid = (lo + hi) / 2;
        rdRect candidate = {0, 0, box->width * 100 / mid, box->height * 100 / mid};
        if (stdFont_FitMeasure(font, text, &candidate, &lines))
        {
            scale = mid;
            fittedLines = lines;
            layout = candidate;
            lo = mid + 1;
        }
        else
            hi = mid - 1;
    }
    if (!scale)
        return; // Pathological text cannot fit even at 1%; never overpaint.

    int fullHeight = ((fittedLines - 1) * step + height) * scale / 100;
    int top = box->y + ((flags & 2) ? (box->height - fullHeight) / 2 : 0);
    const char16_t *p = text;
    for (int line = 0; p && line < fittedLines; ++line)
    {
        int count = 0;
        const char16_t *next = stdFont_sub_4352C0(p, font, 0, &layout, &count);
        int width = stdFont_FitLineWidth(font, p, count) * scale / 100;
        int left = box->x + ((flags & 1) ? (box->width - width) / 2 : 0);
        int v = line * step;
        int x = 0;
        for (int i = 0; i < count; ++i)
        {
            int texX, glyphWidth;
            int advance = stdFont_FitAdvance(font, p[i], x, &texX, &glyphWidth);
            if (glyphWidth > 0)
            {
                rdRect src = {texX, 0, glyphWidth, height};
                rdRect dst = {
                    left + x * scale / 100, top + v * scale / 100,
                    (x + glyphWidth) * scale / 100 - x * scale / 100,
                    (v + height) * scale / 100 - v * scale / 100
                };
                stdFont_FitBlit(dest, font, &src, &dst);
            }
            x += advance;
        }
        p = next;
    }
}

int stdFont_Draw4(tVBuffer *a1, stdFont *font, int xPos, int yPos, int a5, int a6, int a7, const char16_t *text, int alpha_maybe)
{
    int v9; // ebp
    const char16_t *v10; // edi
    int i; // ebx
    uint16_t v12; // cx
    stdFontCharset *v13; // eax
    int v14; // ecx
    int v15; // ecx
    int v17; // [esp+10h] [ebp-8h]
    int v18; // [esp+14h] [ebp-4h]

    v9 = 0;
    v17 = 0;
    v18 = 0;
    if ( a7 )
    {
        v10 = text;
        for ( i = 0x7FFFFFFF; *v10; --i )
        {
            if ( i <= 0 )
                break;
            if ( _iswspace(*v10) )
            {
                v9 += font->marginX;
            }
            else
            {
                v12 = *v10;
                v13 = &font->charsetHead;
                if ( font != (stdFont *)-48 )
                {
                    do
                    {
                        if ( v12 >= v13->charFirst && v12 <= v13->charLast )
                            break;
                        v13 = v13->previous;
                    }
                    while ( v13 );
                    if ( v13 )
                        goto LABEL_17;
                }
                v12 = font->field_28;
                v13 = &font->charsetHead;
                if ( font == (stdFont *)-48 )
                    goto LABEL_16;
                do
                {
                    if ( v12 >= v13->charFirst && v12 <= v13->charLast )
                        break;
                    v13 = v13->previous;
                }
                while ( v13 );
                if ( v13 )
LABEL_17:
                    v14 = v13->pEntries[v12 - v13->charFirst].glyphWidth;
                else
LABEL_16:
                    v14 = 0;
                v9 += v14 + font->marginY;
            }
            ++v10;
        }
        v15 = a5;
        if ( (a7 & 1) != 0 )
        {
            v17 = (a5 - v9) / 2;
            if ( v17 < 0 )
                v17 = 0;
        }
        if ( (a7 & 2) != 0 )
        {
            v18 = (a6 - stdFont_GetHeight(font)) / 2;
            if ( v18 < 0 )
                v18 = 0;
        }
    }
    else
    {
        v15 = a5;
    }
    return stdFont_Draw1(a1, font, xPos + v17, yPos + v18, v15 - v17, text, alpha_maybe);
}

const char16_t* stdFont_sub_4352C0(const char16_t *a1, stdFont *a2, int a3, rdRect *a4, int *a5)
{
    const char16_t *v5; // ebp
    int v6; // eax
    char16_t v7; // si
    int v8; // edi
    int v9; // zf
    char16_t v10; // si
    int v11; // ecx
    uint16_t v12; // cx
    stdFontCharset *v13; // eax
    int v14; // ecx
    int v15; // edx
    char16_t v16; // ax
    int v17; // ecx
    uint16_t v18; // cx
    stdFontCharset *v19; // eax
    int v20; // ecx
    int v22; // [esp+10h] [ebp-Ch]
    int v23; // [esp+14h] [ebp-8h]
    const char16_t *v24; // [esp+18h] [ebp-4h]
    int v25; // [esp+20h] [ebp+4h]

    // Added: nullptr check
    if (!a1) return NULL;

    v5 = a1;
    v6 = 0;
    v7 = *a1;
    v8 = 0;
    v9 = *a1 == 0;
    v24 = a1;
    v22 = 0;
    v23 = 0;
    v25 = 0;
    if ( !v9 )
    {
        while ( 1 )
        {
            if ( _iswspace(v7) || v7 == 8232 || v7 == 8233 )
            {
                if ( v5 )
                {
                    while ( 1 )
                    {
                        if ( v8 + a3 + v22 >= a4->width + a4->x )
                        {
                            v6 = v23;
                            if ( v23 )
                                break;
                        }
                        v10 = *v5;
                        if ( _iswspace(*v5) || v10 == 8232 || v10 == 8233 )
                        {
                            if ( *v5 == '\t' )
                            {
                                v11 = 8 * a2->marginX;
                                if ( v11 < 16 )
                                    v11 = 16;
                                v8 += a3 + v11 * ((v8 + v11 + v22) / v11);
                            }
                            else if ( _iswspace(*v5) )
                            {
                                v8 += a2->marginX;
                            }
                            else
                            {
                                v12 = *v5;
                                v13 = &a2->charsetHead;
                                if ( a2 != (stdFont *)-48 )
                                {
                                    do
                                    {
                                        if ( v12 >= v13->charFirst && v12 <= v13->charLast )
                                            break;
                                        v13 = v13->previous;
                                    }
                                    while ( v13 );
                                    if ( v13 )
                                        goto LABEL_28;
                                }
                                v12 = a2->field_28;
                                v13 = &a2->charsetHead;
                                if ( a2 == (stdFont *)-48 )
                                    goto LABEL_27;
                                do
                                {
                                    if ( v12 >= v13->charFirst && v12 <= v13->charLast )
                                        break;
                                    v13 = v13->previous;
                                }
                                while ( v13 );
                                if ( v13 )
LABEL_28:
                                    v14 = v13->pEntries[v12 - v13->charFirst].glyphWidth;
                                else
LABEL_27:
                                    v14 = 0;
                                v8 += v14 + a2->marginY;
                            }
                            v9 = *(++v5) == 0;
                            ++v25;
                            if ( !v9 )
                                continue;
                        }
                        goto LABEL_31;
                    }
LABEL_57:
                    *a5 = v6;
                    return v24;
                }
LABEL_31:
                v15 = v8 + v22;
                v8 = 0;
                v22 = v15;
                v23 += v25;
                v24 = v5;
                v25 = 0;
            }
            v16 = *v5;
            if ( *v5 )
            {
                if ( v16 == 9 )
                {
                    v17 = 8 * a2->marginX;
                    if ( v17 < 16 )
                        v17 = 16;
                    v8 += a3 + v17 * ((v8 + v17 + v22) / v17);
                }
                else if ( _iswspace(v16) )
                {
                    v8 += a2->marginX;
                }
                else
                {
                    v18 = *v5;
                    v19 = &a2->charsetHead;
                    if ( a2 != (stdFont *)-48 )
                    {
                        do
                        {
                            if ( v18 >= v19->charFirst && v18 <= v19->charLast )
                                break;
                            v19 = v19->previous;
                        }
                        while ( v19 );
                        if ( v19 )
                            goto LABEL_50;
                    }
                    v18 = a2->field_28;
                    v19 = &a2->charsetHead;
                    if ( a2 == (stdFont *)-48 )
                        goto LABEL_49;
                    do
                    {
                        if ( v18 >= v19->charFirst && v18 <= v19->charLast )
                            break;
                        v19 = v19->previous;
                    }
                    while ( v19 );
                    if ( v19 )
LABEL_50:
                        v20 = v19->pEntries[v18 - v19->charFirst].glyphWidth;
                    else
LABEL_49:
                        v20 = 0;
                    v8 += v20 + a2->marginY;
                }
                ++v5;
                ++v25;
            }
            v7 = *v5;
            if ( !*v5 )
            {
                v6 = v23;
                break;
            }
        }
    }
    if ( a3 + v8 + v22 >= a4->x + a4->width && v6 )
        goto LABEL_57;
    *a5 = v25 + v6;
    return 0;
}

// TODO: I think I saw this inlined somewhere
int stdFont_sub_4357C0(stdFont *a1, const char16_t *a2, rdRect *a4)
{
    const char16_t *v3; // eax
    int v4; // edi
    rdRect *v5; // esi
    int tmp;

    v3 = a2;
    v4 = 0;
    if ( a2 )
    {
        v5 = a4;
        do
        {
            v3 = stdFont_sub_4352C0(v3, a1, v5->x, v5, &tmp);
            ++v4;
        }
        while ( v3 );
    }
    return v4 * (stdFont_GetHeight(a1) + a1->marginY);
}

int stdFont_sub_435810(stdFont *a1, const char16_t *a2, int a3)
{
    const char16_t *v3; // edi
    int v4; // ebp
    char16_t i; // ax
    uint16_t v7; // cx
    stdFontCharset *v8; // eax
    int v9; // ecx

    // Added
    if (!a1 || !a2) {
        return 0;
    }

    v3 = a2;
    v4 = 0;
    for ( i = *a2; i; --a3 )
    {
        if ( a3 <= 0 )
            break;
        if ( _iswspace(i) )
        {
            v4 += a1->marginX;
        }
        else
        {
            v7 = *v3;
            v8 = &a1->charsetHead;
            if ( a1 != (stdFont *)-48 )
            {
                do
                {
                    if ( v7 >= v8->charFirst && v7 <= v8->charLast )
                        break;
                    v8 = v8->previous;
                }
                while ( v8 );
                if ( v8 )
                    goto LABEL_16;
            }
            v7 = a1->field_28;
            v8 = &a1->charsetHead;
            if ( a1 == (stdFont *)-48 )
                goto LABEL_15;
            do
            {
                if ( v7 >= v8->charFirst && v7 <= v8->charLast )
                    break;
                v8 = v8->previous;
            }
            while ( v8 );
            if ( v8 )
LABEL_16:
                v9 = v8->pEntries[v7 - v8->charFirst].glyphWidth;
            else
LABEL_15:
                v9 = 0;
            v4 += v9 + a1->marginY;
        }
        i = v3[1];
        ++v3;
    }
    return v4;
}

int stdFont_sub_434EC0(tVBuffer *vBuffer, stdFont *font, int a3, int a4, int a5, int32_t *paddings, const char16_t *text, int a8)
{
    int32_t *paddingList; // ebp
    int padding; // edi
    char16_t *v11; // ebx
    char16_t *v12; // eax
    char16_t *v13; // esi
    char16_t v14; // cx
    int v15; // ecx
    int i; // eax
    int v17; // eax
    int v18; // [esp+10h] [ebp-4h]
    uint16_t a7_;

    paddingList = paddings;
    padding = 0;
    v18 = 0;
    if ( !paddings )
        return stdFont_Draw1(vBuffer, font, a3, a4, a5, text, a8);
    v11 = (char16_t*)text;
    while ( *v11 )
    {
        v12 = __wcsrchr(v11, 9u);
        v13 = v12;
        if ( v12 )
        {
            v14 = *v12;
            *v12 = 0;
            a7_ = v14;
        }
        if ( padding + a3 >= (signed int)vBuffer->format.width )
            break;
        padding += stdFont_Draw1(vBuffer, font, padding + a3, a4, a5 - padding, v11, a8);
        if ( v13 )
        {
            v11 = v13 + 1;
            *v13 = a7_;
            v15 = v18;
        }
        else
        {
            v15 = 1;
            v18 = 1;
        }
        if ( v15 )
            break;
        if ( *v11 )
        {
            for ( i = *paddingList; i != 0; ++paddingList )
            {
                if ( padding <= i )
                    break;
                i = paddingList[1];
            }
            if ( *paddingList )
            {
                padding = *paddingList;
            }
            else
            {
                v17 = 8 * font->marginX;
                if ( v17 <= 16 )
                    v17 = 16;
                padding += v17;
            }
        }
    }
    return padding;
}

void stdFont_Free(stdFont *font)
{
    stdFontCharset *v1; // esi
    stdFontCharset *v2; // edi

    // Added
    if (!font)
        return;

    stdFontUnicode_Free(font);
    if (font->pBitmap)
    {
#ifdef STD3D_SUPPORTS_HD_ASSETS
        jkGuiRend_InvalidateFontAtlas(font->pBitmap);
#endif
        stdBitmap_Free(font->pBitmap);
    }
    v1 = font->charsetHead.previous;
    STD_FREE(font);
    if ( v1 )
    {
        do
        {
            v2 = v1->previous;
            STD_FREE(v1);
            v1 = v2;
        }
        while ( v2 );
    }
}

uint32_t stdFont_DrawAscii(tVBuffer *a1, stdFont *a2, unsigned int blit_x, int blit_y, int x_max, char *str, int alpha_maybe)
{
    unsigned int v8; // ebp
    unsigned int v9; // esi
    tVBuffer *v10; // eax
    char v11; // al
    int v12; // ecx
    int v14; // eax
    uint16_t v15; // cx
    stdFontCharset *v16; // eax
    signed int v17; // ecx
    int v19; // [esp+10h] [ebp-14h]
    rdRect a5a; // [esp+14h] [ebp-10h] BYREF

    v8 = blit_x;
    v9 = blit_x;
    v19 = 0;
    v10 = *a2->pBitmap->mipSurfaces;
    a5a.y = 0;
    a5a.height = stdFont_GetHeight(a2);
    if ( x_max >= (int)(a1->format.width - blit_x) )
        x_max = a1->format.width - blit_x;
    v11 = *str;
    if ( *str )
    {
        while ( 1 )
        {
            if ( v19 )
                return v9 - v8;
            if ( v11 == 9 )
            {
                v12 = 16;
                if ( 8 * a2->marginX >= 16 )
                    v12 = 8 * a2->marginX;
                v9 = v8 + v12 * ((int)(v9 + v12 - v8) / v12);
                goto LABEL_30;
            }
            if ( __isspace(v11) )
                break;
            v15 = *str;
            v16 = &a2->charsetHead;
            if ( a2 != (stdFont *)-48 )
            {
                do
                {
                    if ( v15 >= v16->charFirst && v15 <= v16->charLast )
                        break;
                    v16 = v16->previous;
                }
                while ( v16 );
                if ( v16 )
                    goto LABEL_25;
            }
            v15 = a2->field_28;
            v16 = &a2->charsetHead;
            a5a.x = 0;
            a5a.width = 0;
            if ( a2 == (stdFont *)-48 )
                goto LABEL_24;
            do
            {
                if ( v15 >= v16->charFirst && v15 <= v16->charLast )
                    break;
                v16 = v16->previous;
            }
            while ( v16 );
            if ( v16 )
            {
LABEL_25:
                v8 = blit_x;
                a5a.x = v16->pEntries[v15 - v16->charFirst].glyphTexX;
                v17 = v16->pEntries[v15 - v16->charFirst].glyphWidth;
                a5a.width = v17;
            }
            else
            {
LABEL_24:
                v17 = 0;
                a5a.x = 0;
                a5a.width = 0;
            }
            if ( (int)(v9 + v17) < (int)(v8 + x_max) )
            {
                stdFont_CopyGlyph(a1, a2, v9, blit_y, &a5a, alpha_maybe);
                v14 = a5a.width + a2->marginY;
                goto LABEL_29;
            }
            v19 = 1;
LABEL_30:
            v11 = *++str;
            if ( !*str )
                return v9 - v8;
        }
        v14 = a2->marginX;
LABEL_29:
        v9 += v14;
        goto LABEL_30;
    }
    return v9 - v8;
}

int stdFont_sub_4355B0(stdFont *font, uint16_t a2)
{
    stdFontCharset *v3; // eax

    if ( a2 == 32 )
        return 1;
    v3 = &font->charsetHead;
    if ( font != (stdFont *)-48 )
    {
        do
        {
            if ( a2 >= v3->charFirst && a2 <= v3->charLast )
                break;
            v3 = v3->previous;
        }
        while ( v3 );
    }
    return v3 != 0;
}

stdFont* stdFont_New(int marginY, int marginX, int16_t field_28, uint16_t charFirst, uint16_t charLast)
{
    uint32_t allocSize = ((uint32_t)(charLast - charFirst)) * sizeof(stdFontEntry) + sizeof(stdFont);
    stdFont *font = (stdFont *)STD_ALLOC(allocSize);
    if ( !font )
        return NULL;
    _memset(font, 0, allocSize);
    font->charsetHead.pEntries = &font->charsetHead.entries;
    font->marginY = marginY;
    font->charsetHead.charLast = charLast;
    font->marginX = marginX;
    font->charsetHead.charFirst = charFirst;
    font->field_28 = field_28;
    return font;
}

int stdFont_sub_435570(uint16_t ch)
{
    if ( _iswspace(ch) )
        return 1;
    if ( ch == 0x2028 ) // Unicode line separator
        return 1;
    return ch == 0x2029; // Unicode paragraph separator
}

int stdFont_sub_4355F0(stdFont *font, const char16_t *text)
{
    int totalWidth = 0;
    int maxLen = 0x7FFFFFFF;

    while ( *text && maxLen > 0 )
    {
        int glyphWidth;
        if ( _iswspace(*text) )
        {
            glyphWidth = font->marginX;
        }
        else
        {
            uint16_t lookupChar = *text;
            stdFontCharset *charset = stdFont_FindCharset(font, &lookupChar);
            if ( charset )
                glyphWidth = charset->pEntries[lookupChar - charset->charFirst].glyphWidth;
            else
                glyphWidth = 0;
            glyphWidth += font->marginY;
        }
        totalWidth += glyphWidth;
        text++;
        maxLen--;
    }
    return totalWidth;
}

stdFontCharset* stdFont_sub_4358D0(stdFont *font, uint16_t charFirst, uint16_t charLast)
{
    // Walk to end of charset linked list
    stdFontCharset *prev = &font->charsetHead;
    stdFontCharset *iter = font->charsetHead.previous;
    while ( iter )
    {
        prev = iter;
        iter = iter->previous;
    }

    uint32_t allocSize = ((uint32_t)(charLast - charFirst) + 1) * sizeof(stdFontEntry) + sizeof(stdFontCharset);
    stdFontCharset *newCharset = (stdFontCharset *)STD_ALLOC(allocSize);
    if ( !newCharset )
        return NULL;
    _memset(newCharset, 0, allocSize);
    prev->previous = newCharset;
    newCharset->charFirst = charFirst;
    newCharset->charLast = charLast;
    newCharset->pEntries = &newCharset->entries;
    return newCharset;
}

int stdFont_sub_4356B0(const char16_t *text, stdFont *font, int *pMaxWidth)
{
    int maxWidth = 0;
    const char16_t *p = text;
    int charsRemaining = 0;

    if ( !text )
        return maxWidth;

    do
    {
        p = stdFont_sub_4352C0(p, font, *pMaxWidth, (rdRect*)pMaxWidth, &charsRemaining);

        int lineWidth = 0;
        uint16_t ch = *p;
        const char16_t *iter = p;
        int remaining = charsRemaining;

        while ( ch && remaining > 0 )
        {
            int glyphWidth;
            if ( _iswspace(*iter) )
            {
                glyphWidth = font->marginX;
            }
            else
            {
                uint16_t lookupChar = ch;
                stdFontCharset *charset = stdFont_FindCharset(font, &lookupChar);
                if ( charset )
                    glyphWidth = charset->pEntries[lookupChar - charset->charFirst].glyphWidth;
                else
                    glyphWidth = 0;
                glyphWidth += font->marginY;
            }
            lineWidth += glyphWidth;
            iter++;
            remaining--;
            ch = *iter;
        }

        if ( maxWidth < lineWidth )
            maxWidth = lineWidth;
    }
    while ( p );

    return maxWidth;
}

// Added: PNG font replacement - shared glyph rendering helper.
static int stdFont_CopyGlyph(
    tVBuffer* dest,
    stdFont* font,
    unsigned int x,
    int y,
    rdRect* rect,
    int alpha
)
{
    rdRect mapped = *rect;
    stdBitmap *fontBitmap = stdFontUnicode_Map(font, &mapped);
    if (!fontBitmap) return 0;
    rect = &mapped;
#ifdef STD3D_SUPPORTS_HD_ASSETS
    if (fontBitmap &&
        fontBitmap->pPngRgbaData &&
        !fontBitmap->bPngUploadFailed &&
        jkGuiRend_RecordMenuFontGlyph(dest, fontBitmap, (int)x, y, rect))
    {
        return 1;
    }
#endif

    tVBuffer* source = (fontBitmap && fontBitmap->mipSurfaces) ? fontBitmap->mipSurfaces[0] : NULL;
    return stdDisplay_VBufferCopy(
        dest,
        source,
        x,
        y,
        rect,
        alpha
    );
}

void stdFont_sub_435190(tVBuffer *vbuf, stdFont *font, int destX, int destY, uint16_t ch, int alpha)
{
    rdRect srcRect;
    int glyphTexX, glyphWidth;

    tVBuffer *fontSurf = *font->pBitmap->mipSurfaces;

    if ( _iswspace(ch) )
        return;

    uint16_t lookupChar = ch;
    stdFontCharset *charset = stdFont_FindCharset(font, &lookupChar);
    if ( !charset ) return;
    glyphTexX = charset->pEntries[lookupChar - charset->charFirst].glyphTexX;
    glyphWidth = charset->pEntries[lookupChar - charset->charFirst].glyphWidth;

    srcRect.x = glyphTexX;
    srcRect.y = 0;
    srcRect.width = glyphWidth;
    srcRect.height = fontSurf->format.height;
    // Added: PNG font replacement - use shared glyph rendering helper.
    stdFont_CopyGlyph(vbuf, font, destX, destY, &srcRect, alpha);
}

int stdFont_Write(const char *fpath, stdFont *font)
{
    stdFontHeader header;
    stdFontExtHeader extHeader;

    _memset(&header, 0, sizeof(header));
    _strncpy((char*)&header, "GCF ", 4);
    header.version = 10;
    header.field_10 = font->field_28;
    header.marginY = font->marginY;
    header.marginX = font->marginX;

    // Count charsets
    stdFontCharset *charset = &font->charsetHead;
    int numCharsets = 0;
    while ( charset && !stdFontUnicode_IsExtra(font, charset) )
    {
        numCharsets++;
        charset = charset->previous;
    }
    header.numCharsets = numCharsets;

    stdFile_t hGobFile = std_g_pHS->fileOpen(fpath, "wb");
    if ( !hGobFile )
        return 0;

    int written = std_g_pHS->fileWrite(hGobFile, &header, sizeof(stdFontHeader));
    if ( written != sizeof(stdFontHeader) )
    {
        std_g_pHS->fileClose(hGobFile);
        return 0;
    }

    charset = &font->charsetHead;
    int idx = 0;
    while ( idx < numCharsets )
    {
        extHeader.characterFirst = charset->charFirst;
        extHeader.characterLast = charset->charLast;
        written = std_g_pHS->fileWrite(hGobFile, &extHeader, sizeof(stdFontExtHeader));
        if ( written != sizeof(stdFontExtHeader) )
        {
            std_g_pHS->fileClose(hGobFile);
            return 0;
        }
        uint32_t entryBytes = ((uint32_t)(charset->charLast - charset->charFirst)) * sizeof(stdFontEntry) + sizeof(stdFontEntry);
        written = std_g_pHS->fileWrite(hGobFile, charset->pEntries, entryBytes);
        if ( (uint32_t)written != entryBytes )
        {
            std_g_pHS->fileClose(hGobFile);
            return 0;
        }
        charset = charset->previous;
        idx++;
    }

    stdBitmap_AppendToFile(hGobFile, font->pBitmap);
    std_g_pHS->fileClose(hGobFile);
    return 1;
}

int stdFont_sub_435950(stdFont *font, uint16_t ch, int *pTexX, int *pWidth)
{
    stdFontCharset *charset = &font->charsetHead;
    while ( charset && !(ch >= charset->charFirst && ch <= charset->charLast) )
    {
        charset = charset->previous;
    }
    if ( charset )
    {
        stdFontEntry *entry = &charset->pEntries[ch - charset->charFirst];
        *pTexX = entry->glyphTexX;
        *pWidth = entry->glyphWidth;
        return 1;
    }
    *pTexX = 0;
    *pWidth = 0;
    return 0;
}

uint32_t stdFont_DrawAsciiGPU(stdFont *a2, unsigned int blit_x, int blit_y, int x_max, const char *str, int alpha_maybe, flex_t scale)
{
    unsigned int v8; // ebp
    unsigned int v9; // esi
    char v11; // al
    int v12; // ecx
    int v14; // eax
    uint16_t v15; // cx
    stdFontCharset *v16; // eax
    signed int v17; // ecx
    int v19; // [esp+10h] [ebp-14h]
    rdRect a5a; // [esp+14h] [ebp-10h] BYREF

    v8 = blit_x;
    v9 = blit_x;
    v19 = 0;
    a5a.y = 0;
    a5a.height = stdFont_GetHeight(a2);
    //if ( x_max >= (int)(a1->format.width - blit_x) )
    //    x_max = a1->format.width - blit_x;
    v11 = *str;
    if ( *str )
    {
        while ( 1 )
        {
            if ( v19 )
                return v9 - v8;
            if ( v11 == 9 )
            {
                v12 = 16;
                if ( 8 * a2->marginX >= 16 )
                    v12 = 8 * a2->marginX;
                v9 = v8 + v12 * ((int)(v9 + v12 - v8) / v12);
                goto LABEL_30;
            }
            if ( __isspace(v11) )
                break;
            v15 = *str;
            v16 = &a2->charsetHead;
            if ( a2 != (stdFont *)-48 )
            {
                do
                {
                    if ( v15 >= v16->charFirst && v15 <= v16->charLast )
                        break;
                    v16 = v16->previous;
                }
                while ( v16 );
                if ( v16 )
                    goto LABEL_25;
            }
            v15 = a2->field_28;
            v16 = &a2->charsetHead;
            a5a.x = 0;
            a5a.width = 0;
            if ( a2 == (stdFont *)-48 )
                goto LABEL_24;
            do
            {
                if ( v15 >= v16->charFirst && v15 <= v16->charLast )
                    break;
                v16 = v16->previous;
            }
            while ( v16 );

            if ( v16 )
            {
LABEL_25:
                v8 = blit_x;
                a5a.x = v16->pEntries[v15 - v16->charFirst].glyphTexX;
                v17 = v16->pEntries[v15 - v16->charFirst].glyphWidth;
                a5a.width = v17;
            }
            else
            {
LABEL_24:
                v17 = 0;
                a5a.x = 0;
                a5a.width = 0;
            }
            if ( (int)(v9 + INT_FLOAT_SCALED(v17, scale)) < (int)(v8 + x_max) )
            {
                int shift = 0;
                if (a2->monospaceW && a5a.width < a2->monospaceW) {
                    shift = (a2->monospaceW - a5a.width)/2;
                }
                stdFont_UnicodeDrawGPU(a2, v9+shift, blit_y, &a5a, scale, alpha_maybe);
                //stdDisplay_VBufferCopy(a1, v10, v9, blit_y, &a5a, alpha_maybe);
                v14 = a5a.width + a2->marginY;
                goto LABEL_29;
            }
            v19 = 1;
LABEL_30:
            v11 = *++str;
            if ( !*str )
                return v9 - v8;
        }
        v14 = a2->marginX;
LABEL_29:
        if (v14 < a2->monospaceW) {
            v14 = a2->monospaceW;
        }
        v9 += INT_FLOAT_SCALED(v14, scale);
        goto LABEL_30;
    }
    return v9 - v8;
}

uint32_t stdFont_DrawAsciiWidth(stdFont *a2, unsigned int blit_x, int blit_y, int x_max, const char *str, int alpha_maybe, flex_t scale)
{
    unsigned int v8; // ebp
    unsigned int v9; // esi
    char v11; // al
    int v12; // ecx
    int v14; // eax
    uint16_t v15; // cx
    stdFontCharset *v16; // eax
    signed int v17; // ecx
    int v19; // [esp+10h] [ebp-14h]
    rdRect a5a; // [esp+14h] [ebp-10h] BYREF

    v8 = blit_x;
    v9 = blit_x;
    v19 = 0;
    a5a.y = 0;
    a5a.height = stdFont_GetHeight(a2);
    //if ( x_max >= (int)(a1->format.width - blit_x) )
    //    x_max = a1->format.width - blit_x;
    v11 = *str;
    if ( *str )
    {
        while ( 1 )
        {
            if ( v19 )
                return v9 - v8;
            if ( v11 == 9 )
            {
                v12 = 16;
                if ( 8 * a2->marginX >= 16 )
                    v12 = 8 * a2->marginX;
                v9 = v8 + v12 * ((int)(v9 + v12 - v8) / v12);
                goto LABEL_30;
            }
            if ( __isspace(v11) )
                break;
            v15 = *str;
            v16 = &a2->charsetHead;
            if ( a2 != (stdFont *)-48 )
            {
                do
                {
                    if ( v15 >= v16->charFirst && v15 <= v16->charLast )
                        break;
                    v16 = v16->previous;
                }
                while ( v16 );
                if ( v16 )
                    goto LABEL_25;
            }
            v15 = a2->field_28;
            v16 = &a2->charsetHead;
            a5a.x = 0;
            a5a.width = 0;
            if ( a2 == (stdFont *)-48 )
                goto LABEL_24;
            do
            {
                if ( v15 >= v16->charFirst && v15 <= v16->charLast )
                    break;
                v16 = v16->previous;
            }
            while ( v16 );
            if ( v16 )
            {
LABEL_25:
                v8 = blit_x;
                a5a.x = v16->pEntries[v15 - v16->charFirst].glyphTexX;
                v17 = v16->pEntries[v15 - v16->charFirst].glyphWidth;
                a5a.width = v17;
            }
            else
            {
LABEL_24:
                v17 = 0;
                a5a.x = 0;
                a5a.width = 0;
            }
            if ( (int)(v9 + INT_FLOAT_SCALED(v17, scale)) < (int)(v8 + x_max) )
            {
                //std3D_DrawUIBitmap(a2->pBitmap, 0, v9, blit_y, &a5a, scale, alpha_maybe);
                //stdDisplay_VBufferCopy(a1, v10, v9, blit_y, &a5a, alpha_maybe);
                v14 = a5a.width + a2->marginY;
                goto LABEL_29;
            }
            v19 = 1;
LABEL_30:
            v11 = *++str;
            if ( !*str )
                return v9 - v8;
        }
        v14 = a2->marginX;
LABEL_29:
        if (v14 < a2->monospaceW) {
            v14 = a2->monospaceW;
        }
        v9 += INT_FLOAT_SCALED(v14, scale);
        goto LABEL_30;
    }
    return v9 - v8;
}

int stdFont_Draw4GPU(stdFont *font, int xPos, int yPos, int a5, int a6, int a7, const char16_t *text, int alpha_maybe, flex_t scale)
{
    int v9; // ebp
    const char16_t *v10; // edi
    int i; // ebx
    uint16_t v12; // cx
    stdFontCharset *v13; // eax
    int v14; // ecx
    int v15; // ecx
    int v17; // [esp+10h] [ebp-8h]
    int v18; // [esp+14h] [ebp-4h]

    v9 = 0;
    v17 = 0;
    v18 = 0;
    if ( a7 )
    {
        v10 = text;
        for ( i = 0x7FFFFFFF; *v10; --i )
        {
            if ( i <= 0 )
                break;
            if ( _iswspace(*v10) )
            {
                v9 += INT_FLOAT_SCALED(font->marginX, scale);
            }
            else
            {
                v12 = *v10;
                v13 = &font->charsetHead;
                if ( font != (stdFont *)-48 )
                {
                    do
                    {
                        if ( v12 >= v13->charFirst && v12 <= v13->charLast )
                            break;
                        v13 = v13->previous;
                    }
                    while ( v13 );
                    if ( v13 )
                        goto LABEL_17;
                }
                v12 = font->field_28;
                v13 = &font->charsetHead;
                if ( font == (stdFont *)-48 )
                    goto LABEL_16;
                do
                {
                    if ( v12 >= v13->charFirst && v12 <= v13->charLast )
                        break;
                    v13 = v13->previous;
                }
                while ( v13 );
                if ( v13 )
LABEL_17:
                    v14 = INT_FLOAT_SCALED(v13->pEntries[v12 - v13->charFirst].glyphWidth, scale);
                else
LABEL_16:
                    v14 = 0;
                v9 += v14 + INT_FLOAT_SCALED(font->marginY, scale);
            }
            ++v10;
        }
        v15 = a5;
        if ( (a7 & 1) != 0 )
        {
            v17 = (a5 - v9) / 2;
            if ( v17 < 0 )
                v17 = 0;
        }
        if ( (a7 & 2) != 0 )
        {
            v18 = (a6 - INT_FLOAT_SCALED(stdFont_GetHeight(font), scale)) / 2; // Added: stdFont_GetHeight
            if ( v18 < 0 )
                v18 = 0;
        }
    }
    else
    {
        v15 = a5;
    }
    return stdFont_Draw1GPU(font, xPos + v17, yPos + v18, v15 - v17, text, alpha_maybe, scale);
}

unsigned int stdFont_Draw1GPU(stdFont *font, unsigned int blit_x, int blit_y, int a5, const char16_t *a6, int alpha_maybe, flex_t scale)
{
    unsigned int v8; // edx
    unsigned int v9; // esi
    const char16_t *v10; // ebx
    char16_t v11; // ax
    int v12; // ecx
    int v13; // eax
    uint16_t v14; // cx
    stdFontCharset *v15; // eax
    int v18; // [esp+10h] [ebp-14h]
    rdRect a5a; // [esp+14h] [ebp-10h] BYREF

    v8 = blit_x;
    v9 = blit_x;
    v18 = 0;
    a5a.y = 0;
    a5a.height = stdFont_GetHeight(font);
    //if ( a5 >= (int)(vbuf->format.width - blit_x) )
    //    a5 = vbuf->format.width - blit_x;
    v10 = a6;
    v11 = *a6;
    if ( *a6 )
    {
        while ( 1 )
        {
            if ( v18 )
                return v9 - v8;
            if ( v11 == 9 )
            {
                v12 = 16;
                if ( 8 * font->marginX >= 16 )
                    v12 = 8 * font->marginX;
                v9 = blit_x + v12 * ((int)(v12 + v9 - v8) / v12);
                goto LABEL_27;
            }
            if ( _iswspace(v11) )
                break;
            v14 = *v10;
            v15 = &font->charsetHead;
            if ( font != (stdFont *)-48 )
            {
                do
                {
                    if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                        break;
                    v15 = v15->previous;
                }
                while ( v15 );
                if ( v15 )
                    goto LABEL_22;
            }
            v14 = font->field_28;
            v15 = &font->charsetHead;
            a5a.x = 0;
            a5a.width = 0;
            if ( font == (stdFont *)-48 )
                goto LABEL_21;
            do
            {
                if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                    break;
                v15 = v15->previous;
            }
            while ( v15 );
            if ( v15 )
            {
LABEL_22:
                a5a.x = v15->pEntries[v14 - v15->charFirst].glyphTexX;
                a5a.width = v15->pEntries[v14 - v15->charFirst].glyphWidth;
            }
            else
            {
LABEL_21:
                a5a.x = 0;
                a5a.width = 0;
            }
            if ( (int)(v9 + INT_FLOAT_SCALED(a5a.width, scale)) < (int)(blit_x + a5) )
            {
                // Added: monospace
                int shift = 0;
                if (font->monospaceW && a5a.width < font->monospaceW) {
                    shift = (font->monospaceW - a5a.width)/2;
                }
                stdFont_UnicodeDrawGPU(font, v9+shift, blit_y, &a5a, scale, alpha_maybe);
                v13 = a5a.width + font->marginY;
                goto LABEL_26;
            }
            v18 = 1;
LABEL_27:
            v11 = v10[1];
            v8 = blit_x;
            ++v10;
            if ( !v11 )
                return v9 - v8;
        }
        v13 = font->marginX;
LABEL_26:
        // Added: monospace
        if (v13 < font->monospaceW) {
            v13 = font->monospaceW;
        }
        v9 += INT_FLOAT_SCALED(v13, scale);
        goto LABEL_27;
    }
    return v9 - v8;
}

unsigned int stdFont_Draw1Width(stdFont *font, unsigned int blit_x, int blit_y, int a5, const char16_t *a6, int alpha_maybe, flex_t scale)
{
    unsigned int v8; // edx
    unsigned int v9; // esi
    const char16_t *v10; // ebx
    char16_t v11; // ax
    int v12; // ecx
    int v13; // eax
    uint16_t v14; // cx
    stdFontCharset *v15; // eax
    int v18; // [esp+10h] [ebp-14h]
    rdRect a5a; // [esp+14h] [ebp-10h] BYREF

    uint32_t largest_x = 0;

    v8 = blit_x;
    v9 = blit_x;
    v18 = 0;
    a5a.y = 0;
    a5a.height = stdFont_GetHeight(font);
    //if ( a5 >= (int)(vbuf->format.width - blit_x) )
    //    a5 = vbuf->format.width - blit_x;
    v10 = a6;
    v11 = *a6;
    if ( *a6 )
    {
        while ( 1 )
        {
            if ( v18 )
                return largest_x;//v9 - v8;
            if ( v11 == 9 )
            {
                v12 = 16;
                if ( 8 * font->marginX >= 16 )
                    v12 = 8 * font->marginX;
                v9 = blit_x + v12 * ((int)(v12 + v9 - v8) / v12);
                goto LABEL_27;
            }
            if ( _iswspace(v11) )
                break;
            v14 = *v10;
            v15 = &font->charsetHead;
            if ( font != (stdFont *)-48 )
            {
                do
                {
                    if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                        break;
                    v15 = v15->previous;
                }
                while ( v15 );
                if ( v15 )
                    goto LABEL_22;
            }
            v14 = font->field_28;
            v15 = &font->charsetHead;
            a5a.x = 0;
            a5a.width = 0;
            if ( font == (stdFont *)-48 )
                goto LABEL_21;
            do
            {
                if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                    break;
                v15 = v15->previous;
            }
            while ( v15 );
            if ( v15 )
            {
LABEL_22:
                a5a.x = v15->pEntries[v14 - v15->charFirst].glyphTexX;
                a5a.width = v15->pEntries[v14 - v15->charFirst].glyphWidth;
            }
            else
            {
LABEL_21:
                a5a.x = 0;
                a5a.width = 0;
            }
            if ( (int)(v9 + INT_FLOAT_SCALED(a5a.width, scale)) < (int)(blit_x + a5) )
            {
                int next_spot = (int)(v9 + INT_FLOAT_SCALED(a5a.width, scale)) - blit_x;
                if (next_spot > largest_x) {
                    largest_x = next_spot;
                }
                //std3D_DrawUIBitmap(font->pBitmap, 0, v9, blit_y, &a5a, 1.0, alpha_maybe);
                v13 = a5a.width + font->marginY;
                goto LABEL_26;
            }
            v18 = 1;
LABEL_27:
            v11 = v10[1];
            v8 = blit_x;
            ++v10;
            if ( !v11 )
                return largest_x;//v9 - v8;
        }
        v13 = font->marginX;
LABEL_26:
        // Added: monospace
        if (v13 < font->monospaceW) {
            v13 = font->monospaceW;
        }
        v9 += INT_FLOAT_SCALED(v13, scale);
        goto LABEL_27;
    }
    return largest_x;//v9 - v8;
}

unsigned int stdFont_DrawMultilineCenteredGPU(stdFont *font, unsigned int blit_x, int blit_y, int a5, const char16_t *a6, int alpha_maybe, flex_t scale)
{
    unsigned int v8; // edx
    unsigned int v9; // esi
    const char16_t *v10; // ebx
    char16_t v11; // ax
    int v12; // ecx
    int v13; // eax
    uint16_t v14; // cx
    stdFontCharset *v15; // eax
    int v18; // [esp+10h] [ebp-14h]
    rdRect a5a; // [esp+14h] [ebp-10h] BYREF

    uint32_t line_width = stdFont_Draw1Width(font, blit_x, blit_y, a5, a6, alpha_maybe, scale);
    if (line_width > a5-blit_x) {
        line_width = a5-blit_x;
    }

    uint32_t largest_x = 0;

    v9 = blit_x + ((a5 - line_width) / 2);
    v18 = 0;
    a5a.y = 0;
    a5a.height = stdFont_GetHeight(font);
    //if ( a5 >= (int)(vbuf->format.width - blit_x) )
    //    a5 = vbuf->format.width - blit_x;
    v10 = a6;
    v11 = *a6;

    int orig_blit_y = blit_y;
    int orig_blit_x = blit_x;

    if ( *a6 )
    {
        while ( 1 )
        {
            if ( v18 ) {
                v11 = *v10;
                if (!v11) {
                    return (blit_y - orig_blit_y) + INT_FLOAT_SCALED(a5a.height, scale);
                }
                line_width = stdFont_Draw1Width(font, orig_blit_x, blit_y, a5, v10, alpha_maybe, scale);
                if (line_width > a5-blit_x) {
                    line_width = a5-blit_x;
                }
                blit_y += INT_FLOAT_SCALED(a5a.height, scale);
                v18 = 0;
                v9 = blit_x + ((a5 - line_width) / 2);
                //return v9 - v8;
            }
            if ( v11 == 9 )
            {
                v12 = 16;
                if ( 8 * font->marginX >= 16 )
                    v12 = 8 * font->marginX;
                v9 = blit_x + v12 * ((int)(v12 + v9 - blit_x) / v12);
                goto LABEL_27;
            }
            if ( _iswspace(v11) )
                break;
            v14 = *v10;
            v15 = &font->charsetHead;
            if ( font != (stdFont *)-48 )
            {
                do
                {
                    if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                        break;
                    v15 = v15->previous;
                }
                while ( v15 );
                if ( v15 )
                    goto LABEL_22;
            }
            v14 = font->field_28;
            v15 = &font->charsetHead;
            a5a.x = 0;
            a5a.width = 0;
            if ( font == (stdFont *)-48 )
                goto LABEL_21;
            do
            {
                if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                    break;
                v15 = v15->previous;
            }
            while ( v15 );
            if ( v15 )
            {
LABEL_22:
                a5a.x = v15->pEntries[v14 - v15->charFirst].glyphTexX;
                a5a.width = v15->pEntries[v14 - v15->charFirst].glyphWidth;
            }
            else
            {
LABEL_21:
                a5a.x = 0;
                a5a.width = 0;
            }

            if ( (int)(v9 + INT_FLOAT_SCALED(a5a.width, scale)) < (int)(blit_x + a5) )
            {
                int next_spot = (int)(v9 + INT_FLOAT_SCALED(a5a.width, scale)) - blit_x;
                if (next_spot > largest_x) {
                    largest_x = next_spot;
                }
                
                stdFont_UnicodeDrawGPU(font, v9, blit_y, &a5a, scale, alpha_maybe);
                v13 = a5a.width + font->marginY;
                goto LABEL_26;
            }
            v18 = 1;
            continue;
LABEL_27:
            v11 = v10[1];
            ++v10;
            if ( !v11 )
                return (blit_y - orig_blit_y) + INT_FLOAT_SCALED(a5a.height, scale);//v9 - blit_x;
        }
        v13 = font->marginX;
LABEL_26:
        v9 += INT_FLOAT_SCALED(v13, scale);
        goto LABEL_27;
    }
    return (blit_y - orig_blit_y) + INT_FLOAT_SCALED(a5a.height, scale);//v9 - blit_x;
}

unsigned int stdFont_DrawMultilineCenteredHeight(stdFont *font, unsigned int blit_x, int blit_y, int a5, const char16_t *a6, int alpha_maybe, flex_t scale)
{
    unsigned int v8; // edx
    unsigned int v9; // esi
    const char16_t *v10; // ebx
    char16_t v11; // ax
    int v12; // ecx
    int v13; // eax
    uint16_t v14; // cx
    stdFontCharset *v15; // eax
    int v18; // [esp+10h] [ebp-14h]
    rdRect a5a; // [esp+14h] [ebp-10h] BYREF

    uint32_t line_width = stdFont_Draw1Width(font, blit_x, blit_y, a5, a6, alpha_maybe, scale);
    if (line_width > a5-blit_x) {
        line_width = a5-blit_x;
    }

    uint32_t largest_x = 0;

    v9 = blit_x + ((a5 - line_width) / 2);
    v18 = 0;
    a5a.y = 0;
    a5a.height = stdFont_GetHeight(font);
    //if ( a5 >= (int)(vbuf->format.width - blit_x) )
    //    a5 = vbuf->format.width - blit_x;
    v10 = a6;
    v11 = *a6;

    int orig_blit_y = blit_y;
    int orig_blit_x = blit_x;

    if ( *a6 )
    {
        while ( 1 )
        {
            if ( v18 ) {
                v11 = *v10;
                if (!v11) {
                    return (blit_y - orig_blit_y) + INT_FLOAT_SCALED(a5a.height, scale);
                }
                line_width = stdFont_Draw1Width(font, orig_blit_x, blit_y, a5, v10, alpha_maybe, scale);
                if (line_width > a5-blit_x) {
                    line_width = a5-blit_x;
                }
                blit_y += INT_FLOAT_SCALED(a5a.height, scale);
                v18 = 0;
                v9 = blit_x + ((a5 - line_width) / 2);
                //return v9 - v8;
            }
            if ( v11 == 9 )
            {
                v12 = 16;
                if ( 8 * font->marginX >= 16 )
                    v12 = 8 * font->marginX;
                v9 = blit_x + v12 * ((int)(v12 + v9 - blit_x) / v12);
                goto LABEL_27;
            }
            if ( _iswspace(v11) )
                break;
            v14 = *v10;
            v15 = &font->charsetHead;
            if ( font != (stdFont *)-48 )
            {
                do
                {
                    if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                        break;
                    v15 = v15->previous;
                }
                while ( v15 );
                if ( v15 )
                    goto LABEL_22;
            }
            v14 = font->field_28;
            v15 = &font->charsetHead;
            a5a.x = 0;
            a5a.width = 0;
            if ( font == (stdFont *)-48 )
                goto LABEL_21;
            do
            {
                if ( v14 >= v15->charFirst && v14 <= v15->charLast )
                    break;
                v15 = v15->previous;
            }
            while ( v15 );
            if ( v15 )
            {
LABEL_22:
                a5a.x = v15->pEntries[v14 - v15->charFirst].glyphTexX;
                a5a.width = v15->pEntries[v14 - v15->charFirst].glyphWidth;
            }
            else
            {
LABEL_21:
                a5a.x = 0;
                a5a.width = 0;
            }

            if ( (int)(v9 + INT_FLOAT_SCALED(a5a.width, scale)) < (int)(blit_x + a5) )
            {
                int next_spot = (int)(v9 + INT_FLOAT_SCALED(a5a.width, scale)) - blit_x;
                if (next_spot > largest_x) {
                    largest_x = next_spot;
                }
                
                //std3D_DrawUIBitmap(font->pBitmap, 0, v9, blit_y, &a5a, scale, alpha_maybe);
                v13 = a5a.width + font->marginY;
                goto LABEL_26;
            }
            v18 = 1;
            continue;
LABEL_27:
            v11 = v10[1];
            ++v10;
            if ( !v11 )
                return (blit_y - orig_blit_y) + INT_FLOAT_SCALED(a5a.height, scale);//v9 - blit_x;
        }
        v13 = font->marginX;
LABEL_26:
        v9 += INT_FLOAT_SCALED(v13, scale);
        goto LABEL_27;
    }
    return (blit_y - orig_blit_y) + INT_FLOAT_SCALED(a5a.height, scale);//v9 - blit_x;
}
