#ifndef OPENJKDF2_LOCALE_FORMAT_H
#define OPENJKDF2_LOCALE_FORMAT_H

/* Templates are data, never printf formats. The caller supplies named,
 * already-rendered arguments; translated text cannot read variadic memory. */
#include <stddef.h>
#include <stdint.h>

#define JKLOCALE_FORMAT_MAX_ARGS 8
typedef struct {
    const char *name;
    const uint16_t *value;
} jkLocaleFormatArg;

static int jkLocaleFormat_Render(uint16_t *out, size_t cap, const uint16_t *pattern,
                                 const jkLocaleFormatArg *args, size_t count)
{
    size_t used = 0;
    unsigned seen = 0;
    if (!out || !cap || !pattern || count > JKLOCALE_FORMAT_MAX_ARGS) return 0;
    out[0] = 0;
    for (const uint16_t *p = pattern; *p;) {
        if (*p == '{' && p[1] == '{') {
            if (used + 1 < cap) out[used++] = '{';
            p += 2;
        } else if (*p == '}' && p[1] == '}') {
            if (used + 1 < cap) out[used++] = '}';
            p += 2;
        } else if (*p == '{') {
            const uint16_t *name = ++p;
            while (*p && *p != '}') ++p;
            if (!*p || p == name) goto invalid;
            size_t i;
            for (i = 0; i < count; ++i) {
                const char *a = args[i].name;
                const uint16_t *b = name;
                while (*a && b < p && (unsigned char)*a == *b) { ++a; ++b; }
                if (!*a && b == p) break;
            }
            if (i == count || !args[i].value) goto invalid;
            seen |= 1u << i;
            for (const uint16_t *v = args[i].value; *v; ++v)
                if (used + 1 < cap) out[used++] = *v;
            ++p;
        } else {
            if (*p == '}') goto invalid;
            if (used + 1 < cap) out[used++] = *p;
            ++p;
        }
    }
    if (seen != ((1u << count) - 1)) goto invalid;
    out[used] = 0;
    return 1;
invalid:
    out[0] = 0;
    return 0;
}
#endif
