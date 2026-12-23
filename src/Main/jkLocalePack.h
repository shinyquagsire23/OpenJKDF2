#ifndef OPENJKDF2_LOCALE_PACK_H
#define OPENJKDF2_LOCALE_PACK_H

/* Small, bounded parser for *external* locale UNI files. The original asset
 * UNI loader remains untouched. This file is also usable by a host-side test. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define JKLOCALE_ID_SIZE 48
#define JKLOCALE_MAX_BYTES (1024 * 1024)
#define JKLOCALE_MAX_MESSAGES 4096

typedef struct {
    char *key;
    uint16_t *text;
} jkLocaleMessage;

typedef struct {
    jkLocaleMessage *messages;
    size_t count;
} jkLocalePack;

static int jkLocale_ValidId(const char *id)
{
    size_t n = 0;
    if (!id) return 0;
    for (; *id; ++id, ++n) {
        if (n >= JKLOCALE_ID_SIZE - 1 ||
            !((*id >= 'a' && *id <= 'z') || (*id >= 'A' && *id <= 'Z') ||
              (*id >= '0' && *id <= '9') || *id == '-' || *id == '_')) return 0;
    }
    return n != 0;
}

static void jkLocalePack_Free(jkLocalePack *pack)
{
    for (size_t i = 0; i < pack->count; ++i) {
        free(pack->messages[i].key);
        free(pack->messages[i].text);
    }
    free(pack->messages);
    memset(pack, 0, sizeof(*pack));
}

static int jkLocalePack_Compare(const void *a, const void *b)
{
    return strcmp(((const jkLocaleMessage *)a)->key, ((const jkLocaleMessage *)b)->key);
}

static uint16_t *jkLocalePack_Find(const jkLocalePack *pack, const char *key)
{
    if (!key || !pack->count) return NULL;
    jkLocaleMessage needle = {(char *)key, NULL};
    jkLocaleMessage *found = (jkLocaleMessage *)bsearch(
        &needle, pack->messages, pack->count, sizeof(needle), jkLocalePack_Compare);
    return found ? found->text : NULL;
}

static char *jkLocalePack_Trim(char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r') ++s;
    size_t n = strlen(s);
    while (n && (s[n-1] == ' ' || s[n-1] == '\t' || s[n-1] == '\r')) s[--n] = 0;
    return s;
}

/* UTF-8 BMP (ASCII included); legacy SFT fonts may not have every glyph.
 * Ordinary values still reject '%' because legacy call sites may treat them
 * as printf formats. FMT_ values never reach printf and may contain '%'.
 * Values support escaped quote, backslash, newline and tab. */
static uint16_t *jkLocalePack_Decode(const char *s, int namedTemplate)
{
    size_t n = strlen(s);
    if (!n || n > 1024) return NULL;
    uint16_t *out = (uint16_t *)calloc(n + 1, sizeof(*out));
    if (!out) return NULL;
    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0;
    while (*p) {
        unsigned int cp = *p++;
        if (cp == '\\') {
            switch (*p++) {
                case '\\': cp = '\\'; break;
                case '"': cp = '"'; break;
                case 'n': out[i++] = '\n'; continue;
                case 't': out[i++] = '\t'; continue;
                default: goto bad;
            }
        }
        if (cp >= 0xC2 && cp <= 0xDF) {
            if ((*p & 0xC0) != 0x80) goto bad;
            cp = ((cp & 31) << 6) | (*p++ & 63);
        } else if (cp >= 0xE0 && cp <= 0xEF) {
            if ((*p & 0xC0) != 0x80) goto bad;
            cp = ((cp & 15) << 6) | (*p++ & 63);
            if ((*p & 0xC0) != 0x80) goto bad;
            cp = (cp << 6) | (*p++ & 63);
            if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) goto bad;
        } else if (cp >= 0x80) goto bad;
        if (cp < 32 || cp == 127 || (cp == '%' && !namedTemplate)) goto bad;
        out[i++] = (uint16_t)cp;
    }
    return out;
bad:
    free(out);
    return NULL;
}

/* Takes mutable, NUL-terminated bytes of length len. On failure, out is empty.
 * Exactly MSGS n, n quoted records, END. Accept LF/CRLF and UTF-8 BOM. */
static int jkLocalePack_Parse(jkLocalePack *out, char *bytes, size_t len)
{
    jkLocalePack parsed = {0};
    size_t expected = 0;
    int header = 0, ended = 0;
    if (!bytes || !len || len > JKLOCALE_MAX_BYTES || memchr(bytes, 0, len)) return 0;
    char *p = bytes;
    if (len >= 3 && (unsigned char)p[0] == 0xEF &&
        (unsigned char)p[1] == 0xBB && (unsigned char)p[2] == 0xBF) p += 3;

    while (*p) {
        char *line = p;
        char *nl = strchr(p, '\n');
        if (nl) { *nl = 0; p = nl + 1; } else p += strlen(p);
        line = jkLocalePack_Trim(line);
        if (!*line || *line == '#') continue;
        if (ended) goto bad;
        if (!header) {
            if (strncmp(line, "MSGS", 4) || (line[4] != ' ' && line[4] != '\t')) goto bad;
            char *digits = jkLocalePack_Trim(line + 4), *end;
            if (*digits < '0' || *digits > '9') goto bad;
            long count = strtol(digits, &end, 10);
            if (*end || count < 1 || count > JKLOCALE_MAX_MESSAGES) goto bad;
            expected = (size_t)count;
            parsed.messages = (jkLocaleMessage *)calloc(expected, sizeof(*parsed.messages));
            if (!parsed.messages) goto bad;
            header = 1;
        } else if (!strcmp(line, "END")) {
            if (parsed.count != expected) goto bad;
            ended = 1;
        } else {
            if (parsed.count >= expected || *line != '"') goto bad;
            char *key = line + 1;
            char *end = strchr(key, '"');
            if (!end || end == key || end - key > 127) goto bad;
            *end = 0;
            for (char *k = key; *k; ++k)
                if ((unsigned char)*k < 32 || (unsigned char)*k > 126) goto bad;
            char *field = jkLocalePack_Trim(end + 1);
            if (*field < '0' || *field > '9') goto bad;
            while (*field >= '0' && *field <= '9') ++field;
            if (*field != ' ' && *field != '\t') goto bad;
            char *value = jkLocalePack_Trim(field);
            if (*value++ != '"') goto bad;
            end = value;
            while (*end && *end != '"') {
                if (*end == '\\' && end[1]) ++end;
                ++end;
            }
            if (!*end) goto bad;
            *end = 0;
            char *tail = jkLocalePack_Trim(end + 1);
            if (*tail && *tail != '#') goto bad;
            jkLocaleMessage *msg = &parsed.messages[parsed.count++];
            msg->key = (char *)malloc(strlen(key) + 1);
            if (!msg->key) goto bad;
            strcpy(msg->key, key);
            msg->text = jkLocalePack_Decode(value, !strncmp(key, "FMT_", 4));
            if (!msg->text) goto bad;
        }
    }
    if (!ended) goto bad;
    qsort(parsed.messages, parsed.count, sizeof(*parsed.messages), jkLocalePack_Compare);
    for (size_t i = 1; i < parsed.count; ++i)
        if (!strcmp(parsed.messages[i-1].key, parsed.messages[i].key)) goto bad;
    *out = parsed;
    return 1;
bad:
    jkLocalePack_Free(&parsed);
    return 0;
}
#endif
