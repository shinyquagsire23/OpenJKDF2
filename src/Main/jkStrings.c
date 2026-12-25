#include "jkStrings.h"
#include "Main.h"

#include "General/stdStrTable.h"
#include "Cog/jkCog.h"
#include "../jk.h"
#include "General/stdFileUtil.h"
#include "General/stdString.h"
#ifdef ARCH_WASM
#include <emscripten.h>
#endif

static int jkStrings_bInitialized = 0;
static stdStrTable jkStrings_table;
#ifdef QOL_IMPROVEMENTS
static stdStrTable jkStrings_tableExt;
stdStrTable jkStrings_tableExtOver;
#include "jkLocalePack.h"
#include "jkLocaleFormat.h"

#ifdef ARCH_WASM
#define JKLOCALE_PREF_FILE "persist/openjkdf2_locale.txt"
#else
#define JKLOCALE_PREF_FILE "openjkdf2_locale.txt"
#endif

/* Returned strings may be borrowed by HUD/COG/UI code. Keep one validated
 * pack per language until engine shutdown, so a live locale change never
 * invalidates an outstanding borrowed pointer. Repeated switches reuse it. */
#define JKLOCALE_MAX_CACHED_PACKS 64
typedef struct {
    char id[JKLOCALE_ID_SIZE];
    jkLocalePack pack;
} jkStringsCachedLocale;
static jkStringsCachedLocale jkStrings_localeCache[JKLOCALE_MAX_CACHED_PACKS];
static size_t jkStrings_localeCacheCount;
static jkLocalePack jkStrings_baseLocale;
static jkLocalePack *jkStrings_localePack = &jkStrings_baseLocale;
static char jkStrings_localeArgument[JKLOCALE_ID_SIZE];
static char jkStrings_localeCurrent[JKLOCALE_ID_SIZE] = "english";
static char jkStrings_localePreference[JKLOCALE_ID_SIZE] = "english";
static int jkStrings_localeForced;

/* Use loose resource files, never modify a GOB or resolve an arbitrary path.
 * Both folder spellings work in a case-sensitive browser filesystem. */
static FILE *jkStrings_LocaleOpen(const char *name)
{
    char path[128];
    snprintf(path, sizeof(path), "resource/lang/%s", name);
    FILE *file = fopen(path, "rb");
    if (!file) {
        snprintf(path, sizeof(path), "Resource/lang/%s", name);
        file = fopen(path, "rb");
    }
    return file;
}

static int jkStrings_LocaleReadId(FILE *file, char *out)
{
    if (!file) return 0;
    char line[JKLOCALE_ID_SIZE + 8];
    size_t got = fread(line, 1, sizeof(line) - 1, file);
    int ok = !ferror(file) && feof(file) && !memchr(line, 0, got);
    fclose(file);
    if (!ok) return 0;
    line[got] = 0;
    char *id = line;
    if (got >= 3 && (unsigned char)id[0] == 0xEF &&
        (unsigned char)id[1] == 0xBB && (unsigned char)id[2] == 0xBF) id += 3;
    char *end = strpbrk(id, "\r\n");
    if (end) {
        for (char *p = end; *p; ++p)
            if (*p != '\r' && *p != '\n' && *p != ' ' && *p != '\t') return 0;
        *end = 0;
    }
    id = jkLocalePack_Trim(id);
    if (!jkLocale_ValidId(id)) return 0;
    strcpy(out, id);
    return 1;
}

static int jkStrings_LocaleLoad(const char *id, jkLocalePack *pack)
{
    if (!jkLocale_ValidId(id)) return 0;
    if (!__strcmpi(id, "english")) return 1;
    char name[JKLOCALE_ID_SIZE + 4];
    snprintf(name, sizeof(name), "%s.uni", id);
    FILE *file = jkStrings_LocaleOpen(name);
    if (!file) return 0;
    if (fseek(file, 0, SEEK_END)) { fclose(file); return 0; }
    long length = ftell(file);
    if (length <= 0 || length > JKLOCALE_MAX_BYTES || fseek(file, 0, SEEK_SET)) {
        fclose(file);
        return 0;
    }
    char *bytes = (char *)malloc((size_t)length + 1);
    if (!bytes) { fclose(file); return 0; }
    size_t got = fread(bytes, 1, (size_t)length, file);
    fclose(file);
    bytes[got] = 0;
    int ok = got == (size_t)length && jkLocalePack_Parse(pack, bytes, got);
    free(bytes);
    return ok;
}

static jkLocalePack *jkStrings_LocaleCached(const char *id)
{
    if (!jkLocale_ValidId(id)) return NULL;
    if (!__strcmpi(id, "english")) return &jkStrings_baseLocale;
    for (size_t i = 0; i < jkStrings_localeCacheCount; ++i) {
        if (!__strcmpi(jkStrings_localeCache[i].id, id))
            return &jkStrings_localeCache[i].pack;
    }
    if (jkStrings_localeCacheCount >= JKLOCALE_MAX_CACHED_PACKS) return NULL;
    jkStringsCachedLocale *slot = &jkStrings_localeCache[jkStrings_localeCacheCount];
    if (!jkStrings_LocaleLoad(id, &slot->pack)) return NULL;
    strcpy(slot->id, id);
    ++jkStrings_localeCacheCount;
    return &slot->pack;
}

static void jkStrings_LocaleFreeCache(void)
{
    jkStrings_localePack = &jkStrings_baseLocale;
    for (size_t i = 0; i < jkStrings_localeCacheCount; ++i)
        jkLocalePack_Free(&jkStrings_localeCache[i].pack);
    memset(jkStrings_localeCache, 0, sizeof(jkStrings_localeCache));
    jkStrings_localeCacheCount = 0;
}

void jkStrings_LocaleSetCommandLine(const char *id)
{
    jkStrings_localeArgument[0] = 0;
    if (jkLocale_ValidId(id)) strcpy(jkStrings_localeArgument, id);
    else if (id) fprintf(stderr, "Locale: invalid language ID\n");
}

static void jkStrings_LocaleStartup(void)
{
    char forced[JKLOCALE_ID_SIZE] = "";
    strcpy(jkStrings_localeCurrent, "english");
    strcpy(jkStrings_localePreference, "english");
    jkStrings_localeForced = 0;
    jkStrings_localePack = &jkStrings_baseLocale;
    jkStrings_LocaleReadId(fopen(JKLOCALE_PREF_FILE, "rb"), jkStrings_localePreference);

    if (jkStrings_localeArgument[0])
        strcpy(forced, jkStrings_localeArgument);
    else
        jkStrings_LocaleReadId(jkStrings_LocaleOpen("force.txt"), forced);

    if (forced[0]) {
        jkLocalePack *pack = jkStrings_LocaleCached(forced);
        if (pack) {
            jkStrings_localePack = pack;
            strcpy(jkStrings_localeCurrent, forced);
            jkStrings_localeForced = 1;
            return;
        }
        fprintf(stderr, "Locale: cannot load forced pack '%s'; using saved/default locale\n", forced);
    }

    jkLocalePack *pack = jkStrings_LocaleCached(jkStrings_localePreference);
    if (pack) {
        jkStrings_localePack = pack;
        strcpy(jkStrings_localeCurrent, jkStrings_localePreference);
    } else {
        fprintf(stderr, "Locale: cannot load saved pack '%s'; using base strings\n", jkStrings_localePreference);
        strcpy(jkStrings_localePreference, "english");
    }
}

const char *jkStrings_LocaleCurrent(void) { return jkStrings_localeCurrent; }
const char *jkStrings_LocalePreference(void) { return jkStrings_localePreference; }
int jkStrings_LocaleForced(void) { return jkStrings_localeForced; }

static int jkStrings_LocaleCompare(const void *a, const void *b)
{
    return __strcmpi(((const jkStringsLocaleEntry *)a)->id,
                     ((const jkStringsLocaleEntry *)b)->id);
}

int jkStrings_LocaleList(jkStringsLocaleEntry *entries, int capacity)
{
    if (!entries || capacity < 1) return 0;
    memset(entries, 0, (size_t)capacity * sizeof(*entries));
    strcpy(entries[0].id, "english");
    stdString_CharToWchar(entries[0].label, "English", 63);
    int count = 1;
    const char *dirs[] = {"resource/lang", "Resource/lang"};
    for (int dir = 0; dir < 2 && count < capacity; ++dir) {
        stdFileSearch *search = stdFileUtil_NewFind(dirs[dir], 3, "uni");
        stdFileSearchResult found;
        memset(&found, 0, sizeof(found));
        while (count < capacity && stdFileUtil_FindNext(search, &found)) {
            if (found.is_subdirectory) continue;
            found.fpath[sizeof(found.fpath)-1] = 0;
            size_t len = strlen(found.fpath);
            if (len <= 4 || strcmp(found.fpath + len - 4, ".uni")) continue;
            found.fpath[len-4] = 0;
            if (!jkLocale_ValidId(found.fpath)) continue;
            int duplicate = 0;
            for (int i = 0; i < count; ++i)
                if (!__strcmpi(entries[i].id, found.fpath)) duplicate = 1;
            if (duplicate) continue;
            jkLocalePack check = {0};
            if (!jkStrings_LocaleLoad(found.fpath, &check)) continue;
            jkStringsLocaleEntry *entry = &entries[count++];
            strcpy(entry->id, found.fpath);
            char16_t *label = (char16_t *)jkLocalePack_Find(&check, "LOCALE_NAME");
            if (label) stdString_SafeWStrCopy(entry->label, label, 64);
            else {
                stdString_CharToWchar(entry->label, entry->id, 63);
                if (entry->label[0] >= 'a' && entry->label[0] <= 'z') entry->label[0] -= 32;
            }
            jkLocalePack_Free(&check);
        }
        stdFileUtil_DisposeFind(search);
    }
    qsort(entries + 1, (size_t)(count - 1), sizeof(*entries), jkStrings_LocaleCompare);
    return count;
}

int jkStrings_LocaleSave(const char *id)
{
    if (!jkLocale_ValidId(id)) return 0;
    jkLocalePack *next = jkStrings_LocaleCached(id);
    if (!next) return 0;
    FILE *file = fopen(JKLOCALE_PREF_FILE, "wb");
    if (!file) return 0;
    int ok = fprintf(file, "%s\n", id) > 0;
    if (fclose(file)) ok = 0;
    if (!ok) return 0;
#ifdef ARCH_WASM
    EM_ASM({
        Module.localeSaveResult = 0;
        FS.syncfs(false, function(err) {
            Module.localeSaveResult = err ? -1 : 1;
            if (err) console.error("Locale save:", err);
        });
    });
    while (!EM_ASM_INT({ return Module.localeSaveResult; })) emscripten_sleep(10);
    if (EM_ASM_INT({ return Module.localeSaveResult; }) < 0) return 0;
#endif
    /* Commit only once validation and preference persistence succeed. */
    jkStrings_localePack = next;
    strcpy(jkStrings_localeCurrent, id);
    strcpy(jkStrings_localePreference, id);
    jkStrings_localeForced = 0;
    return 1;
}

/* A single language file can contain both games. Never expose MotS-only
 * overrides to JK, and use the ordinary shared key when no override exists.
 * FMT_MOTS_ remains a named template, not a legacy printf format. */
static const uint16_t *jkStrings_LocaleFindScoped(const char *key)
{
    if (!key) return NULL;
    if (Main_bMotsCompat) {
        char scoped[136];
        int n;
        if (!strncmp(key, "FMT_", 4))
            n = snprintf(scoped, sizeof(scoped), "FMT_MOTS_%s", key + 4);
        else
            n = snprintf(scoped, sizeof(scoped), "MOTS_%s", key);
        if (n > 0 && (size_t)n < sizeof(scoped)) {
            const uint16_t *value = jkLocalePack_Find(jkStrings_localePack, scoped);
            if (value) return value;
        }
        /* Credits reuse numbered keys for different people and roles.
         * Until expansion credits are translated, retain their base text. */
        if (!strncmp(key, "CREDITS_", 8)) return NULL;
    }
    return jkLocalePack_Find(jkStrings_localePack, key);
}

char16_t *jkStrings_GetOverride(const char *key)
{
    if (!key) return NULL;
    if (!strncmp(key, "FMT_", 4)) return NULL;
    char16_t *value = (char16_t *)jkStrings_LocaleFindScoped(key);
    if (value) return value;
    return stdStrTable_GetValue(&jkStrings_tableExtOver, key);
}

static char16_t *jkStrings_LocaleBuiltin(const char *key)
{
    if (!strcmp(key, "GUIEXT_LOCALE")) return u"Locale";
    if (!strcmp(key, "GUIEXT_SELECT_LOCALE")) return u"Select locale";
    if (!strcmp(key, "GUIEXT_LOCALE_SAVED")) return u"Locale saved";
    if (!strcmp(key, "GUIEXT_LOCALE_RESTART")) return u"Restart the game to apply the language.";
    if (!strcmp(key, "GUIEXT_LOCALE_FAILED")) return u"Could not save or load the language.";
    if (!strcmp(key, "GUIEXT_LOCALE_FORCED")) return u"Language is set by the launcher.";
    if (!strcmp(key, "GUIEXT_LOCALE_MODS")) return u"Expansions & Mods";
    if (!strcmp(key, "GUIEXT_SAVE_OUTDATED")) return u"This save is outdated and cannot be loaded fully. The level will be restarted with your existing inventory and progress.";
    if (!strcmp(key, "GUIEXT_MODS_LIMITED")) return u"This menu is slightly functional.";
    if (!strcmp(key, "GUIEXT_OPEN_RESOURCE_FOLDER")) return u"Open Resource Folder";
    return NULL;
}
#endif // QOL_IMPROVEMENTS

int jkStrings_Startup()
{
    stdPlatform_Printf("OpenJKDF2: %s\n", __func__);
    
    // Added: clean reset
    _memset(&jkStrings_table, 0, sizeof(jkStrings_table));

    int result = stdStrTable_Load(&jkStrings_table, "ui\\jkstrings.uni");

    // Added: OpenJKDF2 i8n
#ifdef QOL_IMPROVEMENTS
    _memset(&jkStrings_tableExtOver, 0, sizeof(jkStrings_tableExtOver));
    _memset(&jkStrings_tableExt, 0, sizeof(jkStrings_tableExt));

    stdStrTable_Load(&jkStrings_tableExtOver, "ui\\openjkdf2_i8n.uni");
    stdStrTable_Load(&jkStrings_tableExt, "ui\\openjkdf2.uni");
    jkStrings_LocaleStartup();
#endif // QOL_IMPROVEMENTS

    jkStrings_bInitialized = 1;
    return result;
}

void jkStrings_Shutdown()
{
    stdPlatform_Printf("OpenJKDF2: %s\n", __func__);

    // Added: OpenJKDF2 i8n
#ifdef QOL_IMPROVEMENTS
    jkStrings_LocaleFreeCache();
    stdStrTable_Free(&jkStrings_tableExtOver);
    stdStrTable_Free(&jkStrings_tableExt);
    _memset(&jkStrings_tableExtOver, 0, sizeof(jkStrings_tableExtOver));
    _memset(&jkStrings_tableExt, 0, sizeof(jkStrings_tableExt));
#endif

    stdStrTable_Free(&jkStrings_table);
    jkStrings_bInitialized = 0;

    // Added: clean reset
    _memset(&jkStrings_table, 0, sizeof(jkStrings_table));
}

char16_t* jkStrings_GetUniString(const char *key)
{
    char16_t *result; // eax

    // Added: Allow openjkdf2_i8n.uni to override everything
#ifdef QOL_IMPROVEMENTS
    result = jkStrings_GetOverride(key);
    if ( !result )
#endif
    result = stdStrTable_GetValue(&jkStrings_table, key);
    if ( !result )
        result = stdStrTable_GetValue(&jkCog_strings, key);
#ifdef QOL_IMPROVEMENTS
    if ( !result )
        result = stdStrTable_GetValue(&jkStrings_tableExt, key);
#endif
#ifdef QOL_IMPROVEMENTS
    if (!result && key) result = jkStrings_LocaleBuiltin(key);
#endif
    return result;
}

char16_t* jkStrings_GetUniStringWithFallback(const char *key)
{
    char16_t *result; // eax

    // Added: Allow openjkdf2_i8n.uni to override everything
#ifdef QOL_IMPROVEMENTS
    result = jkStrings_GetOverride(key);
    if ( !result )
#endif
    result = stdStrTable_GetValue(&jkStrings_table, key);

    // Added: OpenJKDF2 i8n -- stdStrTable_GetValueOrKey must always be the last lookup
    // because it always succeeds.
#ifdef QOL_IMPROVEMENTS
    if ( !result )
        result = stdStrTable_GetValue(&jkCog_strings, (char *)key);
    if ( !result )
        result = stdStrTable_GetValue(&jkStrings_tableExt, key);
    if (!result && key) result = jkStrings_LocaleBuiltin(key);
    if (!result) result = stdStrTable_GetValueOrKey(&jkStrings_tableExt, key);
#else
        if ( !result )
        result = stdStrTable_GetValueOrKey(&jkCog_strings, (char *)key);
#endif
    return result;
}

int jkStrings_unused_sub_40B490()
{
    return 1;
}

void jkStrings_VFormat(char16_t *out, size_t capacity, const char *fmtKey,
                       const char16_t *legacy, const char *schema, va_list ap)
{
    if (!out || !capacity) return;
#ifdef QOL_IMPROVEMENTS
    const char16_t *pattern = fmtKey && !strncmp(fmtKey, "FMT_", 4)
        ? (const char16_t *)jkStrings_LocaleFindScoped(fmtKey) : NULL;
    if (pattern && schema) {
        jkLocaleFormatArg args[JKLOCALE_FORMAT_MAX_ARGS];
        char names[JKLOCALE_FORMAT_MAX_ARGS][32];
        char16_t values[JKLOCALE_FORMAT_MAX_ARGS][256];
        size_t count = 0;
        int valid = 1;
        va_list copy;
        va_copy(copy, ap);
        const char *p = schema;
        while (*p && count < JKLOCALE_FORMAT_MAX_ARGS) {
            const char *colon = strchr(p, ':');
            if (!colon || colon == p || colon - p >= 32 || !colon[1] ||
                (colon[2] && colon[2] != ',')) { valid = 0; break; }
            memcpy(names[count], p, colon - p);
            names[count][colon - p] = 0;
            args[count].name = names[count];
            args[count].value = (const uint16_t *)values[count];
            char narrow[32];
            const char *str = NULL;
            switch (colon[1]) {
                case 's': {
                    const char16_t *wide = va_arg(copy, const char16_t *);
                    args[count].value = (const uint16_t *)(wide ? wide : u"");
                    break;
                }
                case 'S': str = va_arg(copy, const char *); if (!str) str = ""; break;
                case 'd': snprintf(narrow, sizeof(narrow), "%d", va_arg(copy, int)); str = narrow; break;
                case 'u': snprintf(narrow, sizeof(narrow), "%u", va_arg(copy, unsigned int)); str = narrow; break;
                default: valid = 0; break;
            }
            if (str) {
                size_t j = 0;
                while (j < 255 && str[j]) { values[count][j] = (unsigned char)str[j]; ++j; }
                values[count][j] = 0;
            }
            if (!valid) break;
            ++count;
            p = colon + 2;
            if (*p == ',') ++p;
        }
        va_end(copy);
        if (valid && !*p && jkLocaleFormat_Render((uint16_t *)out, capacity,
                (const uint16_t *)pattern, args, count)) return;
    }
#endif
    if (legacy) jk_vsnwprintf(out, capacity, legacy, ap);
    else out[0] = 0;
    out[capacity - 1] = 0;
}

void jkStrings_Format(char16_t *out, size_t capacity, const char *fmtKey,
                      const char16_t *legacy, const char *schema, ...)
{
    va_list ap;
    va_start(ap, schema);
    jkStrings_VFormat(out, capacity, fmtKey, legacy, schema, ap);
    va_end(ap);
}
