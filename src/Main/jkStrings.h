#ifndef _JKSTRINGS_H
#define _JKSTRINGS_H

#include "types.h"
#include <stdarg.h>

#ifdef __cplusplus
extern "C" {
#endif

#define jkStrings_Startup_ADDR (0x0040B3F0)
#define jkStrings_Shutdown_ADDR (0x0040B410)
#define jkStrings_GetUniString_ADDR (0x0040B430)
#define jkStrings_GetUniStringWithFallback_ADDR (0x0040B460)
#define jkStrings_unused_sub_40B490_ADDR (0x0040B490)

int jkStrings_Startup();
void jkStrings_Shutdown();
char16_t* jkStrings_GetUniString(const char *key);
char16_t* jkStrings_GetUniStringWithFallback(const char *key);
int jkStrings_unused_sub_40B490();
/* fmtKey is a FMT_ key. schema lists name:type pairs, in legacy argument
 * order (s=UTF-16, S=narrow, d=int, u=unsigned int). */
void jkStrings_Format(char16_t *out, size_t capacity, const char *fmtKey,
                      const char16_t *legacy, const char *schema, ...);
void jkStrings_VFormat(char16_t *out, size_t capacity, const char *fmtKey,
                       const char16_t *legacy, const char *schema, va_list ap);

#ifdef QOL_IMPROVEMENTS
extern stdStrTable jkStrings_tableExtOver;
#define JKSTRINGS_LOCALE_ID_SIZE 48
typedef struct {
    char id[JKSTRINGS_LOCALE_ID_SIZE];
    char16_t label[64];
} jkStringsLocaleEntry;
void jkStrings_LocaleSetCommandLine(const char *id);
const char *jkStrings_LocaleCurrent(void);
const char *jkStrings_LocalePreference(void);
int jkStrings_LocaleForced(void);
int jkStrings_LocaleList(jkStringsLocaleEntry *entries, int capacity);
/* Validate, persist and activate the locale; UI caches refresh separately. */
int jkStrings_LocaleSave(const char *id);
char16_t *jkStrings_GetOverride(const char *key);
#endif


#ifdef __cplusplus
}
#endif

#endif // _JKSTRINGS_H
