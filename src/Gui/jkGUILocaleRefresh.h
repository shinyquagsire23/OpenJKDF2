#ifndef OPENJKDF2_GUI_LOCALE_REFRESH_H
#define OPENJKDF2_GUI_LOCALE_REFRESH_H

/* Included by jkGUI.c after engine declarations. Keep this independent of the
 * renderer and geometry: a locale switch only changes static text bindings.
 * A list, player name, input field, dynamic message or other runtime override
 * must not be reset as jkGui_InitMenu would reset it. */

static int jkGui_LocaleTextElement(const jkGuiElement *e)
{
    return e->type == ELEMENT_TEXTBUTTON || e->type == ELEMENT_TEXT ||
           e->type == ELEMENT_CHECKBOX;
}

static void jkGui_LocaleRefreshMenu(jkGuiMenu *menu)
{
    /* Refresh hint translations first. A menu's hover-hint text element may
       borrow a copy owned by another element; move it before freeing it. */
    for (jkGuiElement *e = menu->paElements; e->type != ELEMENT_END; ++e) {
        if (!e->origHintText) continue;
        const char16_t *old = e->wHintTextAlloced;
        if (e->hintText != e->origHintText &&
            (!old || e->wHintText != old)) continue;
        const char16_t *text = jkStrings_GetUniString(e->origHintText);
        char16_t *copy = text ? stdString_FastWCopy(text) : NULL;
        if (text && !copy) continue;
        e->wHintTextAlloced = copy;
        if (copy) e->wHintText = copy;
        else e->hintText = e->origHintText;
        if (old) {
            for (jkGuiElement *other = menu->paElements;
                 other->type != ELEMENT_END; ++other) {
                if (other->type == ELEMENT_TEXT && other->wstr == old)
                    other->wstr = copy;
            }
            STD_FREE((void *)old);
        }
    }

    /* The cache is owned by the element. Replace it only when the runtime
       field still points at it (or at its original untranslated binding).
       Leave fields repurposed by dialogs, sessions and gameplay untouched. */
    for (jkGuiElement *e = menu->paElements; e->type != ELEMENT_END; ++e) {
        if (!jkGui_LocaleTextElement(e) || !e->origStr) continue;
        const char *old = e->strAlloced;
        if (e->str != e->origStr && (!old || e->str != old)) continue;
        const char16_t *text = jkStrings_GetUniString(e->origStr);
        /* A custom key that previously had a translation might not have a
           base string. Render the key safely rather than narrow bytes as UTF-16. */
        if (!text && old) text = jkStrings_GetUniStringWithFallback(e->origStr);
        char16_t *copy = text ? stdString_FastWCopy(text) : NULL;
        if (text && !copy) continue;
        e->strAlloced = (const char *)copy;
        if (copy) e->wstr = copy;
        else e->str = e->origStr;
        if (old) STD_FREE((void *)old);
    }
}

#endif
