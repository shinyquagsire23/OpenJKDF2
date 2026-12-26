#include "jkRes.h"

#include "../jk.h"
#include "Win95/stdGob.h"
#include "Main/Main.h"
#include "General/stdFileUtil.h"
#include "General/stdFnames.h"
#include "stdPlatform.h"
#include "Win95/Windows.h"
#include "Win95/std.h"
#include "Main/sithMain.h"
#include "General/util.h"
#include "Gui/jkGUIDialog.h"
#include "Main/jkStrings.h"
#include "General/stdString.h"
#include "General/stdHashtbl.h"

static int jkRes_bInit;

// Added: Invalidate resource-dependent caches when the hierarchy changes.
static uint32_t jkRes_resourceGeneration = 0;

uint32_t jkRes_GetResourceGeneration(void)
{
    return jkRes_resourceGeneration;
}

int jkRes_Startup(HostServices *a1)
{
    stdPlatform_Printf("OpenJKDF2: %s\n", __func__);
    
    if ( jkRes_bInit )
        return 0;

    _memcpy(&lowLevelHS, a1, sizeof(HostServices));
    pLowLevelHS = (HostServices *)&lowLevelHS;
    _memset(&jkRes_gCtx, 0, sizeof(jkRes_gCtx));
    jkRes_pHS = a1;

    jkRes_HookHS();
    if ( Main_path[0] )
    {
        jkRes_New(Main_path);
    }
    jkRes_LoadNew(&jkRes_gCtx.aGobDirectories[3], "resource", 1);
    _memset(jkRes_aFiles, 0, sizeof(jkRes_aFiles));
    jkRes_bInit = 1;
    return 1;
}

int jkRes_Shutdown()
{
    stdPlatform_Printf("OpenJKDF2: %s\n", __func__);

    if (!jkRes_bInit)
        return 0;

    jkRes_UnhookHS();
    
    for (int i = 0; i < 5; i++)
    {
        jkRes_FreeGobs(i);
    }
    // MOTS added: close fail log
    //if (Main_failLogFp) {
    //    fclose(Main_failLogFp);
    //}
    jkRes_bInit = 0;
    return 1;
}

void jkRes_New(char *path)
{
    jkRes_FreeGobs(0);

    if ( *path )
        jkRes_LoadNew(&jkRes_gCtx.aGobDirectories[0], path, 1);
}

// Added: This seems to be inlined everywhere
void jkRes_FreeGobs(int idx)
{
    ++jkRes_resourceGeneration;

    for (int i = 0; i < jkRes_gCtx.aGobDirectories[idx].numGobs; i++)
    {
        stdGob_Free(jkRes_gCtx.aGobDirectories[idx].gobs[i]);
    }
    jkRes_gCtx.aGobDirectories[idx].numGobs = 0;
}

void jkRes_LoadGob(char *a1)
{
    unsigned int v1; // esi
    unsigned int v3; // esi
    int v12; // ecx
    int v13; // edx
    int v15; // edx
    int v24; // ecx
    int v25; // edx
    int v27; // edx
    char v30[128]; // [esp+10h] [ebp-80h] BYREF

    sithMain_SetEpisodeName(a1);
    
    jkRes_FreeGobs(1);
    jkRes_FreeGobs(2);

    stdString_SafeStrCopy(jkRes_episodeGobName, a1, 0x20);
    if (a1[0] == 0)
        return;

    stdString_snprintf(v30, 0x80u, "%s.%s", jkRes_episodeGobName, JKRES_GOB_EXT);
    stdString_snprintf(jkRes_gCtx.aGobDirectories[1].name, 0x80u, "episode\\%s", jkRes_episodeGobName);
    
    jkRes_NewGob(&jkRes_gCtx.aGobDirectories[1], "episode", v30);

    if ( jkRes_curDir[0] && Windows_installType < 1 )
    {
        stdString_snprintf(std_g_genBuffer, 0x80u, "%s\\gamedata\\episode", jkRes_curDir);
        stdString_snprintf(jkRes_gCtx.aGobDirectories[2].name, 0x80u, "%s\\gamedata\\episode\\%s", jkRes_curDir, jkRes_episodeGobName);
        
        jkRes_NewGob(&jkRes_gCtx.aGobDirectories[2], std_g_genBuffer, v30);
    }
}

int jkRes_LoadCd(char *a1)
{
    char v4[128]; // [esp+Ch] [ebp-80h] BYREF

    // Added: prevent overlap
    if (jkRes_curDir != a1) {
        stdString_SafeStrCopy(jkRes_curDir, a1, 128);
    }

    jkRes_FreeGobs(4);

    if ( *a1 )
    {
        stdString_snprintf(v4, 0x80u, "%s%cgamedata%cresource", jkRes_curDir, LEC_PATH_SEPARATOR_CHR, LEC_PATH_SEPARATOR_CHR);
        return jkRes_LoadNew(&jkRes_gCtx.aGobDirectories[4], v4, Windows_installType != 9);
    }
    return 0;
}

void jkRes_HookHS()
{
    if (!jkRes_bHookedHS)
    {
        jkRes_pHS->fileOpen = jkRes_FileOpen;
        jkRes_pHS->fileClose = jkRes_FileClose;
        jkRes_pHS->fileRead = jkRes_FileRead;
        jkRes_pHS->fileGets = jkRes_FileGets;
        jkRes_pHS->fileGetws = jkRes_FileGetws;
        jkRes_pHS->fileWrite = jkRes_FileWrite;
        jkRes_pHS->fileEof = jkRes_FEof;
        jkRes_pHS->ftell = jkRes_FTell;
        jkRes_pHS->fseek = jkRes_FSeek;
        jkRes_pHS->fileSize = jkRes_FileSize;
        jkRes_pHS->filePrintf = jkRes_FilePrintf;
    }
    ++jkRes_bHookedHS;
}

void jkRes_UnhookHS()
{
    if (jkRes_bHookedHS)
    {
        jkRes_pHS->fileOpen = lowLevelHS.fileOpen;
        jkRes_pHS->fileClose = lowLevelHS.fileClose;
        jkRes_pHS->fileRead = lowLevelHS.fileRead;
        jkRes_pHS->fileGets = lowLevelHS.fileGets;
        jkRes_pHS->fileGetws = lowLevelHS.fileGetws;
        jkRes_pHS->fileWrite = lowLevelHS.fileWrite;
        jkRes_pHS->fileEof = lowLevelHS.fileEof;
        jkRes_pHS->ftell = lowLevelHS.ftell;
        jkRes_pHS->fseek = lowLevelHS.fseek;
        jkRes_pHS->fileSize = lowLevelHS.fileSize;
        jkRes_pHS->filePrintf = lowLevelHS.filePrintf;
        --jkRes_bHookedHS;
    }
}

int jkRes_FileExists(const char *fpath, char *a2, int len)
{
    jkResFile *resFile;

    stdFile_t fd = jkRes_FileOpen(fpath, "r");

    if (!fd)
        return 0;

    resFile = &jkRes_aFiles[fd-1];
    stdString_SafeStrCopy(a2, resFile->fpath, len);

    if ( resFile->useLowLevel )
        pLowLevelHS->fileClose(resFile->fsHandle);
    else
        stdGob_FileClose(resFile->gobHandle);

    resFile->bOpened = 0;
    return 1;
}

// Added
int jkRes_ReadKeyFromFile(const char* fpath)
{
    int keyval;

    // HACK
    if (!pLowLevelHS || !pLowLevelHS->fileOpen) {
        pLowLevelHS = (HostServices *)&lowLevelHS;
        stdInitServices(&lowLevelHS);
    }

    stdFile_t fd = (stdFile_t)0;
    if (!pHS || !(fd = pHS->fileOpen(fpath, "rb"), fd)) {
        // Added: pLowLevelHS for DSi
        fd = pLowLevelHS->fileOpen(fpath, "rb");
        if (!fd) {
            return 0;
        }
        keyval = 0;
        pLowLevelHS->fileRead(fd, &keyval, 4);
        pLowLevelHS->fileClose(fd);
        return keyval;
    }

    keyval = 0;
    pHS->fileRead(fd, &keyval, 4);
    pHS->fileClose(fd);
    return keyval;
}

// Added
int jkRes_ReadKeyRaw()
{
    return jkRes_ReadKeyFromFile("jk_.cd");
}

// Added
int jkRes_ReadKeyRawEarly()
{
    return jkRes_ReadKeyFromFile("resource/jk_.cd");
}

int jkRes_ReadKey()
{
    int keyval = jkRes_ReadKeyRaw();

    if (keyval == JKRES_MAGIC_0)
    {
        return 0;
    }
    else if (keyval == JKRES_MAGIC_1)
    {
        return 1;
    }
    else if (keyval == JKRES_MAGIC_2)
    {
        return 2;
    }
    return 0;
}

int jkRes_LoadNew(jkResGobDirectory *resGob, char *name, int a3)
{
    ++jkRes_resourceGeneration;

    stdFileSearch *v15; // ebp
    stdFileSearchResult v18; // [esp+8h] [ebp-10Ch] BYREF

    stdString_SafeStrCopy(resGob->name, name, 128);
    resGob->numGobs = 0;
    if (!a3)
        return 0;

    jkRes_UnhookHS();

    // Added: Add a mods dir which always overrides resource/
    if (!_strcmp(name, "resource"))
    {
        v15 = stdFileUtil_NewFind("mods", 3, JKRES_GOB_EXT);
        while (stdFileUtil_FindNext(v15, &v18))
        {
            if ( resGob->numGobs >= STDGOB_MAX_GOBS )
                break;
            if ( v18.fpath[0] != '.' )
            {
                stdString_snprintf(jkRes_idkGobPath, 0x80u, "%s%c%s", "mods", LEC_PATH_SEPARATOR_CHR, v18.fpath);
                resGob->gobs[resGob->numGobs] = stdGob_Load(jkRes_idkGobPath, 16, 0);

                if ( resGob->gobs[resGob->numGobs] )
                    resGob->numGobs++;
            }
        }
        stdFileUtil_DisposeFind(v15);
    }

    v15 = stdFileUtil_NewFind(name, 3, JKRES_GOB_EXT);
    while (stdFileUtil_FindNext(v15, &v18))
    {
        if ( resGob->numGobs >= STDGOB_MAX_GOBS )
            break;
        if ( v18.fpath[0] != '.' )
        {
            stdString_snprintf(jkRes_idkGobPath, 0x80u, "%s%c%s", name, LEC_PATH_SEPARATOR_CHR, v18.fpath);
            resGob->gobs[resGob->numGobs] = stdGob_Load(jkRes_idkGobPath, 16, 0);

            if ( resGob->gobs[resGob->numGobs] )
                resGob->numGobs++;
        }
    }

    stdFileUtil_DisposeFind(v15);

    jkRes_HookHS();
    
    return jkRes_bHookedHS;
}

int jkRes_NewGob(jkResGobDirectory *gobFullpath, char *gobFolder, char *gobFname)
{
    ++jkRes_resourceGeneration;

    jkRes_UnhookHS();
    
    gobFullpath->numGobs = 0;
    stdString_snprintf(jkRes_idkGobPath, 0x80u, "%s%c%s", gobFolder, LEC_PATH_SEPARATOR_CHR, gobFname);
    if ( util_FileExistsLowLevel(jkRes_idkGobPath) ) // Added: util_FileExists -> util_FileExistsLowLevel
    {
        if ( gobFullpath->numGobs < STDGOB_MAX_GOBS )
        {
            gobFullpath->gobs[gobFullpath->numGobs] = stdGob_Load(jkRes_idkGobPath, 16, 0);
            if ( gobFullpath->gobs[gobFullpath->numGobs] )
                gobFullpath->numGobs++;
        }
    }

    jkRes_HookHS();    
    
    return jkRes_bHookedHS;
}

int jkRes_LoadCD(int cdNumberNeeded)
{
    int v1; // eax
    unsigned int v3; // edi
    Gob **v4; // esi
    unsigned int v5; // edi
    Gob **v6; // esi
    char16_t *v7; // eax
    char16_t *v8; // eax
    char16_t *v9; // eax
    unsigned int v10; // esi
    Gob **v11; // edi
    unsigned int v12; // esi
    Gob **v13; // edi
    unsigned int v14; // edi
    Gob **v15; // esi
    unsigned int v16; // esi
    unsigned int v18; // esi
    unsigned int v20; // edi
    Gob **v21; // esi
    int v23; // [esp+10h] [ebp-18Ch]
    int v24; // [esp+14h] [ebp-188h]
    int keyval; // [esp+18h] [ebp-184h] BYREF
    char v26[128]; // [esp+1Ch] [ebp-180h] BYREF
    char a2[128]; // [esp+9Ch] [ebp-100h] BYREF
    char16_t v28[64]; // [esp+11Ch] [ebp-80h] BYREF

    v23 = 0;
    v24 = 0;
    while ( 1 )
    {
        v1 = pHS->fileOpen("jk_.cd", "rb");
        if ( v1 )
        {
            pHS->fileRead(v1, &keyval, 4);
            if ( keyval == JKRES_MAGIC_0 ) {
                v23 = 1;
            }
            else if ( !cdNumberNeeded )
            {
                if ( keyval == JKRES_MAGIC_1 || keyval == JKRES_MAGIC_2 )
                    v23 = 1;
            }
            else if ( keyval == ((cdNumberNeeded << (cdNumberNeeded + 5)) | JKRES_MAGIC_3) ) {
                v23 = 1;
            }

            pHS->fileClose(v1);
        }

#ifdef TARGET_RETRO_HOMEBREW
        v23 = 1;
#endif
        
        if ( v23 )
        {
            if ( v24 )
            {
                //stdString_SafeStrCopy(jkRes_curDir, jkRes_curDir, 128); //TODO ??
                //jkRes_curDir[0] = 0; // Added

                jkRes_curDir[127] = 0;

                jkRes_FreeGobs(4);
                if ( jkRes_curDir[0] )
                {
                    stdString_snprintf(a2, 0x80u, "%s%cgamedata%cresource", jkRes_curDir, LEC_PATH_SEPARATOR_CHR, LEC_PATH_SEPARATOR_CHR);
                    jkRes_LoadNew(&jkRes_gCtx.aGobDirectories[4], a2, Windows_installType != 9);
                }
                sithMain_SetEpisodeName(jkRes_episodeGobName);
                jkRes_FreeGobs(1);
                jkRes_FreeGobs(2);
                //stdString_SafeStrCopy(jkRes_episodeGobName, jkRes_episodeGobName, 32);  // TODO ???
                if ( jkRes_episodeGobName[0] )
                {
                    stdString_snprintf(v26, 0x80u, "%s.%s", jkRes_episodeGobName, JKRES_GOB_EXT);
                    stdString_snprintf(jkRes_gCtx.aGobDirectories[1].name, 0x80u, "episode%c%s", LEC_PATH_SEPARATOR_CHR, jkRes_episodeGobName);
                    jkRes_NewGob(&jkRes_gCtx.aGobDirectories[1], "episode", v26);
                    if ( jkRes_curDir[0] )
                    {
                        if ( Windows_installType < 1 )
                        {
                            stdString_snprintf(std_g_genBuffer, 0x80u, "%s%cgamedata%cepisode", jkRes_curDir, LEC_PATH_SEPARATOR_CHR, LEC_PATH_SEPARATOR_CHR);
                            stdString_snprintf(jkRes_gCtx.aGobDirectories[2].name, 0x80u, "%s%cgamedata%cepisode%c%s", jkRes_curDir, LEC_PATH_SEPARATOR_CHR, LEC_PATH_SEPARATOR_CHR, LEC_PATH_SEPARATOR_CHR, jkRes_episodeGobName);
                            jkRes_NewGob(&jkRes_gCtx.aGobDirectories[2], std_g_genBuffer, v26);
                        }
                    }
                }
            }
            goto LABEL_39;
        }
        jkRes_FreeGobs(2);
        jkRes_FreeGobs(4);

        v24 = 1;
        if ( cdNumberNeeded )
        {
            v8 = jkStrings_GetUniStringWithFallback("GUI_INSERTCD");
            jk_snwprintf(v28, 0x40u, v8, cdNumberNeeded);
        }
        else
        {
            v7 = jkStrings_GetUniStringWithFallback("GUI_INSERTANYCD");
            jk_snwprintf(v28, 0x40u, v7);
        }
        v9 = jkStrings_GetUniStringWithFallback("GUI_INSERTCDTITLE");
        if ( !jkGuiDialog_OkCancelDialog(v9, v28) )
            break;
LABEL_39:
        if ( v23 )
            return 1;
    }
    //stdString_SafeStrCopy(jkRes_curDir, jkRes_curDir, 128); // TODO ???
    //jkRes_curDir[0] = 0; // Added
    jkRes_curDir[127] = 0;
    jkRes_FreeGobs(4);

    if ( jkRes_curDir[0] )
    {
        stdString_snprintf(a2, 0x80u, "%s%cgamedata%cresource", jkRes_curDir, LEC_PATH_SEPARATOR_CHR, LEC_PATH_SEPARATOR_CHR);
        jkRes_LoadNew(&jkRes_gCtx.aGobDirectories[4], a2, Windows_installType != 9);
    }
    sithMain_SetEpisodeName(jkRes_episodeGobName);
    jkRes_FreeGobs(1);
    jkRes_FreeGobs(2);
    //stdString_SafeStrCopy(jkRes_episodeGobName, jkRes_episodeGobName, 32); // TODO ???

    if ( jkRes_episodeGobName[0] )
    {
        stdString_snprintf(v26, 0x80u, "%s.%s", jkRes_episodeGobName, JKRES_GOB_EXT);
        stdString_snprintf(jkRes_gCtx.aGobDirectories[1].name, 0x80u, "episode%c%s", LEC_PATH_SEPARATOR_CHR, jkRes_episodeGobName);
        jkRes_NewGob(&jkRes_gCtx.aGobDirectories[1], "episode", v26);
        if ( jkRes_curDir[0] )
        {
            if ( Windows_installType < 1 )
            {
                stdString_snprintf(std_g_genBuffer, 0x80u, "%s%cgamedata%cepisode", jkRes_curDir, LEC_PATH_SEPARATOR_CHR, LEC_PATH_SEPARATOR_CHR);
                stdString_snprintf(jkRes_gCtx.aGobDirectories[2].name, 0x80u, "%s%cgamedata%cepisode%c%s", jkRes_curDir, LEC_PATH_SEPARATOR_CHR, LEC_PATH_SEPARATOR_CHR, LEC_PATH_SEPARATOR_CHR, jkRes_episodeGobName);
                jkRes_NewGob(&jkRes_gCtx.aGobDirectories[2], std_g_genBuffer, v26);
            }
        }
    }
    return 0;
}

// Added: PNG resource priority support - optionally report the
// search priority of the successfully opened resource.
static stdFile_t jkRes_FileOpenWithPriority(
    const char* fpath,
    const char* mode,
    int* outPriority
)
{
    unsigned int resIdx; // edi
    int v6; // esi
    stdFile_t hGobFile; // eax
    unsigned int v8; // esi
    const char *v11; // eax
    stdFile_t v12; // eax
    unsigned int v13; // esi
    GobFileHandle *v14; // eax
    unsigned int v15; // esi
    bool v16; // cf
    Gob **v17; // [esp+10h] [ebp-Ch]
    unsigned int v18; // [esp+14h] [ebp-8h]
    int v19; // [esp+18h] [ebp-4h]

    // Added: PNG resource priority support - initialize as not found.
    if (outPriority)
        *outPriority = -1;

    resIdx = 0;
    for (resIdx = 0; resIdx < 32; resIdx++)
    {
        if ( !jkRes_aFiles[resIdx].bOpened )
            break;
    }
    if ( resIdx >= 0x20 )
        return (stdFile_t)0;
    v6 = 0;

#ifndef TARGET_TWL
    // Try in the EXE root (not in resource/), ex "3do\key\kysabrf2.key"
    // This was also used for `player/...` and `controls/...`
    hGobFile = pLowLevelHS->fileOpen(fpath, mode);
    if ( hGobFile )
    {
        v8 = resIdx;
        jkRes_aFiles[v8].useLowLevel = 1;
        jkRes_aFiles[v8].fsHandle = hGobFile;
        stdString_SafeStrCopy(jkRes_aFiles[resIdx].fpath, fpath, 128);
        jkRes_aFiles[resIdx].bOpened = 1;
        v6 = 1;

        // Added: PNG resource priority support - executable root.
        if (outPriority)
            *outPriority = 0;
    }
    else
#endif
    {
        for (v19 = 0; v19 < 5; v19++)
        {
            v11 = jkRes_gCtx.aGobDirectories[v19].name;
            if (!v11 || !v11[0]) continue; // Added: Don't check in the root directory on Linux

            // Try in episode/[episode name], resource/, etc
            // ex: "episode\JK1\3do\key\kysabrf2.key", "resource/3do\key\kysabrf2.key"
            stdString_snprintf(jkRes_idkGobPath, 0x80u, "%s%c%s", v11, LEC_PATH_SEPARATOR_CHR, fpath);
            v12 = pLowLevelHS->fileOpen(jkRes_idkGobPath, mode);
            if ( v12 )
            {
                // Added: Close what an earlier directory had. This loose file takes its place, and the
                // first one stayed open for good. A GOB has 16 handles, and jk_.cd (asked for at every
                // missing movie) used one each time, until the level's own COGs failed to open.
                if ( v6 )
                    jkRes_FileClose((stdFile_t)(resIdx + 1));

                v13 = resIdx;
                // Added: PNG resource priority support - release the previous
                // resource handle when a later loose directory overrides it.
                if (outPriority && v6)
                {
                    jkRes_FileClose((stdFile_t)(resIdx + 1));
                }
                jkRes_aFiles[v13].useLowLevel = 1;
                jkRes_aFiles[v13].fsHandle = v12;
                stdString_SafeStrCopy(jkRes_aFiles[resIdx].fpath, jkRes_idkGobPath, 128);
                jkRes_aFiles[resIdx].bOpened = 1;
                v6 = 1;
                // Added: PNG resource priority support - later loose directories
                // override earlier directories and GOB archives.
                if (outPriority)
                    *outPriority = 5 - v19;
            }

            // Try in the GOB itself
            if ( !v6 )
            {
                for (v18 = 0; v18 < jkRes_gCtx.aGobDirectories[v19].numGobs; v18++)
                {
                    v17 = &jkRes_gCtx.aGobDirectories[v19].gobs[v18];
                    if ( v6 )
                        break;
                    v14 = stdGob_FileOpen(*v17, fpath);
                    if ( v14 )
                    {
                        v15 = resIdx;
                        jkRes_aFiles[v15].useLowLevel = 0;
                        jkRes_aFiles[v15].gobHandle = v14;
                        stdString_SafeStrCopy(jkRes_aFiles[resIdx].fpath, fpath, 128);
                        jkRes_aFiles[resIdx].bOpened = 1;
                        v6 = 1;
                        // Added: PNG resource priority support - earlier GOB archives
                        // take precedence over later archives.
                        if (outPriority)
                        {
                            *outPriority =
                                6 + v19 * STDGOB_MAX_GOBS + v18;
                        }
                    }
                }
            }
        }
    }
    if ( !v6 ) {
        // MOTS added: fail log
        //if (Main_failLogFp) {
        //    fputs(Main_failLogFp, "%s", fpath);
        //}
        return (stdFile_t)0;
    }
    return (stdFile_t)(resIdx + 1);
}

stdFile_t jkRes_FileOpen(const char* fpath, const char* mode)
{
    return jkRes_FileOpenWithPriority(fpath, mode, NULL);
}

// Added: PNG resource priority support - open replacement artwork
// only when it has equal or higher priority than the original.
stdFile_t jkRes_OpenReplacement(
    const char* originalPath,
    const char* replacementPath
)
{
    if (!jkRes_bInit ||
        !originalPath || !originalPath[0] ||
        !replacementPath || !replacementPath[0])
        return (stdFile_t)0;

    int originalPriority = -1;
    int replacementPriority = -1;

    stdFile_t original = jkRes_FileOpenWithPriority(
        originalPath,
        "rb",
        &originalPriority
    );

    if (!original)
        return (stdFile_t)0;

    jkRes_FileClose(original);

    stdFile_t replacement = jkRes_FileOpenWithPriority(
        replacementPath,
        "rb",
        &replacementPriority
    );

    if (!replacement)
        return (stdFile_t)0;

    // Added: Preserve higher-priority original artwork.
    if (originalPriority < 0 ||
        replacementPriority < 0 ||
        replacementPriority > originalPriority)
    {
        jkRes_FileClose(replacement);
        return (stdFile_t)0;
    }

    return replacement;
}

int jkRes_FileClose(stdFile_t fd)
{
    jkResFile *resFile = &jkRes_aFiles[fd - 1];

    if (resFile->useLowLevel)
        pLowLevelHS->fileClose(resFile->fsHandle);
    else
        stdGob_FileClose(resFile->gobHandle);

    resFile->bOpened = 0;
    return 0;
}

size_t jkRes_FileRead(stdFile_t fd, void* out, size_t len)
{
    jkResFile *resFile = &jkRes_aFiles[fd - 1];

    if ( resFile->useLowLevel )
        return pLowLevelHS->fileRead(resFile->fsHandle, out, len);
    else
        return stdGob_FileRead(resFile->gobHandle, out, len);
}

size_t jkRes_FileWrite(stdFile_t fd, void* out, size_t len)
{
    jkResFile *resFile = &jkRes_aFiles[fd - 1];

    if ( resFile->useLowLevel )
        return pLowLevelHS->fileWrite(resFile->fsHandle, out, len);
    else
        return 0; // GOB has no write function
}

const char* jkRes_FileGets(stdFile_t fd, char* str, size_t n)
{
    jkResFile* resFile = &jkRes_aFiles[fd - 1];
    if (resFile->useLowLevel)
        return pLowLevelHS->fileGets(resFile->fsHandle, str, n);
    else
        return stdGob_FileGets(resFile->gobHandle, str, n);
}

const char16_t* jkRes_FileGetws(stdFile_t fd, char16_t* wstr, size_t n)
{
    jkResFile* resFile = &jkRes_aFiles[fd - 1];
    if (resFile->useLowLevel)
        return pLowLevelHS->fileGetws(resFile->fsHandle, wstr, n);
    else
        return stdGob_FileGetws(resFile->gobHandle, wstr, n);
}

int jkRes_FEof(stdFile_t fd)
{
    jkResFile* resFile = &jkRes_aFiles[fd - 1];
    if ( resFile->useLowLevel )
        return pLowLevelHS->fileEof(resFile->fsHandle);
    else
        return stdGob_FileEOF(resFile->gobHandle);
}

int jkRes_FTell(stdFile_t fd)
{
    jkResFile* resFile = &jkRes_aFiles[fd - 1];
    if ( resFile->useLowLevel )
        return pLowLevelHS->ftell(resFile->fsHandle);
    else
        return stdGob_FileTell(resFile->gobHandle);
}

int jkRes_FSeek(stdFile_t fd, int offs, int whence)
{
    jkResFile* resFile = &jkRes_aFiles[fd - 1];
    if ( resFile->useLowLevel )
        return pLowLevelHS->fseek(resFile->fsHandle, offs, whence);
    else
        return stdGob_FileSeek(resFile->gobHandle, offs, whence);
}

int jkRes_FileSize(stdFile_t fd)
{
    // This is implemented wonky in the original? 
    // It assumes GOB just doesn't exist and goes straight to pLowLevelHS...
    // I'm just going to fix the impl for now.

    jkResFile* resFile = &jkRes_aFiles[fd - 1];
    if ( resFile->useLowLevel )
        return pLowLevelHS->fileSize(resFile->fsHandle);
    else
        return stdGob_FileSize(resFile->gobHandle);
}

int jkRes_FilePrintf(stdFile_t fd, const char* fmt, ...)
{
    va_list va;
    va_start(va, fmt);
    
    jkResFile* resFile = &jkRes_aFiles[fd - 1];
    
    int v3 = __vsnprintf(std_g_genBuffer, 0x400u, fmt, va);
    va_end(va);
    
    // No GOB impl
    if ( resFile->useLowLevel )
        return pLowLevelHS->filePrintf(resFile->fsHandle, std_g_genBuffer, v3);

    return 0;
}
