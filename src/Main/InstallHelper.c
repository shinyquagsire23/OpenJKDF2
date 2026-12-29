#include "InstallHelper.h"

#include "../jk.h"
#include "General/stdString.h"
#include "General/stdFnames.h"
#include "General/util.h"
#include "General/stdFileUtil.h"
#include "Main/jkRes.h"
#include "stdPlatform.h"
#ifdef TARGET_DREAMCAST
#include "Platform/Dreamcast/dcStorage.h"
#endif

#ifdef TARGET_TWL
#include <unistd.h>
#endif

#ifdef TARGET_DREAMCAST
#include <dirent.h>
#endif

#if defined(SDL2_RENDER) && !defined(ARCH_WASM)
#include "SDL2_helper.h"

// TODO: TARGET_IOS has no nativefiledialog-extended backend
#if defined(TARGET_ANDROID)
#include <jni.h>
#elif defined(TARGET_IOS)
// no file chooser
#else
#include "nfd.h"
#endif

const char* aRequiredAssets[] = {
    "episode/JK1.gob",
    "episode/JK1CTF.gob",
    "episode/JK1MP.gob",
    "resource/Res1hi.gob",
    "resource/Res2.gob",
    "resource/jk_.cd",
};

const size_t aRequiredAssets_len = sizeof(aRequiredAssets) / sizeof(const char*);

const char* aRequiredAssetsMots[] = {
    "episode/JKM_KFY.goo",
    "episode/JKM_MP.goo",
    "episode/JKM_SABER.goo",
    "episode/JKM.goo",
    "resource/Jkmres.goo",
    "resource/JKMsndLO.goo",
    "resource/jk_.cd",
};

const size_t aRequiredAssetsMots_len = sizeof(aRequiredAssetsMots) / sizeof(const char*);

// Added: the full DroidWorks game uses four flat archives, with no JK disc marker.
const char* aRequiredAssetsDroidworks[] = {
    "dwCD.GOB",
    "dwHD.GOB",
    "dwMin.GOB",
    "dwStream.GOB",
};

const size_t aRequiredAssetsDroidworks_len = sizeof(aRequiredAssetsDroidworks) / sizeof(const char*);

// Added: the optional DW CD audio uses the same names as stdMci_trackStart.
#define DW_TRACK(n) "MUSIC/Track" n ".ogg", "MUSIC/1/Track" n ".ogg"
static const char* aDroidWorksMusic[] = {
    DW_TRACK("2"),  DW_TRACK("3"),  DW_TRACK("4"),  DW_TRACK("5"),
    DW_TRACK("6"),  DW_TRACK("7"),  DW_TRACK("8"),  DW_TRACK("9"),
    DW_TRACK("02"), DW_TRACK("03"), DW_TRACK("04"), DW_TRACK("05"),
    DW_TRACK("06"), DW_TRACK("07"), DW_TRACK("08"), DW_TRACK("09"),
    DW_TRACK("10"), DW_TRACK("11"), DW_TRACK("12"), DW_TRACK("13"),
};
#undef DW_TRACK

// Maps an asset path as it exists in an installed game directory to its
// location within the GAMEDATA folder of an install disk.
const char* aDiskAssetMap[] = {
    // JK CD
    "resource/Res1hi.gob",      "MININSTALL/RES1HI.GOB",
    "resource/Res1low.gob",     "MININSTALL/RES1LOW.GOB",
    "JK.EXE",                   "EXE/JK.EXE",

    // MOTS CD
    "JKM.EXE",                  "EXE/JKM.EXE",
    "resource/JKMsndLO.goo",    "MININSTALL/JKMSNDLO.GOO",

    "END", "END"

};
const size_t aDiskAssetMap_len = sizeof(aDiskAssetMap) / sizeof(const char*);

// Returns the install-disk path (relative to GAMEDATA/) for an asset name.
const char* InstallHelper_DiskAssetPath(const char* pName)
{
    for (size_t i = 0; i < aDiskAssetMap_len; i += 2)
    {
        if (!strcmp(pName, aDiskAssetMap[i])) {
            return aDiskAssetMap[i+1];
        }
    }
    return pName;
}

#define BUF_SIZE 65536 //2^16

#define INSTALL_APPDATA_FOLDER_NAME (Main_bDroidWorks ? "opendroidworks" : Main_bMotsCompat ? "openjkmots" : "openjkdf2")
#define INSTALL_OVERRIDE_ENVVAR_NAME (Main_bDroidWorks ? "OPENDROIDWORKS_ROOT" : Main_bMotsCompat ? "OPENJKMOTS_ROOT" : "OPENJKDF2_ROOT")
// Added: use dwMin.GOB to locate a DroidWorks install, then check all four archives.
#define INSTALL_ROOT_MARKER (Main_bDroidWorks ? "dwMin.GOB" : "resource/jk_.cd")

// Added: use the same list for validation and both installers.
static const char** InstallHelper_RequiredAssets(size_t* count)
{
    if (Main_bDroidWorks) {
        *count = aRequiredAssetsDroidworks_len;
        return aRequiredAssetsDroidworks;
    }
    *count = Main_bMotsCompat ? aRequiredAssetsMots_len : aRequiredAssets_len;
    return Main_bMotsCompat ? aRequiredAssetsMots : aRequiredAssets;
}

// Added: avoid duplicate separators which defeat case-insensitive lookup on Linux.
static int InstallHelper_FileExistsAt(const char* root, const char* name)
{
    if (!root || !*root) return 0;
    char path[4096];
    char last = root[strlen(root) - 1];
    int len = snprintf(path, sizeof(path), "%s%s%s", root, last == '/' || last == '\\' ? "" : "/", name);
    return len > 0 && (size_t)len < sizeof(path) && util_FileExists(path);
}

// Added: dwInits can load individual archives from the install and CD paths too.
static int InstallHelper_HasRequiredAsset(const char* name)
{
    if (util_FileExists(name)) return 1;
    return Main_bDroidWorks && (InstallHelper_FileExistsAt(getenv("OPENJKDF2_DW_INSTALL_PATH"), name)
                            || InstallHelper_FileExistsAt(getenv("OPENJKDF2_DW_SOURCE_PATH"), name));
}

int InstallHelper_copy(const char* in_path, const char* out_path)
{
    // Altered: never overwrite an existing DW archive or leave a partial copy
    // that would pass the file check on the next launch.
    FILE* in = fopen(in_path, "rb");
    if (!in) return EXIT_FAILURE;
    FILE* out = fopen(out_path, Main_bDroidWorks ? "wbx" : "wb");
    if (!out) {
        fclose(in);
        return EXIT_FAILURE;
    }
    char* buf = (char*)malloc(BUF_SIZE);
    int ok = buf != NULL;
    size_t n;
    while (ok && (n = fread(buf, 1, BUF_SIZE, in)) != 0)
        ok = fwrite(buf, 1, n, out) == n;
    if (ferror(in)) ok = 0;
    free(buf);
    fclose(in);
    if (fclose(out)) ok = 0;
    if (!ok && Main_bDroidWorks) remove(out_path);
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

int InstallHelper_CopyFile(const char* pFolder, const char* pName)
{
    char tmp[4096];
    char tmpTo[4096];
    
    int len = snprintf(tmp, sizeof(tmp), "%s/%s", pFolder, pName);
    if (len < 0 || (size_t)len >= sizeof(tmp) || strlen(pName) >= sizeof(tmpTo)) return 0;
    strcpy(tmpTo, pName);

#ifdef LINUX
    char *r = (char*)malloc(strlen(tmp) + 16);
    if (casepath(tmp, r))
    {
        strcpy(tmp, r);
    }
    free(r);

    r = (char*)malloc(strlen(tmpTo) + 16);
    if (casepath(tmpTo, r))
    {
        strcpy(tmpTo, r);
    }
    free(r);
#endif

#ifdef WIN32
    for (int i = 0; i < strlen(tmp); i++)
    {
        if (tmp[i] == '/') {
            tmp[i] = '\\';
        }
    }

    for (int i = 0; i < strlen(tmpTo); i++)
    {
        if (tmpTo[i] == '/') {
            tmpTo[i] = '\\';
        }
    }
#endif

    stdPlatform_Printf("asset copy: %s -> %s\n", tmp, tmpTo);

    // Files are the same
    if (!strcmp(tmp, tmpTo)) {
        return 0;
    }

    if (!util_FileExists(tmp)) {
        return 0;
    }

    if (InstallHelper_copy(tmp, tmpTo) != EXIT_SUCCESS) return 0;

    if (!util_FileExists(tmpTo)) {
        return 0;
    }

    return 1;
}

int InstallHelper_CopyFileDisk(const char* pFolder, const char* pName)
{
    char tmp[4096];
    char tmpTo[4096];
    
    strncpy(tmp, pFolder, sizeof(tmp)-1);
    strncat(tmp, "/GAMEDATA/", sizeof(tmp)-1);

    const char* pDiskPath = InstallHelper_DiskAssetPath(pName);
    strncat(tmp, pDiskPath, sizeof(tmp)-1);

    strncpy(tmpTo, pName, sizeof(tmpTo)-1);

#ifdef LINUX
    char *r = (char*)malloc(strlen(tmp) + 16);
    if (casepath(tmp, r))
    {
        strcpy(tmp, r);
    }
    free(r);

    r = (char*)malloc(strlen(tmpTo) + 16);
    if (casepath(tmpTo, r))
    {
        strcpy(tmpTo, r);
    }
    free(r);
#endif

#ifdef WIN32
    for (int i = 0; i < strlen(tmp); i++)
    {
        if (tmp[i] == '/') {
            tmp[i] = '\\';
        }
    }

    for (int i = 0; i < strlen(tmpTo); i++)
    {
        if (tmpTo[i] == '/') {
            tmpTo[i] = '\\';
        }
    }
#endif

    stdPlatform_Printf("disk copy: %s -> %s\n", tmp, tmpTo);

    // Files are the same
    if (!strcmp(tmp, tmpTo)) {
        return 0;
    }

    if (!util_FileExists(tmp)) {
        return 0;
    }

    InstallHelper_copy(tmp, tmpTo);

    if (!util_FileExists(tmpTo)) {
        return 0;
    }

    return 1;
}

/*
Summary of local data override priorities:

Linux:
 - OPENJKDF2_ROOT (OPENJKMOTS_ROOT for motsCompat) trumps everything, even if files don't exist.
 - If $CWD/resource/jk_.cd exists, the cwd will be used.

 - if XDG_DATA_HOME is set:
    - $XDG_DATA_HOME/openjkdf2/resource/jk_.cd (legacy)
    - $XDG_DATA_HOME/OpenJKDF2/openjkdf2/resource/jk_.cd

 - ~/.local/share/openjkdf2/resource/jk_.cd (legacy)
 - ~/.local/share/OpenJKDF2/openjkdf2/resource/jk_.cd (install default)

macOS:
 - OPENJKDF2_ROOT (OPENJKMOTS_ROOT for motsCompat) trumps everything, even if files don't exist.
 - If OpenJKDF2.app/../resource/jk_.cd exists, assets will be loaded relative to the app bundle.

 - if XDG_DATA_HOME is set:
    - $XDG_DATA_HOME/openjkdf2/resource/jk_.cd (legacy)
    - $XDG_DATA_HOME/OpenJKDF2/openjkdf2/resource/jk_.cd

 - ~/.local/share/openjkdf2/resource/jk_.cd (legacy)
 - ~/Library/Application Support/OpenJKDF2/openjkdf2/resource/jk_.cd (install default)

Windows:
 - OPENJKDF2_ROOT (OPENJKMOTS_ROOT for motsCompat) trumps everything, even if files don't exist.
 - If $CWD/resource/jk_.cd exists, assets will be loaded relative to the EXE.

 - %APPDATA\local\openjkdf2\resource\jk_.cd (legacy)
 - %APPDATA\OpenJKDF2\openjkdf2\resource\jk_.cd (install default)
*/
int InstallHelper_GetLocalDataDir(char* pOut, size_t pOut_sz, int bChdir)
{
    const char *homedir;
    char fname[256] = {0};
    int bIsOverride = 0;

    if (pOut_sz > sizeof(fname)) {
        pOut_sz = sizeof(fname);
    }

#if defined(TARGET_IOS)
    // Added: like the Android branch below, this must come before the
    // MACOS/LINUX one -- iOS builds define LINUX too. $HOME is the app's sandbox
    // container, and Documents/ is the one directory inside it that the Files app
    // and iTunes/Finder file sharing expose (see UIFileSharingEnabled and
    // LSSupportsOpeningDocumentsInPlace in packaging/ios/Info.plist), so that is
    // where the user drops episode/ and resource/.
    char fname_tmp[256];
    const char* home_path = getenv("HOME");
    if (home_path) {
        // NB: SetCwd runs before Main_Startup parses the cmdline, so
        // Main_bMotsCompat isn't set from -motsCompat yet on first launch --
        // check openjkdf2_bOrigWasDF2 (set from argv in main()) as well.
        int bMots = Main_bMotsCompat || !openjkdf2_bOrigWasDF2;
        stdFnames_MakePath(fname_tmp, sizeof(fname_tmp), home_path, "Documents");
        stdFnames_MakePath(fname, sizeof(fname), fname_tmp, Main_bDroidWorks ? "droidworks" : bMots ? "mots" : "jk1");
        stdFileUtil_MkDir(fname);
        if (bChdir) {
            chdir(fname);
            stdPlatform_Printf("Using iOS data dir: %s\n", fname);
        }
    }
#elif defined(TARGET_ANDROID)
    // NB: this branch must come first -- Android builds also define LINUX,
    // which would otherwise route through the desktop path below and end up
    // in SDL_GetPrefPath (app-private internal storage, invisible to the
    // DocumentProvider and to file managers).
    const char* base_path = SDL_GetAndroidExternalStoragePath();
    if (base_path) {
        // NB: SetCwd runs before Main_Startup parses the cmdline, so
        // Main_bMotsCompat isn't set from -motsCompat yet on first launch --
        // check openjkdf2_bOrigWasDF2 (set from argv in main()) as well.
        int bMots = Main_bMotsCompat || !openjkdf2_bOrigWasDF2;
        stdFnames_MakePath(fname, sizeof(fname), base_path, Main_bDroidWorks ? "droidworks" : bMots ? "mots" : "jk1");
        stdFileUtil_MkDir(fname);
        if (bChdir) {
            chdir(fname);
            stdPlatform_Printf("Using Android data dir: %s\n", fname);
        }
    }
#elif defined(MACOS) || defined(LINUX)
    char* data_home;
    if ((data_home = getenv(INSTALL_OVERRIDE_ENVVAR_NAME)) != NULL) {

        snprintf(fname, sizeof(fname), "%s", data_home);

        // Expand home directory
        if (data_home[0] == '~') {
            if ((homedir = getenv("HOME")) == NULL) {
                homedir = getpwuid(getuid())->pw_dir;
            }
            if (homedir) {
                char* data_home_shift = data_home+1;
                 if (*data_home_shift == '/')
                    data_home_shift++;
                stdFnames_MakePath(fname, 256, homedir, data_home_shift);
            }
        }

        stdFileUtil_MkDir(fname);
        if (bChdir) {
            chdir(fname);
            stdPlatform_Printf("Using %s, root directory: %s\n", INSTALL_OVERRIDE_ENVVAR_NAME, fname);
        }
        bIsOverride = 1;
    }
    else if ((data_home = getenv("XDG_DATA_HOME")) != NULL) {
        char data_home_tmp[256];

        // Expand home directory
        if (data_home[0] == '~') {
            if ((homedir = getenv("HOME")) == NULL) {
                homedir = getpwuid(getuid())->pw_dir;
            }
            if (homedir) {
                char* data_home_shift = data_home+1;
                 if (*data_home_shift == '/')
                    data_home_shift++;


                stdFnames_MakePath(data_home_tmp, 256, homedir, data_home_shift);
                data_home = data_home_tmp;
            }
        }

        // Altered: retain the legacy XDG layout if this game's data is already there.
        snprintf(fname, sizeof(fname), "%s/%s", data_home, INSTALL_APPDATA_FOLDER_NAME);
        if (InstallHelper_FileExistsAt(fname, INSTALL_ROOT_MARKER)) {
            stdFileUtil_MkDir(fname);
            if (bChdir) {
                chdir(fname);
                stdPlatform_Printf("Using XDG root directory: %s\n", fname);
            }
        }
        else {
            // Altered: create the parent too on a first launch with XDG_DATA_HOME.
            snprintf(fname, sizeof(fname), "%s/OpenJKDF2/%s", data_home, INSTALL_APPDATA_FOLDER_NAME);
            SDL_CreateDirectory(fname);

            if (bChdir) {
                chdir(fname);
                stdPlatform_Printf("Using new XDG root directory: %s\n", fname);
            }
        }
    }
    else 
    {
        // Legacy folders: Check ~/.local/share/openjkdf2
        int bFound = 0;
        if ((homedir = getenv("HOME")) == NULL) {
            homedir = getpwuid(getuid())->pw_dir;
        }

        if (homedir) {
            snprintf(fname, sizeof(fname), "%s/.local/share/%s", homedir, INSTALL_APPDATA_FOLDER_NAME);

            if (InstallHelper_FileExistsAt(fname, INSTALL_ROOT_MARKER)) {
                stdFileUtil_MkDir(fname);
                if (bChdir) {
                    chdir(fname);
                    stdPlatform_Printf("Using root directory: %s\n", fname);
                }
                bFound = 1;
            }
        }

        if (!bFound) {
            data_home = SDL_GetPrefPath("OpenJKDF2", INSTALL_APPDATA_FOLDER_NAME);
            if (data_home) {
                snprintf(fname, sizeof(fname), "%s", data_home);
                stdFileUtil_MkDir(fname);
                if (bChdir) {
                    chdir(fname);
                    stdPlatform_Printf("Using SDL_GetPrefPath: %s\n", fname);
                }
                SDL_free(data_home);
                data_home = NULL;
            }
        }
    }
#elif defined(WIN32)
    char* data_home = NULL;

    if ((homedir = getenv(INSTALL_OVERRIDE_ENVVAR_NAME)) != NULL) {
        bIsOverride = 1;
        snprintf(fname, sizeof(fname), "%s", homedir);
        stdFileUtil_MkDir(fname);
        if (bChdir) {
            chdir(fname);
            stdPlatform_Printf("Using %s, root directory: %s\n", INSTALL_OVERRIDE_ENVVAR_NAME, fname);
        }
    }
    else if ((homedir = getenv("AppData")) != NULL) {
        int bFound = 0;

        snprintf(fname, sizeof(fname), "%s\\Local\\%s", homedir, INSTALL_APPDATA_FOLDER_NAME);
        if (InstallHelper_FileExistsAt(fname, INSTALL_ROOT_MARKER)) {
            stdFileUtil_MkDir(fname);
            if (bChdir) {
                chdir(fname);
                stdPlatform_Printf("Using root directory: %s\n", fname);
            }
            bFound = 1;
        }

        if (!bFound) {
            data_home = SDL_GetPrefPath("OpenJKDF2", INSTALL_APPDATA_FOLDER_NAME);
            if (data_home) {
                snprintf(fname, sizeof(fname), "%s", data_home);
                stdFileUtil_MkDir(fname);
                if (bChdir) {
                    chdir(fname);
                    stdPlatform_Printf("Using SDL_GetPrefPath: %s\n", fname);
                }
                SDL_free(data_home);
                data_home = NULL;
            }
        }
    }
#endif

    if (pOut && pOut_sz) {
        strncpy(pOut, fname, pOut_sz);
    }
    return bIsOverride;
}

int InstallHelper_UseLocalData()
{
    return InstallHelper_GetLocalDataDir(NULL, 0, 1);
}

// Optional assets copied when installing from an existing game directory.
// Shared by the desktop (fopen) and Android (SAF) install paths.
const char* aInstallOptionalAssets[] = {
        "JK.EXE",
        "JKM.EXE",

        // idk if these are possible, but whatever, try it.
        "MUSIC/Track0.ogg",
        "MUSIC/Track1.ogg",
        "MUSIC/Track2.ogg",
        "MUSIC/Track3.ogg",
        "MUSIC/Track4.ogg",
        "MUSIC/Track5.ogg",
        "MUSIC/Track6.ogg",
        "MUSIC/Track7.ogg",
        "MUSIC/Track8.ogg",
        "MUSIC/Track9.ogg",
        "MUSIC/Track10.ogg",
        "MUSIC/Track11.ogg",

        // Gog aTracks
        "MUSIC/Track00.ogg",
        "MUSIC/Track01.ogg",
        "MUSIC/Track02.ogg",
        "MUSIC/Track03.ogg",
        "MUSIC/Track04.ogg",
        "MUSIC/Track05.ogg",
        "MUSIC/Track06.ogg",
        "MUSIC/Track07.ogg",
        "MUSIC/Track08.ogg",
        "MUSIC/Track09.ogg",

        // OpenJKDF2 song rips
        "MUSIC/1/Track0.ogg",
        "MUSIC/1/Track1.ogg",
        "MUSIC/1/Track2.ogg",
        "MUSIC/1/Track3.ogg",
        "MUSIC/1/Track4.ogg",
        "MUSIC/1/Track5.ogg",
        "MUSIC/1/Track6.ogg",
        "MUSIC/1/Track7.ogg",
        "MUSIC/1/Track8.ogg",
        "MUSIC/1/Track9.ogg",
        "MUSIC/1/Track10.ogg",
        "MUSIC/1/Track11.ogg",

        "MUSIC/2/Track0.ogg",
        "MUSIC/2/Track1.ogg",
        "MUSIC/2/Track2.ogg",
        "MUSIC/2/Track3.ogg",
        "MUSIC/2/Track4.ogg",
        "MUSIC/2/Track5.ogg",
        "MUSIC/2/Track6.ogg",
        "MUSIC/2/Track7.ogg",
        "MUSIC/2/Track8.ogg",
        "MUSIC/2/Track9.ogg",
        "MUSIC/2/Track10.ogg",
        "MUSIC/2/Track11.ogg",

        // %02d
        "MUSIC/1/Track00.ogg",
        "MUSIC/1/Track01.ogg",
        "MUSIC/1/Track02.ogg",
        "MUSIC/1/Track03.ogg",
        "MUSIC/1/Track04.ogg",
        "MUSIC/1/Track05.ogg",
        "MUSIC/1/Track06.ogg",
        "MUSIC/1/Track07.ogg",
        "MUSIC/1/Track08.ogg",
        "MUSIC/1/Track09.ogg",

        // %02d
        "MUSIC/2/Track00.ogg",
        "MUSIC/2/Track01.ogg",
        "MUSIC/2/Track02.ogg",
        "MUSIC/2/Track03.ogg",
        "MUSIC/2/Track04.ogg",
        "MUSIC/2/Track05.ogg",
        "MUSIC/2/Track06.ogg",
        "MUSIC/2/Track07.ogg",
        "MUSIC/2/Track08.ogg",
        "MUSIC/2/Track09.ogg",

        // GOG aTracks
        "MUSIC/Track12.ogg",
        "MUSIC/Track13.ogg",
        "MUSIC/Track14.ogg",
        "MUSIC/Track15.ogg",
        "MUSIC/Track16.ogg",
        "MUSIC/Track17.ogg",
        "MUSIC/Track18.ogg",
        "MUSIC/Track19.ogg",
        "MUSIC/Track20.ogg",
        "MUSIC/Track21.ogg",
        "MUSIC/Track22.ogg",
        "MUSIC/Track23.ogg",
        "MUSIC/Track24.ogg",
        "MUSIC/Track25.ogg",
        "MUSIC/Track26.ogg",
        "MUSIC/Track27.ogg",
        "MUSIC/Track28.ogg",
        "MUSIC/Track29.ogg",
        "MUSIC/Track30.ogg",
        "MUSIC/Track31.ogg",
        "MUSIC/Track32.ogg",

        // Technically optional
        "resource/video/01-02A.SMK",
        "resource/video/03-04A.SMK",
        "resource/video/06A.SMK",
        "resource/video/08-10A.SMK",
        "resource/video/12A.SMK",
        "resource/video/16A.SMK",
        "resource/video/18-19A.SMK",
        "resource/video/21A.SMK",
        "resource/video/23A.SMK",
        "resource/video/25A.SMK",
        "resource/video/27A.SMK",
        "resource/video/33-34A.SMK",
        "resource/video/36A.SMK",
        "resource/video/38A.SMK",
        "resource/video/39A.SMK",
        "resource/video/41-42A.SMK",
        "resource/video/41DA.SMK",
        "resource/video/41DSA.SMK",
        "resource/video/44A.SMK",
        "resource/video/46A.SMK",
        "resource/video/48A.SMK",
        "resource/video/50A.SMK",
        "resource/video/52-53A.SMK",
        "resource/video/54A.SMK",
        "resource/video/57A.SMK",

        // Controls
        "controls/assassin.ctl",
        "controls/chkeybrd.ctl",
        "controls/fcskybrd.ctl",
        "controls/ms_3dpro.ctl",
        "controls/wwarrior.ctl",
        "controls/ch_f-16.ctl",
        "controls/cybrman2.ctl",
        "controls/gamepad.ctl",
        "controls/prcision.ctl",
        "controls/ch_pro.ctl",
        "controls/fcs.ctl",
        "controls/gravis.ctl",
        "controls/spaceorb.ctl",
        "controls/CH F-16 COMBAT STICK.CTL",
        "controls/CH FLIGHTSTICK PRO OPTIMIZED WITH KEYBOARD.CTL",
        "controls/CH FLIGHTSTICK PRO.CTL",
        "controls/FP GAMING ASSASSIN 3D WITH JOYSTICK.CTL",
        "controls/GRAVIS GAMEPAD PRO.CTL",
        "controls/LOGITECH CYBERMAN 2.CTL",
        "controls/LOGITECH WINGMAN WARRIOR.CTL",
        "controls/MS SIDEWINDER 3D PRO.CTL",
        "controls/MS SIDEWINDER GAME PAD.CTL",
        "controls/MS SIDEWINDER PRECISION PRO OR FF.CTL",
        "controls/SPACETEC SPACEORB 360.CTL",
        "controls/THRUSTMASTER FCS OPTIMIZED WITH KEYBOARD.CTL",
        "controls/THRUSTMASTER FCS.CTL",

        // Demo assets
        "jkdemo.exe",
        "episode/jk1demo.gob",
        "episode/jk1mpdem.gob",
        "episode/jk1mpdemo.gob",
        "resource/res1demo.gob",
        "resource/video/splash.smk",

        // Technically optional (MOTS)
        "Resource/VIDEO/FINALE.SAN",
        "Resource/VIDEO/JKMINTRO.SAN",
        "Resource/VIDEO/S1L1ECS.SAN",
        "Resource/VIDEO/S1L1OCS.SAN",
        "Resource/VIDEO/S1L2ECS.SAN",
        "Resource/VIDEO/S1L2OCS.SAN",
        "Resource/VIDEO/S1L3ECS.SAN",
        "Resource/VIDEO/S1L3OCS.SAN",
        "Resource/VIDEO/S1L4ECS.SAN",
        "Resource/VIDEO/S2L1ECS.SAN",
        "Resource/VIDEO/S2L1OCS.SAN",
        "Resource/VIDEO/S2L2AECS.SAN",
        "Resource/VIDEO/S2L2ECS.SAN",
        "Resource/VIDEO/S2L2OCS.SAN",
        "Resource/VIDEO/S2L4ECS.SAN",
        "Resource/VIDEO/S4L1ECS.SAN",
        "Resource/VIDEO/S4L1OCS.SAN",
        "Resource/VIDEO/S4L2ECS.SAN",
        "Resource/VIDEO/S4L2OCS.SAN",
        "Resource/VIDEO/S4L3ECS.SAN",
        "Resource/VIDEO/S4L3OCS.SAN",
        "Resource/VIDEO/S5L2OCS.SAN",
        "Resource/VIDEO/S5L3ECS.SAN",
        "Resource/VIDEO/CUTSCENES.ZIP",
        "Resource/VIDEO/UNSUPPORTED.ZIP",
        "Resource/VIDEO/cutscenes.goo",

        // Controls (MOTS)
        "Controls/assassin.ctm",
        "Controls/chkeybrd.ctm",
        "Controls/fcskybrd.ctm",
        "Controls/ms_3dpro.ctm",
        "Controls/wwarrior.ctm",
        "Controls/ch_f-16.ctm",
        "Controls/cybrman2.ctm",
        "Controls/gamepad.ctm",
        "Controls/prcision.ctm",
        "Controls/ch_pro.ctm",
        "Controls/fcs.ctm",
        "Controls/gravis.ctm",
        "Controls/spaceorb.ctm",
        "Controls/CH F-16 COMBAT STICK.CTM",
        "Controls/CH FLIGHTSTICK PRO OPTIMIZED WITH KEYBOARD.CTM",
        "Controls/CH FLIGHTSTICK PRO.CTM",
        "Controls/CHIP'S PRECISION PRO CONFIGURATION.CTM",
        "Controls/FP GAMING ASSASSIN 3D WITH JOYSTICK.CTM",
        "Controls/GRAVIS GAMEPAD PRO.CTM",
        "Controls/LOGITECH CYBERMAN 2.CTM",
        "Controls/LOGITECH THUNDERPAD DIGITAL.CTM",
        "Controls/LOGITECH WINGMAN EXTREME DIGITAL.CTM",
        "Controls/LOGITECH WINGMAN WARRIOR.CTM",
        "Controls/MS SIDEWINDER 3D PRO.CTM",
        "Controls/MS SIDEWINDER GAME PAD.CTM",
        "Controls/MS SIDEWINDER PRECISION PRO OR FF.CTM",
        "Controls/SPACETEC SPACEORB 360.CTM",
        "Controls/THRUSTMASTER FCS OPTIMIZED WITH KEYBOARD.CTM",
        "Controls/THRUSTMASTER FCS.CTM",
        "Controls/XBOX 360 Controller for Windows.ctm",

        // MoTS demo assets TODO
};

const size_t aInstallOptionalAssets_len = sizeof(aInstallOptionalAssets) / sizeof(const char*);

#if !defined(TARGET_ANDROID) && !defined(TARGET_IOS)
int InstallHelper_AttemptInstallFromExisting(char* path)
{
    const char** paOptionalAssets = aInstallOptionalAssets;
    size_t paRequiredAssets_len;
    const char** paRequiredAssets = InstallHelper_RequiredAssets(&paRequiredAssets_len);

    if (path[strlen(path)-1] == '/' || path[strlen(path)-1] == '\\')
    {
        path[strlen(path)-1] = 0;
    }

    const size_t aOptionalAssets_len = aInstallOptionalAssets_len;

    InstallHelper_UseLocalData();
    // Added: DW discs and installed copies use the same flat layout.
    // Leave any JK installation and its resource/jk_.cd alone.
    if (Main_bDroidWorks) {
        for (size_t i = 0; i < paRequiredAssets_len; i++) {
            if (!InstallHelper_HasRequiredAsset(paRequiredAssets[i]) && !InstallHelper_CopyFile(path, paRequiredAssets[i])) {
                InstallHelper_CheckRequiredAssets(0);
                return 0;
            }
        }
        stdFileUtil_MkDir("MUSIC");
        stdFileUtil_MkDir("MUSIC/1");
        for (size_t i = 0; i < SDL_arraysize(aDroidWorksMusic); i++) {
            const char* name = aDroidWorksMusic[i];
            if (!util_FileExists(name) && InstallHelper_FileExistsAt(path, name))
                InstallHelper_CopyFile(path, name);
        }
        return 1;
    }
    stdFileUtil_MkDir("episode");
    stdFileUtil_MkDir("MUSIC");
    stdFileUtil_MkDir("MUSIC/1");
    stdFileUtil_MkDir("MUSIC/2");
    stdFileUtil_MkDir("player");
    stdFileUtil_MkDir("resource");
    stdFileUtil_MkDir("resource/shaders");
    stdFileUtil_MkDir("resource/video");
    for (size_t i = 0; i < paRequiredAssets_len; i++)
    {
        if (!InstallHelper_CopyFile(path, paRequiredAssets[i]))
        {
            char tmp[4096+256];

            snprintf(tmp, sizeof(tmp), "Missing required asset `%s`!", paRequiredAssets[i]);
            SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "OpenJKDF2 Install Helper", tmp, NULL);
        }
    }

    for (size_t i = 0; i < aOptionalAssets_len; i++)
    {
        InstallHelper_CopyFile(path, paOptionalAssets[i]);
    }

    uint32_t magic = JKRES_MAGIC_1;
    FILE* f = fopen("resource/jk_.cd", "wb");
    if (f) {
        fwrite(&magic, 1, sizeof(magic), f);
        fclose(f);
    }

    NFD_Quit();

    return 1;
}

int InstallHelper_AttemptInstallFromDisk(char* path)
{
    bool isTwoPartCD = false;

    const char* aOptionalAssets[] = {
        "JK.EXE",
        "JKM.EXE",

        // Technically optional
        "resource/video/01-02A.SMK",
        "resource/video/03-04A.SMK",
        "resource/video/06A.SMK",
        "resource/video/08-10A.SMK",
        "resource/video/12A.SMK",
        "resource/video/16A.SMK",
        "resource/video/18-19A.SMK",
        "resource/video/21A.SMK",
        "resource/video/23A.SMK",
        "resource/video/25A.SMK",
        "resource/video/27A.SMK",
        "resource/video/33-34A.SMK",
        "resource/video/36A.SMK",
        "resource/video/38A.SMK",
        "resource/video/39A.SMK",
        "resource/video/41-42A.SMK",
        "resource/video/41DA.SMK",
        "resource/video/41DSA.SMK",
        "resource/video/44A.SMK",
        "resource/video/46A.SMK",
        "resource/video/48A.SMK",
        "resource/video/50A.SMK",
        "resource/video/52-53A.SMK",
        "resource/video/54A.SMK",
        "resource/video/57A.SMK",

        // Controls
        "controls/assassin.ctl",
        "controls/chkeybrd.ctl",
        "controls/fcskybrd.ctl",
        "controls/ms_3dpro.ctl",
        "controls/wwarrior.ctl",
        "controls/ch_f-16.ctl",
        "controls/cybrman2.ctl",
        "controls/gamepad.ctl",
        "controls/prcision.ctl",
        "controls/ch_pro.ctl",
        "controls/fcs.ctl",
        "controls/gravis.ctl",
        "controls/spaceorb.ctl",
        "controls/CH F-16 COMBAT STICK.CTL",
        "controls/CH FLIGHTSTICK PRO OPTIMIZED WITH KEYBOARD.CTL",
        "controls/CH FLIGHTSTICK PRO.CTL",
        "controls/FP GAMING ASSASSIN 3D WITH JOYSTICK.CTL",
        "controls/GRAVIS GAMEPAD PRO.CTL",
        "controls/LOGITECH CYBERMAN 2.CTL",
        "controls/LOGITECH WINGMAN WARRIOR.CTL",
        "controls/MS SIDEWINDER 3D PRO.CTL",
        "controls/MS SIDEWINDER GAME PAD.CTL",
        "controls/MS SIDEWINDER PRECISION PRO OR FF.CTL",
        "controls/SPACETEC SPACEORB 360.CTL",
        "controls/THRUSTMASTER FCS OPTIMIZED WITH KEYBOARD.CTL",
        "controls/THRUSTMASTER FCS.CTL",

        // Demo assets
        "jkdemo.exe",
        "episode/jk1demo.gob",
        "episode/jk1mpdem.gob",
        "episode/jk1mpdemo.gob",
        "resource/res1demo.gob",
        "resource/video/splash.smk",

        // Technically optional (MOTS)
        "Resource/VIDEO/FINALE.SAN",
        "Resource/VIDEO/JKMINTRO.SAN",
        "Resource/VIDEO/S1L1ECS.SAN",
        "Resource/VIDEO/S1L1OCS.SAN",
        "Resource/VIDEO/S1L2ECS.SAN",
        "Resource/VIDEO/S1L2OCS.SAN",
        "Resource/VIDEO/S1L3ECS.SAN",
        "Resource/VIDEO/S1L3OCS.SAN",
        "Resource/VIDEO/S1L4ECS.SAN",
        "Resource/VIDEO/S2L1ECS.SAN",
        "Resource/VIDEO/S2L1OCS.SAN",
        "Resource/VIDEO/S2L2AECS.SAN",
        "Resource/VIDEO/S2L2ECS.SAN",
        "Resource/VIDEO/S2L2OCS.SAN",
        "Resource/VIDEO/S2L4ECS.SAN",
        "Resource/VIDEO/S4L1ECS.SAN",
        "Resource/VIDEO/S4L1OCS.SAN",
        "Resource/VIDEO/S4L2ECS.SAN",
        "Resource/VIDEO/S4L2OCS.SAN",
        "Resource/VIDEO/S4L3ECS.SAN",
        "Resource/VIDEO/S4L3OCS.SAN",
        "Resource/VIDEO/S5L2OCS.SAN",
        "Resource/VIDEO/S5L3ECS.SAN",
        "Resource/VIDEO/CUTSCENES.ZIP",
        "Resource/VIDEO/UNSUPPORTED.ZIP",
        "Resource/VIDEO/cutscenes.goo",

        // Controls (MOTS)
        "Controls/assassin.ctm",
        "Controls/chkeybrd.ctm",
        "Controls/fcskybrd.ctm",
        "Controls/ms_3dpro.ctm",
        "Controls/wwarrior.ctm",
        "Controls/ch_f-16.ctm",
        "Controls/cybrman2.ctm",
        "Controls/gamepad.ctm",
        "Controls/prcision.ctm",
        "Controls/ch_pro.ctm",
        "Controls/fcs.ctm",
        "Controls/gravis.ctm",
        "Controls/spaceorb.ctm",
        "Controls/CH F-16 COMBAT STICK.CTM",
        "Controls/CH FLIGHTSTICK PRO OPTIMIZED WITH KEYBOARD.CTM",
        "Controls/CH FLIGHTSTICK PRO.CTM",
        "Controls/CHIP'S PRECISION PRO CONFIGURATION.CTM",
        "Controls/FP GAMING ASSASSIN 3D WITH JOYSTICK.CTM",
        "Controls/GRAVIS GAMEPAD PRO.CTM",
        "Controls/LOGITECH CYBERMAN 2.CTM",
        "Controls/LOGITECH THUNDERPAD DIGITAL.CTM",
        "Controls/LOGITECH WINGMAN EXTREME DIGITAL.CTM",
        "Controls/LOGITECH WINGMAN WARRIOR.CTM",
        "Controls/MS SIDEWINDER 3D PRO.CTM",
        "Controls/MS SIDEWINDER GAME PAD.CTM",
        "Controls/MS SIDEWINDER PRECISION PRO OR FF.CTM",
        "Controls/SPACETEC SPACEORB 360.CTM",
        "Controls/THRUSTMASTER FCS OPTIMIZED WITH KEYBOARD.CTM",
        "Controls/THRUSTMASTER FCS.CTM",
        "Controls/XBOX 360 Controller for Windows.ctm",

        // MoTS demo assets TODO
    };

    const char** paOptionalAssets = aOptionalAssets;
    const char** paRequiredAssets = Main_bMotsCompat ? aRequiredAssetsMots : aRequiredAssets;
    size_t paRequiredAssets_len = Main_bMotsCompat ? aRequiredAssetsMots_len : aRequiredAssets_len;

    if (path[strlen(path)-1] == '/' || path[strlen(path)-1] == '\\')
    {
        path[strlen(path)-1] = 0;
    }

    const size_t aOptionalAssets_len = sizeof(aOptionalAssets) / sizeof(const char*);

    // Check if this is a two-disk set, or one of the new-printed single disks
    char checkDisk1[4096];
    char checkDisk2[4096];

    strncpy(checkDisk1, path, sizeof(checkDisk1)-1);
    strncat(checkDisk1, "/GAMEDATA/RESOURCE/VIDEO/01-02A.SMK", sizeof(checkDisk1)-1);

    strncpy(checkDisk2, path, sizeof(checkDisk2)-1);
    strncat(checkDisk2, "/GAMEDATA/RESOURCE/VIDEO/23A.SMK", sizeof(checkDisk2)-1);
    if (!Main_bMotsCompat && (!util_FileExists(checkDisk1) || !util_FileExists(checkDisk2))) {
        isTwoPartCD = true;
    }

    InstallHelper_UseLocalData();
    stdFileUtil_MkDir("episode");
    stdFileUtil_MkDir("MUSIC");
    stdFileUtil_MkDir("MUSIC/1");
    stdFileUtil_MkDir("MUSIC/2");
    stdFileUtil_MkDir("player");
    stdFileUtil_MkDir("resource");
    stdFileUtil_MkDir("resource/shaders");
    stdFileUtil_MkDir("resource/video");
    for (size_t i = 0; i < paRequiredAssets_len; i++)
    {
        InstallHelper_CopyFileDisk(path, paRequiredAssets[i]);
    }

    for (size_t i = 0; i < aOptionalAssets_len; i++)
    {
        InstallHelper_CopyFileDisk(path, paOptionalAssets[i]);
    }

    if (isTwoPartCD) {
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_INFORMATION, "OpenJKDF2 Install Helper", "Finished copying from Disk 1.\nPlease mount and then select Disk 2.", NULL);

        nfdresult_t selRet = NFD_PickFolderU8(&path, NULL);
        if (selRet != NFD_OKAY || !path) {
            //SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "Error", "Failed during file chooser", NULL);
            //return 0;
            goto final_check;
        }

        if (path[strlen(path)-1] == '/' || path[strlen(path)-1] == '\\')
        {
            path[strlen(path)-1] = 0;
        }

        for (size_t i = 0; i < paRequiredAssets_len; i++)
        {
            InstallHelper_CopyFileDisk(path, paRequiredAssets[i]);
        }

        for (size_t i = 0; i < aOptionalAssets_len; i++)
        {
            InstallHelper_CopyFileDisk(path, paOptionalAssets[i]);
        }
    }

final_check:
    InstallHelper_CheckRequiredAssets(0);

    uint32_t magic = JKRES_MAGIC_1;
    FILE* f = fopen("resource/jk_.cd", "wb");
    if (f) {
        fwrite(&magic, 1, sizeof(magic), f);
        fclose(f);
    }

    NFD_Quit();

    return 1;
}
#endif // !TARGET_ANDROID && !TARGET_IOS

#ifdef TARGET_ANDROID
static SDL_AtomicInt androidSafInstallState; // 0 = pending, 1 = ok, -1 = cancel/error

JNIEXPORT void JNICALL Java_org_openjkdf2_app_InstallHelperSAF_nativeInstallDone(JNIEnv* env, jclass cls, jint status)
{
    (void)env; (void)cls;
    SDL_SetAtomicInt(&androidSafInstallState, (int)status);
}

// Android has no SDL folder picker, so the Java side presents a SAF folder
// picker (ACTION_OPEN_DOCUMENT_TREE) and copies the given files out of the
// picked tree (content URIs can't be fopen()'d). For each asset, Java tries
// the existing-install path first, then the install-disk (GAMEDATA/) path.
int InstallHelper_AttemptInstallViaSAF()
{
    size_t paRequiredAssets_len;
    const char** paRequiredAssets = InstallHelper_RequiredAssets(&paRequiredAssets_len);
    const char** paOptionalAssets = Main_bDroidWorks ? aDroidWorksMusic : aInstallOptionalAssets;
    size_t paOptionalAssets_len = Main_bDroidWorks ? SDL_arraysize(aDroidWorksMusic) : aInstallOptionalAssets_len;
    size_t totalAssets = paRequiredAssets_len + paOptionalAssets_len;

    // Install destination: the app-specific data dir (jk1/ or mots/).
    char destRoot[512];
    InstallHelper_GetLocalDataDir(destRoot, sizeof(destRoot), 1);
    stdFileUtil_MkDir("episode");
    stdFileUtil_MkDir("MUSIC");
    stdFileUtil_MkDir("MUSIC/1");
    stdFileUtil_MkDir("MUSIC/2");
    stdFileUtil_MkDir("player");
    stdFileUtil_MkDir("resource");
    stdFileUtil_MkDir("resource/shaders");
    stdFileUtil_MkDir("resource/video");

    JNIEnv* env = (JNIEnv*)SDL_GetAndroidJNIEnv();
    jobject activity = (jobject)SDL_GetAndroidActivity();
    if (!env || !activity) {
        return 0;
    }

    if ((*env)->PushLocalFrame(env, 32) < 0) {
        return 0;
    }

    int bOk = 0;
    jclass stringClass = (*env)->FindClass(env, "java/lang/String");
    jobjectArray jDst = (*env)->NewObjectArray(env, (jsize)totalAssets, stringClass, NULL);
    jobjectArray jSrcExisting = (*env)->NewObjectArray(env, (jsize)totalAssets, stringClass, NULL);
    jobjectArray jSrcDisk = (*env)->NewObjectArray(env, (jsize)totalAssets, stringClass, NULL);
    (*env)->DeleteLocalRef(env, stringClass);

    // Build (dst, srcExisting, srcDisk) lists for the Java side.
    char tmpDisk[4096];
    size_t idx = 0;
    for (size_t list = 0; list < 2; list++)
    {
        const char** paAssets = (list == 0) ? paRequiredAssets : paOptionalAssets;
        size_t paAssets_len = (list == 0) ? paRequiredAssets_len : paOptionalAssets_len;
        for (size_t i = 0; i < paAssets_len; i++, idx++)
        {
            jstring jPath = (*env)->NewStringUTF(env, paAssets[i]);
            (*env)->SetObjectArrayElement(env, jDst, (jsize)idx, jPath);
            (*env)->SetObjectArrayElement(env, jSrcExisting, (jsize)idx, jPath);

            snprintf(tmpDisk, sizeof(tmpDisk), "GAMEDATA/%s", InstallHelper_DiskAssetPath(paAssets[i]));
            jstring jDiskPath = (*env)->NewStringUTF(env, tmpDisk);
            (*env)->SetObjectArrayElement(env, jSrcDisk, (jsize)idx, jDiskPath);

            (*env)->DeleteLocalRef(env, jPath);
            (*env)->DeleteLocalRef(env, jDiskPath);
        }
    }

    jclass cls = (*env)->FindClass(env, "org/openjkdf2/app/InstallHelperSAF");
    jmethodID mid = cls ? (*env)->GetStaticMethodID(env, cls, "startInstall", "(Landroid/app/Activity;Ljava/lang/String;[Ljava/lang/String;[Ljava/lang/String;[Ljava/lang/String;)V") : NULL;
    if (!cls || !mid || (*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        goto done;
    }

    jstring jDestRoot = (*env)->NewStringUTF(env, destRoot);
    SDL_SetAtomicInt(&androidSafInstallState, 0);
    (*env)->CallStaticVoidMethod(env, cls, mid, activity, jDestRoot, jDst, jSrcExisting, jSrcDisk);
    (*env)->DeleteLocalRef(env, jDestRoot);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        goto done;
    }

    // Wait for the Java side to finish picking + copying.
    while (!SDL_GetAtomicInt(&androidSafInstallState)) {
        SDL_Delay(50);
    }
    if (SDL_GetAtomicInt(&androidSafInstallState) != 1) {
        goto done;
    }

    // Verify requireds (jk_.cd excluded: it's our own marker, written below)
    int bMissing = 0;
    for (size_t i = 0; i < paRequiredAssets_len; i++)
    {
        if (!strcmp(paRequiredAssets[i], "resource/jk_.cd")) continue;
        if (!util_FileExists(paRequiredAssets[i])) {
            bMissing = 1;
            break;
        }
    }
    if (bMissing) {
        InstallHelper_CheckRequiredAssets(0);
        goto done;
    }

    // Altered: DroidWorks has no JK disc marker.
    if (!Main_bDroidWorks) {
        uint32_t magic = JKRES_MAGIC_1;
        FILE* f = fopen("resource/jk_.cd", "wb");
        if (f) {
            fwrite(&magic, 1, sizeof(magic), f);
            fclose(f);
        }
    }
    bOk = 1;

done:
    (*env)->PopLocalFrame(env, NULL);
    return bOk;
}
#endif // TARGET_ANDROID

int InstallHelper_AttemptInstall()
{
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (stdCapture_IsRequested()) { fprintf(stderr, "capture: installation UI is disabled\n"); exit(6); }
#endif
    // TODO: Polyglot
    const SDL_MessageBoxButtonData buttons[] = {
        { SDL_MESSAGEBOX_BUTTON_RETURNKEY_DEFAULT, 0, "Install" },
        { SDL_MESSAGEBOX_BUTTON_ESCAPEKEY_DEFAULT, 1, "Cancel" },
    };
    const SDL_MessageBoxColorScheme colorScheme = {
        { /* .colors (.r, .g, .b) */
            /* [SDL_MESSAGEBOX_COLOR_BACKGROUND] */
            { 56,  54,  53 },
            /* [SDL_MESSAGEBOX_COLOR_TEXT] */
            {   209, 207, 205 },
            /* [SDL_MESSAGEBOX_COLOR_BUTTON_BORDER] */
            { 209, 207, 205 },
            /* [SDL_MESSAGEBOX_COLOR_BUTTON_BACKGROUND] */
            { 105, 102, 99 },
            /* [SDL_MESSAGEBOX_COLOR_BUTTON_SELECTED] */
            { 205, 202, 53 }
        }
    };

    char tmpMsg[2048];
    char tmpCwd[256];
    InstallHelper_GetLocalDataDir(tmpCwd, sizeof(tmpCwd), 0);
    snprintf(tmpMsg, sizeof(tmpMsg), "OpenJKDF2 could not find required game assets.\nWould you like to install assets now?\n\nAssets will be installed to:\n%s", tmpCwd);

    const SDL_MessageBoxData messageboxdata = {
        SDL_MESSAGEBOX_INFORMATION, /* .flags */
        NULL, /* .window */
        "OpenJKDF2 Install Helper", /* .title */
        tmpMsg, /* .message */
        SDL_arraysize(buttons), /* .numbuttons */
        buttons, /* .buttons */
        &colorScheme /* .colorScheme */
    };

#ifdef TARGET_IOS
    // no file picker for iOS yet
    {
        char dataDir[256];
        char msgbuf[512];
        InstallHelper_GetLocalDataDir(dataDir, sizeof(dataDir), 0);
        snprintf(msgbuf, sizeof(msgbuf),
                 "Copy your %s installation into the OpenJKDF2 app's Documents folder "
                 "(via Finder file sharing or the Files app), then relaunch.\n\nExpected: %s",
                 Main_bDroidWorks ? "DroidWorks" : Main_bMotsCompat ? "JKMOTS" : "JKDF2", dataDir);
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_INFORMATION, "OpenJKDF2 Install Helper", msgbuf, NULL);
    }
    return 0;
#else
    int buttonid;
    if (!SDL_ShowMessageBox(&messageboxdata, &buttonid)) {
        SDL_Log("error displaying message box");
        return 0;
    }

    if (buttonid == -1 || buttonid == 1) return 0;

    if (Main_bDroidWorks)
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_INFORMATION, "OpenJKDF2 Install Helper", "Please select the folder containing the DroidWorks GOB files.", NULL);
    else if (Main_bMotsCompat)
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_INFORMATION, "OpenJKDF2 Install Helper", "Please select your existing JKMOTS installation, or an install disk mount.", NULL);
    else
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_INFORMATION, "OpenJKDF2 Install Helper", "Please select your existing JKDF2 installation, or an install disk mount.", NULL);

#ifdef TARGET_ANDROID
    return InstallHelper_AttemptInstallViaSAF();
#else
    if (NFD_Init() != NFD_OKAY) {
        SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "Error", "Failed to initialize file chooser", NULL);
        return 0;
    }

    nfdu8char_t* path;
    nfdresult_t selRet = NFD_PickFolderU8(&path, NULL);
    if (selRet != NFD_OKAY || !path) {
        NFD_Quit();
        return 0;
    }
    //SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "OpenJKDF2 Install Helper", path, NULL);

    // Added: AUTORUN.INF also exists on the DW CD, but it has no JK GAMEDATA tree.
    if (Main_bDroidWorks) {
        int installed = InstallHelper_AttemptInstallFromExisting(path);
        NFD_FreePathU8(path);
        NFD_Quit();
        return installed;
    }

    // Check if this is a disk
    char checkDisk[4096];

    strncpy(checkDisk, path, sizeof(checkDisk)-1);
    strncat(checkDisk, "/AUTORUN.INF", sizeof(checkDisk)-1);
    if (util_FileExists(checkDisk)) {
        return InstallHelper_AttemptInstallFromDisk(path);
    }

    // Disk 2 has no autorun
    strncpy(checkDisk, path, sizeof(checkDisk)-1);
    strncat(checkDisk, "/GAMEDATA/RESOURCE/JK_.CD", sizeof(checkDisk)-1);
    if (util_FileExists(checkDisk)) {
        return InstallHelper_AttemptInstallFromDisk(path);
    }

    return InstallHelper_AttemptInstallFromExisting(path);
#endif // TARGET_ANDROID
#endif // TARGET_IOS
}

void InstallHelper_CheckRequiredAssets(int doInstall)
{
    const char* msg = "OpenJKDF2 is missing the following required assets:\n";

    // Altered: -dwCompat still runs JK. Only -droidworks needs the DW archives.
    size_t paRequiredAssets_len;
    const char** paRequiredAssets = InstallHelper_RequiredAssets(&paRequiredAssets_len);

    char* bigList = NULL;
    size_t bigList_len = strlen(msg);
    bool missingRequireds = false;
    for (size_t i = 0; i < paRequiredAssets_len; i++)
    {
        if (!InstallHelper_HasRequiredAsset(paRequiredAssets[i]))
        {
            missingRequireds = true;
            bigList_len += strlen(paRequiredAssets[i]) + 2;
        }
    }

    bigList_len += 512; // root dir msg

    if (!missingRequireds) return;
#ifdef OPENJKDF2_ENABLE_CAPTURE
    if (stdCapture_IsRequested()) { fprintf(stderr, "capture: required assets unavailable; installation UI is disabled\n"); exit(6); }
#endif

    bigList = (char*)malloc(bigList_len);
    if (!bigList) {
        if (Main_bDroidWorks) exit(1);
        return;
    }
    memset(bigList, 0, bigList_len);

    strcpy(bigList, msg);

    for (size_t i = 0; i < paRequiredAssets_len; i++)
    {
        if (!InstallHelper_HasRequiredAsset(paRequiredAssets[i]))
        {
            strcat(bigList, paRequiredAssets[i]);
            strcat(bigList, "\n");
        }
    }

    char tmpCwd[256];
    if (!getcwd(tmpCwd, sizeof(tmpCwd))) tmpCwd[0] = 0;
    strcat(bigList, "\nRoot dir: ");
    strcat(bigList, tmpCwd);

    SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "Error", bigList, NULL);
    free(bigList);

    // Added: do not enter the DW workshop after a cancelled or incomplete install.
    if (doInstall) {
        int installed = InstallHelper_AttemptInstall();
        if (Main_bDroidWorks && !installed) exit(1);
    }
}

void InstallHelper_SetCwd()
{
#if (defined(MACOS) || defined(LINUX) || defined(WIN32) || defined(TARGET_ANDROID)) && defined(SDL2_RENDER) && !defined(ARCH_WASM)
#if defined(MACOS)
    // Default working directory to the folder the .app bundle is in.
    // SDL_GetBasePath() returns an internally-cached, non-owned string as of SDL3 -- must not SDL_free() it.
    const char* base_path = SDL_GetBasePath();
    chdir(base_path);
    chdir("..");
#endif

    int found_override = 0;

#if defined(TARGET_ANDROID) || defined(TARGET_IOS)
    // Android and iOS always run from the app-specific data dir (jk1/ or mots/):
    // the process starts with its CWD inside the read-only app bundle, so there is
    // no "current working directory install" to fall back to.
    InstallHelper_UseLocalData();
    found_override = 1;
#else
    char data_home[256];
    found_override = InstallHelper_GetLocalDataDir(data_home, sizeof(data_home), 0);

    // Altered: honor the explicit root even when the current directory also has game data.
    if (found_override || openjkdf2_bSkipWorkingDirData ||
        (InstallHelper_FileExistsAt(data_home, INSTALL_ROOT_MARKER) && !util_FileExists(INSTALL_ROOT_MARKER))) {
        InstallHelper_UseLocalData();
        found_override = 1;
    }
#endif

    if (!found_override) {
        stdPlatform_Printf("Running from current working directory.\n");
        openjkdf2_bIsRunningFromExistingInstall = 1;
        if (openjkdf2_bIsFirstLaunch) {
            openjkdf2_bOrigWasRunningFromExistingInstall = 1;
        }
    }
    else {
        openjkdf2_bIsRunningFromExistingInstall = 0;
        if (openjkdf2_bIsFirstLaunch) {
            openjkdf2_bOrigWasRunningFromExistingInstall = 0;
        }
    }

    // If we can tell that we're loading MoTS assets, enable Main_bMotsCompat
    int keyval = Main_bDroidWorks ? 0 : jkRes_ReadKeyRawEarly();
    if (JKRES_IS_MOTS_MAGIC(keyval)) {
        Main_bMotsCompat = 1;
        if (openjkdf2_bIsFirstLaunch) {
            openjkdf2_bOrigWasDF2 = 0;
        }
    }

#endif // (defined(MACOS) || defined(LINUX) || defined(WIN32) || defined(TARGET_ANDROID)) && defined(SDL2_RENDER) && !defined(ARCH_WASM)

#if defined(SDL2_RENDER) && !defined(ARCH_WASM)
    /*if (!util_FileExists("resource/jk_.cd")) {
        // TODO: polyglot
        //SDL_ShowSimpleMessageBox(SDL_MESSAGEBOX_ERROR, "Error", "OpenJKDF2 could not find any game assets (`resource/jk_.cd` is missing). Would you like to install assets now?", NULL);
        InstallHelper_AttemptInstall();
    }*/
    if (Main_bDroidWorks || !util_FileExists("resource/jk_.cd")) {
        InstallHelper_CheckRequiredAssets(1);
    }

    stdFileUtil_MkDir("mods");
    stdFileUtil_MkDir("expansions");
#endif
}

#else
void InstallHelper_SetCwd()
{
#if defined(TARGET_DREAMCAST)
    // Assets stay read-only on the GD-ROM (/cd/jk1 or /cd/mots); the CWD
    // becomes writable storage (SD card, else RAM disk) so player/, saves, and
    // config JSON can be written. dcStorage routes relative asset reads back to
    // the asset root. See src/Platform/Dreamcast/dcStorage.c.
    char tmp[128];
    extern char openjkdf2_aOrigCwd[512];
    snprintf(tmp, sizeof(tmp) - 1, "%s/%s", openjkdf2_aOrigCwd, Main_bMotsCompat ? "mots" : "jk1");
    tmp[sizeof(tmp) - 1] = 0;
    dcStorage_UseWritableCwd(tmp);

#elif defined(TARGET_TWL)
    char tmp[128];
    extern char openjkdf2_aOrigCwd[512];
    if (!Main_bMotsCompat) {
        snprintf(tmp, sizeof(tmp)-1, "%sjk1/", openjkdf2_aOrigCwd);
    }
    else {
        snprintf(tmp, sizeof(tmp)-1, "%smots/", openjkdf2_aOrigCwd);
    }
    chdir(tmp);
#else
    if (!Main_bMotsCompat) {
        chdir("/jk1/");
    }
    else {
        chdir("/mots/");
    }
#endif
    char tmpCwd[256];
    getcwd(tmpCwd, sizeof(tmpCwd));

    stdPlatform_Printf("Running from: %s\n", tmpCwd);
}
#endif // defined(SDL2_RENDER) && !defined(ARCH_WASM)
