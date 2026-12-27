#include <stdio.h>
#include "jkPlayer.h"

#ifdef TARGET_DREAMCAST
#include "Platform/Dreamcast/dcStorage.h" // Added: persist profile writes to VMU
#endif

#include <math.h>
#include "General/stdString.h"
#include "General/stdFnames.h"
#include "General/stdFileUtil.h"
#include "General/util.h"
#include "Engine/sithAnimClass.h"
#include "Dss/sithGamesave.h"
#include "Engine/rdPuppet.h"
#include "Gameplay/sithTime.h"
#include "Engine/sithCamera.h"
#include "Raster/rdCache.h"
#include "Engine/rdPuppet.h"
#include "Engine/rdCamera.h"
#include "Engine/rdroid.h"
#include "Engine/rdColormap.h"
#include "World/sithTemplate.h"
#include "General/stdMath.h"
#include "Gameplay/sithInventory.h"
#include "Gameplay/jkSaber.h"
#include "World/sithThing.h"
#include "Gameplay/sithPlayer.h"
#include "World/sithWeapon.h"
#include "World/sithWorld.h"
#include "World/sithArchLighting.h"
#include "World/sithLeiaLighting.h"
#include "World/sithSector.h"
#include "Primitives/rdMatrix.h"
#include "Devices/sithControl.h"
#include "Main/jkHudInv.h"
#include "Main/jkGame.h"
#include "jk.h"
#include "Win95/Window.h"
#include "General/stdJSON.h"
#include "Platform/std3D.h"
#include "Main/sithCvar.h"
// Added: Custom RGB lightsaber rendering state.
extern int jkSaber_rgbEnabled;
extern int jkSaber_rgbDrawActive;

// DSi has *plenty* of time to read the text.
#ifdef TARGET_RETRO_HOMEBREW
#define FAST_MISSION_TEXT_DEFAULT (1)
#else
#define FAST_MISSION_TEXT_DEFAULT (0)
#endif

// DO NOT FORGET TO ADD TO jkPlayer_ResetVars()
#ifdef QOL_IMPROVEMENTS
int Window_isHiDpi_tmp = 0;
int Window_isFullscreen_tmp = 0;
int jkPlayer_fov = 90;
int jkPlayer_fovIsVertical = 1;
int jkPlayer_enableTextureFilter = 0;
int jkPlayer_enableOrigAspect = 0;
int jkPlayer_enableBloom = 0;
int jkPlayer_enableSSAO = 0;
int jkPlayer_fpslimit = 0;
int jkPlayer_enableVsync = 1;
flex_t jkPlayer_ssaaMultiple = 1.0;
flex_t jkPlayer_gamma = 1.0;
int jkPlayer_bEnableJkgm = 1;
int jkPlayer_bEnableTexturePrecache = 1;
int jkPlayer_bEnableArchLighting = 1;
int jkPlayer_bEnableLeiaLighting = 1;
int jkPlayer_bLeiaInferColor = 1;
int jkPlayer_bNearestMenuHud = 1;
int jkPlayer_bNearestCutscenes = 1;
int jkPlayer_bNearestGameplay = 1;
int jkPlayer_bKeepCorpses = 0;
int jkPlayer_bFastMissionText = FAST_MISSION_TEXT_DEFAULT;
int jkPlayer_bUseOldPlayerPhysics = 0;
int jkPlayer_bLedgeSqueeze = 0;
int jkPlayer_bEqualStrafeSpeed = 1; // Added: Optional equal forward and sidestep speed.
flex_t jkPlayer_hudScale = 2.0;
flex_t jkPlayer_crosshairLineWidth = 1.0;
flex_t jkPlayer_crosshairScale = 1.0;
flex_t jkPlayer_canonicalCogTickrate = CANONICAL_COG_TICKRATE;
flex_t jkPlayer_canonicalPhysTickrate = 1.0 / 25.0;

int jkPlayer_setCrosshairOnLightsaber = 1;
int jkPlayer_setCrosshairOnFist = 1;
int jkPlayer_bDisableWeaponWaggle = 0;
int jkPlayer_bHasLoadedSettingsOnce = 0;
static int jkPlayer_bModGraphicsInitialized = 0;
int jkPlayer_bEnableEmissiveTextures = 1;
int jkPlayer_bEnableClassicLighting = 0;
#endif

#ifdef FIXED_TIMESTEP_PHYS
int jkPlayer_bJankyPhysics = 0;
#endif

#ifdef JKM_DSS
jkPlayerInfo jkPlayer_aMotsInfos[NUM_JKPLAYER_THINGS] = {0};
jkBubbleInfo jkPlayer_aBubbleInfo[NUM_JKPLAYER_THINGS] = {0};
int jkPlayer_personality = 0;
flex_t jkPlayer_aMultiParams[0x100];
#endif

int jkPlayer_aMotsFpBins[74] =
{
    // Category 1
    SITHBIN_F_JUMP,
    SITHBIN_F_PROJECT,
    SITHBIN_F_SEEING,
    SITHBIN_F_SPEED,
    SITHBIN_F_PUSH,
    0,
    0,
    0,
    
    // Category 2
    SITHBIN_F_PULL,
    SITHBIN_F_SABERTHROW,
    SITHBIN_F_GRIP,
    SITHBIN_F_FARSIGHT,
    0,
    0,
    0,
    0,
    
    // Category 3
    SITHBIN_F_PERSUASION,
    SITHBIN_F_HEALING,
    SITHBIN_F_BLINDING,
    SITHBIN_F_CHAINLIGHT,
    0,
    0,
    0,
    0,
    
    // Category 4
    SITHBIN_F_ABSORB,
    SITHBIN_F_DESTRUCTION,
    SITHBIN_F_DEADLYSIGHT,
    SITHBIN_F_PROTECTION,
    0,
    0,
    0,
    0,
    
    //
    // Category amounts per rank
    //

    // Rank 0
    0, 0, 0, 0,
    
    // Rank 1
    2, 0, 0, 0,
    
    // Rank 2
    2, 1, 0, 0,
    
    // Rank 3
    3, 1, 0, 0,
    
    // Rank 4
    4, 1, 0, 0,
    
    // Rank 5
    4, 2, 1, 0,
    
    // Rank 6
    4, 2, 2, 0,
    
    // Rank 7
    4, 2, 2, 1,
    
    // Rank 8
    4, 2, 2, 2,
    
    // Something else?
    3, 2, 1, 0,
    
    // End
    -1,
    0
};

// Added: cvars
void jkPlayer_StartupVars()
{
    sithCvar_RegisterInt("r_fov",                       90,                         &jkPlayer_fov,                      CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_fovIsVertical",            1,                          &jkPlayer_fovIsVertical,            CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_enableTextureFilter",      0,                          &jkPlayer_enableTextureFilter,      CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_enableOrigAspect",         0,                          &jkPlayer_enableOrigAspect,         CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_enableBloom",              0,                          &jkPlayer_enableBloom,              CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_enableSSAO",               0,                          &jkPlayer_enableSSAO,               CVARFLAG_LOCAL);
    sithCvar_RegisterInt("r_fpslimit",                  0,                          &jkPlayer_fpslimit,                 CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_enableVsync",              1,                          &jkPlayer_enableVsync,              CVARFLAG_LOCAL);
    sithCvar_RegisterFlex("r_ssaaMultiple",             1.0,                        &jkPlayer_ssaaMultiple,             CVARFLAG_LOCAL);
    sithCvar_RegisterFlex("r_gamma",                    1.0,                        &jkPlayer_gamma,                    CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_bEnableJkgm",              1,                          &jkPlayer_bEnableJkgm,              CVARFLAG_LOCAL|CVARFLAG_READONLY);
    sithCvar_RegisterBool("r_bEnableTexturePrecache",   1,                          &jkPlayer_bEnableTexturePrecache,   CVARFLAG_LOCAL|CVARFLAG_READONLY);
    sithCvar_RegisterBool("r_bEnableArchLighting",      1,                          &jkPlayer_bEnableArchLighting,      CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_leiaThingLighting",        1,                          &jkPlayer_bEnableLeiaLighting,      CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_leiaInferColor",           1,                          &jkPlayer_bLeiaInferColor,          CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_bNearestMenuHud",          1,                          &jkPlayer_bNearestMenuHud,          CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_bNearestCutscenes",        1,                          &jkPlayer_bNearestCutscenes,        CVARFLAG_LOCAL);
    sithCvar_RegisterBool("r_bNearestGameplay",         1,                          &jkPlayer_bNearestGameplay,         CVARFLAG_LOCAL);
    sithCvar_RegisterBool("g_bKeepCorpses",             0,                          &jkPlayer_bKeepCorpses,             CVARFLAG_LOCAL);
    sithCvar_RegisterBool("menu_bFastMissionText",      FAST_MISSION_TEXT_DEFAULT,  &jkPlayer_bFastMissionText,         CVARFLAG_LOCAL);
    sithCvar_RegisterBool("g_bUseOldPlayerPhysics",     0,                          &jkPlayer_bUseOldPlayerPhysics,     CVARFLAG_LOCAL);
    sithCvar_RegisterBool("g_bLedgeSqueeze",            0,                          &jkPlayer_bLedgeSqueeze,            CVARFLAG_LOCAL);
    sithCvar_RegisterBool("g_bEqualStrafeSpeed",        1,                          &jkPlayer_bEqualStrafeSpeed,        CVARFLAG_LOCAL); // Added
    sithCvar_RegisterFlex("hud_scale",                  2.0,                        &jkPlayer_hudScale,                 CVARFLAG_LOCAL|CVARFLAG_RESETHUD);
    sithCvar_RegisterFlex("hud_crosshairLineWidth",     1.0,                        &jkPlayer_crosshairLineWidth,       CVARFLAG_LOCAL|CVARFLAG_RESETHUD);
    sithCvar_RegisterFlex("hud_crosshairScale",         1.0,                        &jkPlayer_crosshairScale,           CVARFLAG_LOCAL|CVARFLAG_RESETHUD);
    sithCvar_RegisterBool("hud_setCrosshairOnLightsaber", 1,                        &jkPlayer_setCrosshairOnLightsaber, CVARFLAG_LOCAL);
    sithCvar_RegisterBool("hud_setCrosshairOnFist",     1,                          &jkPlayer_setCrosshairOnFist,       CVARFLAG_LOCAL);
    sithCvar_RegisterBool("hud_disableWeaponWaggle",    0,                          &jkPlayer_bDisableWeaponWaggle,     CVARFLAG_LOCAL);
    sithCvar_RegisterFlex("g_canonicalCogTickrate",     CANONICAL_COG_TICKRATE,     &jkPlayer_canonicalCogTickrate,     CVARFLAG_LOCAL);
    sithCvar_RegisterFlex("g_canonicalPhysTickrate",    CANONICAL_PHYS_TICKRATE,    &jkPlayer_canonicalPhysTickrate,    CVARFLAG_LOCAL);

    sithCvar_RegisterBool("r_hidpi",                     0,                         &Window_isHiDpi_tmp,                CVARFLAG_LOCAL|CVARFLAG_READONLY);
    sithCvar_RegisterBool("r_fullscreen",                0,                         &Window_isFullscreen_tmp,           CVARFLAG_LOCAL|CVARFLAG_READONLY);
    sithCvar_RegisterInt("r_mode",                      -2,                         &Window_rMode,                      CVARFLAG_LOCAL|CVARFLAG_RESETVIDEO);
    sithCvar_RegisterInt("r_width",                      0,                         &Window_rWidth,                     CVARFLAG_LOCAL|CVARFLAG_RESETVIDEO);
    sithCvar_RegisterInt("r_height",                     0,                         &Window_rHeight,                    CVARFLAG_LOCAL|CVARFLAG_RESETVIDEO);
#ifdef RDRASTER_SOFTWARE_RENDERER
    sithCvar_RegisterBool("r_softwareRenderer",          0,                         &rdroid_bSoftwareRenderer,          CVARFLAG_LOCAL);
#endif

    // TODO: port to SDL
#ifdef TARGET_TWL
    sithCvar_RegisterBool("r_emissiveTextures",          0,                         &jkPlayer_bEnableEmissiveTextures,  CVARFLAG_LOCAL|CVARFLAG_READONLY);
    sithCvar_RegisterBool("r_classicLighting",           0,                         &jkPlayer_bEnableClassicLighting,   CVARFLAG_LOCAL|CVARFLAG_READONLY);
#endif

#ifdef FIXED_TIMESTEP_PHYS
    sithCvar_RegisterBool("g_bJankyPhysics",             0,                         &jkPlayer_bJankyPhysics,            CVARFLAG_LOCAL);
#endif
}

void jkPlayer_ResetModGraphicsSettings(void)
{
#ifdef QOL_IMPROVEMENTS
    jkPlayer_bModGraphicsInitialized = 0;
#endif
}

// Added: Clean reset
void jkPlayer_ResetVars()
{
#ifdef QOL_IMPROVEMENTS
    Window_isHiDpi_tmp = 0;
    Window_isFullscreen_tmp = 0;
    jkPlayer_fov = 90;
    jkPlayer_fovIsVertical = 1;
    jkPlayer_enableTextureFilter = 0;
    jkPlayer_enableOrigAspect = 0;
    jkPlayer_enableBloom = 0;
    jkPlayer_enableSSAO = 0;
    jkPlayer_fpslimit = 0;
    jkPlayer_enableVsync = 1;
    jkPlayer_ssaaMultiple = 1.0;
    jkPlayer_gamma = 1.0;
    jkPlayer_bEnableJkgm = 1;
    jkPlayer_bEnableTexturePrecache = 1;
    jkPlayer_bEnableArchLighting = 1;
    jkPlayer_bEnableLeiaLighting = 1;
    jkPlayer_bLeiaInferColor = 1;
    jkPlayer_bNearestMenuHud = 1;
    jkPlayer_bNearestCutscenes = 1;
    jkPlayer_bNearestGameplay = 1;
    jkPlayer_bKeepCorpses = 0;
    jkPlayer_bFastMissionText = FAST_MISSION_TEXT_DEFAULT;
    jkPlayer_bUseOldPlayerPhysics = 0;
    jkPlayer_bLedgeSqueeze = 0;
    jkPlayer_bEqualStrafeSpeed = 1; // Added
    jkPlayer_hudScale = 2.0;
    jkPlayer_crosshairLineWidth = 1.0;
    jkPlayer_crosshairScale = 1.0;
    jkPlayer_canonicalCogTickrate = CANONICAL_COG_TICKRATE;
    jkPlayer_canonicalPhysTickrate = CANONICAL_PHYS_TICKRATE;

    jkPlayer_setCrosshairOnLightsaber = 1;
    jkPlayer_setCrosshairOnFist = 1;
    jkPlayer_bDisableWeaponWaggle = 0;

    jkPlayer_bHasLoadedSettingsOnce = 0;
#endif

#ifdef FIXED_TIMESTEP_PHYS
    jkPlayer_bJankyPhysics = 0;
#endif

#ifdef JKM_DSS
    memset(jkPlayer_aMotsInfos, 0, sizeof(jkPlayer_aMotsInfos));
    memset(jkPlayer_aBubbleInfo, 0, sizeof(jkPlayer_aBubbleInfo));
    jkPlayer_personality = 0;
    memset(jkPlayer_aMultiParams, 0, sizeof(jkPlayer_aMultiParams));
#endif
}

int jkPlayer_LoadAutosave()
{
    char tmp[128];

    jkPlayer_bLoadingSomething = 1;
    stdString_snprintf(tmp, 128, "%s%s", "_JKAUTO_", sithGamesave_AutosaveMapName()); // Added: single-slot on DC
    stdFnames_ChangeExt(tmp, "jks");
    return sithGamesave_Restore(tmp, 0, 0);
}

int jkPlayer_LoadSave(char *path)
{
    jkPlayer_bLoadingSomething = 1;
    return sithGamesave_Restore(path, 0, 1);
}

void jkPlayer_Startup()
{
    jkPlayer_InitThings();
    _memcpy(&jkSaber_rotateMat, &rdroid_identMatrix34, sizeof(jkSaber_rotateMat));
}

// MOTS altered, also fixed the memleak lol
void jkPlayer_Shutdown()
{
    for (int i = 0; i < jkPlayer_numThings; i++ )
    {
        rdPolyline_FreeEntry(&playerThings[i].polyline); // Added: prevent memleak

        if (playerThings[i].polylineThing.model3)
        {
            rdThing_FreeEntry(&playerThings[i].polylineThing);
            playerThings[i].polylineThing.model3 = 0;
        }

        rdThing_FreeEntry(&playerThings[i].povModel); // Added: prevent memleak

        rdThing_FreeEntry(&playerThings[i].rd_thing); // Added: fix memleak
    }
    _memset(playerThings, 0, sizeof(playerThings));
    
    for (int i = 0; i < jkPlayer_numOtherThings; i++)
    {
        if (jkPlayer_otherThings[i].polylineThing.model3)
        {
            rdThing_FreeEntry(&jkPlayer_otherThings[i].polylineThing);
            jkPlayer_otherThings[i].polylineThing.model3 = 0;
        }
    }
    _memset(jkPlayer_otherThings, 0, sizeof(jkPlayer_otherThings));

#ifdef JKM_DSS
    for (int i = 0; i < NUM_JKPLAYER_THINGS; i++)
    {
        rdPolyline_FreeEntry(&jkPlayer_aMotsInfos[i].polyline); // Added: prevent memleak

        if (jkPlayer_aMotsInfos[i].polylineThing.model3)
        {
            rdThing_FreeEntry(&jkPlayer_otherThings[i].polylineThing);
            jkPlayer_aMotsInfos[i].polylineThing.model3 = 0;
        }

        rdThing_FreeEntry(&jkPlayer_aMotsInfos[i].povModel); // Added: prevent memleak

        rdThing_FreeEntry(&jkPlayer_aMotsInfos[i].rd_thing); // Added: fix memleak
    }
    _memset(jkPlayer_aMotsInfos, 0, sizeof(jkPlayer_aMotsInfos));
#endif
    //nullsub_28_free();
    
}

void jkPlayer_Open()
{
    // MOTS added
    if (sithPlayer_g_pLocalPlayerThing && sithPlayer_g_pLocalPlayerThing->playerInfo) {
        sithPlayer_g_pLocalPlayerThing->playerInfo->personality = jkPlayer_personality;
    }
}

void jkPlayer_Close()
{
}

// MOTS altered
void jkPlayer_InitSaber()
{
    jkPlayer_numThings = jkPlayer_maxPlayers;
    for (int i = 0; i < jkPlayer_maxPlayers; i++)
    {
        jkPlayerInfo* playerInfoJk = &playerThings[i];
        SithPlayer* playerInfo = &jkPlayer_playerInfos[i];

        playerInfoJk->actorThing = playerInfo->pLocalPlayer;
        if (playerInfo->pLocalPlayer) // Added
            playerInfo->pLocalPlayer->playerInfo = playerInfoJk;
        playerInfoJk->maxTwinkles = 8;
        playerInfoJk->twinkleSpawnRate = 16;
        playerInfoJk->bHasSuperWeapon = 0;
        playerInfoJk->bHasSuperShields = 0;
        if (playerInfo->pLocalPlayer) // Added
            playerInfo->pLocalPlayer->flags |= SITH_TF_RENDERWEAPON;
        playerInfoJk->bHasForceSurge = 0;
        
        // MOTS added
#ifdef JKM_DSS
        playerInfoJk->jkmUnk4 = 0;
        playerInfoJk->jkmUnk5 = 0;
        playerInfoJk->jkmUnk6 = 0;
#endif

        SithThing* saberSparks = sithTemplate_GetTemplate("+ssparks_saber");
        SithThing* bloodSparks = sithTemplate_GetTemplate("+ssparks_blood");
        SithThing* wallSparks = sithTemplate_GetTemplate("+ssparks_wall");
        
        jkSaber_InitializeSaberInfo(playerThings[i].actorThing, "sabergreen1.mat", "sabergreen0.mat", 0.0032, 0.0018, 0.12, wallSparks, bloodSparks, saberSparks);
    }
}

void jkPlayer_InitThings()
{
    jkPlayer_numThings = jkPlayer_maxPlayers;
    for (int i = 0; i < jkPlayer_maxPlayers; i++)
    {
        jkPlayerInfo* playerInfoJk = &playerThings[i];
        SithPlayer* playerInfo = &jkPlayer_playerInfos[i];

        playerInfoJk->actorThing = playerInfo->pLocalPlayer;

        // Added: Possible nullptr deref in co-op? wtf is this loop doing anyhow
        if (playerInfo->pLocalPlayer)
        {
            playerInfo->pLocalPlayer->playerInfo = playerInfoJk;
            playerInfo->pLocalPlayer->flags |= SITH_TF_RENDERWEAPON;
        }
    }

    int num = 0;
    jkPlayer_numOtherThings = 0;

    // Added: Properly serialize sabers.
#ifdef QOL_IMPROVEMENTS
    for (int i = 0; i < sithWorld_g_pCurrentWorld->numThingsLoaded; i++)
    {
        SithThing* thingIter = &sithWorld_g_pCurrentWorld->aThings[i];

        if (thingIter->type == SITH_THING_ACTOR 
            && thingIter->actorParams.flags & SITH_AF_BOSS 
            && thingIter->playerInfo )
        {
            thingIter->playerInfo->actorThing = thingIter;
            thingIter->playerInfo->rd_thing.model3 = 0;
            thingIter->flags |= SITH_TF_RENDERWEAPON;

            jkPlayer_numOtherThings++;
            num++;
        }
    }
#endif
    
    // Added: skip already initted
    jkPlayerInfo* playerInfoIter = &jkPlayer_otherThings[jkPlayer_numOtherThings];
    for (int i = 0; i < sithWorld_g_pCurrentWorld->numThingsLoaded; i++)
    {
        SithThing* thingIter = &sithWorld_g_pCurrentWorld->aThings[i];

        if (thingIter->type == SITH_THING_ACTOR 
            && thingIter->actorParams.flags & SITH_AF_BOSS 
            && playerInfoIter < &jkPlayer_otherThings[NUM_JKPLAYER_THINGS] // off by one?
            && !thingIter->playerInfo // Added: skip already initted
            ) 
        {
            playerInfoIter->actorThing = thingIter;
            thingIter->playerInfo = playerInfoIter;
            playerInfoIter->rd_thing.model3 = 0;
            thingIter->flags |= SITH_TF_RENDERWEAPON;

            // MOTS added: weird hack?
            if (Main_bMotsCompat && !playerInfoIter->polylineThing.polyline) {
                SithThing* saberSparks = sithTemplate_GetTemplate("+ssparks_saber");
                SithThing* bloodSparks = sithTemplate_GetTemplate("+ssparks_blood");
                SithThing* wallSparks = sithTemplate_GetTemplate("+ssparks_wall");

                jkSaber_InitializeSaberInfo(thingIter, "saberred1.mat", "saberred0.mat", 0.0032, 0.0018, 0.12, wallSparks, bloodSparks, saberSparks);
            }

            playerInfoIter++;
            ++num;
        }
    }

    jkPlayer_numOtherThings = num;
}

void jkPlayer_nullsub_1(jkPlayerInfo* unk)
{
}

// MOTS altered? TODO
void jkPlayer_CreateConf(char16_t *name)
{
    int v6; // ebp
    char *v7; // edi
    int *v8; // esi
    char *v9; // edi
    int *v10; // esi
    int v11; // [esp+10h] [ebp-144h]
    char a1[32]; // [esp+34h] [ebp-120h]
    char pathName[128]; // [esp+D4h] [ebp-80h]

#ifdef QOL_IMPROVEMENTS
    jkPlayer_ResetVars();
    sithCvar_ResetLocals();
#endif

    stdString_WcharToChar(a1, name, 31);
    a1[31] = 0;
    stdFileUtil_MkDir("player");
    stdFnames_MakePath(pathName, 128, "player", a1);
    stdFileUtil_MkDir(pathName);
    sithControl_DefaultInit();
    jkHudInv_InputInit();
    jkPlayer_SetRank(0);
    sithPlayer_SetInvItemAmount(SITHBIN_CHOICE, 0.0);
    sithWeapon_InitDefaults();
    jkGame_SetDefaultSettings();
    stdString_SafeWStrCopy(jkPlayer_playerShortName, name, 32);
    jkPlayer_setNumCutscenes = 0;
    v11 = sithControl_IsOpen();
    if ( v11 )
        sithControl_Close();
    jkPlayer_ReadConf(jkPlayer_playerShortName);

    if ( jkPlayer_setNumCutscenes <= 0 )
    {
LABEL_7:
        if ( jkPlayer_setNumCutscenes < 32 )
        {
            _strncpy(&jkPlayer_cutscenePath[32 * jkPlayer_setNumCutscenes], "01-02a.smk", 0x1Fu);
            jkPlayer_cutscenePath[32 * jkPlayer_setNumCutscenes + 31] = 0; // TODO macro 
            jkPlayer_aCutsceneVal[jkPlayer_setNumCutscenes] = 1;
            jkPlayer_setNumCutscenes = jkPlayer_setNumCutscenes + 1;
            jkPlayer_WriteConf(name);
            if ( v11 )
                sithControl_Open();
        }
    }
    else
    {
        char* pathIter = jkPlayer_cutscenePath;
        int count = 0;
        while ( 1 )
        {
            if ( !_memcmp(pathIter, "01-02a.smk", 0xBu) )
                break;
            ++count;
            pathIter += 32;
            if ( count >= jkPlayer_setNumCutscenes )
                goto LABEL_7;
        }
    }
    jkPlayer_WriteConf(name);
}

// MOTS altered
void jkPlayer_WriteConf(char16_t *name)
{
    char nameTmp[32]; // [esp+0h] [ebp-A0h]
    char fpath[128]; // [esp+20h] [ebp-80h]
    char ext_fpath[256];
    char ext_fpath_cvars[256];

#ifdef QOL_IMPROVEMENTS
    sithCvar_SaveGlobals();
#endif

    if (!name || !name[0]) {
        printf("jkPlayer_WriteConf NULL name?\n");
        return; // Added
    }

    stdString_WcharToChar(nameTmp, name, 31);
    nameTmp[31] = 0;
    stdFnames_MakePath3(ext_fpath, 256, "player", nameTmp, "openjkdf2.json"); // Added
    stdFnames_MakePath3(ext_fpath_cvars, 256, "player", nameTmp, SITHCVAR_FNAME); // Added
    stdString_snprintf(fpath, 128, "player\\%s\\%s.plr", nameTmp, nameTmp);
    if ( stdConffile_OpenWriteBypass(fpath) )
    {
        stdConffile_Printf("version %d\n", 1);
        stdConffile_Printf("diff %d\n", jkPlayer_setDiff);
        jkPlayer_WriteOptionsConf();
        sithWeapon_WriteConf();
        sithControl_WriteConf();
        if ( stdConffile_Printf("numCutscenes %d\n", jkPlayer_setNumCutscenes) )
        {
            char* pathIter = jkPlayer_cutscenePath;
            for (int i = 0; i < jkPlayer_setNumCutscenes; i++)
            {
                if ( !stdConffile_Printf("%s %d\n", pathIter, jkPlayer_aCutsceneVal[i]) )
                    break;
                pathIter += 32;
            }
        }
#ifdef QOL_IMPROVEMENTS
        stdJSON_SaveInt(ext_fpath, "fov", jkPlayer_fov);
        stdJSON_SaveBool(ext_fpath, "fovisvertical", jkPlayer_fovIsVertical);
        stdJSON_SaveBool(ext_fpath, "windowishidpi", Window_isHiDpi);
        stdJSON_SaveBool(ext_fpath, "windowfullscreen", Window_isFullscreen);
        stdJSON_SaveBool(ext_fpath, "texturefiltering", jkPlayer_enableTextureFilter);
        stdJSON_SaveBool(ext_fpath, "originalaspect", jkPlayer_enableOrigAspect);
        stdJSON_SaveInt(ext_fpath, "fpslimit", jkPlayer_fpslimit);
        stdJSON_SaveBool(ext_fpath, "enablevsync", jkPlayer_enableVsync);
        stdJSON_SaveBool(ext_fpath, "enablebloom", jkPlayer_enableBloom);
        stdJSON_SaveFloat(ext_fpath, "ssaamultiple", jkPlayer_ssaaMultiple);
        stdJSON_SaveInt(ext_fpath, "enablessao", jkPlayer_enableSSAO);
        stdJSON_SaveFloat(ext_fpath, "gamma", jkPlayer_gamma);
        stdJSON_SaveBool(ext_fpath, "bEnableJkgm", jkPlayer_bEnableJkgm);
        stdJSON_SaveBool(ext_fpath, "bEnableTexturePrecache", jkPlayer_bEnableTexturePrecache);
        stdJSON_SaveBool(ext_fpath, "bEnableArchLighting", jkPlayer_bEnableArchLighting);
        stdJSON_SaveBool(ext_fpath, "bNearestMenuHud", jkPlayer_bNearestMenuHud);
        stdJSON_SaveBool(ext_fpath, "bNearestCutscenes", jkPlayer_bNearestCutscenes);
        stdJSON_SaveBool(ext_fpath, "bNearestGameplay", jkPlayer_bNearestGameplay);
        stdJSON_SaveBool(ext_fpath, "bKeepCorpses", jkPlayer_bKeepCorpses);
        stdJSON_SaveBool(ext_fpath, "bFastMissionText", jkPlayer_bFastMissionText);
        stdJSON_SaveFloat(ext_fpath, "hudScale", jkPlayer_hudScale);
        stdJSON_SaveFloat(ext_fpath, "crosshairLineWidth", jkPlayer_crosshairLineWidth);
        stdJSON_SaveFloat(ext_fpath, "crosshairScale", jkPlayer_crosshairScale);
        stdJSON_SaveFloat(ext_fpath, "canonicalCogTickrate", jkPlayer_canonicalCogTickrate);
        stdJSON_SaveFloat(ext_fpath, "canonicalPhysTickrate", jkPlayer_canonicalPhysTickrate);

        stdJSON_SaveBool(ext_fpath, "bUseOldPlayerPhysics", jkPlayer_bUseOldPlayerPhysics);
        stdJSON_SaveBool(ext_fpath, "bLedgeSqueeze", jkPlayer_bLedgeSqueeze);
        stdJSON_SaveBool(ext_fpath, "bEqualStrafeSpeed", jkPlayer_bEqualStrafeSpeed); // Added

        stdJSON_SaveBool(ext_fpath, "setCrosshairOnLightsaber", jkPlayer_setCrosshairOnLightsaber);
        stdJSON_SaveBool(ext_fpath, "setCrosshairOnFist", jkPlayer_setCrosshairOnFist);
        stdJSON_SaveBool(ext_fpath, "bDisableWeaponWaggle", jkPlayer_bDisableWeaponWaggle);
#endif
#ifdef FIXED_TIMESTEP_PHYS
        stdJSON_SaveBool(ext_fpath, "bJankyPhysics", jkPlayer_bJankyPhysics);
#endif
#ifdef RDRASTER_SOFTWARE_RENDERER
        stdJSON_SaveBool(ext_fpath, "bSoftwareRenderer", rdroid_bSoftwareRenderer);
#endif

#ifdef QOL_IMPROVEMENTS
        Window_isHiDpi_tmp = Window_isHiDpi;
        Window_isFullscreen_tmp = Window_isFullscreen;
        sithCvar_SaveLocals(ext_fpath_cvars);
#endif

        stdConffile_CloseWrite();
#ifdef TARGET_DREAMCAST
        dcStorage_Flush(); // Added: persist the profile/config to VMU (no-op on SD)
#endif
    }
}

#ifdef QOL_IMPROVEMENTS
void jkPlayer_ParseLegacyExt()
{
    flex32_t ftmp;
    if (stdConffile_ReadLine())
    {
        _sscanf(stdConffile_g_aLine, "fov %d", &jkPlayer_fov);
    }

    if (stdConffile_ReadLine())
    {
        _sscanf(stdConffile_g_aLine, "fovisvertical %d", &jkPlayer_fovIsVertical);
        jkPlayer_fovIsVertical = !!jkPlayer_fovIsVertical;
    }

    int dpi_tmp = 0;
    if (stdConffile_ReadLine())
    {
        _sscanf(stdConffile_g_aLine, "windowishidpi %d", &dpi_tmp);
        dpi_tmp = !!dpi_tmp;
        Window_SetHiDpi(dpi_tmp);
    }

    int fulltmp = 0;
    if (stdConffile_ReadLine())
    {
        _sscanf(stdConffile_g_aLine, "windowfullscreen %d", &fulltmp);
        fulltmp = !!fulltmp;
        Window_SetFullscreen(fulltmp);
    }

    if (stdConffile_ReadLine())
    {
        _sscanf(stdConffile_g_aLine, "texturefiltering %d", &jkPlayer_enableTextureFilter);
        jkPlayer_enableTextureFilter = !!jkPlayer_enableTextureFilter;
    }

    if (stdConffile_ReadLine())
    {
        _sscanf(stdConffile_g_aLine, "originalaspect %d", &jkPlayer_enableOrigAspect);
        jkPlayer_enableOrigAspect = !!jkPlayer_enableOrigAspect;
    }

    if (stdConffile_ReadLine())
    {
        _sscanf(stdConffile_g_aLine, "fpslimit %d", &jkPlayer_fpslimit);
    }

    if (stdConffile_ReadLine())
    {
        _sscanf(stdConffile_g_aLine, "enablevsync %d", &jkPlayer_enableVsync);
        jkPlayer_enableVsync = !!jkPlayer_enableVsync;
    }

    if (stdConffile_ReadLine())
    {
        _sscanf(stdConffile_g_aLine, "enablebloom %d", &jkPlayer_enableBloom);
        jkPlayer_enableBloom = !!jkPlayer_enableBloom;
    }

    if (stdConffile_ReadLine())
    {
        if (_sscanf(stdConffile_g_aLine, "ssaamultiple %f", &ftmp) != 1)
            jkPlayer_ssaaMultiple = 1.0;
        else
            jkPlayer_ssaaMultiple = ftmp;
    }

    if (stdConffile_ReadLine())
    {
        _sscanf(stdConffile_g_aLine, "enablessao %d", &jkPlayer_enableSSAO);
        jkPlayer_enableSSAO = !!jkPlayer_enableSSAO;
    }

    if (stdConffile_ReadLine())
    {
        if (_sscanf(stdConffile_g_aLine, "gamma %f", &ftmp) != 1)
            jkPlayer_gamma = 1.0;
        else
            jkPlayer_gamma = ftmp;
    }
}
#endif

#ifdef QOL_IMPROVEMENTS
// Apply mod graphics preferences once per engine session.
static void jkPlayer_ApplyModGraphicsSettings(
    const char* playerPath, const char* cvarPath)
{
    if (jkPlayer_bModGraphicsInitialized)
        return;

    jkPlayer_bModGraphicsInitialized = 1;

    const char* keys[] = {
        "bEnableJkgm",
        "enablebloom"
    };

    const char* cvarNames[] = {
        "r_bEnableJkgm",
        "r_enableBloom"
    };

    int* settings[] = {
        &jkPlayer_bEnableJkgm,
        &jkPlayer_enableBloom
    };

    // Negative values indicate absent or invalid overrides.
    int values[] = {-1, -1};

    if (!stdJSON_ReadResourceBools(
            "graphics.json", keys, values, 2))
        return;

    for (int i = 0; i < 2; i++) {
        if (values[i] < 0)
            continue;

        if (*settings[i] != values[i]) {
            fprintf(stderr,
                "Graphics override: %s %d -> %d\n",
                keys[i], *settings[i], values[i]);
        }

        *settings[i] = values[i];

        if (!stdJSON_SaveBool(
                playerPath, keys[i], values[i])) {
            fprintf(stderr,
                "WARN: Failed to save graphics override: %s\n",
                keys[i]);
        }

        tSithCvar* cvar = sithCvar_Find(cvarNames[i]);

        if (cvar) {
            sithCvar_UpdateValInternal(cvar);

            if (!stdJSON_SaveBool(
                    cvarPath, cvar->pName, values[i])) {
                fprintf(stderr,
                    "WARN: Failed to save graphics CVar: %s\n",
                    cvarNames[i]);
            }
        }
    }
}
#endif

int jkPlayer_ReadConf(char16_t *name)
{
    char *v4; // edi
    char v6[32]; // [esp+10h] [ebp-A0h]
    char fpath[256]; // Added: 128 -> 256
    char ext_fpath[256];
    char ext_fpath_cvars[256];

    int version = 0;
    if (!jkPlayer_VerifyWcharName(name))
        return 0;

    stdString_WcharToChar(v6, name, 31);
    v6[31] = 0;
    _wcsncpy(jkPlayer_playerShortName, name, 0x1Fu);
    jkPlayer_playerShortName[31] = 0;
    stdFnames_MakePath3(ext_fpath, 256, "player", v6, "openjkdf2.json");
    stdFnames_MakePath3(ext_fpath_cvars, 256, "player", v6, SITHCVAR_FNAME); // Added
    stdString_snprintf(fpath, 256, "player\\%s\\%s.plr", v6, v6); // Added: sprintf -> snprintf
    if (!stdConffile_OpenReadBypass(fpath))
        return 0;

    int bReadFirstLine = stdConffile_ReadLine(); // Added: kept for the message below
    if ( bReadFirstLine && _sscanf(jkPlayer_SkipLinePrefix(stdConffile_g_aLine), "version %d", &version) == 1 && version == 1 && stdConffile_ReadLine() ) // Added: jkPlayer_SkipLinePrefix
    {
        _sscanf(stdConffile_g_aLine, "diff %d", &jkPlayer_setDiff);
        if ( jkPlayer_setDiff < 0 )
        {
            jkPlayer_setDiff = 0;
        }
        else if ( jkPlayer_setDiff > 2 )
        {
            jkPlayer_setDiff = 2;
        }
        jkPlayer_ReadOptionsConf();
        sithWeapon_ReadConf();
        //jk_printf("%s\n", stdConffile_g_aLine);
        sithControl_ReadConf();

        // HACK
#ifdef TARGET_RETRO_HOMEBREW
        sithControl_DefaultInit();
#endif
#if defined(TARGET_IOS) || defined(TARGET_ANDROID)
        // Added: ReadConf above wiped every binding and restored only the
        // key/button ones, so the on-screen pad's sticks would be left unbound.
        // Narrower than the RETRO hack: it keeps the profile's own key binds.
        sithControl_RestoreAxisBindings();
#endif
        if ( stdConffile_ReadArgs() )
        {
            if ( stdConffile_g_entry.numArgs >= 1u
              && !_memcmp(stdConffile_g_entry.aArgs[0].key, "numcutscenes", 0xDu)
              && _sscanf(stdConffile_g_entry.aArgs[1].value, "%d", &jkPlayer_setNumCutscenes) == 1 )
            {
                v4 = jkPlayer_cutscenePath;
                for (int i = 0; i < jkPlayer_setNumCutscenes; i++)
                {
                    if ( !stdConffile_ReadArgs() )
                        break;
                    if ( stdConffile_g_entry.numArgs < 2u )
                        break;
                    if ( _sscanf(stdConffile_g_entry.aArgs[0].key, "%s", v4) != 1 )
                        break;
                    if ( _sscanf(stdConffile_g_entry.aArgs[1].value, "%d", &jkPlayer_aCutsceneVal[i]) != 1 )
                        break;
                    v4 += 32;
                }
            }
        }
#ifdef QOL_IMPROVEMENTS
        // Unfortunately we have to live with our past mistakes and keep all of this parsing.
        jkPlayer_ParseLegacyExt();

        // New JSON parsing
        jkPlayer_fov = stdJSON_GetInt(ext_fpath, "fov", jkPlayer_fov);
        jkPlayer_fovIsVertical = stdJSON_GetBool(ext_fpath, "fovisvertical", jkPlayer_fovIsVertical);
        Window_isHiDpi_tmp = stdJSON_GetBool(ext_fpath, "windowishidpi", Window_isHiDpi);
        Window_isFullscreen_tmp = stdJSON_GetBool(ext_fpath, "windowfullscreen", Window_isFullscreen);
        jkPlayer_enableTextureFilter = stdJSON_GetBool(ext_fpath, "texturefiltering", jkPlayer_enableTextureFilter);
        jkPlayer_enableOrigAspect = stdJSON_GetBool(ext_fpath, "originalaspect", jkPlayer_enableOrigAspect);
        jkPlayer_fpslimit = stdJSON_GetInt(ext_fpath, "fpslimit", jkPlayer_fpslimit);
        jkPlayer_enableVsync = stdJSON_GetBool(ext_fpath, "enablevsync", jkPlayer_enableVsync);
        jkPlayer_enableBloom = stdJSON_GetBool(ext_fpath, "enablebloom", jkPlayer_enableBloom);
        jkPlayer_ssaaMultiple = stdJSON_GetFloat(ext_fpath, "ssaamultiple", jkPlayer_ssaaMultiple);
        jkPlayer_enableSSAO = stdJSON_GetInt(ext_fpath, "enablessao", jkPlayer_enableSSAO);
        jkPlayer_gamma = stdJSON_GetFloat(ext_fpath, "gamma", jkPlayer_gamma);

        jkPlayer_bEnableJkgm = stdJSON_GetBool(ext_fpath, "bEnableJkgm", jkPlayer_bEnableJkgm);
        jkPlayer_bEnableTexturePrecache = stdJSON_GetBool(ext_fpath, "bEnableTexturePrecache", jkPlayer_bEnableTexturePrecache);
        jkPlayer_bEnableArchLighting = stdJSON_GetBool(ext_fpath, "bEnableArchLighting", jkPlayer_bEnableArchLighting);
        jkPlayer_bNearestMenuHud = stdJSON_GetBool(ext_fpath, "bNearestMenuHud", jkPlayer_bNearestMenuHud);
        jkPlayer_bNearestCutscenes = stdJSON_GetBool(ext_fpath, "bNearestCutscenes", jkPlayer_bNearestCutscenes);
        jkPlayer_bNearestGameplay = stdJSON_GetBool(ext_fpath, "bNearestGameplay", jkPlayer_bNearestGameplay);
        jkPlayer_bKeepCorpses = stdJSON_GetBool(ext_fpath, "bKeepCorpses", jkPlayer_bKeepCorpses);
#ifndef TARGET_RETRO_HOMEBREW
        // Added: RETRO always uses the fast default (no input wait at load screens)
        jkPlayer_bFastMissionText = stdJSON_GetBool(ext_fpath, "bFastMissionText", jkPlayer_bFastMissionText);
#endif
        jkPlayer_hudScale = stdJSON_GetFloat(ext_fpath, "hudScale", jkPlayer_hudScale);
        jkPlayer_crosshairLineWidth = stdJSON_GetFloat(ext_fpath, "crosshairLineWidth", jkPlayer_crosshairLineWidth);
        jkPlayer_crosshairScale = stdJSON_GetFloat(ext_fpath, "crosshairScale", jkPlayer_crosshairScale);
        jkPlayer_canonicalCogTickrate = stdJSON_GetFloat(ext_fpath, "canonicalCogTickrate", jkPlayer_canonicalCogTickrate);
        jkPlayer_canonicalPhysTickrate = stdJSON_GetFloat(ext_fpath, "canonicalPhysTickrate", jkPlayer_canonicalPhysTickrate);

        jkPlayer_bUseOldPlayerPhysics = stdJSON_GetBool(ext_fpath, "bUseOldPlayerPhysics", jkPlayer_bUseOldPlayerPhysics);
        jkPlayer_bLedgeSqueeze = stdJSON_GetBool(ext_fpath, "bLedgeSqueeze", jkPlayer_bLedgeSqueeze);
        jkPlayer_bEqualStrafeSpeed = stdJSON_GetBool(ext_fpath, "bEqualStrafeSpeed", jkPlayer_bEqualStrafeSpeed); // Added

        jkPlayer_setCrosshairOnLightsaber = stdJSON_GetBool(ext_fpath, "setCrosshairOnLightsaber", jkPlayer_setCrosshairOnLightsaber);
        jkPlayer_setCrosshairOnFist = stdJSON_GetBool(ext_fpath, "setCrosshairOnFist", jkPlayer_setCrosshairOnFist);
        jkPlayer_bDisableWeaponWaggle = stdJSON_GetBool(ext_fpath, "bDisableWeaponWaggle", jkPlayer_bDisableWeaponWaggle);
#ifdef RDRASTER_SOFTWARE_RENDERER
        rdroid_bSoftwareRenderer = stdJSON_GetBool(ext_fpath, "bSoftwareRenderer", rdroid_bSoftwareRenderer);
#endif
#endif
#ifdef FIXED_TIMESTEP_PHYS
        jkPlayer_bJankyPhysics = stdJSON_GetBool(ext_fpath, "bJankyPhysics", jkPlayer_bJankyPhysics);
#endif

#ifdef QOL_IMPROVEMENTS
        sithCvar_LoadLocals(ext_fpath_cvars);

        jkPlayer_ApplyModGraphicsSettings(
            ext_fpath, ext_fpath_cvars);

        if (jkPlayer_fov < FOV_MIN)
            jkPlayer_fov = FOV_MIN;
        if (jkPlayer_fov > FOV_MAX)
            jkPlayer_fov = FOV_MAX;

        Window_SetHiDpi(Window_isHiDpi_tmp);
        Window_SetFullscreen(Window_isFullscreen_tmp);

        std3D_UpdateSettings();

        jkPlayer_bHasLoadedSettingsOnce = 1;
#endif

        stdConffile_Close();
        return 1;
    }
    else
    {
        // Added: say why, since the player only sees "Cannot set player"
        if (bReadFirstLine) {
            char aFirstLine[48];
            stdString_SafeStrCopy(aFirstLine, stdConffile_g_aLine, sizeof(aFirstLine));
            stdPlatform_Printf("jkPlayer: Can't read %s: it starts with \"%s\", not \"version 1\" and a difficulty line\n", fpath, aFirstLine);
        }
        else {
            stdPlatform_Printf("jkPlayer: Can't read %s: it's empty\n", fpath);
        }

        stdConffile_Close();
        jkPlayer_setDiff = 1;
        sithControl_DefaultInit();
        return 0;
    }
    return 0;
}

// Added: a text editor can put a UTF-8 byte order mark or spaces in front of
// a .plr's "version 1" line, which made the character impossible to pick.
const char* jkPlayer_SkipLinePrefix(const char* pLine)
{
    if ((uint8_t)pLine[0] == 0xEF && (uint8_t)pLine[1] == 0xBB && (uint8_t)pLine[2] == 0xBF)
        pLine += 3;
    while (*pLine == ' ' || *pLine == '\t')
        pLine++;
    return pLine;
}

#ifdef QOL_IMPROVEMENTS
// Added: copies a file as is, through the same file access as the .plr.
static int jkPlayer_CopyFileLowLevel(const char* pFrom, const char* pTo)
{
    char buf[512];
    size_t len;
    int ret = 1;

    stdFile_t in = pLowLevelHS->fileOpen(pFrom, "rb");
    if (!in)
        return 0;
    stdFile_t out = pLowLevelHS->fileOpen(pTo, "wb");
    if (!out) {
        pLowLevelHS->fileClose(in);
        return 0;
    }
    while ((len = pLowLevelHS->fileRead(in, buf, sizeof(buf))) > 0) {
        if (pLowLevelHS->fileWrite(out, buf, len) != len) {
            ret = 0;
            break;
        }
    }
    pLowLevelHS->fileClose(in);
    pLowLevelHS->fileClose(out);
    return ret;
}

// Added: a character whose .plr is there but can't be read (empty, cut short,
// or not starting with "version 1") used to be refused with "Cannot set
// player", with no way to fix it in the game. It's set up again like a new
// character with the same name, at Medium, and the old file is kept as
// <name>.plr.bak. Saved games and .mpc files in its folder aren't touched.
int jkPlayer_RepairConf(char16_t *name)
{
    char nameTmp[32];
    char fpath[256];
    char bakPath[256];

    if (!jkPlayer_VerifyWcharName(name))
        return 0;

    stdString_WcharToChar(nameTmp, name, 31);
    nameTmp[31] = 0;
    stdString_snprintf(fpath, 256, "player\\%s\\%s.plr", nameTmp, nameTmp);
    if (!util_FileExistsLowLevel(fpath))
        return 0;

    stdString_snprintf(bakPath, 256, "player\\%s\\%s.plr.bak", nameTmp, nameTmp);
    if (jkPlayer_CopyFileLowLevel(fpath, bakPath)) {
        // CreateConf reads the old file first, which would print the
        // "Can't read" message again
        stdFileUtil_DelFile(fpath);
        stdPlatform_Printf("jkPlayer: Starting %s over with default settings, the old file is kept as %s\n", nameTmp, bakPath);
    }
    else
        stdPlatform_Printf("jkPlayer: Starting %s over with default settings, couldn't keep a copy of the old file\n", nameTmp);

    jkPlayer_setDiff = 1;
    jkPlayer_CreateConf(name);
    return jkPlayer_ReadConf(name);
}
#endif

void jkPlayer_SetPovModel(jkPlayerInfo *info, rdModel3 *model)
{
    rdThing *thing; // esi

    thing = &info->povModel;
    if ( info->povModel.type != 1 || info->povModel.model3 != model )
    {
        rdThing_FreeEntry(&info->povModel);
        rdThing_NewEntry(thing, info->actorThing);

        // Added: nullptr check, for fixing UAF on second world load
        if (model) {
            rdThing_SetModel3(thing, model);
            info->povModel.puppet = rdPuppet_New(thing);
        }
        else
        {
            info->povModel.puppet = NULL;
        }
    }
}

int jkPlayer_checkPov = 0;
void jkPlayer_DrawPov()
{
    rdVector3 trans;
    rdMatrix34 orient;

    if (!playerThings[playerThingIdx].povModel.model3)
        return;

    if ( playerThings[playerThingIdx].povModel.puppet )
    {
        rdPuppet_UpdateTracks(playerThings[playerThingIdx].povModel.puppet, sithTime_g_frameTimeFlex);
    }

    if ( !(sithCamera_g_pCurCamera->type & 0xFC) && sithCamera_g_pCurCamera->pPrimaryFocusThing == sithWorld_g_pCurrentWorld->pCameraFocusThing )
    {
        SithThing* player = playerThings[playerThingIdx].actorThing;

        // Added: select mono vertex color mode for POV weapon/saber draws
        rdSetVertexColorMode(0);

        // TODO: I think this explains some weird duplication
#ifndef QOL_IMPROVEMENTS
        flex_t waggleAmt = (stdMath_Fabs(player->waggle) > 0.02 ? 0.02 : stdMath_Fabs(player->waggle)) * jkPlayer_waggleMag;
#else
        // scale animation to be in line w/ 25fps (presumed 'mastering' FPS of whoever was coding the waggle)
        flex_t waggleAmt = (stdMath_Fabs(player->waggle) > 0.02 * (sithTime_g_frameTimeFlex / (1.0/25)) ? 0.02 * (sithTime_g_frameTimeFlex / (1.0/25)) : stdMath_Fabs(player->waggle)) * jkPlayer_waggleMag;

        if (jkPlayer_bDisableWeaponWaggle) {
            waggleAmt = 0.0;
        }
#endif
        if ( waggleAmt == 0.0 )
            jkPlayer_waggleAngle = 0.0;
        else
            jkPlayer_waggleAngle = waggleAmt + jkPlayer_waggleAngle;

        // TODO is this a macro/func?
        flex_t angleSin, angleCos;
        stdMath_SinCos(jkPlayer_waggleAngle, &angleSin, &angleCos);
        flex_t velNorm = rdVector_Len3(&player->physicsParams.vel) / player->physicsParams.maxVelocity; // MOTS altered: uses 1.538462 for something (performance hack?)
        if (angleCos > 0) // verify?
            angleCos = -angleCos;
#ifdef QOL_IMPROVEMENTS
        if (jkPlayer_bDisableWeaponWaggle) {
            velNorm *= 0.5;
        }
#endif
        jkSaber_rotateVec.x = angleCos * jkPlayer_waggleVec.x * velNorm;
        jkSaber_rotateVec.y = angleSin * jkPlayer_waggleVec.y * velNorm;
        jkSaber_rotateVec.z = angleSin * jkPlayer_waggleVec.z * velNorm;
        rdMatrix_BuildRotate34(&jkSaber_rotateMat, &jkSaber_rotateVec);

#if defined(SDL2_RENDER) || defined(TARGET_RETRO_HOMEBREW)
        // Force weapon to draw in front of scene
        std3D_ClearZBuffer();
        rdSetZBufferMethod(RD_ZBUFFER_READ_WRITE);
        rdSetSortingMethod(2);
        rdSetOcclusionMethod(0);
#else
        // Force weapon to draw in front of scene
        rdSetZBufferMethod(RD_ZBUFFER_NOREAD_NOWRITE); // set RD_ZBUFFER_READ_WRITE to have guns clip through walls
        rdSetSortingMethod(2);
        rdSetOcclusionMethod(0);
#endif

        flex_t ambLight = stdMath_Clamp(sithCamera_g_pCurCamera->sector->extraLight + sithCamera_g_pCurCamera->sector->ambientLight, 0.0, 1.0);
#ifdef SITHRENDER_LEIA_LIGHTING
        int bUseLeiaPov = sithLeiaLighting_HasSectorLights(sithCamera_g_pCurCamera->sector);
        if (bUseLeiaPov)
        {
            // Added: LEIA point lights reconstruct static environment lighting; keep only extraLight floor
            ambLight = stdMath_Clamp(sithCamera_g_pCurCamera->sector->extraLight, 0.0, 1.0);
        }
        else
#endif
        {
#ifdef SITHRENDER_ARCH_LIGHT_SAMPLING
            // Added: apply baked 3DO floor lighting to the POV weapon to match the player
            ambLight = sithArchLighting_ThingAmbient(playerThings[playerThingIdx].actorThing, ambLight);
#endif
        }

        rdCamera_SetAmbientLight(&sithCamera_g_pCurCamera->rdCamera, ambLight);
        rdColormap_SetCurrent(sithCamera_g_pCurCamera->sector->colormap);

        rdMatrix_Copy34(&orient, &sithCamera_g_pCurCamera->orient);
        rdVector_Copy3(&trans, &playerThings[playerThingIdx].actorThing->actorParams.eyeOffset);
        //printf("%f %f %f\n", (flex32_t)playerThings[playerThingIdx].actorThing->actorParams.eyeOffset.x, (flex32_t)playerThings[playerThingIdx].actorThing->actorParams.eyeOffset.y, (flex32_t)playerThings[playerThingIdx].actorThing->actorParams.eyeOffset.z);
#ifdef QOL_IMPROVEMENTS
        // Shift gun down slightly at higher aspect ratios
        // TODO just make a cvar-alike for this
        //trans.z += 0.007 * (1.0 / sithCamera_g_pCurCamera->rdCamera.aspectRatio);
#endif
        //printf("%f %f %f\n", (flex32_t)orient.scale.x, (flex32_t)orient.scale.y, (flex32_t)orient.scale.z);

        // Shift gun up slightly
#ifdef TARGET_TWL
        //trans.y -= 0.037; //znear 16
        //trans.z += 0.013; //znear 16

        //trans.x += 0.009; //30deg fov
        //trans.z -= 0.017; //30deg fov
#endif

        rdVector_Neg3Acc(&trans);
        rdMatrix_PreTranslate34(&orient, &trans);
        rdMatrix_PreMultiply34(&orient, &jkSaber_rotateMat);

        // Moved: see below.
#if !(defined(SDL2_RENDER) || defined(TARGET_RETRO_HOMEBREW))
        // Render saber if applicable
        if (playerThings[playerThingIdx].actorThing->jkFlags & JKFLAG_SABERON)
        {
            jkSaber_Draw(&orient);
        }
#endif
        
#ifdef SITHRENDER_LEIA_LIGHTING
        if (bUseLeiaPov)
        {
            playerThings[playerThingIdx].povModel.curLightMode = RD_LIGHTMODE_GOURAUD;
            sithLeiaLighting_BeginDraw(sithCamera_g_pCurCamera->sector, &sithCamera_g_pCurCamera->lookPos, 1);
        }
#endif
        //printf("pov in\n");
        //jkPlayer_checkPov = 1;
        rdThing_Draw(&playerThings[playerThingIdx].povModel, &orient);
        //jkPlayer_checkPov = 0;
        //printf("pov done\n");

        // DSi doesn't really have Z buffer stuff so just batch everything
#ifndef TARGET_TWL
        rdCache_Flush();
#endif
#ifdef SITHRENDER_LEIA_LIGHTING
        if (bUseLeiaPov)
        {
            sithLeiaLighting_EndDraw();
        }
#endif

        // Added: we want the polyline to render in draw order so the spheres don't clip, 
        // but we want the POV model to be aware of the depths still.
#if defined(SDL2_RENDER) || defined(TARGET_RETRO_HOMEBREW)
        if (playerThings[playerThingIdx].actorThing->jkFlags & JKFLAG_SABERON)
        {
            rdSetZBufferMethod(RD_ZBUFFER_READ_NOWRITE);
            jkSaber_Draw(&orient);
        }


#ifndef TARGET_TWL
        rdCache_Flush(); // Added: force polyline to be underneath model
#endif
        rdSetZBufferMethod(RD_ZBUFFER_READ_WRITE);
#endif
    }
}

void jkPlayer_renderSaberWeaponMesh(SithThing *thing)
{
    jkPlayerInfo* playerInfo = thing->playerInfo;
    if (!playerInfo) {
        // Added: hackfix for weird blades?
        if (thing->actorParams.flags & SITH_AF_BOSS ) {
            jk_printf("OpenJKDF2: Boss w/o a blade? Fixing... %p\n", thing);

            jkPlayer_FUN_00404fe0(thing);

            SithThing* saberSparks = sithTemplate_GetTemplate("+ssparks_saber");
            SithThing* bloodSparks = sithTemplate_GetTemplate("+ssparks_blood");
            SithThing* wallSparks = sithTemplate_GetTemplate("+ssparks_wall");
            jkSaber_InitializeSaberInfo(thing, "saberred1.mat", "saberred0.mat", 0.0032, 0.0018, 0.12, wallSparks, bloodSparks, saberSparks);
        }
        return;
    }

    if (!thing->pPuppetClass)
        return;

    int primary_mesh = thing->pPuppetClass->aJoints[JOINTTYPE_PRIMARYWEAP];
    int secondary_mesh = thing->pPuppetClass->aJoints[JOINTTYPE_SECONDARYWEAP];

    // Attempt to find a proper secondary weapon hand
    if (thing->jkFlags & JKFLAG_DUALSABERS && primary_mesh == secondary_mesh && thing->renderData.model3) {
        for (int i = 0; i < thing->renderData.model3->numHNodes; i++)
        {
            int l = _strlen(thing->renderData.model3->aHierarchyNodes[i].name);
            if (l < 5) continue;

            if (!__strcmpi(thing->renderData.model3->aHierarchyNodes[i].name + (l - 5), "lhand")) {
                secondary_mesh = i;
                break;
            }
        }

        if (primary_mesh != secondary_mesh) {
            thing->pPuppetClass->aJoints[JOINTTYPE_SECONDARYWEAP] = secondary_mesh;
        }
    }

    rdMatrix34* primaryMat = &thing->renderData.paJointMatrices[primary_mesh];
    rdMatrix34* secondaryMat = &thing->renderData.paJointMatrices[secondary_mesh];

    if (thing->jkFlags & JKFLAG_PERSUASION)
    {
        if ( sithPlayer_g_pLocalPlayer->aItems[SITHBIN_F_SEEING].state & SITHINVENTORY_ITEM_ACTIVATED )
        {
            rdGeoMode_t oldGeoMode = thing->renderData.curGeoMode;
#ifdef TARGET_TWL
            // Added: Don't draw them twice wtf
            if (thing->renderData.curGeoMode != thing->renderData.desiredGeoMode) {
#endif
            thing->renderData.curGeoMode = thing->renderData.desiredGeoMode;
            rdVector_Copy3(&thing->orient.scale, &thing->position);
            rdThing_Draw(&thing->renderData, &thing->orient);
#ifdef TARGET_TWL
            }
#endif

            thing->orient.scale.x = 0.0;
            thing->orient.scale.y = 0.0;
            thing->orient.scale.z = 0.0;
            thing->renderData.curGeoMode = oldGeoMode;

            if (playerInfo->rd_thing.model3)
                rdThing_Draw(&playerInfo->rd_thing, primaryMat);

            if (thing->jkFlags & JKFLAG_SABERON)
            {
                jkSaber_PolylineRand(&playerInfo->polylineThing);

                // Added: Apply custom RGB only to the local player's saber.
                jkSaber_rgbDrawActive =
                    jkSaber_rgbEnabled &&
                    (thing == sithPlayer_g_pLocalPlayerThing);

                rdThing_Draw(&playerInfo->polylineThing, primaryMat);

                if (thing->jkFlags & JKFLAG_DUALSABERS)
                {
                    rdThing_Draw(&playerInfo->polylineThing, secondaryMat);
                }

                // Restore normal rendering for other objects.
                jkSaber_rgbDrawActive = 0;
            }
        }
        else
        {
            jkPlayer_renderSaberTwinkle(thing);
        }
    }
    else if ( thing->renderData.curGeoMode > RD_GEOMETRY_NONE)
    {
        if (playerInfo->rd_thing.model3)
            rdThing_Draw(&playerInfo->rd_thing, primaryMat);
        
        if (thing->jkFlags & JKFLAG_SABERON)
        {
            jkSaber_PolylineRand(&playerInfo->polylineThing);

            // Added: Apply custom RGB only to the local player's saber.
            jkSaber_rgbDrawActive =
                jkSaber_rgbEnabled &&
                (thing == sithPlayer_g_pLocalPlayerThing);

            rdThing_Draw(&playerInfo->polylineThing, primaryMat);

            if (thing->jkFlags & JKFLAG_DUALSABERS)
            {
                rdThing_Draw(&playerInfo->polylineThing, secondaryMat);
            }

            // Restore normal rendering for other objects.
            jkSaber_rgbDrawActive = 0;
        }
    }
}

void jkPlayer_renderSaberTwinkle(SithThing *player)
{
    rdVector3 vTmp;
    rdMatrix34 matTmp;

    jkPlayerInfo* playerInfo = player->playerInfo;
    if ( sithTime_g_msecGameTime > playerInfo->nextTwinkleRandMs )
    {
        playerInfo->bRenderTwinkleParticle = 1;
        
        //TODO: macro bug?
        if ((_frand() * (flex_d_t)playerInfo->twinkleSpawnRate) <= playerInfo->maxTwinkles )
            playerInfo->numTwinkles = playerInfo->maxTwinkles;
        else
            playerInfo->numTwinkles = (int)(_frand() * (flex_d_t)playerInfo->twinkleSpawnRate);

        playerInfo->nextTwinkleRandMs += 2000;
    }
    if ( playerInfo->bRenderTwinkleParticle )
    {
        if ( sithTime_g_msecGameTime > playerInfo->nextTwinkleSpawnMs )
        {
            rdThing* renderData = &playerInfo->actorThing->renderData;
            playerInfo->nextTwinkleSpawnMs += 40;
            rdModel3* model = renderData->model3;
            
            // Added: Changed both of these from `_frand() * max` to `_rand() % max`
            // to prevent an off-by-one heap buffer overflow.
            uint32_t meshIdx = model->aHierarchyNodes[_rand() % model->numHNodes].meshIdx;

            if ( meshIdx != -1 && model->aGeos[0].aMeshes[meshIdx].numVertices)
            {
                uint32_t vtxIdx = (_rand() % model->aGeos[0].aMeshes[meshIdx].numVertices);

                rdModel3_GetMeshMatrix(renderData, &playerInfo->actorThing->orient, meshIdx, &matTmp);
                rdMatrix_TransformPoint34(&vTmp, &model->aGeos[0].aMeshes[meshIdx].aVertices[vtxIdx], &matTmp);

                sithThing_CreateThingAtPos(sithTemplate_GetTemplate("+twinkle"), &vTmp, &matTmp, player->sector, 0);

                playerInfo->numTwinkles--;
                if ( !playerInfo->numTwinkles )
                    playerInfo->bRenderTwinkleParticle = 0;
            }
        }
    }
}

void jkPlayer_SetWaggle(SithThing *player, rdVector3 *waggleVec, flex_t waggleMag)
{
    if ( player == playerThings[playerThingIdx].actorThing )
    {
        rdVector_Copy3(&jkPlayer_waggleVec, waggleVec);
        jkPlayer_waggleMag = waggleMag;
    }
}

int jkPlayer_VerifyWcharName(char16_t *name)
{
    char16_t *v1; // edi
    char16_t v2; // ax
    int v3; // ebx
    int v4; // esi
    int v5; // ecx
    int v7; // ecx
    int v9; // ecx

    v1 = name;
    v2 = *name;
    if ( *name )
    {
        v3 = 1;
        while ( 1 )
        {
            v4 = 0;
            v5 = v2 >= 0x20u && v2 <= 0x7Eu;
            if ( !v5 && v2 != 161 && (v2 < 0xBFu || v2 > 0xC4u) )
            {
                v7 = v2 >= 0xC7u && v2 <= 0xC8u;
                if ( !v7 && v2 != 202 && v2 != 205 && (v2 < 0xD1u || v2 > 0xD2u) )
                {
                    v9 = v2 >= 0xD4u && v2 <= 0xD6u;
                    if ( !v9
                      && v2 != 0xDA
                      && v2 != 220
                      && (v2 < 0xDFu || v2 > 0xE4u)
                      && (v2 < 0xE7u || v2 > 0xEFu)
                      && (v2 < 0xF1u || v2 > 0xF6u)
                      && (v2 < 0xF9u || v2 > 0xFCu) )
                    {
                        break;
                    }
                }
            }
            if ( v2 == '\\' || v2 == '/' || v2 == ':' || v2 == '*' || v2 == '?' || v2 == '"' || v2 == '<' || v2 == '.' || v2 == '>' || v2 == '|' )
                break;
            if ( _iswspace(v2) )
                v4 = 1;
            else
                v3 = 0;
            v2 = v1[1];
            ++v1;
            if ( !v2 )
                return v3 != 1 && v4 != 1;
        }
    }
    return 0;
}

int jkPlayer_VerifyCharName(char *name)
{
    char16_t tmp[64];

    stdString_CharToWchar(tmp, name, 63);
    tmp[63] = 0;
    return jkPlayer_VerifyWcharName(tmp);
}

void jkPlayer_SetMpcInfo(char16_t *name, char *model, char *pSoundClass, char *sidemat, char *tipmat)
{
    jkPlayer_mpcInfoSet = 1;
    
    // TODO macro these
    _strncpy(jkPlayer_model, model, 0x1Fu);
    jkPlayer_model[31] = 0;
    _strncpy(jkPlayer_soundClass, pSoundClass, 0x1Fu);
    jkPlayer_soundClass[31] = 0;
    _strncpy(jkPlayer_sideMat, sidemat, 0x1Fu);
    jkPlayer_sideMat[31] = 0;
    _strncpy(jkPlayer_tipMat, tipmat, 0x1Fu);
    jkPlayer_tipMat[31] = 0;
    _wcsncpy(jkPlayer_name, name, 0x1Fu);
    jkPlayer_name[31] = 0;
}

void jkPlayer_SetPlayerName(char16_t *name)
{
    _wcsncpy(jkPlayer_name, name, 0x1Fu);
    jkPlayer_name[31] = 0;
}

int jkPlayer_GetMpcInfo(char16_t *name, char *model, char *pSoundClass, char *sidemat, char *tipmat)
{
    _wcsncpy(name, jkPlayer_name, 0x1Fu);
    name[31] = 0;

    if (!jkPlayer_mpcInfoSet)
        return 0;

    _strncpy(model, jkPlayer_model, 0x1Fu);
    model[31] = 0;
    _strncpy(pSoundClass, jkPlayer_soundClass, 0x1Fu);
    pSoundClass[31] = 0;
    _strncpy(sidemat, jkPlayer_sideMat, 0x1Fu);
    sidemat[31] = 0;
    _strncpy(tipmat, jkPlayer_tipMat, 0x1Fu);
    tipmat[31] = 0;
    return 1;
}

void jkPlayer_SetChoice(signed int amt)
{
    sithPlayer_SetInvItemAmount(SITHBIN_CHOICE, (flex_t)amt); // FLEXTODO
}

int jkPlayer_GetChoice()
{
    return (int)sithPlayer_GetInvItemAmount(SITHBIN_CHOICE);
}

//MOTS altered
flex_t jkPlayer_CalcAlignment(int isMp)
{
    if (jkPlayer_GetChoice() == 1)
        return 100.0;
    if (jkPlayer_GetChoice() == 2)
        return -100.0;

    flex_t alignment = jkPlayer_CalcStarsAlign();

    if (!isMp)
    {
        flex_t pedsKilled = sithPlayer_GetInvItemAmount(SITHBIN_PEDS_KILLED);
        flex_t totalPeds = sithPlayer_GetInvItemAmount(SITHBIN_PEDS_TOTAL);

        if (totalPeds <= 0.0) // Prevent div 0
            alignment -= -20.0;
        else
            alignment = (alignment - (pedsKilled / totalPeds) * 100.0) - -20.0;
            //alignment -= (pedsKilled / totalPeds * 100.0) - -20.0;
            // These are different between MinGW and Clang??
    }

    // TODO macro?
    if ( alignment > 100.0 )
        alignment = 100.0;
    if ( alignment < -100.0 )
        alignment = -100.0;

    sithPlayer_SetInvItemAmount(SITHBIN_ALIGNMENT, alignment);

    return alignment;
}

void jkPlayer_MpcInitBins(SithPlayer* unk)
{
    flex_t alignment; // [esp+8h] [ebp-E8h]
    jkPlayerMpcInfo info; // [esp+Ch] [ebp-E4h] BYREF

    jkPlayer_MPCParse(&info, unk, jkPlayer_playerShortName, jkPlayer_name, 1);
    jkPlayer_InitForceBins();
    if ( (unsigned int)(__int64)sithPlayer_GetInvItemAmount(SITHBIN_CHOICE) != 1 && (unsigned int)(__int64)sithPlayer_GetInvItemAmount(SITHBIN_CHOICE) != 2 )
    {
        alignment = jkPlayer_CalcStarsAlign();
        if ( alignment > 100.0 )
            alignment = 100.0;
        if ( alignment < -100.0 )
            alignment = -100.0;
        sithPlayer_SetInvItemAmount(SITHBIN_ALIGNMENT, alignment);
    }
}

static int jkPlayer_MPCBinReadMots(); // Added

// MOTS altered TODO
int jkPlayer_MPCParse(jkPlayerMpcInfo *info, SithPlayer* unk, char16_t *fname, char16_t *name, int hasBins)
{
    int v6; // edi
    flex_t a2; // [esp+Ch] [ebp-CCh] BYREF
    int v8; // [esp+10h] [ebp-C8h] BYREF
    char v9; // [esp+14h] [ebp-C4h] BYREF
    char a1a[32]; // [esp+18h] [ebp-C0h] BYREF
    char v11[32]; // [esp+38h] [ebp-A0h] BYREF
    char jkl_fname[128]; // [esp+58h] [ebp-80h] BYREF
    const char* pExpected; // Added
    int bGotLine; // Added
    int personality; // Added
    int bScrambled; // Added

    stdString_WcharToChar(a1a, fname, 31);
    a1a[31] = 0;
    stdString_WcharToChar(v11, name, 31);
    v11[31] = 0;
    _wcsncpy(jkPlayer_name, name, 0x1Fu);
    jkPlayer_name[31] = 0;
    _wcsncpy(info->name, name, 0x1Fu);
    info->name[31] = 0;
    _sprintf(jkl_fname, "player\\%s\\%s.mpc", a1a, v11);

    if (!stdConffile_OpenReadBypass(jkl_fname))
        return 0;

    // Added: MotS saves its characters scrambled, as "version 2". OpenJKDF2
    // saves them as plain "version 1", like Jedi Knight. A file that doesn't
    // start with plain "version" is read again unscrambled.
    bScrambled = 0;
    bGotLine = stdConffile_ReadLine();
    if ( bGotLine && Main_bMotsCompat && _strncmp(jkPlayer_SkipLinePrefix(stdConffile_g_aLine), "version ", 8) )
    {
        stdConffile_Close();
        if (!stdConffile_OpenReadMotsScrambled(jkl_fname))
            return 0;
        bScrambled = 1;
        bGotLine = stdConffile_ReadLine();
    }

    // Added: pExpected names the line that couldn't be read, for the message
    // below. A byte order mark or spaces before "version 1" are skipped, as
    // for the .plr.
    pExpected = NULL;
    personality = 1; // HACK: JK only has Jedi classes.
    if ( !bGotLine
      || _sscanf(jkPlayer_SkipLinePrefix(stdConffile_g_aLine), "version %d", &v8) != 1
      || v8 != (bScrambled ? 2 : 1) )
        pExpected = bScrambled ? "version 2" : "version 1";
    else if ( !(bGotLine = stdConffile_ReadLine()) || _sscanf(stdConffile_g_aLine, "model: %s", jkPlayer_model) != 1 )
        pExpected = "model:";
    else if ( !(bGotLine = stdConffile_ReadLine()) || _sscanf(stdConffile_g_aLine, "soundclass: %s", jkPlayer_soundClass) != 1 )
        pExpected = "soundclass:";
    else if ( !(bGotLine = stdConffile_ReadLine()) || _sscanf(stdConffile_g_aLine, "sidemat: %s", jkPlayer_sideMat) != 1 )
        pExpected = "sidemat:";
    else if ( !(bGotLine = stdConffile_ReadLine()) || _sscanf(stdConffile_g_aLine, "tipmat: %s", jkPlayer_tipMat) != 1 )
        pExpected = "tipmat:";
    else if (Main_bMotsCompat) {
        // Added: a Jedi Knight character has no personality line, its force
        // powers come straight after tipmat, so it's read as a Jedi, the only
        // kind Jedi Knight has. jkPlayer_MPCBinRead goes on after the
        // "forcepowers:" line read here. A personality with no
        // GUI_PERSONALITYn string (1-8) showed as GUI_PERSONALITY0.
        if ( !(bGotLine = stdConffile_ReadLine()) )
            pExpected = "personality:";
        else if ( !bScrambled && !_strncmp(stdConffile_g_aLine, "forcepowers:", 12) )
            personality = 1;
        else if ( _sscanf(stdConffile_g_aLine, "personality: %d", &personality) != 1 || personality < 1 || personality > 8 )
            pExpected = "personality: 1 to 8";
    }

    if ( pExpected )
    {
        // Added: say why, since the player only sees GUI_PERSONALITY0
        if (bGotLine) {
            char aLine[48];
            stdString_SafeStrCopy(aLine, stdConffile_g_aLine, sizeof(aLine));
            stdPlatform_Printf("jkPlayer: Can't read %s: line %d is \"%s\", not \"%s\"\n", jkl_fname, stdConffile_linenum, aLine, pExpected);
        }
        else {
            stdPlatform_Printf("jkPlayer: Can't read %s: it ends before \"%s\"\n", jkl_fname, pExpected);
        }

        stdConffile_Close();
        return 0;
    }

    jkPlayer_personality = personality;

    _strncpy(info->model, jkPlayer_model, 0x1Fu);
    info->model[31] = 0;
    _strncpy(info->soundClass, jkPlayer_soundClass, 0x1Fu);
    info->soundClass[31] = 0;
    _strncpy(info->sideMat, jkPlayer_sideMat, 0x1Fu);
    info->sideMat[31] = 0;
    _strncpy(info->tipMat, jkPlayer_tipMat, 0x1Fu);
    info->tipMat[31] = 0;
    info->personality = jkPlayer_personality; // MOTS added
    if ( hasBins )
    {
        // Added: say so when the force powers stop early, the rest are 0
        if ( !(bScrambled ? jkPlayer_MPCBinReadMots() : jkPlayer_MPCBinRead()) )
            stdPlatform_Printf("jkPlayer: %s: force powers after line %d couldn't be read, they're 0\n", jkl_fname, stdConffile_linenum);
    }
    info->jediRank = jkPlayer_GetJediRank();
    stdConffile_Close();

    jkPlayer_SetAmmoMaximums(jkPlayer_personality); // MOTS added
    jkPlayer_mpcInfoSet = 1;
    return 1;
}

int jkPlayer_MPCWrite(SithPlayer* unk, char16_t *mpcName, char16_t *playerName)
{
    int v4; // esi
    char mpcNameChar[32]; // [esp+10h] [ebp-C0h] BYREF
    char playerNameChar[32]; // [esp+30h] [ebp-A0h] BYREF
    char fpath[128]; // [esp+50h] [ebp-80h] BYREF

    stdString_WcharToChar(playerNameChar, playerName, 31);
    playerNameChar[31] = 0;
    stdString_WcharToChar(mpcNameChar, mpcName, 31);
    mpcNameChar[31] = 0;
    stdString_snprintf(fpath, 128, "player\\%s\\%s.mpc", mpcNameChar, playerNameChar);

    if (!stdConffile_OpenWriteBypass(fpath))
        return 0;

    stdConffile_Printf("version %d\n", 1);
    if ( stdConffile_Printf("model: %s\n", jkPlayer_model)
      && stdConffile_Printf("soundclass: %s\n", jkPlayer_soundClass)
      && stdConffile_Printf("sidemat: %s\n", jkPlayer_sideMat)
      && stdConffile_Printf("tipmat: %s\n", jkPlayer_tipMat))
    {
        if (Main_bMotsCompat) {
            stdConffile_Printf("personality: %d\n", jkPlayer_personality);
        }

        v4 = jkPlayer_MPCBinWrite();
        stdConffile_CloseWrite();
        return v4;
    }
    stdConffile_CloseWrite();
    return 0;
}

int jkPlayer_MPCBinWrite()
{
    int v0; // esi
    flex_d_t v1; // st7
    flex_d_t v2; // st7

    if (!stdConffile_Printf("\nforcepowers:\n") )
        return 0;

    v0 = SITHBIN_FP_START;
    while ( 1 )
    {
        if ( !stdConffile_Printf("bin: %d value: %f\n", v0, sithPlayer_GetInvItemAmount(v0)) )
            break;

        if ( ++v0 > SITHBIN_FP_END )
        {
            return stdConffile_Printf("spendable stars: %f\n", sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS));
        }
    }

    return 0;
}

// MOTS added: weird xor crypt
// Added: each "bin: N value: V" line goes into bin N, not the next bin in
// order, so a Jedi Knight character's rank (bin 20) doesn't land in Force
// Defense (bin 19) in MotS. Force powers the file leaves out are 0 rather than
// the last character's. The "forcepowers:" line may already have been read by
// jkPlayer_MPCParse, for a character with no personality line.
int jkPlayer_MPCBinRead()
{
    flex32_t a2;
    int v3;
    int bFirstLine = 1;

    for (int i = SITHBIN_FP_START; i <= SITHBIN_FP_END; ++i )
    {
        sithPlayer_SetInvItemAmount(i, 0.0);
        sithPlayer_SetInvItemAvailable(i, 1);
    }
    sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS, 0.0);

    while ( stdConffile_ReadLine() )
    {
        if ( bFirstLine && !_strncmp(stdConffile_g_aLine, "forcepowers:", 12) )
        {
            bFirstLine = 0;
            continue;
        }
        bFirstLine = 0;

        if ( _sscanf(stdConffile_g_aLine, "bin: %d value: %f\n", &v3, &a2) == 2 )
        {
            if ( v3 >= SITHBIN_FP_START && v3 <= SITHBIN_FP_END )
                sithPlayer_SetInvItemAmount(v3, a2);
            continue;
        }

        if ( _sscanf(stdConffile_g_aLine, "spendable stars: %f\n", &a2) != 1 )
            return 0;

        sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS, a2);
        return 1;
    }

    return 0;
}

// Added: the force powers of a character saved by MotS (JKM.EXE 0x406F00).
// After "forcepowers:" come bins 19 to 39 in order, each bin number XORed with
// the scramble key at the start of its line. Then (key & 7) + 2 lines that
// only hide the format, numbered 0 up in the same way, with the key read again
// after each, and spendable stars.
static int jkPlayer_MPCBinReadMots()
{
    flex32_t value;
    int bin;
    int key;
    int i;

    for (i = SITHBIN_FP_START; i <= SITHBIN_FP_END; ++i )
    {
        sithPlayer_SetInvItemAmount(i, 0.0);
        sithPlayer_SetInvItemAvailable(i, 1);
    }
    sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS, 0.0);

    if ( !stdConffile_ReadLine() )
        return 0;

    for (i = SITHBIN_FP_START; i <= SITHBIN_FP_END; ++i )
    {
        key = stdConffile_GetMotsScrambleKey();
        if ( !stdConffile_ReadLine()
          || _sscanf(stdConffile_g_aLine, "bin: %d value: %f", &bin, &value) != 2
          || (bin ^ key) != i )
            return 0;

        sithPlayer_SetInvItemAmount(i, value);
    }

    key = stdConffile_GetMotsScrambleKey();
    for (i = 0; i < (key & 7) + 2; ++i )
    {
        if ( !stdConffile_ReadLine()
          || _sscanf(stdConffile_g_aLine, "bin: %d value: %f", &bin, &value) != 2
          || (bin ^ key) != i )
            return 0;

        key = stdConffile_GetMotsScrambleKey();
    }

    if ( !stdConffile_ReadLine() || _sscanf(stdConffile_g_aLine, "spendable stars: %f", &value) != 1 )
        return 0;

    sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS, value);
    return 1;
}

void jkPlayer_InitForceBins()
{
    for (int i = SITHBIN_FP_START; i <= SITHBIN_FP_END; ++i )
    {
        if ( i != SITHBIN_JEDI_RANK )
        {
            if ( sithPlayer_GetInvItemAmount(i) > 0.0 && jkPlayer_playerInfos[playerThingIdx].aItems[i].state & SITHINVENTORY_ITEM_FOUND)
            {
                jkPlayer_playerInfos[playerThingIdx].aItems[i].state |= SITHINVENTORY_ITEM_AVAILABLE;
            }
            else
            {
                jkPlayer_playerInfos[playerThingIdx].aItems[i].state &= ~SITHINVENTORY_ITEM_AVAILABLE;
            }
        }
    }
}

int jkPlayer_GetAlignment()
{
    flex_t v4;

    int bHasDarkPowers = 0;
    for (int i = SITHBIN_F_THROW; i <= SITHBIN_F_DESTRUCTION; ++i )
    {
        if ( sithPlayer_GetInvItemAmount(i) > 0.0 )
            bHasDarkPowers = 1;
    }

    int bHasLightPowers = 0;
    for (int j = SITHBIN_F_HEALING; j <= SITHBIN_F_ABSORB; ++j )
    {
        if ( sithPlayer_GetInvItemAmount(j) > 0.0 )
            bHasLightPowers = 1;
    }

    if (!bHasDarkPowers && !bHasLightPowers)
        return 0;

    if ( !bHasLightPowers )
    {
        v4 = jkPlayer_CalcAlignment(0); // not mp
        if ( v4 < 0.0 )
            return 2;

        if ( !bHasLightPowers )
            return 0;
    }
    if ( !bHasDarkPowers )
    {
        if ( (unsigned int)(__int64)sithPlayer_GetInvItemAmount(SITHBIN_CHOICE) == 1 )
        {
            v4 = 100.0;
        }
        else if ( (unsigned int)(__int64)sithPlayer_GetInvItemAmount(SITHBIN_CHOICE) == 2 )
        {
            v4 = -100.0;
        }
        else
        {
            v4 = jkPlayer_CalcAlignment(0); // not mp
        }
        if ( v4 > 0.0 )
            return 1;
    }
    return 0;
}

void jkPlayer_SetAccessiblePowers(int rank)
{
    //MOTS TODO
    if (Main_bMotsCompat) {
#ifdef DEBUG_QOL_CHEATS
        for (int i = SITHBIN_FP_START; i <= SITHBIN_FP_END; ++i )
        {
            if ( i != SITHBIN_JEDI_RANK )
                jkPlayer_playerInfos[playerThingIdx].aItems[i].state |= SITHINVENTORY_ITEM_FOUND;
        }
#endif
        return;
    }

    for (int i = SITHBIN_FP_START; i <= SITHBIN_FP_END; ++i )
    {
        if ( i != SITHBIN_JEDI_RANK )
            jkPlayer_playerInfos[playerThingIdx].aItems[i].state &= ~SITHINVENTORY_ITEM_FOUND;
    }

    if ( rank )
    {
        for (int j = SITHBIN_FP_START; j <= SITHBIN_F_PULL; ++j )
        {
            if ( j != SITHBIN_JEDI_RANK )
                jkPlayer_playerInfos[playerThingIdx].aItems[j].state |= SITHINVENTORY_ITEM_FOUND;
        }

        if ( rank > 3 )
        {
            jkPlayer_playerInfos[playerThingIdx].aItems[SITHBIN_F_HEALING].state |= SITHINVENTORY_ITEM_FOUND;
            jkPlayer_playerInfos[playerThingIdx].aItems[SITHBIN_F_THROW].state |= SITHINVENTORY_ITEM_FOUND;
            
            if ( rank > 4 )
            {
                jkPlayer_playerInfos[playerThingIdx].aItems[SITHBIN_F_PERSUASION].state |= SITHINVENTORY_ITEM_FOUND;
                jkPlayer_playerInfos[playerThingIdx].aItems[SITHBIN_F_GRIP].state |= SITHINVENTORY_ITEM_FOUND;
                
                if ( rank > 5 )
                {
                    jkPlayer_playerInfos[playerThingIdx].aItems[SITHBIN_F_BLINDING].state |= SITHINVENTORY_ITEM_FOUND;
                    jkPlayer_playerInfos[playerThingIdx].aItems[SITHBIN_F_LIGHTNING].state |= SITHINVENTORY_ITEM_FOUND;
                    if ( rank > 6 )
                    {
                        jkPlayer_playerInfos[playerThingIdx].aItems[SITHBIN_F_ABSORB].state |= SITHINVENTORY_ITEM_FOUND;
                        jkPlayer_playerInfos[playerThingIdx].aItems[SITHBIN_F_DESTRUCTION].state |= SITHINVENTORY_ITEM_FOUND;
                    }
                }
            }
        }
    }
}

void jkPlayer_ResetPowers()
{
    for (int i = SITHBIN_FP_START; i <= SITHBIN_FP_END; ++i )
    {
        if ( i != SITHBIN_JEDI_RANK )
            sithPlayer_SetInvItemAmount(i, 0.0);
    }
}

int jkPlayer_WriteConfSwap(jkPlayerInfo* unk, int a2, char *a3)
{
    int v3; // ebx
    int v4; // edx
    char *v5; // ebp
    int v7; // eax
    int v8; // ecx
    int v9; // ebp
    char *v10; // edi
    int *v11; // esi
    int v12; // [esp+10h] [ebp-A4h]
    char v13[32]; // [esp+14h] [ebp-A0h] BYREF
    char v14[128]; // [esp+34h] [ebp-80h] BYREF

    v3 = sithControl_IsOpen();
    v12 = v3;
    if ( v3 )
        sithControl_Close();
    jkPlayer_ReadConf(jkPlayer_playerShortName);
    v4 = 0;
    if ( jkPlayer_setNumCutscenes <= 0 )
    {
LABEL_8:
        if ( jkPlayer_setNumCutscenes >= 32 )
            return 0;
        _strncpy(&jkPlayer_cutscenePath[32 * jkPlayer_setNumCutscenes], a3, 0x1Fu);
        v7 = jkPlayer_setNumCutscenes;
        v8 = 32 * jkPlayer_setNumCutscenes;
        jkPlayer_aCutsceneVal[jkPlayer_setNumCutscenes] = a2;
        jkPlayer_setNumCutscenes = v7 + 1;
        jkPlayer_cutscenePath[v8 + 31] = 0;
        stdString_WcharToChar(v13, jkPlayer_playerShortName, 31);
        v13[31] = 0;
        stdString_snprintf(v14, 128, "player\\%s\\%s.plr", v13, v13);
        if ( stdConffile_OpenWriteBypass(v14) )
        {
            stdConffile_Printf("version %d\n", 1);
            stdConffile_Printf("diff %d\n", jkPlayer_setDiff);
            jkPlayer_WriteOptionsConf();
            sithWeapon_WriteConf();
            sithControl_WriteConf();
            if ( stdConffile_Printf("numCutscenes %d\n", jkPlayer_setNumCutscenes) )
            {
                v9 = 0;
                if ( jkPlayer_setNumCutscenes > 0 )
                {
                    v10 = jkPlayer_cutscenePath;
                    v11 = jkPlayer_aCutsceneVal;
                    do
                    {
                        if ( !stdConffile_Printf("%s %d\n", v10, *v11) )
                            break;
                        ++v9;
                        ++v11;
                        v10 += 32;
                    }
                    while ( v9 < jkPlayer_setNumCutscenes );
                }
            }
            stdConffile_CloseWrite();
        }
        if ( v3 )
            sithControl_Open();
    }
    else
    {
        v5 = jkPlayer_cutscenePath;
        while ( _strcmp(v5, a3) )
        {
            ++v4;
            v5 += 32;
            if ( v4 >= jkPlayer_setNumCutscenes )
            {
                v3 = v12;
                goto LABEL_8;
            }
        }
    }
    return 1;
}

int jkPlayer_WriteCutsceneConf()
{
    int v0; // esi
    char *v1; // ebx
    int *i; // edi

    if ( !stdConffile_Printf("numCutscenes %d\n", jkPlayer_setNumCutscenes) )
        return 0;
    v0 = 0;
    if ( jkPlayer_setNumCutscenes > 0 )
    {
        v1 = jkPlayer_cutscenePath;
        for ( i = jkPlayer_aCutsceneVal; stdConffile_Printf("%s %d\n", v1, *i); ++i )
        {
            ++v0;
            v1 += 32;
            if ( v0 >= jkPlayer_setNumCutscenes )
                return 1;
        }
        return 0;
    }
    return 1;
}

int jkPlayer_ReadCutsceneConf()
{
    int v0; // esi
    int *v1; // ebx
    char *i; // edi

    if ( stdConffile_ReadArgs()
      && stdConffile_g_entry.numArgs
      && !_strcmp(stdConffile_g_entry.aArgs[0].key, "numcutscenes")
      && _sscanf(stdConffile_g_entry.aArgs[1].value, "%d", &jkPlayer_setNumCutscenes) == 1 )
    {
        v0 = 0;
        if ( jkPlayer_setNumCutscenes <= 0 )
            return 1;
        v1 = jkPlayer_aCutsceneVal;
        for ( i = jkPlayer_cutscenePath;
              stdConffile_ReadArgs()
           && stdConffile_g_entry.numArgs >= 2u
           && _sscanf(stdConffile_g_entry.aArgs[0].key, "%s", i) == 1
           && _sscanf(stdConffile_g_entry.aArgs[1].value, "%d", v1) == 1;
              i += 32 )
        {
            ++v0;
            ++v1;
            if ( v0 >= jkPlayer_setNumCutscenes )
                return 1;
        }
    }
    return 0;
}

void jkPlayer_FixStars()
{
    int v0; // ebx
    int v1; // esi
    int i; // edi
    int v3; // esi
    __int64 v4; // rax
    __int64 v5; // rax
    __int64 v6; // rax
    __int64 v7; // rax
    __int64 v8; // rax
    __int64 v9; // rax
    __int64 v10; // rax
    __int64 v11; // rax
    __int64 v12; // rax
    __int64 v13; // rax
    __int64 v14; // rax
    __int64 v15; // rax
    __int64 v16; // rax
    flex_t a2; // [esp+0h] [ebp-14h]
    flex_t a2a; // [esp+0h] [ebp-14h]
    flex_t a2b; // [esp+0h] [ebp-14h]
    flex_t a2c; // [esp+0h] [ebp-14h]
    flex_t a2d; // [esp+0h] [ebp-14h]
    flex_t a2e; // [esp+0h] [ebp-14h]
    flex_t a2f; // [esp+0h] [ebp-14h]
    flex_t a2g; // [esp+0h] [ebp-14h]
    flex_t a2h; // [esp+0h] [ebp-14h]
    flex_t a2i; // [esp+0h] [ebp-14h]
    flex_t a2j; // [esp+0h] [ebp-14h]
    flex_t a2k; // [esp+0h] [ebp-14h]
    flex_t a2l; // [esp+0h] [ebp-14h]
    flex_t a2m; // [esp+0h] [ebp-14h]

    // MOTS TODO
    if (Main_bMotsCompat) return;

    v0 = 3 * jkPlayer_GetJediRank();
    v1 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS);
    for ( i = SITHBIN_FP_START; i <= SITHBIN_FP_END; ++i )
    {
        if ( i != SITHBIN_JEDI_RANK && i != SITHBIN_F_PROTECTION && i != SITHBIN_F_DEADLYSIGHT )
            v1 += (__int64)sithPlayer_GetInvItemAmount(i);
    }
    if ( v0 > v1 )
    {
        a2 = (flex_t)(v0 - v1); // FLEXTODO
        sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS, a2);
        return;
    }
    if ( v0 < v1 )
    {
        v3 = v1 - v0;
        if ( v3 > 0 )
        {
            while ( 1 )
            {
                // TODO un-inline whatever this is
                v4 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS);
                if ( (int)v4 > 0 )
                    break;
                v5 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_DESTRUCTION);
                if ( (int)v5 > 0 )
                {
                    a2b = (flex_t)(v5 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_DESTRUCTION, a2b);
                    goto LABEL_37;
                }
                v6 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_ABSORB);
                if ( (int)v6 > 0 )
                {
                    a2c = (flex_t)(v6 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_ABSORB, a2c);
                    goto LABEL_37;
                }
                v7 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_LIGHTNING);
                if ( (int)v7 > 0 )
                {
                    a2d = (flex_t)(v7 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_LIGHTNING, a2d);
                    goto LABEL_37;
                }
                v8 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_BLINDING);
                if ( (int)v8 > 0 )
                {
                    a2e = (flex_t)(v8 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_BLINDING, a2e);
                    goto LABEL_37;
                }
                v9 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_GRIP);
                if ( (int)v9 > 0 )
                {
                    a2f = (flex_t)(v9 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_GRIP, a2f);
                    goto LABEL_37;
                }
                v10 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_PERSUASION);
                if ( (int)v10 > 0 )
                {
                    a2g = (flex_t)(v10 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_PERSUASION, a2g);
                    goto LABEL_37;
                }
                v11 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_THROW);
                if ( (int)v11 > 0 )
                {
                    a2h = (flex_t)(v11 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_THROW, a2h);
                    goto LABEL_37;
                }
                v12 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_HEALING);
                if ( (int)v12 > 0 )
                {
                    a2i = (flex_t)(v12 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_HEALING, a2i);
                    goto LABEL_37;
                }
                v13 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_PULL);
                if ( (int)v13 > 0 )
                {
                    a2j = (flex_t)(v13 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_PULL, a2j);
                    goto LABEL_37;
                }
                v14 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_SEEING);
                if ( (int)v14 > 0 )
                {
                    a2k = (flex_t)(v14 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_SEEING, a2k);
                    goto LABEL_37;
                }
                v15 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_SPEED);
                if ( (int)v15 > 0 )
                {
                    a2l = (flex_t)(v15 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_SPEED, a2l);
                    goto LABEL_37;
                }
                v16 = (__int64)sithPlayer_GetInvItemAmount(SITHBIN_F_JUMP);
                if ( (int)v16 > 0 )
                {
                    a2m = (flex_t)(v16 - 1); // FLEXTODO
                    sithPlayer_SetInvItemAmount(SITHBIN_F_JUMP, a2m);
                    goto LABEL_37;
                }
LABEL_38:
                if ( v3 <= 0 )
                    return;
            }
            a2a = (flex_t)(v4 - 1); // FLEXTODO
            sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS, a2a);
LABEL_37:
            --v3;
            goto LABEL_38;
        }
    }
}

flex_t jkPlayer_CalcStarsAlign()
{
    flex_t alignment = 0.0;

    // MOTS: Return 0.0 always
    if (Main_bMotsCompat) return 0.0;

    for (int i = SITHBIN_F_THROW; i <= SITHBIN_F_DESTRUCTION; ++i )
    {
        flex_t amt = sithPlayer_GetInvItemAmount(i);
        alignment -= amt * 6.25;
    }
    
    for (int j = SITHBIN_F_HEALING; j <= SITHBIN_F_ABSORB; ++j )
    {
        flex_t amt = sithPlayer_GetInvItemAmount(j);
        alignment -= amt * -6.25;
    }
    
    return alignment;
}

int jkPlayer_SetProtectionDeadlysight()
{
    // MOTS TODO
    if (Main_bMotsCompat) return 0;

    int rank = jkPlayer_GetJediRank();

    int hasNoDarkside = 1;
    for (int i = SITHBIN_F_THROW; i <= SITHBIN_F_DESTRUCTION; ++i )
    {
        if (sithPlayer_GetInvItemAmount(i) > 0.0)
            hasNoDarkside = 0;
    }

    int hasFullDarkside = 1;
    for (int j = SITHBIN_F_THROW; j <= SITHBIN_F_DESTRUCTION; ++j )
    {
        if (sithPlayer_GetInvItemAmount(j) < 4.0)
            hasFullDarkside = 0;
    }

    int hasNoLightside = 1;
    for (int k = SITHBIN_F_HEALING; k <= SITHBIN_F_ABSORB; ++k )
    {
        if (sithPlayer_GetInvItemAmount(k) > 0.0)
            hasNoLightside = 0;
    }

    int hasFullLightside = 1;
    for (int l = SITHBIN_F_HEALING; l <= SITHBIN_F_ABSORB; ++l )
    {
        if (sithPlayer_GetInvItemAmount(l) < 4.0)
            hasFullLightside = 0;
    }

    int hasNoNeutral = 1;
    for (int m = SITHBIN_FP_START; m <= SITHBIN_F_PULL; ++m )
    {
        if (m == SITHBIN_JEDI_RANK) continue;
        if (sithPlayer_GetInvItemAmount(m) > 0.0)
            hasNoNeutral = 0;
    }

    if (rank == 8)
    {
        if ( hasFullLightside && hasNoDarkside && hasNoNeutral )
        {
            sithPlayer_SetInvItemAmount(SITHBIN_F_PROTECTION, 4.0);
            sithPlayer_SetInvItemAvailable(SITHBIN_F_PROTECTION, 1);
            sithPlayer_SetInvItemAmount(SITHBIN_F_DEADLYSIGHT, 0.0);
            sithPlayer_SetInvItemAvailable(SITHBIN_F_DEADLYSIGHT, 0);
            return 1;
        }
        if ( hasFullDarkside && hasNoLightside && hasNoNeutral )
        {
            sithPlayer_SetInvItemAmount(SITHBIN_F_DEADLYSIGHT, 4.0);
            sithPlayer_SetInvItemAvailable(SITHBIN_F_DEADLYSIGHT, 1);
            sithPlayer_SetInvItemAmount(SITHBIN_F_PROTECTION, 0.0);
            sithPlayer_SetInvItemAvailable(SITHBIN_F_PROTECTION, 0);
            return 2;
        }
        sithPlayer_SetInvItemAmount(SITHBIN_F_PROTECTION, 0.0);
        sithPlayer_SetInvItemAvailable(SITHBIN_F_PROTECTION, 0);
        sithPlayer_SetInvItemAmount(SITHBIN_F_DEADLYSIGHT, 0.0);
        sithPlayer_SetInvItemAvailable(SITHBIN_F_DEADLYSIGHT, 0);
    }
    return 0;
}

void jkPlayer_DisallowOtherSide(int rank)
{
    // MOTS TODO
    if (Main_bMotsCompat) return;

    flex_t align = jkPlayer_CalcStarsAlign();

    if ( rank < 7 )
        return;

    if ( align <= 0.0 )
    {
        if ( align >= 0.0 )
        {
            for (int i = SITHBIN_F_THROW; i <= SITHBIN_F_DESTRUCTION; i++)
                sithPlayer_SetInvItemAvailable(i, 1);
            for (int k = SITHBIN_F_HEALING; k <= SITHBIN_F_ABSORB; ++k )
                sithPlayer_SetInvItemAvailable(k, 1);
        }
        else
        {
            for (int i = SITHBIN_F_THROW; i <= SITHBIN_F_DESTRUCTION; i++)
                sithPlayer_SetInvItemAvailable(i, 1);
            for (int l = SITHBIN_F_HEALING; l <= SITHBIN_F_ABSORB; ++l )
                sithPlayer_SetInvItemAvailable(l, 0);
        }
    }
    else
    {
        for (int m = SITHBIN_F_THROW; m <= SITHBIN_F_DESTRUCTION; ++m )
            sithPlayer_SetInvItemAvailable(m, 0);
        for (int n = SITHBIN_F_HEALING; n <= SITHBIN_F_ABSORB; ++n )
            sithPlayer_SetInvItemAvailable(n, 1);
    }
}

int jkPlayer_WriteOptionsConf()
{
    return stdConffile_Printf("fullsubtitles %d\n", jkPlayer_setFullSubtitles)
        && stdConffile_Printf("disablecutscenes %d\n", jkPlayer_setDisableCutscenes)
        && stdConffile_Printf("rotateoverlaymap %d\n", jkPlayer_setRotateOverlayMap)
        && stdConffile_Printf("drawstatus %d\n", jkPlayer_setDrawStatus)
        && stdConffile_Printf("crosshair %d\n", jkPlayer_setCrosshair)
        && stdConffile_Printf("sabercam %d\n", jkPlayer_setSaberCam);
}

int jkPlayer_ReadOptionsConf()
{
    return stdConffile_ReadLine()
        && _sscanf(stdConffile_g_aLine, "fullsubtitles %d\n", &jkPlayer_setFullSubtitles) == 1
        && stdConffile_ReadLine()
        && _sscanf(stdConffile_g_aLine, "disablecutscenes %d\n", &jkPlayer_setDisableCutscenes) == 1
        && stdConffile_ReadLine()
        && _sscanf(stdConffile_g_aLine, "rotateoverlaymap %d\n", &jkPlayer_setRotateOverlayMap) == 1
        && stdConffile_ReadLine()
        && _sscanf(stdConffile_g_aLine, "drawstatus %d\n", &jkPlayer_setDrawStatus) == 1
        && stdConffile_ReadLine()
        && _sscanf(stdConffile_g_aLine, "crosshair %d\n", &jkPlayer_setCrosshair) == 1
        && stdConffile_ReadLine()
        && _sscanf(stdConffile_g_aLine, "sabercam %d\n", &jkPlayer_setSaberCam) == 1;
}

int jkPlayer_GetJediRank()
{
    return (int)(__int64)(sithPlayer_GetInvItemAmount(SITHBIN_JEDI_RANK));
}

void jkPlayer_SetRank(int rank)
{
    sithPlayer_SetInvItemAmount(SITHBIN_JEDI_RANK, (flex_t)rank); // FLEXTODO
}

// MOTS added
static char* jkPlayer_aClassNames[5] = {
    "single",
    "jedi",
    "bounty",
    "scout",
    "soldier",
};

// MOTS added
uint32_t jkPlayer_ChecksumExtra(uint32_t hash)
{
    int iVar1;
    uint32_t uVar2;
    int64_t lVar3;
    int local_8c;
    flex32_t local_88;
    int local_84;
    char local_80 [128];
    
    for (uVar2 = 0; uVar2 < 5; uVar2++) 
    {
        stdString_snprintf(local_80, 128, "misc\\per\\%s.per", jkPlayer_aClassNames[uVar2]); // Added: sprintf -> snprintf
        if (stdConffile_Open(local_80)) 
        {
            if ((stdConffile_ReadLine() && (iVar1 = _sscanf(stdConffile_g_aLine,"version %d",&local_84), iVar1 == 1)) && (local_84 == 2)) {
                hash = hash + 2;
                while (((stdConffile_ReadLine() && (iVar1 = _sscanf(stdConffile_g_aLine,"param %d: %f",&local_8c,&local_88), iVar1 == 2)) && ((-1 < local_8c && (local_8c < 0x100))))) {
                    iVar1 = local_8c + 1;
                    lVar3 = (int64_t)(local_88 * 1000.0);
                    hash = hash + (iVar1 + uVar2) * ((uint32_t)lVar3 ^ 0x5b32a);
                    iVar1 = stdConffile_ReadLine();
                }
            }
            stdConffile_Close();
        }
    }
    return hash;
}

// MOTS added
jkPlayerInfo* jkPlayer_FUN_00404fe0(SithThing *pPlayerThing)
{
#ifdef JKM_DSS
    int iVar3;
    
    iVar3 = 0;
    for (iVar3 = 0; iVar3 < NUM_JKPLAYER_THINGS; iVar3++) {
        if (jkPlayer_aMotsInfos[iVar3].actorThing)
            continue;

        jkPlayer_aMotsInfos[iVar3].actorThing = pPlayerThing;
        jkPlayer_aMotsInfos[iVar3].guid = pPlayerThing->guid;
        jkPlayer_aMotsInfos[iVar3].rd_thing.model3 = NULL;

        pPlayerThing->flags |= SITH_TF_RENDERWEAPON;
        pPlayerThing->playerInfo = &jkPlayer_aMotsInfos[iVar3];
        
        return pPlayerThing->playerInfo;
    }
#endif
    return NULL;
}

// NOTS added
int jkPlayer_SetAmmoMaximums(int classIdx)
{
    if (!Main_bMotsCompat) return 1;

#ifdef JKM_DSS
    int iVar1;
    flex_t *pfVar2;
    int local_8c;
    flex32_t local_88;
    int local_84;
    char local_80 [128];
    
    if ((classIdx < 0) || (4 < classIdx)) {
        classIdx = 0;
    }
    _sprintf(local_80,"misc\\per\\%s.per", jkPlayer_aClassNames[classIdx]);
    iVar1 = stdConffile_Open(local_80);
    if (iVar1 != 0) {
        iVar1 = stdConffile_ReadLine();
        if (((iVar1 != 0) && (iVar1 = _sscanf(stdConffile_g_aLine,"version %d",&local_84), iVar1 == 1)) && (local_84 == 2)) {
            pfVar2 = jkPlayer_aMultiParams;
            for (iVar1 = 0x100; iVar1 != 0; iVar1 = iVar1 + -1) {
                *pfVar2 = 0.0;
                pfVar2 = pfVar2 + 1;
            }
            iVar1 = stdConffile_ReadLine();
            while( 1 ) {
                if (iVar1 == 0) {
                    stdConffile_Close();
                    jkHudInv_FixAmmoMaximums();
                    pfVar2 = jkPlayer_aMultiParams + 51;
                    do {
                        iVar1 = (int)pfVar2[-1];
                        if ((-1 < iVar1) && (iVar1 < 200)) {
                            sithInventory_g_aTypes[iVar1].max = *pfVar2;
                        }
                        pfVar2 = pfVar2 + 2;
                    } while (pfVar2 < &jkPlayer_aMultiParams[61]);
                    return 1;
                }
                iVar1 = _sscanf(stdConffile_g_aLine,"param %d: %f",&local_8c,&local_88);
                if (((iVar1 != 2) || (local_8c < 0)) || (0xff < local_8c)) break;
                jkPlayer_aMultiParams[local_8c] = local_88;
                iVar1 = stdConffile_ReadLine();
            }
        }
        stdConffile_Close();
        return 0;
    }
#endif
    return 0;
}

// MOTS added
void jkPlayer_idkEndLevel(void)
{
    if (!Main_bMotsCompat) return;

    int lVar3 = (int)sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS);
    int lVar4 = (int)sithPlayer_GetInvItemAmount(SITHBIN_NEW_STARS);
    int lVar5 = (int)sithPlayer_GetInvItemAmount(SITHBIN_F_DEFENSE);
    int local_4 = lVar3 + lVar4 + (lVar5 * 2);

    for (int iVar1 = SITHBIN_F_DEFENSE; iVar1 <= SITHBIN_FP_END; iVar1++) {
        if ((iVar1 != SITHBIN_JEDI_RANK) && (iVar1 != SITHBIN_F_DEFENSE)) {
            lVar3 = (int)sithPlayer_GetInvItemAmount(iVar1);
            local_4 = local_4 + lVar3;
        }
    }

    local_4 = local_4 / 3;
    if (local_4 < 0) {
        local_4 = 0;
    }
    else if (8 < local_4) {
        local_4 = 8;
    }

    sithPlayer_SetInvItemAmount(SITHBIN_JEDI_RANK,(flex_t)local_4); // FLEXTODO
}

// MOTS added
int jkPlayer_SyncForcePowers(int rank,int bIsMulti)
{
#ifdef DEBUG_QOL_CHEATS
    return 0;
#endif

    int *piVar2;
    int iVar3;
    flex_t *pfVar4;
    int iVar5;
    int iVar6;
    flex_d_t dVar8;
    flex_t fVar9;
    int *local_c;
    int local_8;
    int local_4;
    
    if (rank < 0) {
        rank = 0;
    }
    else if (8 < rank) {
        rank = 8;
    }

    if (bIsMulti == 0) 
    {
        sithPlayer_SetInvItemAmount(SITHBIN_F_DEFENSE,0.0);
        if (((0 < rank) &&
            (fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_F_JUMP), fVar9 < 1.0)) &&
           (fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS), 0.0 < fVar9)) 
        {
            sithPlayer_SetInvItemAmount(SITHBIN_F_JUMP,1.0);
            fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS);
            sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS,(flex_t)(fVar9 - 1.0)); // FLEXTODO
        }

        if (((1 < rank) &&
            (fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_F_PULL), fVar9 < 1.0)) &&
           (fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS), 0.0 < fVar9)) 
        {
            sithPlayer_SetInvItemAmount(SITHBIN_F_PULL,1.0);
            fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS);
            sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS,(flex_t)(fVar9 - 1.0)); // FLEXTODO
        }

        if (((3 < rank) && (fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_F_SEEING), fVar9 < 1.0)) &&
           (fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS), 0.0 < fVar9)) 
        {
            sithPlayer_SetInvItemAmount(SITHBIN_F_SEEING,1.0);
            fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS);
            sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS,(flex_t)(fVar9 - 1.0)); // FLEXTODO
        }

        iVar3 = rank;
        if (((4 < rank) && (fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_F_PERSUASION), fVar9 < 1.0)) &&
           (fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS), 0.0 < fVar9)) 
        {
            sithPlayer_SetInvItemAmount(SITHBIN_F_PERSUASION,1.0);
            fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS);
            sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS,(flex_t)(fVar9 - 1.0)); // FLEXTODO
        }
    }
    else 
    {
        iVar3 = rank * 3 + (int)jkPlayer_aMultiParams[119] * 2;
        pfVar4 = jkPlayer_aMultiParams + 0x77;

        do {
            if ((pfVar4 != jkPlayer_aMultiParams + 0x78) && (pfVar4 != jkPlayer_aMultiParams + 0x77)
               ) {
                iVar3 = iVar3 + (int)*pfVar4;
            }
            pfVar4 = pfVar4 + 1;
        } while (pfVar4 < &jkPlayer_aMultiParams[0x8C]);

        fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_F_DEFENSE);
        if (fVar9 < jkPlayer_aMultiParams[119]) {
            sithPlayer_SetInvItemAmount(SITHBIN_F_DEFENSE,jkPlayer_aMultiParams[119]);
        }
        iVar5 = SITHBIN_F_DEFENSE;
        pfVar4 = jkPlayer_aMultiParams + 0x77;

        do {
            if ((pfVar4 != jkPlayer_aMultiParams + 0x78) && (pfVar4 != jkPlayer_aMultiParams + 0x77)
               ) {
                fVar9 = sithPlayer_GetInvItemAmount(iVar5);
                if (fVar9 < *pfVar4) {
                    sithPlayer_SetInvItemAmount(iVar5,*pfVar4);
                }
            }
            pfVar4 = pfVar4 + 1;
            iVar5 = iVar5 + 1;
        } while (pfVar4 < &jkPlayer_aMultiParams[0x8C]);
    }

    iVar5 = (int)sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS) + (int)sithPlayer_GetInvItemAmount(SITHBIN_F_DEFENSE) * 2;
    iVar6 = SITHBIN_F_DEFENSE;
    do 
    {
        if ((iVar6 != SITHBIN_JEDI_RANK) && (iVar6 != SITHBIN_F_DEFENSE)) {
            iVar5 += (int)sithPlayer_GetInvItemAmount(iVar6);
        }
        iVar6 = iVar6 + 1;
    } while (iVar6 < SITHBIN_BACTATANK);

    int bVar7 = bIsMulti != 0;
    bIsMulti = 0;
    if (bVar7) 
    {
        if (iVar3 < iVar5) {
            iVar5 = iVar5 - iVar3;
            iVar3 = (int)sithPlayer_GetInvItemAmount(SITHBIN_SPEND_STARS);
            if (iVar3 < iVar5) {
                iVar5 = iVar5 - iVar3;
                sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS,0.0);
                if (0 < iVar5) {
                    do {
                        fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_F_DEFENSE);
                        if (fVar9 <= jkPlayer_aMultiParams[119]) break;
                        iVar5 = iVar5 + -2;
                        fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_F_DEFENSE);
                        sithPlayer_SetInvItemAmount(SITHBIN_F_DEFENSE,(flex_t)(fVar9 - 1.0)); // FLEXTODO
                    } while (0 < iVar5);

                    if (0 < iVar5) {
                        iVar3 = SITHBIN_F_DEFENSE;
                        pfVar4 = jkPlayer_aMultiParams + 0x77;
                        do {
                            if ((pfVar4 != jkPlayer_aMultiParams + 0x78) &&
                               (pfVar4 != jkPlayer_aMultiParams + 0x77)) {
                                while ((0 < iVar5 &&
                                       (fVar9 = sithPlayer_GetInvItemAmount(iVar3),
                                       *pfVar4 < fVar9))) {
                                    fVar9 = sithPlayer_GetInvItemAmount(iVar3);
                                    sithPlayer_SetInvItemAmount(iVar3,(flex_t)(fVar9 - 1.0)); // FLEXTODO
                                    iVar5 = iVar5 + -1;
                                    if (iVar5 == 0) goto LAB_0040747a;
                                }
                            }
                            pfVar4 = pfVar4 + 1;
                            iVar3 = iVar3 + 1;
                        } while (pfVar4 < &jkPlayer_aMultiParams[0x8C]);
LAB_0040747a:
                        bIsMulti = 0;
                        goto LAB_004074a0;
                    }
                }
                bIsMulti = -iVar5;
            }
            else {
                sithPlayer_SetInvItemAmount(SITHBIN_SPEND_STARS,(flex_t)(iVar3 - iVar5)); // FLEXTODO
                bIsMulti = 0;
            }
        }
        else {
            bIsMulti = iVar3 - iVar5;
        }
    }
LAB_004074a0:
    for (iVar5 = SITHBIN_FP_START; iVar5 <= SITHBIN_FP_END; iVar5++)
    {
        if (iVar5 != SITHBIN_JEDI_RANK) {
            jkPlayer_playerInfos[playerThingIdx].aItems[iVar5].state &= ~SITHINVENTORY_ITEM_FOUND;
        }
    }

    if ((0 < rank) ||
       (fVar9 = sithPlayer_GetInvItemAmount(SITHBIN_F_DEFENSE), 
       0.0 < fVar9)) 
    {
        jkPlayer_playerInfos[playerThingIdx].aItems[SITHBIN_F_DEFENSE].state |= SITHINVENTORY_ITEM_FOUND;
    }
    local_4 = 3;
    local_c = jkPlayer_aMotsFpBins + 0x18;
    do 
    {
        if (jkPlayer_aMotsFpBins[(int)sithPlayer_GetInvItemAmount(SITHBIN_F_DEFENSE) + 0x44] < local_4) {
            local_8 = 0;
        }
        else {
            local_8 = jkPlayer_aMotsFpBins[local_4 + rank * 4 + 0x20];
        }
        iVar3 = 0;
        iVar5 = 8;
        piVar2 = local_c;
        do {
            if ((*piVar2 != 0) &&
               (fVar9 = sithPlayer_GetInvItemAmount(*piVar2), 0.0 < fVar9)) {
                iVar3 = iVar3 + 1;
            }
            iVar6 = playerThingIdx;
            piVar2 = piVar2 + 1;
            iVar5 = iVar5 + -1;
        } while (iVar5 != 0);

        if (iVar3 < local_8) {
            iVar3 = 8;
            piVar2 = local_c;
            do {
                if (*piVar2 != 0) {
                    jkPlayer_playerInfos[playerThingIdx].aItems[*piVar2].state |= SITHINVENTORY_ITEM_FOUND;
                }
                piVar2 = piVar2 + 1;
                iVar3 = iVar3 + -1;
            } while (iVar3 != 0);
        }
        else {
            iVar5 = 0;
            piVar2 = local_c;
            do {
                if (iVar3 <= local_8) break;
                iVar6 = *piVar2;
                if ((iVar6 != 0) && (jkPlayer_aMultiParams[iVar6 + 100] < 1.0)) {
                    bIsMulti = bIsMulti + (int)sithPlayer_GetInvItemAmount(iVar6);
                    sithPlayer_SetInvItemAmount(iVar6,0.0);
                }
                iVar5 = iVar5 + 1;
                piVar2 = piVar2 + 1;
            } while (iVar5 < 8);

            iVar3 = 8;
            piVar2 = local_c;
            do {
                iVar5 = *piVar2;
                if ((iVar5 != 0) &&
                   (fVar9 = sithPlayer_GetInvItemAmount(iVar5), 0.0 < fVar9)) {
                    jkPlayer_playerInfos[playerThingIdx].aItems[iVar5].state |= SITHINVENTORY_ITEM_FOUND;
                }
                piVar2 = piVar2 + 1;
                iVar3 = iVar3 + -1;
            } while (iVar3 != 0);

        }
        local_c = local_c + -8;
        local_4 = local_4 + -1;
        if (local_c < jkPlayer_aMotsFpBins) {
            return bIsMulti;
        }
    } while( 1 );

    return bIsMulti;
}
