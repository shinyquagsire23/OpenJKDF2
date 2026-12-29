#include "jkSaber.h"

#include "World/jkPlayer.h"
#include "Engine/rdroid.h"
#include "Engine/rdPuppet.h"
#include "Engine/sithAnimClass.h"
#include "World/sithSoundClass.h"
#include "Gameplay/sithTime.h"
#include "World/sithSurface.h"
#include "Engine/sithPuppet.h"
#include "Dss/sithMulti.h"
#include "World/sithTemplate.h"
#include "World/sithModel.h"
#include "Engine/sithKeyFrame.h"
#include "World/sithSector.h"
#include "Engine/sithCollision.h"
#include "Main/jkSmack.h"
#include "General/stdString.h"

#include "jk.h"

// Custom RGB saber rendering state.
// These values are controlled by the saberrgb console command.
int jkSaber_rgbEnabled = 0;
int jkSaber_rgbDrawActive = 0;

float jkSaber_rgbRed = 1.0f;
float jkSaber_rgbGreen = 1.0f;
float jkSaber_rgbBlue = 1.0f;

#define JKSABER_EXTENDTIME (0.3000000)
#define JKSABER_LENGTHCHANGE (0.6000000)

void jkSaber_Startup()
{
}

void jkSaber_Shutdown()
{
}

void jkSaber_InitializeSaberInfo(SithThing *thing, char *material_side_fname, char *material_tip_fname, flex_t base_rad, flex_t tip_rad, flex_t len, SithThing *wall_sparks, SithThing *blood_sparks, SithThing *saber_sparks)
{
    if (!thing) return; // Added: Fix nullptr deref in Mots cutscenes

    flex_t length = 0.0;
    jkPlayerInfo* saberinfo = thing->playerInfo;
    if ( saberinfo->polylineThing.polyline )
    {
        length = saberinfo->polyline.length;
        rdThing_FreeEntry(&saberinfo->polylineThing);
        rdPolyline_FreeEntry(&saberinfo->polyline);
        saberinfo->polylineThing.polyline = 0;
    }

#ifdef DEBUG_QOL_CHEATS
    if (thing == sithPlayer_g_pLocalPlayerThing && !sithNet_isMulti) {
        //material_tip_fname = "saberpurple0.mat";
        //material_side_fname = "saberpurple1.mat";
    }
    if (thing == sithPlayer_g_pLocalPlayerThing) {
        //thing->jkFlags |= JKFLAG_DUALSABERS;
    }
#endif

    rdPolyline_FreeEntry(&saberinfo->polyline); // Added: fix memleak
    rdPolyline_NewEntry(&saberinfo->polyline, "Saber", material_side_fname, material_tip_fname, length, base_rad, tip_rad, RD_LIGHTMODE_4_UNK, 0, 0, 0.0);
    rdThing_NewEntry(&saberinfo->polylineThing, thing);
    rdThing_SetPolyline(&saberinfo->polylineThing, &saberinfo->polyline);
    saberinfo->wall_sparks = wall_sparks;
    saberinfo->blood_sparks = blood_sparks;
    saberinfo->saber_sparks = saber_sparks;
    saberinfo->length = len;
}

void jkSaber_PolylineRand(rdThing *thing)
{
    rdPolyline* line = thing->polyline;
    if ( line )
    {
        if ( !(jkPlayer_currentTickIdx & 0xF) )
            line->face.texVertOffset.y = 0.0;
        line->face.texVertOffset.y += (_frand() - 0.8) * 80.0;
    }
}

void jkSaber_Draw(rdMatrix34* posRotMat)
{
    if (playerThings[playerThingIdx].actorThing->jkFlags & JKFLAG_SABERON
        && playerThings[playerThingIdx].povModel.model3
        && playerThings[playerThingIdx].polylineThing.model3)
    {
        if (playerThings[playerThingIdx].povModel.rdFrameNum != rdroid_frameTrue)
        {
            rdPuppet_BuildJointMatrices(&playerThings[playerThingIdx].povModel, posRotMat);
        }

        jkSaber_PolylineRand(&playerThings[playerThingIdx].polylineThing);

        // Added: Mark the player's saber for custom RGB rendering.
        jkSaber_rgbDrawActive = jkSaber_rgbEnabled;

        // Right-hand saber
        rdThing_Draw(
            &playerThings[playerThingIdx].polylineThing,
            &playerThings[playerThingIdx].povModel.paJointMatrices[5]
        );

        // Added: Dual sabers
        if (playerThings[playerThingIdx].actorThing->jkFlags & JKFLAG_DUALSABERS)
        {
            // Left-hand saber
            rdThing_Draw(
                &playerThings[playerThingIdx].polylineThing,
                &playerThings[playerThingIdx].povModel.paJointMatrices[2]
            );
        }

        // Restore normal rendering for everything else.
        jkSaber_rgbDrawActive = 0;
    }
}

void jkSaber_UpdateLength(SithThing *thing)
{
    jkPlayerInfo* playerInfo = thing->playerInfo;
    if (!playerInfo )
    {
        thing->jkFlags &= ~JKFLAG_SABERON;
        return;
    }

    if (!(thing->jkFlags & JKFLAG_SABERON)) {
        playerInfo->polyline.length = 0;
        return; // Added: Wanted more logic in jkSaber_UpdateLength
    }

#if 0
    printf("Saber state: ");
    if (thing->jkFlags & JKFLAG_SABERON) {
        printf("ON ");
    }
    if (thing->jkFlags & JKFLAG_SABERDAMAGE) {
        printf("DAMAGE ");
    }
    if (thing->jkFlags & JKFLAG_SABEREXTEND) {
        printf("EXTEND ");
    }
    if (thing->jkFlags & JKFLAG_SABERRETRACT) {
        printf("RETRACT ");
    }
    if (thing->jkFlags & JKFLAG_DUALSABERS) {
        printf("DUALSABERS ");
    }
    if (thing->jkFlags & JKFLAG_SABERFORCEON) {
        printf("FORCEON ");
    }
    printf(" len=%f %f\n", playerInfo->polyline.length, thing->actorParams.timeLeftLengthChange);
#endif

    if (thing->flags & SITH_TF_DEAD || thing->type == SITH_THING_CORPSE)
    {
        thing->jkFlags |= JKFLAG_SABERRETRACT;
    }

    // Added: HACK fix a bug where the saber gets stuck extended.
    if ((thing->jkFlags & (JKFLAG_SABEREXTEND | JKFLAG_SABERRETRACT)) == (JKFLAG_SABEREXTEND | JKFLAG_SABERRETRACT))
    {
        thing->jkFlags &= ~JKFLAG_SABERRETRACT;
        playerInfo->polyline.length = 0;
    }

    if ( thing->jkFlags & JKFLAG_SABEREXTEND)
    {
        flex_t newLength = playerInfo->polyline.length + (sithTime_g_frameTimeFlex * JKSABER_EXTENDTIME);
        flex_t deltaLen = newLength / playerInfo->length;

        thing->jkFlags &= ~JKFLAG_SABERRETRACT;

        playerInfo->polyline.length = newLength;
        thing->actorParams.timeLeftLengthChange = deltaLen * JKSABER_LENGTHCHANGE;
        if (newLength >= playerInfo->length) // ? verify, IDA crapped out on this comparison
        {
            playerInfo->polyline.length = playerInfo->length;
            thing->actorParams.timeLeftLengthChange = JKSABER_LENGTHCHANGE;
            thing->jkFlags &= ~(JKFLAG_SABERRETRACT | JKFLAG_SABEREXTEND);
        }
    }
    else if ( thing->jkFlags & JKFLAG_SABERRETRACT )
    {
        flex_t newLength = playerInfo->polyline.length - (sithTime_g_frameTimeFlex * JKSABER_EXTENDTIME);
        flex_t deltaLen = newLength / playerInfo->length;

        thing->jkFlags &= ~JKFLAG_SABEREXTEND;

        playerInfo->polyline.length = newLength;
        thing->actorParams.timeLeftLengthChange = deltaLen * JKSABER_LENGTHCHANGE;
        if ( newLength <= 0.0 ) // ? verify, IDA crapped out on this comparison
        {
            playerInfo->polyline.length = 0.0;
            thing->jkFlags &= ~(JKFLAG_SABEREXTEND | JKFLAG_SABERRETRACT | JKFLAG_SABERON);
            thing->actorParams.timeLeftLengthChange = 0.0;
        }
    }
    else if (thing->jkFlags & JKFLAG_SABERFORCEON) // Used for starting a level with the saber on, ie DF2 lv4
    {
        playerInfo->polyline.length = playerInfo->length;
        thing->actorParams.timeLeftLengthChange = JKSABER_LENGTHCHANGE;
        thing->jkFlags &= ~(JKFLAG_SABERRETRACT | JKFLAG_SABEREXTEND);
        thing->jkFlags |= JKFLAG_SABERON;

        // Added? I think my RETRACT | EXTEND fix inavertently exposed a bug
        thing->jkFlags &= ~JKFLAG_SABERFORCEON;
    }

    if ( thing->pPuppetClass->aJoints[JOINTTYPE_PRIMARYWEAP] >= 0 )
    {
        jkSaber_UpdateCollision(thing, thing->pPuppetClass->aJoints[JOINTTYPE_PRIMARYWEAP], 0); // MOTS added: last arg
        if ( thing->jkFlags & JKFLAG_DUALSABERS )
        {
            if ( thing->pPuppetClass->aJoints[JOINTTYPE_SECONDARYWEAP] >= 0 )
                jkSaber_UpdateCollision(thing, thing->pPuppetClass->aJoints[JOINTTYPE_SECONDARYWEAP], 1); // MOTS added: last arg
        }
    }
}

// MOTS added: split into its own func
void  jkSaber_UpdateCollision2(SithThing *pPlayerThing,rdVector3 *pSaberPos,rdVector3 *pSaberDir,jkSaberCollide *pCollideInfo)
{
    SithSector *pSector;
    SithCollision *searchResult;
    SithThing *resultThing;
    rdVector3 local_54;
    rdVector3 local_3c;
    jkPlayerInfo *playerInfo;
    rdMatrix34 tmpMat;
    
    playerInfo = pPlayerThing->playerInfo;
    pSector = sithCollision_FindSectorInRadius(pPlayerThing->sector,&pPlayerThing->position,pSaberPos,0.0);
    if (!pSector) {
        return;
    }
    sithCollision_SearchForCollisions(pSector,pPlayerThing,pSaberPos,pSaberDir,pCollideInfo->bladeLength,0.0,0);
    

    SithSector* pSectorIter = pSector;
    while (1) 
    {
        searchResult = sithCollision_PopStack();
        if (!searchResult)
            break;

        if (searchResult->type & SITHCOLLISION_ADJOINCROSS)
        {
            pSectorIter = searchResult->surface->pAdjoin->sector;
        }
        else if (searchResult->type & SITHCOLLISION_THING) 
        {
            rdVector_Copy3(&local_54, pSaberPos);
            rdVector_ScaleAdd3Acc(&local_54, pSaberDir, searchResult->distance);

            resultThing = searchResult->pThingCollided;

            if ( resultThing->type == SITH_THING_ITEM || resultThing->type == SITH_THING_EXPLOSION || resultThing->type == SITH_THING_PARTICLE )
            {
                continue;
            }
            if (resultThing->actorParams.flags & SITH_AF_DROID 
                || resultThing->type != SITH_THING_ACTOR && resultThing->type != SITH_THING_PLAYER )
            {
                jkSaber_SpawnSparks(playerInfo, &local_54, pSectorIter, SPARKTYPE_WALL);
            }
            if ( pCollideInfo->numDamagedThings == 6 )
            {
                break;
            }

            int foundIdx = 0;
            for (foundIdx = 0; foundIdx < pCollideInfo->numDamagedThings; foundIdx++ )
            {
                if ( searchResult->pThingCollided == pCollideInfo->damagedThings[foundIdx] )
                    break;
            }

            if ( foundIdx < pCollideInfo->numDamagedThings )
            {
                break;
            }

            if ( resultThing->type != SITH_THING_ACTOR 
                 && resultThing->type != SITH_THING_PLAYER 
                 || !(resultThing->actorParams.flags & SITH_AF_BLEEDS) )
            {
                jkSaber_SpawnSparks(playerInfo, &local_54, pSectorIter, SPARKTYPE_BLOOD);

                sithThing_DamageThing(searchResult->pThingCollided, pPlayerThing, pCollideInfo->damage, SITH_DAMAGE_SABER);
                pCollideInfo->damagedThings[pCollideInfo->numDamagedThings++] = searchResult->pThingCollided;
                break;
            }

            // TODO is this a vector func?
            rdVector_Sub3(&local_3c, &local_54, &resultThing->position);
            rdVector_Normalize3Acc(&local_3c);
            rdMatrix_Copy34(&tmpMat, &resultThing->orient);
            if ( resultThing->type == SITH_THING_ACTOR || resultThing->type == SITH_THING_PLAYER )
                rdMatrix_PreRotate34(&tmpMat, &resultThing->actorParams.headPYR);
                
            // TODO: is this a vector func?
            rdVector3 v52 = tmpMat.lvec;
            rdVector_Normalize3Acc(&v52);
            if ( rdVector_Dot3(&v52, &local_3c) >= resultThing->actorParams.fov
              && (_frand() < resultThing->actorParams.chance) )
            {
                if (!(pPlayerThing->actorParams.flags & SITH_AF_INVISIBLE)) // verify
                {
                    sithSoundClass_PlayModeRandom(pPlayerThing, SITH_SC_DEFLECTED);

                    if ( _frand() >= 0.5 )
                        sithPuppet_PlayMode(resultThing, SITH_ANIM_BLOCK2, 0);
                    else
                        sithPuppet_PlayMode(resultThing, SITH_ANIM_BLOCK, 0);

                    jkSaber_SpawnSparks(playerInfo, &local_54, pSectorIter, SPARKTYPE_SABER);

                    sithCog_ThingSendMessage(resultThing, 0, SITH_MESSAGE_BLOCKED);
                    pCollideInfo->damagedThings[pCollideInfo->numDamagedThings++] = searchResult->pThingCollided;
                    break;
                }
            }

            jkSaber_SpawnSparks(playerInfo, &local_54, pSectorIter, SPARKTYPE_BLOOD);

            sithThing_DamageThing(resultThing, pPlayerThing, pCollideInfo->damage, SITH_DAMAGE_SABER);
            pCollideInfo->damagedThings[pCollideInfo->numDamagedThings++] = searchResult->pThingCollided;
            break;
        }
        else if (searchResult->type & SITHCOLLISION_WORLD)
        {
            rdVector_Copy3(&local_54, pSaberPos);
            rdVector_ScaleAdd3Acc(&local_54, pSaberDir, searchResult->distance - 0.001);
            
            jkSaber_SpawnSparks(playerInfo, &local_54, pSectorIter, SPARKTYPE_WALL);

            if ( pCollideInfo->numDamagedSurfaces < 6 )
            {
                int surfaceNum = 0;
                for ( surfaceNum = 0; surfaceNum < pCollideInfo->numDamagedSurfaces; surfaceNum++ )
                {
                    if ( searchResult->surface == pCollideInfo->damagedSurfaces[surfaceNum] )
                        break;
                }
                if ( surfaceNum >= pCollideInfo->numDamagedSurfaces )
                {
                    sithSurface_HandleThingImpact(searchResult->surface, pPlayerThing, pCollideInfo->damage, SITH_DAMAGE_SABER);
                    pCollideInfo->damagedSurfaces[pCollideInfo->numDamagedSurfaces++] = searchResult->surface;
                }
            }
            break;
        }
    }
    sithCollision_DecreaseStackLevel();
}

// MOTS altered: interpolation and multiple blades
void jkSaber_UpdateCollision(SithThing *player, int joint, int bSecondary)
{
    jkPlayerInfo *playerInfo; // ebx
    rdVector3 a2a;
    rdMatrix34 jointMat;
    rdVector3 jointPos;
    rdMatrix34 matrix;
    rdMatrix34 tmpMat;
    rdMatrix34 lastJointMat;
    rdVector3 lerpSaberDir;
    rdVector3 lerpSaberPos;
    rdVector3 lerpPosDelta;
    rdVector3 lerpDirDelta;
    rdMatrix34 *pWhichLastJointMat;

    playerInfo = player->playerInfo;

    rdMatrix_Copy34(&matrix, &player->orient);
    rdVector_Copy3(&matrix.scale, &player->position);
    // Altered: several physics steps can share one draw. Refresh the swinging
    // player's pose before testing the primary blade. Both hands use that pose.
    if ( jkSmack_GetCurrentGuiState() == 6
      || (!bSecondary && (player->jkFlags & JKFLAG_SABERDAMAGE)
          && playerInfo->saberCollideInfo.field_1A4) ) {
        rdPuppet_BuildJointMatrices(&player->renderData, &matrix);
    }

    if ( !rdModel3_GetMeshMatrix(&player->renderData, &matrix, joint, &jointMat) )
        return;

    rdVector_Copy3(&player->actorParams.saberBladePos, &jointMat.scale);
    rdVector_ScaleAdd3Acc(&player->actorParams.saberBladePos, &jointMat.lvec, playerInfo->polyline.length);

    if ( player->jkFlags & JKFLAG_40 )
    {
        player->jkFlags &= ~JKFLAG_40;
        playerInfo->saberCollideInfo.numDamagedThings = 0;
        playerInfo->saberCollideInfo.numDamagedSurfaces = 0;
    }
    if ( !(player->jkFlags & JKFLAG_SABERDAMAGE) )
        return;
    if ( !playerInfo->saberCollideInfo.field_1A4 )
        return;
    
    // Always do ticked saber collision
#ifndef QOL_IMPROVEMENTS
    if (!Main_bMotsCompat) {
        jkSaber_UpdateCollision2(player,&jointMat.scale, &jointMat.lvec, &playerInfo->saberCollideInfo);
        return;
    }
#endif
    
    // MOTS added: interpolation at low FPS
    // This ensures that saber collision is *at least* 20fps-quality,
    // Added: QoL modified to be at least 30fps-quality collisions for DSi
#ifdef QOL_IMPROVEMENTS
    const flex_t saberMinDelta = 0.032; // 30FPS-ish
#else
    const flex_t saberMinDelta = 0.05; // 20FPS
#endif
    rdVector_Copy3(&jointPos, &jointMat.scale);
    rdVector_Copy3(&a2a, &jointMat.lvec);
    if (sithTime_g_frameTimeFlex > saberMinDelta && playerInfo->bHasLastJointMat) 
    {
        pWhichLastJointMat = &playerInfo->lastSaberJointMat;
        if (bSecondary != 0) {
            pWhichLastJointMat = &playerInfo->lastSecondarySaberJointMat;
        }
        flex_t fVar1 = sithTime_g_fps * saberMinDelta;
        rdMatrix_Copy34(&lastJointMat, pWhichLastJointMat);

        rdVector_Sub3(&lerpPosDelta, &jointMat.scale, &lastJointMat.scale);
        rdVector_Sub3(&lerpDirDelta, &jointMat.lvec, &lastJointMat.lvec);
        flex_t stepAmount = fVar1;

        // This will step 0 times at 20fps, once at 10fps, twice at 5fps, etc
        for (; fVar1 < 1.0; fVar1 += stepAmount) {
            rdVector_Copy3(&lerpSaberPos, &lastJointMat.scale);
            rdVector_ScaleAdd3Acc(&lerpSaberPos, &lerpPosDelta, fVar1);

            rdVector_Copy3(&lerpSaberDir, &lastJointMat.lvec);
            rdVector_ScaleAdd3Acc(&lerpSaberDir, &lerpDirDelta, fVar1);

            jkSaber_UpdateCollision2(player,&lerpSaberPos,&lerpSaberDir,&playerInfo->saberCollideInfo);
        }
    }
    jkSaber_UpdateCollision2(player,&jointPos,&a2a,&playerInfo->saberCollideInfo);
    pWhichLastJointMat = &playerInfo->lastSaberJointMat;
    if (bSecondary != 0) {
        pWhichLastJointMat = &playerInfo->lastSecondarySaberJointMat;
    }

    // Store the joint matrix so we can get a delta for the next frame
    rdMatrix_Copy34(pWhichLastJointMat, &jointMat);
    playerInfo->bHasLastJointMat = 1;
}

void jkSaber_SpawnSparks(jkPlayerInfo *pPlayerInfo, rdVector3 *pPos, SithSector *psector, int sparkType)
{
    SithThing *pCreateThingTemplate; // eax
    SithThing *pSpawned; // eax

    if ( sithTime_g_msecGameTime < pPlayerInfo->lastSparkSpawnMs + 200 )
        return;

    if ( sparkType == SPARKTYPE_BLOOD )
    {
        pCreateThingTemplate = pPlayerInfo->blood_sparks;
    }
    else if ( sparkType == SPARKTYPE_SABER )
    {
        pCreateThingTemplate = pPlayerInfo->saber_sparks;
    }
    else // SPARKTYPE_WALL
    {
        pCreateThingTemplate = pPlayerInfo->wall_sparks;
    }
    if ( pCreateThingTemplate )
    {
        pSpawned = sithThing_CreateThingAtPos(pCreateThingTemplate, pPos, &rdroid_identMatrix34, psector, 0);
        if ( pSpawned )
        {
            pSpawned->pParent = pPlayerInfo->actorThing;
            pPlayerInfo->lastSparkSpawnMs = sithTime_g_msecGameTime;
            pSpawned->parentSignature = pPlayerInfo->actorThing->signature;
        }
    }
}

// MOTS altered
void jkSaber_Enable(SithThing *pThing, flex_t damage, flex_t bladeLength, flex_t stunDelay)
{
    if (!pThing || !pThing->playerInfo) return; // MOTS added

    pThing->playerInfo->saberCollideInfo.damage = damage;
    pThing->playerInfo->saberCollideInfo.bladeLength = bladeLength;
    pThing->playerInfo->saberCollideInfo.stunDelay = stunDelay;
    pThing->playerInfo->saberCollideInfo.field_1A4 = 1;
    pThing->playerInfo->saberCollideInfo.numDamagedThings = 0;
    pThing->playerInfo->saberCollideInfo.numDamagedSurfaces = 0;

    _memset(pThing->playerInfo->saberCollideInfo.damagedThings, 0, sizeof(pThing->playerInfo->saberCollideInfo.damagedThings));
    _memset(pThing->playerInfo->saberCollideInfo.damagedSurfaces, 0, sizeof(pThing->playerInfo->saberCollideInfo.damagedSurfaces));
    
    pThing->playerInfo->lastSparkSpawnMs = 0;

#ifdef JKM_SABER
    pThing->playerInfo->bHasLastJointMat = 0; // MOTS added
#endif
}

// MOTS altered
void jkSaber_Disable(SithThing *player)
{
    //MOTS added:
    if (!player || !player->playerInfo) return;

    player->playerInfo->saberCollideInfo.field_1A4 = 0;
#ifdef JKM_SABER
    player->playerInfo->bHasLastJointMat = 0; // MOTS added
#endif
}