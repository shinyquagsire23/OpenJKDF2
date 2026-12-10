#include "sithDSSThing.h"

#include "Cog/sithCog.h"
#include "Gameplay/sithPlayer.h"
#include "World/sithSoundClass.h"
#include "Devices/sithSoundMixer.h"
#include "World/sithSurface.h"
#include "Devices/sithSound.h"
#include "Engine/sithKeyFrame.h"
#include "Dss/sithMulti.h"
#include "World/sithThing.h"
#include "World/sithSector.h"
#include "World/sithActor.h"
#include "Engine/sithPuppet.h"
#include "World/sithModel.h"
#include "World/sithTemplate.h"
#include "World/sithItem.h"
#include "World/sithWeapon.h"
#include "World/sithTrackThing.h"
#include "Devices/sithComm.h"
#include "stdPlatform.h"
#include "jk.h"
#include <string.h>

// Added: dynamic peer-created thing GUIDs (upper 16 bits != 0) whose removal
// arrived before their DSS_CREATETHING. Kept in a single static ring-buffer
// helper so callers only need reset/slot-forget hooks.
//   op 0: reset all entries
//   op 1: forget entries created by playerNum (guid >> 16 == playerNum + 1)
//   op 2: record removed dynamic guid (flag: 1 = taken only, 0 = hard destroy)
//   op 3: check whether guid was already removed (flag: bRespawns)
static int sithDSSThing_RemovedGuidOp(int op, int32_t guid, int flag)
{
    enum { SITH_REMOVED_GUID_CAP = 64 };
    static int32_t s_guids[SITH_REMOVED_GUID_CAP];
    static uint8_t s_takenOnly[SITH_REMOVED_GUID_CAP];
    static int s_next = 0;

    if ( op == 0 )
    {
        for (int i = 0; i < SITH_REMOVED_GUID_CAP; i++)
        {
            s_guids[i] = 0;
            s_takenOnly[i] = 0;
        }
        s_next = 0;
        return 0;
    }

    if ( op == 1 )
    {
        if ( guid < 0 )
            return 0;
        uint32_t prefix = (uint32_t)(guid + 1);
        for (int i = 0; i < SITH_REMOVED_GUID_CAP; i++)
        {
            if ( s_guids[i] && (((uint32_t)s_guids[i] >> 16) == prefix) )
            {
                s_guids[i] = 0;
                s_takenOnly[i] = 0;
            }
        }
        return 0;
    }

    if ( (((uint32_t)guid >> 16) - 1u) >= (uint32_t)JKPLAYER_NUM_INFOS )
        return 0;

    if ( op == 2 )
    {
        for (int i = 0; i < SITH_REMOVED_GUID_CAP; i++)
        {
            if ( s_guids[i] == guid )
            {
                if ( !flag )
                    s_takenOnly[i] = 0;
                return 1;
            }
        }
        s_guids[s_next] = guid;
        s_takenOnly[s_next] = (uint8_t)(flag != 0);
        s_next = (s_next + 1) % SITH_REMOVED_GUID_CAP;
        return 1;
    }

    if ( op == 3 )
    {
        for (int i = 0; i < SITH_REMOVED_GUID_CAP; i++)
        {
            if ( s_guids[i] == guid )
            {
                // Keep the marker until normal eviction or a slot reset.
                // More than one copy of a create packet can arrive late.
                return !s_takenOnly[i] || !flag;
            }
        }
        return 0;
    }

    return 0;
}

// The host can receive a pickup request before the creator's packet. Keep
// only the original request fields, and recheck the item and player at create.
typedef struct sithPendingTake
{
    int32_t guid;
    int32_t actorGuid;
    uint32_t sender;
    uint32_t receivedMs;
    int senderSlot;
    int kind;
} sithPendingTake;

enum { SITH_PENDING_TAKE_CAP = 64, SITH_PENDING_TAKE_MS = 5000 };
static sithPendingTake sithDSSThing_pendingTakes[SITH_PENDING_TAKE_CAP];
static unsigned int sithDSSThing_nextPendingTake;

static void sithDSSThing_QueueTake(const SithMessage *msg)
{
    int32_t guid = msg->pktData[0];
    int32_t actorGuid = msg->pktData[1];
    if ((((uint32_t)guid >> 16) - 1u) >= JKPLAYER_NUM_INFOS)
        return;

    uint32_t senderSlot = sithPlayer_GetPlayerNum(msg->netMsg.idx);
    if (senderSlot >= JKPLAYER_NUM_INFOS || !(jkPlayer_playerInfos[senderSlot].flags & 1))
        return;

    if (msg->netMsg.cogMsgId == DSS_TAKEITEM1)
    {
        SithThing *player = jkPlayer_playerInfos[senderSlot].pLocalPlayer;
        if (!(Main_bMotsCompat && actorGuid == -1) && (!player || player->guid != actorGuid))
            return;
    }
    else if (msg->netMsg.idx != (uint32_t)sithNet_serverNetId)
        return;

    const uint32_t now = stdPlatform_GetTimeMsec();
    sithPendingTake *entry = NULL;
    for (size_t i = 0; i < SITH_PENDING_TAKE_CAP; ++i)
    {
        if (sithDSSThing_pendingTakes[i].guid == guid)
        {
            if (now - sithDSSThing_pendingTakes[i].receivedMs <= SITH_PENDING_TAKE_MS)
                return;
            entry = &sithDSSThing_pendingTakes[i];
            break;
        }
    }
    if (!entry)
        entry = &sithDSSThing_pendingTakes[sithDSSThing_nextPendingTake++ % SITH_PENDING_TAKE_CAP];
    entry->guid = guid;
    entry->actorGuid = actorGuid;
    entry->sender = msg->netMsg.idx;
    entry->senderSlot = (int)senderSlot;
    entry->receivedMs = now;
    entry->kind = msg->netMsg.cogMsgId;
}

static void sithDSSThing_ApplyPendingTake(SithThing *item)
{
    for (size_t i = 0; i < SITH_PENDING_TAKE_CAP; ++i)
    {
        sithPendingTake *entry = &sithDSSThing_pendingTakes[i];
        if (!entry->guid || entry->guid != item->guid)
            continue;
        sithPendingTake take = *entry;
        entry->guid = 0;
        if (item->type != SITH_THING_ITEM || (item->flags & (SITH_TF_DISABLED | SITH_TF_DESTROYED))
            || stdPlatform_GetTimeMsec() - take.receivedMs > SITH_PENDING_TAKE_MS
            || !(jkPlayer_playerInfos[take.senderSlot].flags & 1)
            || jkPlayer_playerInfos[take.senderSlot].playerNetId != take.sender)
            return;
        if (take.kind == DSS_TAKEITEM1)
        {
            SithThing *player = jkPlayer_playerInfos[take.senderSlot].pLocalPlayer;
            if (!sithNet_isServer || (!(Main_bMotsCompat && take.actorGuid == -1)
                && (!player || player->guid != take.actorGuid)))
                return;
        }
        else if (sithNet_isServer || take.sender != (uint32_t)sithNet_serverNetId)
            return;

        SithMessage msg = {0};
        msg.netMsg.idx = take.sender;
        msg.netMsg.cogMsgId = take.kind;
        msg.netMsg.msg_size = 8;
        msg.pktData[0] = take.guid;
        msg.pktData[1] = take.actorGuid;
        sithDSSThing_ProcessTake(&msg);
        return;
    }
}

void sithDSSThing_ResetRemovedGuids(void)
{
    sithDSSThing_RemovedGuidOp(0, 0, 0);
    memset(sithDSSThing_pendingTakes, 0, sizeof(sithDSSThing_pendingTakes));
    sithDSSThing_nextPendingTake = 0;
}

void sithDSSThing_ForgetRemovedGuidsForSlot(int playerNum)
{
    sithDSSThing_RemovedGuidOp(1, playerNum, 0);
    for (size_t i = 0; i < SITH_PENDING_TAKE_CAP; ++i)
    {
        sithPendingTake *entry = &sithDSSThing_pendingTakes[i];
        if (entry->senderSlot == playerNum || ((uint32_t)entry->guid >> 16) == (uint32_t)playerNum + 1u)
            entry->guid = 0;
    }
}

void sithDSSThing_Pos(SithThing *pThing, int toID, int dpFlags)
{
    rdVector3 orient; // [esp+4h] [ebp-Ch] BYREF

    NETMSG_START;

    if ( pThing && pThing->type && pThing->sector && MOTS_ONLY_COND(!(pThing->physicsParams.flags & SITH_PF_4000000)))
    {
        SithSector* pSector = pThing->sector;
        NETMSG_PUSHS32(pThing->guid);
        NETMSG_PUSHU16(pThing->attach_flags);
        NETMSG_PUSHS16(pSector->id);
        NETMSG_PUSHVEC3(pThing->position);
        rdMatrix_ExtractAngles34(&pThing->orient, &orient);
        NETMSG_PUSHF32(orient.x);
        NETMSG_PUSHF32(orient.y);
        NETMSG_PUSHF32(orient.z);

        if ( pThing->moveType == SITH_MT_PHYSICS )
        {
            NETMSG_PUSHU32(pThing->physicsParams.flags);
            NETMSG_PUSHVEC3(pThing->physicsParams.vel);
            if ( !pThing->attach_flags )
            {
                NETMSG_PUSHVEC3(pThing->physicsParams.angularVelocity);
            }
        }
        if ( pThing->type == SITH_THING_PLAYER )
            NETMSG_PUSHF32(pThing->actorParams.headPYR.x);

        NETMSG_END(DSS_THINGPOS);

        sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, toID, 255, dpFlags);
    }
}

int sithDSSThing_ProcessPos(SithMessage *pMsg)
{
    rdVector3 lookTmp; // [esp+10h] [ebp-18h] BYREF
    rdVector3 pos; // [esp+1Ch] [ebp-Ch] BYREF

    if ( !sithWorld_g_pCurrentWorld )
        return 0;

    NETMSG_IN_START(pMsg);

    int guid = NETMSG_POPS32();

    SithThing* pThing = sithThing_GetGuidThing(guid);
    //printf("sithDSSThing_ProcessPos %x %x\n", guid, pThing->controlType);
    if ( !pThing || pThing->type == SITH_THING_FREE || !pThing->sector )
        return 0;
    uint16_t attach_flags = NETMSG_POPU16();
    if ( !attach_flags && pThing->attach_flags )
        sithThing_DetachThing(pThing);

    // TODO attach flags not set??

    int16_t sectorIdx = NETMSG_POPS16();
    SithSector* pSector = sithSector_GetPtrFromIdx(sectorIdx);
    if ( !pSector )
        return 0;

    pos = NETMSG_POPVEC3();
    lookTmp = NETMSG_POPVEC3();

    rdMatrix_BuildRotate34(&pThing->orient, &lookTmp);
    if ( pThing->moveType == SITH_MT_PHYSICS )
    {
        pThing->physicsParams.flags = NETMSG_POPU32();

        pThing->physicsParams.vel = NETMSG_POPVEC3();
        if ( attach_flags )
        {
            rdVector_Zero3(&pThing->physicsParams.angularVelocity);
        }
        else
        {
            pThing->physicsParams.angularVelocity = NETMSG_POPVEC3();
        }
        sithDSSThing_MoveToPos(pThing, &pos, pSector);
    }
    else
    {
        pThing->position = pos;
        sithThing_SetSector(pThing, pSector, 0);
    }
    if ( pThing->type == SITH_THING_PLAYER )
    {
        rdVector_Zero3(&lookTmp);
        lookTmp.x = NETMSG_POPF32();
        sithActor_SetHeadPYR(pThing, &lookTmp);
    }

    return 1;
}

// MoTS altered
void sithDSSThing_UpdateState(SithThing *pThing, int toID, int outstream)
{
    NETMSG_START;

#if 0
    if (!pThing) {
        jk_printf("OpenJKDF2 WARN: Thing NULL, not synced.\n");
        return;
    }
    if (!pThing->type) {
        jk_printf("OpenJKDF2 WARN: Thing type 0, not synced.\n");
    }
    if (!pThing->sector) {
        jk_printf("OpenJKDF2 WARN: Thing sector NULL, not synced.\n");
    }
    if (!sithThing_ValidateThingPointer(pThing)) {
        jk_printf("OpenJKDF2 WARN: Thing not syncable?\n");
    }
#endif

    if (!pThing || !pThing->type || !pThing->sector || !sithThing_ValidateThingPointer(pThing) || MOTS_ONLY_FLAG(pThing->physicsParams.flags & SITH_PF_4000000))
        return;

    NETMSG_PUSHS32(pThing->guid);
    NETMSG_PUSHS32(pThing->jkFlags);
    NETMSG_PUSHS32(pThing->msecLifeLeft);
    NETMSG_PUSHS16(pThing->sector->id);
    NETMSG_PUSHS16(pThing->collide);
    NETMSG_PUSHVEC3(pThing->position);
    NETMSG_PUSHS32(pThing->flags);
    NETMSG_PUSHS32(pThing->renderData.curGeoMode);

    if ( pThing->pPuppetClass )
    {
        NETMSG_PUSHS16(pThing->puppet->field_0);
        NETMSG_PUSHS16(pThing->puppet->field_4);
    }
    NETMSG_PUSHS32(pThing->light);
    switch ( pThing->type )
    {
        case SITH_THING_ACTOR:
        case SITH_THING_CORPSE:
        case SITH_THING_PLAYER:
            NETMSG_PUSHS32(pThing->actorParams.flags);
            break;
        case SITH_THING_WEAPON:
            NETMSG_PUSHS32(pThing->weaponParams.flags);
            break;
        case SITH_THING_ITEM:
            NETMSG_PUSHS32(pThing->itemParams.flags);
            if (pThing->itemParams.flags & SITH_ITEM_BACKPACK)
            {
                NETMSG_PUSHS16(pThing->itemParams.numBins);
                for (int i = 0; i < pThing->itemParams.numBins; i++)
                {
                    NETMSG_PUSHS16(pThing->itemParams.contents[i].binIdx);
                    NETMSG_PUSHF32(pThing->itemParams.contents[i].value);
                }
            }
            break;
        default:
            break;
    }
    if ( pThing->moveType == SITH_MT_PHYSICS )
        NETMSG_PUSHS32(pThing->physicsParams.flags);

    NETMSG_END(DSS_SYNCTHING);

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, toID, outstream, 1);
}

// MOTS altered
int sithDSSThing_ProcessStateUpdate(SithMessage *pMsg)
{
    NETMSG_IN_START(pMsg);

    int id = NETMSG_POPS32();
    SithThing* pThing = sithThing_GetGuidThing(id);
    if ( !pThing )
    {
        // Added: if a destruction state sync arrives before DSS_CREATETHING
        // for a dynamic thing, remember the GUID so the late create drops it.
        if ( (((uint32_t)id >> 16) - 1u) < (uint32_t)JKPLAYER_NUM_INFOS && pMsg->netMsg.msg_size >= 32 )
        {
            (void)NETMSG_POPS32();
            (void)NETMSG_POPS32();
            (void)NETMSG_POPS16();
            (void)NETMSG_POPS16();
            (void)NETMSG_POPVEC3();
            uint32_t wireFlags = NETMSG_POPU32();
            if ( wireFlags & SITH_TF_DESTROYED )
                sithDSSThing_RemovedGuidOp(2, id, 0);
        }
        return 0;
    }

    // 1 for multiplayer hackfix:
#if 0
    // Added: why is this needed???
    if (!pThing->controlType && pThing->type) {
        jk_printf("OpenJKDF2 WARN: id %08x pThing->controlType 0, using pThing->type %u\n", id, pThing->type);
        pThing->controlType = pThing->type;
    }
    if (pThing->controlType && !pThing->type) {
        jk_printf("OpenJKDF2 WARN: id %08x pThing->type 0, using pThing->controlType %u\n", id, pThing->controlType);
        pThing->type = pThing->controlType;
    }
#endif

    if ( pThing->type == SITH_THING_FREE )
        return 0;
    // Added: never allow a late/duplicate DSS_SYNCTHING (e.g. kyle.cog's second
    // SetCollideType sync or CreateBackpack's state sync) to overwrite and clear
    // SITH_TF_DESTROYED, resurrecting a taken or expired pickup.
    if ( pThing->flags & SITH_TF_DESTROYED )
        return 0;
    if ( !pThing->sector )
        return 0;
    pThing->jkFlags = NETMSG_POPS32();
    pThing->msecLifeLeft = NETMSG_POPS32();
    SithSector* pSector = sithSector_GetPtrFromIdx(NETMSG_POPS16());
    if ( !pSector )
        return 0;
    pThing->collide = NETMSG_POPS16();
    pThing->position = NETMSG_POPVEC3();
    sithThing_SetSector(pThing, pSector, 0);

    uint32_t flags = NETMSG_POPS32();
    if ( pThing->type == SITH_THING_PLAYER && (pThing->flags & SITH_TF_DEAD) && !(flags & SITH_TF_DEAD) && MOTS_ONLY_COND(pThing != sithPlayer_g_pLocalPlayerThing))
        sithPlayer_debug_loadauto(pThing);
    
    // Lol, anticheat?
    if ( (pThing->flags & SITH_TF_INVULN) != 0 )
        flags |= SITH_TF_INVULN;
    else
        flags &= ~SITH_TF_INVULN;

    // MoTS added
    if (Main_bMotsCompat)
    {
        if ((pThing->flags & SITH_TF_DISABLED)
            && !(flags & SITH_TF_DISABLED) 
            && pThing->type == SITH_THING_ITEM 
            && sithNet_isMulti 
            && !sithNet_isServer
            && pThing->itemParams.respawnFactor != 0 
            && pThing->itemParams.flags & SITH_ITEM_RESPAWN_MP) {
            sithCog_ThingSendMessage(pThing, pThing, SITH_MESSAGE_RESPAWN);
        }
    }

    SithPuppetClass* pAnimclass = pThing->pPuppetClass;
    pThing->flags = flags;
    if ( pThing->type == SITH_THING_ITEM && pThing->msecLifeLeft > 0 && !(flags & SITH_TF_DESTROYED) )
        pThing->itemParams.field_1E = 0;
    pThing->renderData.curGeoMode = (rdGeoMode_t)NETMSG_POPS32();
    if ( pAnimclass )
    {
        sithPuppet_SetArmedMode(pThing, NETMSG_POPS16());
        sithPuppet_SetMoveMode(pThing, NETMSG_POPS16());
    }

    pThing->light = NETMSG_POPF32();

    switch ( pThing->type )
    {
        case SITH_THING_ACTOR:
        case SITH_THING_CORPSE:
        case SITH_THING_PLAYER:
            pThing->actorParams.flags = NETMSG_POPS32();
            break;
        case SITH_THING_WEAPON:
            pThing->weaponParams.flags = NETMSG_POPS32();
            break;
        case SITH_THING_ITEM:
        {
            const uint32_t itemFlags = NETMSG_POPS32();
            if (itemFlags & SITH_ITEM_BACKPACK)
            {
                // Added: bounds checking
                int numBins = NETMSG_POPS16();
                if (numBins < 0 || numBins > (int)(sizeof(pThing->itemParams.contents) / sizeof(pThing->itemParams.contents[0])))
                    return 0;
                pThing->itemParams.numBins = numBins;
                for (int i = 0; i < pThing->itemParams.numBins; i++)
                {
                    pThing->itemParams.contents[i].binIdx = NETMSG_POPS16();
                    pThing->itemParams.contents[i].value = NETMSG_POPF32();
                }
            }
            pThing->itemParams.flags = itemFlags;
            break;
        }
        default:
            break;
    }

    if ( pThing->moveType == SITH_MT_PHYSICS )
        pThing->physicsParams.flags = NETMSG_POPS32();

    return 1;
}

void sithDSSThing_PlaySound(SithThing *pThing, rdVector3 *pPos, sithSound *hSnd, flex32_t volume, flex32_t pan, int playflags, int guid, int idTo, int outstream)
{
    NETMSG_START;

    NETMSG_PUSHU32(playflags);
    NETMSG_PUSHF32(volume);
    NETMSG_PUSHF32(pan);
    NETMSG_PUSHU16(hSnd->id);
    if ( (playflags & SITHSOUNDFLAG_FOLLOWSTHING) == 0 )
    {
        if ( (playflags & SITHSOUNDFLAG_ABSOLUTE) != 0 )
        {
            NETMSG_PUSHVEC3(*pPos);
        }
    }
    else
    {
        NETMSG_PUSHS32(pThing->guid);
    }
    NETMSG_PUSHU32(guid);
    
    NETMSG_END(DSS_PLAYSOUND);
    
    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, idTo, outstream, 0);
}

int sithDSSThing_ProcessPlaySound(SithMessage *pMsg)
{
    sithPlayingSound* out = NULL;

    NETMSG_IN_START(pMsg);

    int flags = NETMSG_POPU32();
    flex32_t volume = NETMSG_POPF32();
    flex32_t a5 = NETMSG_POPF32();
    int16_t soundIdx = NETMSG_POPS16();
    sithSound* sound = sithSound_GetFromIdx(soundIdx);

    if (!sound)
        return 0;

    if ( (flags & SITHSOUNDFLAG_FOLLOWSTHING) == 0 )
    {
        if ( (flags & SITHSOUNDFLAG_ABSOLUTE) != 0 )
        {
            rdVector3 pos = NETMSG_POPVEC3();
            out = sithSoundMixer_PlaySoundPos(sound, &pos, 0, 1.0, volume, a5, flags);
        }
        else
        {
            out = sithSoundMixer_PlaySound(sound, volume, a5, flags);
        }
    }
    else
    {
        SithThing* thing = sithThing_GetGuidThing(NETMSG_POPS32());
        if ( !thing )
            return 0;
        out = sithSoundMixer_PlaySoundThing(sound, thing, 1.0, volume, a5, flags);
    }

    if ( out )
        out->refid = NETMSG_POPU32();

    return 1;
}

void sithDSSThing_PlaySoundMode(SithThing *pThing, int16_t mode, int channel, flex32_t a4)
{
    NETMSG_START;

    NETMSG_PUSHS32(pThing->guid);
    NETMSG_PUSHS32(channel);
    NETMSG_PUSHF32(a4);
    NETMSG_PUSHS16(mode);

    NETMSG_END(DSS_PLAYSOUNDMODE);

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, -1, 255, 0);
}

int sithDSSThing_ProcessPlaySoundMode(SithMessage *pMsg)
{
    sithPlayingSound *v6; // eax

    NETMSG_IN_START(pMsg);

    SithThing* pThing = sithThing_GetGuidThing(NETMSG_POPS32());
    if (!pThing)
        return 0;
    
    int v4 = NETMSG_POPS32();
    flex32_t v3 = NETMSG_POPF32();
    int16_t idk = NETMSG_POPS16();

    if ( v3 >= 0.0 )
        v6 = sithSoundClass_PlayMode(pThing, idk, v3);
    else
        v6 = sithSoundClass_PlayModeRandom(pThing, idk);
    if ( v6 )
        v6->refid = v4;
    return 1;
}

void sithDSSThing_PlayKey(SithThing *pThing, rdKeyframe *pKey, int flags, int16_t lo, int trackGUID, int idTo, int outstream)
{
    NETMSG_START;

    NETMSG_PUSHS32(pThing->guid);
    NETMSG_PUSHS32(pKey->id);
    NETMSG_PUSHS16(lo);
    NETMSG_PUSHS32(flags);
    NETMSG_PUSHS32(trackGUID);

    NETMSG_END(DSS_PLAYKEY);

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, idTo, outstream, 0);
}

int sithDSSThing_ProcessPlayKey(SithMessage *pMsg)
{
    NETMSG_IN_START(pMsg);

    SithThing* pThing = sithThing_GetGuidThing(NETMSG_POPS32());
    if ( pThing )
    {
        if ( pThing->renderData.puppet )
        {
            rdKeyframe* pKeyframe = sithKeyFrame_GetByIdx(NETMSG_POPS32());
            if ( pKeyframe )
            {
                int arg1 = NETMSG_POPS16();
                int arg2 = NETMSG_POPS32();
                int arg3 = NETMSG_POPS32();
                int v4 = sithPuppet_PlayKey(
                         pThing->renderData.puppet,
                         pKeyframe,
                         arg1,
                         arg1 + 2,
                         arg2,
                         0);
                if ( v4 >= 0 )
                    pThing->renderData.puppet->aTracks[v4].field_130 = arg3;
                return 1;
            }
        }
        else
        {
            return 0;
        }
    }
    return 0;
}

void sithDSSThing_PlayKeyMode(SithThing *pThing, int16_t mode, int trackGUID, int idTo, int outstream)
{
    NETMSG_START;

    NETMSG_PUSHS32(pThing->guid);
    NETMSG_PUSHS32(trackGUID);
    NETMSG_PUSHS16(mode);
    
    NETMSG_END(DSS_PLAYKEYMODE);

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, idTo, outstream, 0);
}

int sithDSSThing_ProcessPlayKeyMode(SithMessage *pMsg)
{
    NETMSG_IN_START(pMsg);

    SithThing* pThing = sithThing_GetGuidThing(NETMSG_POPS32());

    if (!pThing )
        return 0;
    if (!pThing->renderData.puppet)
        return 0;

    int arg1 = NETMSG_POPS32();
    int v4 = sithPuppet_PlayMode(pThing, NETMSG_POPS16(), 0);
    if ( v4 >= 0 )
        pThing->renderData.puppet->aTracks[v4].field_130 = arg1;
    return 1;
}

void sithDSSThing_SetModel(SithThing *pThing, int idTo)
{
    if (!pThing || pThing->renderData.type != RD_THING_MODEL3 )
        return;

    const char *pFname = pThing->renderData.model3->filename;
    if (!pFname)
        return;

    NETMSG_START;

    NETMSG_PUSHS32(pThing->guid);
    NETMSG_PUSHSTR(pFname, 0x20);

    NETMSG_END(DSS_SETTHINGMODEL);

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, idTo, 255, 1);
}

int sithDSSThing_ProcessSetModel(SithMessage *pMsg)
{
    char model_3do_fname[32];

    NETMSG_IN_START(pMsg);

    SithThing* pThing = sithThing_GetGuidThing(NETMSG_POPS32());
    if ( pThing )
    {
        NETMSG_POPSTR(model_3do_fname, 0x20);
        rdModel3* pModel = sithModel_Load(model_3do_fname, 1);
        if ( pModel )
        {
            sithThing_SetThingModel(pThing, pModel);
            return 1;
        }
    }
    return 0;
}

void sithDSSThing_StopKey(SithThing *pThing, int trackGUID, flex32_t fadeTime, int idTo, int outstream)
{
    NETMSG_START;

    NETMSG_PUSHS32(pThing->guid);
    NETMSG_PUSHS32(trackGUID);
    NETMSG_PUSHF32(fadeTime);

    NETMSG_END(DSS_STOPKEY);

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, idTo, outstream, 1);
}

int sithDSSThing_ProcessStopKey(SithMessage *pMsg)
{
    NETMSG_IN_START(pMsg);

    SithThing* pThing = sithThing_GetGuidThing(NETMSG_POPS32());
    if ( !pThing )
        return 0;

    rdPuppet* pPuppet = pThing->renderData.puppet;
    if ( !pPuppet )
        return 0;

    uint32_t v3 = 0;
    int arg1 = NETMSG_POPS32();
    rdPuppetTrack* v4 = &pPuppet->aTracks[0];
    for (int i = 0; i < 4; i++)
    {
        if ( v4->field_130 == arg1 )
            break;
        ++v3;
        ++v4;
    }

    if ( v3 < 4 )
        sithPuppet_StopKey(pPuppet, v3, NETMSG_POPF32());

    return 1;
}

void sithDSSThing_StopSound(sithPlayingSound *hChannel, flex32_t secFadeTime, int idTo, int outstream)
{
    NETMSG_START;

    NETMSG_PUSHS32(hChannel->refid);
    NETMSG_PUSHF32(secFadeTime);

    NETMSG_END(DSS_STOPSOUND);

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, idTo, outstream, 1);
}

int sithDSSThing_ProcessStopSound(SithMessage *pMsg)
{
    NETMSG_IN_START(pMsg);

    int refid = NETMSG_POPS32();
    flex32_t fadeInTime = NETMSG_POPF32();
    sithPlayingSound* pSound = sithSoundMixer_GetChannelHandle(refid);
    if ( pSound )
    {
        if ( fadeInTime <= 0.0 )
        {
            sithSoundMixer_StopSound(pSound);
            return 1;
        }
        sithSoundMixer_FadeVolume(pSound, 0.0, fadeInTime);
        pSound->flags |= SITHSOUNDFLAG_FADING;
    }
    return 1;
}

// MoTS altered
void sithDSSThing_Fire(SithThing *pWeapon, SithThing *pProjectile, rdVector3 *pFireOffset, rdVector3 *pAimError, sithSound *pFireSound, int16_t anim, flex32_t scale, int16_t scaleFlags, flex32_t a9, int thingId, int sendtoId, int mpFlags, int idk)
{
    NETMSG_START;

    //printf("sithDSSThing_Fire %x %x (%f %f %f) (%f %f %f) %x %f %x %f\n", pWeapon ? pWeapon->guid : -1, pProjectile->idx, pAimError->x, pAimError->y, pAimError->z, pFireOffset->x, pFireOffset->y, pFireOffset->z, anim, scale, scaleFlags, a9);

    NETMSG_PUSHS32(pWeapon->guid);
    NETMSG_PUSHS16(scaleFlags);
    
    int16_t v12 = -1;
    if ( pProjectile ) {
        NETMSG_PUSHS16(pProjectile->idx);
    }
    else {
        NETMSG_PUSHS16(-1);
    }
    if ( pFireSound ) {
        v12 = pFireSound->id;
    }

    NETMSG_PUSHS16(v12);
    NETMSG_PUSHS16(anim);
    NETMSG_PUSHVEC3(*pAimError);
    NETMSG_PUSHVEC3(*pFireOffset);
    NETMSG_PUSHF32(scale);
    NETMSG_PUSHF32(a9);
    NETMSG_PUSHS32(thingId);

    if (idk == 0 || !Main_bMotsCompat) {
        NETMSG_END(DSS_FIREPROJECTILE);
    }
    else if (Main_bMotsCompat) {
        NETMSG_PUSHS32(idk);
        NETMSG_END(DSS_MOTS_NEW_2);
    }

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, sendtoId, mpFlags, 0);
}

static SithThing* sithDSSThing_GetFireTemplate(int16_t templateIdx, int16_t scaleFlags)
{
    // Added: Older mods may already fire on every peer from their own broadcast COG.
    // Resolve static templates on the firing message only when the author opts in.
    if (templateIdx == -1)
        return NULL;
    if (templateIdx < 0 && ((uint16_t)scaleFlags & 0xff00u) != SITH_FIRE_SYNC_STATIC_TEMPLATE)
        return NULL;
    return sithTemplate_GetTemplateByIndex((uint16_t)templateIdx);
}

// MOTS altered (Added argument to sithWeapon_WeaponFireProjectile)
int sithDSSThing_ProcessFire(SithMessage *pMsg)
{
    NETMSG_IN_START(pMsg);

    int idx = NETMSG_POPS32();

    // TODO: bug? if this fails, it might completely screw over save files?

    SithThing* pThing = sithThing_GetGuidThing(idx);
    if ( pThing )
    {
        int16_t scaleFlags = NETMSG_POPS16();
        int16_t templateIdx = NETMSG_POPS16();
        SithThing* pCreateThingTemplate = sithDSSThing_GetFireTemplate(templateIdx, scaleFlags);
        sithSound* pSound = sithSound_GetFromIdx(NETMSG_POPS16());
        int anim = NETMSG_POPS16();
        rdVector3 aimError = NETMSG_POPVEC3();
        rdVector3 fireOffset = NETMSG_POPVEC3();
        flex32_t scale = NETMSG_POPF32();
        flex32_t a9 = NETMSG_POPF32();
        int thingId = NETMSG_POPS32();
        //printf("sithDSSThing_ProcessFire %x %x (%f %f %f) (%f %f %f) %x %f %x %f\n", idx, templateIdx, aimError.x, aimError.y, aimError.z, fireOffset.x, fireOffset.y, fireOffset.z, anim, scale, scaleFlags, a9);
        SithThing* pThing2 = sithWeapon_WeaponFireProjectile(
                      pThing,
                      pCreateThingTemplate,
                      &fireOffset,
                      &aimError,
                      pSound,
                      anim,
                      scale,
                      scaleFlags,
                      a9,
                      0);
        if ( pThing2 )
        {
            pThing2->guid = thingId;
            pThing2->flags |= SITH_TF_INVULN;
        }
        return 1;
    }
    return 0;
}

int sithDSSThing_ProcessMOTSNew2(SithMessage *msg)
{
    NETMSG_IN_START(msg);

    SithThing* pThing = sithThing_GetGuidThing(NETMSG_POPS32());
    if ( pThing )
    {
        int16_t scaleFlags = NETMSG_POPS16();
        SithThing* pCreateThingTemplate = sithDSSThing_GetFireTemplate(NETMSG_POPS16(), scaleFlags);
        sithSound* pSound = sithSound_GetFromIdx(NETMSG_POPS16());
        int anim = NETMSG_POPS16();
        rdVector3 aimError = NETMSG_POPVEC3();
        rdVector3 fireOffset = NETMSG_POPVEC3();
        flex32_t scale = NETMSG_POPF32();
        flex32_t a9 = NETMSG_POPF32();
        int thingId = NETMSG_POPS32();
        int idk = NETMSG_POPS32();
        SithThing* pThing2 = sithWeapon_WeaponFireProjectile(
                      pThing,
                      pCreateThingTemplate,
                      &fireOffset,
                      &aimError,
                      pSound,
                      anim,
                      scale,
                      scaleFlags,
                      a9,
                      idk);
        if ( pThing2 )
        {
            pThing2->guid = thingId;
            pThing2->flags |= SITH_TF_INVULN;
        }
        return 1;
    }
    return 0;
}

void sithDSSThing_Death(SithThing *pThing, SithThing *pKiller, char bKillPlayer, int to, int outstream)
{
    NETMSG_START;
    
    NETMSG_PUSHS32(pThing->guid);
    if ( pKiller ) {
        NETMSG_PUSHS32(pKiller->guid);
    }
    else {
        NETMSG_PUSHS32(-1);
    }
    NETMSG_PUSHU8(bKillPlayer);
    
    NETMSG_END(DSS_DEATH);
    
    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, to, outstream, 1);
}

int sithDSSThing_ProcessDeath(SithMessage *pMsg)
{
    NETMSG_IN_START(pMsg);

    SithThing* pSender = sithThing_GetGuidThing(NETMSG_POPS32());
    if ( pSender )
    {
        SithThing* pReceiver = sithThing_GetGuidThing(NETMSG_POPS32());
        int cause = NETMSG_POPU8();
        int senderType = pSender->type;
        if ( senderType == SITH_THING_ACTOR)
        {
            sithActor_KillActor(pSender, pReceiver, 0);
        }
        else if (senderType == SITH_THING_PLAYER)
        {
            if ( cause == 1 )
            {
                sithPlayer_KillPlayer(pSender);
                return 1;
            }
            sithActor_KillActor(pSender, pReceiver, 0);
        }
        return 1;
    }
    return 0;
}

void sithDSSThing_DamageThing(SithThing *pVictim, SithThing *pPurpetrator, flex32_t damage, int16_t hitType, int idTo, int outstream)
{
    NETMSG_START;

    NETMSG_PUSHS32(pVictim->guid);
    if ( pPurpetrator ) {
        NETMSG_PUSHS32(pPurpetrator->guid);
    }
    else{
        NETMSG_PUSHS32(-1);
    }
    NETMSG_PUSHF32(damage);
    NETMSG_PUSHS16(hitType);

     NETMSG_END(DSS_DAMAGE);

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, idTo, outstream, 1);
}

int sithDSSThing_ProcessDamage(SithMessage *pMsg)
{
    if ( pMsg->netMsg.idx != sithNet_serverNetId )
        return 0;

    NETMSG_IN_START(pMsg);

    SithThing* pDamagedThing = sithThing_GetGuidThing(NETMSG_POPS32());
    if ( pDamagedThing )
    {
        SithThing* pDamagedBy = sithThing_GetGuidThing(NETMSG_POPS32());
        if ( !pDamagedBy )
            pDamagedBy = pDamagedThing;

        flex32_t arg2 = NETMSG_POPF32();
        int16_t arg3 = NETMSG_POPS16();
        sithThing_DamageThing(pDamagedThing, pDamagedBy, arg2, arg3);
        return 1;
    }
    return 0;
}

// MoTS altered
void sithDSSThing_FullDescription(SithThing *pThing, int idTo, int outstream)
{
    NETMSG_START;

    NETMSG_PUSHS16(pThing->idx);
    NETMSG_PUSHS16(pThing->type);
    if ( pThing->type )
    {
        NETMSG_PUSHS16(pThing->pTemplate->idx);
        NETMSG_PUSHS32(pThing->signature);
        NETMSG_PUSHS32(pThing->guid);
        NETMSG_PUSHVEC3(pThing->position);
        NETMSG_PUSHVEC3(pThing->orient.rvec);
        NETMSG_PUSHVEC3(pThing->orient.lvec);
        NETMSG_PUSHVEC3(pThing->orient.uvec);
        if ( pThing->sector ) {
            NETMSG_PUSHS16(pThing->sector->id);
        }
        else {
            NETMSG_PUSHS16(-1);
        }
        NETMSG_PUSHU32(pThing->flags);
        NETMSG_PUSHS32(pThing->msecLifeLeft);
        NETMSG_PUSHS32(pThing->timer);
        NETMSG_PUSHS32(pThing->msecNextPulseTime);
        NETMSG_PUSHS32(pThing->msecPulseInterval);
        NETMSG_PUSHF32(pThing->userval);
        NETMSG_PUSHU8(pThing->renderData.curGeoMode);
        NETMSG_PUSHS16(pThing->collide);
        NETMSG_PUSHF32(pThing->collideSize);
        NETMSG_PUSHF32(pThing->light);
        NETMSG_PUSHU32(pThing->jkFlags);
        if ( (pThing->flags & SITH_TF_CAPTURED) != 0 )
        {
            if ( pThing->pCog ) {
                NETMSG_PUSHS16(pThing->pCog->idx);
            }
            else {
                NETMSG_PUSHS16(-1);
            }
            if ( pThing->pCaptureCog ) {
                NETMSG_PUSHS16(pThing->pCaptureCog->idx);
            }
            else {
                NETMSG_PUSHS16(-1);
            }
        }

        // MOTS added
        if (sithComm_version == 0x7D6 && pThing->renderData.type == RD_THING_MODEL3) {
            rdModel3* model = pThing->renderData.model3;
            if (pThing->unk && model) 
            {
                NETMSG_PUSHS16(1);

                char tmp_model[32+1];
                NETMSG_PUSHSTR(model->filename, 0x20);
                NETMSG_PUSHS16(0);
            }
            else 
            {
                NETMSG_PUSHS16(0);
            }

            if (pThing->renderData.paJointAmputationFlags) {

                int numJoints = 0;
                for (int i = 0; i < model->numHNodes; i++) {
                    if (pThing->renderData.paJointAmputationFlags[i]) {
                        numJoints++;
                    }
                }
                NETMSG_PUSHS16(numJoints);
                for (int i = 0; i < model->numHNodes; i++) {
                    if (pThing->renderData.paJointAmputationFlags[i]) {
                        NETMSG_PUSHS16(i);
                    }
                }
            }
            else {
                NETMSG_PUSHS16(0);
            }
        }

        switch ( pThing->type )
        {
            case SITH_THING_ACTOR:
            case SITH_THING_CORPSE:
            case SITH_THING_PLAYER:
                NETMSG_PUSHU32(pThing->actorParams.flags);
                NETMSG_PUSHF32(pThing->actorParams.health);
                NETMSG_PUSHF32(pThing->actorParams.extraSpeed);
                NETMSG_PUSHVEC3(pThing->actorParams.headPYR);
                
                NETMSG_PUSHF32(pThing->actorParams.timeLeftLengthChange);
                NETMSG_PUSHF32(pThing->actorParams.lightIntensity);
                NETMSG_PUSHS32(pThing->actorParams.field_1BC);
                if ( pThing->actorParams.pPlayer )
                {
                    NETMSG_PUSHS32(pThing->actorParams.pPlayer - jkPlayer_playerInfos);
                    NETMSG_PUSHS32(pThing->actorParams.pPlayer->palEffectsIdx1);
                    NETMSG_PUSHS32(pThing->actorParams.pPlayer->palEffectsIdx2);
                }
                else
                {
                    NETMSG_PUSHS32(-1);
                }
                if (sithComm_version == 0x7D6) {
                    if (pThing->actorParams.pWeaponTemplate) {
                        NETMSG_PUSHS16(1);
                    }
                    else {
                        NETMSG_PUSHS16(0);
                    }
                }
                break;
            case SITH_THING_WEAPON:
                NETMSG_PUSHU32(pThing->weaponParams.flags);
                NETMSG_PUSHF32(pThing->weaponParams.unk8);
                NETMSG_PUSHS16(pThing->weaponParams.numRicochets);
                break;
            case SITH_THING_EXPLOSION:
                NETMSG_PUSHU32(pThing->explosionParams.flags);
                break;
            default:
                break;
        }
        if ( pThing->moveType == SITH_MT_PHYSICS )
        {
            NETMSG_PUSHU32(pThing->physicsParams.flags);
            NETMSG_PUSHVEC3(pThing->physicsParams.vel);
            NETMSG_PUSHVEC3(pThing->physicsParams.angularVelocity);
        }
        else if ( pThing->moveType == SITH_MT_PATH )
        {
            NETMSG_PUSHS16(pThing->trackParams.flags);
            NETMSG_PUSHVEC3(pThing->trackParams.vel);
            NETMSG_PUSHF32(pThing->trackParams.field_1C);
            NETMSG_PUSHF32(pThing->trackParams.moveVel);
            NETMSG_PUSHF32(pThing->trackParams.field_54);
            NETMSG_PUSHVEC3(pThing->trackParams.field_58);
            NETMSG_PUSHVEC3(pThing->trackParams.moveFrameDeltaAngles);
            NETMSG_PUSHF32(pThing->field_24C);
            NETMSG_PUSHS16(pThing->field_250);
            NETMSG_PUSHS16(pThing->curframe);
            NETMSG_PUSHS16(pThing->field_258);
            NETMSG_PUSHS16(pThing->goalframe);
            NETMSG_PUSHMAT34(pThing->trackParams.curOrient);
            NETMSG_PUSHVEC3(pThing->trackParams.orientation);
            NETMSG_PUSHS16(pThing->trackParams.loadedFrames);

            for (int i = 0; i < pThing->trackParams.loadedFrames; i++)
            {
                NETMSG_PUSHVEC3(pThing->trackParams.aFrames[i].pos);
                NETMSG_PUSHVEC3(pThing->trackParams.aFrames[i].rot);
            }
        }
    }
    
    NETMSG_END(DSS_THINGFULLDESC);

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, idTo, outstream, 1);
}

// MoTS altered
int sithDSSThing_ProcessFullDescription(SithMessage *pMsg)
{
    int16_t idx; // ebp
    int32_t v8; // ecx
    SithThing* thing;
    SithSector* v11;
    int type;


    NETMSG_IN_START(pMsg);

    if ( sithNet_isMulti && (g_submodeFlags & 8) == 0 )
        return 0;

    idx = NETMSG_POPS16();
    if ( idx >= sithWorld_g_pCurrentWorld->numThingsLoaded )
        return 0;

    if ( sithWorld_g_pCurrentWorld->aThings[idx].type )
        sithThing_RemoveThing(&sithWorld_g_pCurrentWorld->aThings[idx]);

    // Only bump the high-water mark; do NOT clobber the destination slot.
    // The original game (JK.EXE @ 0x004F46F0) keeps these as two separate locals:
    // the packet's idx is always the slot the thing is written to, while a
    // throwaway temporary is used to raise numThings = max(numThings, idx).
    // An earlier decompile merged the two into `idx`, so whenever
    // numThings > idx the received thing was written to aThings[numThings]
    // instead of aThings[idx]. A projectile spawned while a player is joining
    // inflates numThings, which misroutes the FullDesc of every static thing still
    // streaming through the join sync, corrupting the guid<->slot mapping and
    // causing remote aThings to teleport.
    if ( sithWorld_g_pCurrentWorld->numThings < idx )
        sithWorld_g_pCurrentWorld->numThings = idx;

    type = NETMSG_POPS16();
    if ( !type )
        return 1;

    thing = &sithWorld_g_pCurrentWorld->aThings[idx];
    sithThing_Reset(thing);
    v8 = (uint16_t)NETMSG_POPS16();

    SithThing* pTemplate = NULL;
    // Added: Fix MotS restart crash caused by static-world template indices
    if (v8 == 0)
    {
        // Template zero is valid for full-description restoration.
        if (sithWorld_g_pCurrentWorld->numThingTemplates > 0)
            pTemplate = &sithWorld_g_pCurrentWorld->aThingTemplates[0];
    }
    else
    {
        pTemplate = sithTemplate_GetTemplateByIndex(v8);
    }

    // Added: Fix MotS restart crash caused by static-world template indices
    if (!pTemplate)
    {
        stdPlatform_Printf(
            "RESTORE ERROR: Could not resolve template %u for thing %d\n",
            (unsigned int)v8,
            idx
        );
        return 0;
    }

    sithThing_SetThingBasedOn(thing, pTemplate);

    thing->signature = NETMSG_POPS32();
    thing->guid = NETMSG_POPS32();
    thing->type = type;
    //thing->controlType = type; // Added: why is this needed?
    thing->position = NETMSG_POPVEC3();
    thing->orient.rvec = NETMSG_POPVEC3();
    thing->orient.lvec = NETMSG_POPVEC3();
    thing->orient.uvec = NETMSG_POPVEC3();
    int sectorIdx = NETMSG_POPS16();
    v11 = sithSector_GetPtrFromIdx(sectorIdx);
    if ( v11 )
        sithThing_SetSector(thing, v11, 1);

    thing->flags = NETMSG_POPU32();
    thing->msecLifeLeft = NETMSG_POPS32();
    thing->timer = NETMSG_POPS32();
    thing->msecNextPulseTime = NETMSG_POPS32();
    thing->msecPulseInterval = NETMSG_POPS32();
    thing->userval = NETMSG_POPF32();
    thing->renderData.curGeoMode = (rdGeoMode_t)NETMSG_POPU8();
    thing->collide = NETMSG_POPS16();
    thing->collideSize = NETMSG_POPF32();
    thing->light = NETMSG_POPF32();
    thing->jkFlags = NETMSG_POPU32();

    if ( thing->flags & SITH_TF_CAPTURED )
    {
        thing->pCog = sithCog_GetCogByIndex(NETMSG_POPS16());
        thing->pCaptureCog = sithCog_GetCogByIndex(NETMSG_POPS16());
    }

    // MOTS added
    if (sithComm_version == 0x7D6 && thing->renderData.type == RD_THING_MODEL3) {
        thing->unk = NETMSG_POPS16();

        rdModel3* model = thing->renderData.model3;
        if (thing->unk) {
            char tmp_model[32+1];
            NETMSG_POPSTR(tmp_model, 0x20);
            int unused = NETMSG_POPS16();
            rdModel3* pModel = sithModel_Load(tmp_model, 0);
            sithThing_SetThingModel(thing, pModel);

            model = pModel;
        }

        int numJoints = NETMSG_POPS16();
        if (model && numJoints > 0) {
            for (int i = 0; i < numJoints; i++)
            {
                int val = NETMSG_POPS16();
                if (thing->renderData.paJointAmputationFlags && (uint32_t)val < model->numHNodes) {
                    thing->renderData.paJointAmputationFlags[val] = 1;
                }
            }
        }
    }

    int playerInfo_idx = -1;
    switch ( thing->type )
    {
        case SITH_THING_ACTOR:
        case SITH_THING_CORPSE:
        case SITH_THING_PLAYER:
            thing->actorParams.flags = NETMSG_POPU32();
            thing->actorParams.health = NETMSG_POPF32();
            thing->actorParams.extraSpeed = NETMSG_POPF32();
            thing->actorParams.headPYR = NETMSG_POPVEC3();
            
            thing->actorParams.timeLeftLengthChange = NETMSG_POPF32();
            thing->actorParams.lightIntensity = NETMSG_POPF32();
            thing->actorParams.field_1BC = NETMSG_POPS32();
            
            playerInfo_idx = NETMSG_POPS32();
            
            if ( playerInfo_idx >= 0 && playerInfo_idx < 32 )
            {
                thing->actorParams.pPlayer = &jkPlayer_playerInfos[playerInfo_idx];
                thing->actorParams.pPlayer->palEffectsIdx1 = NETMSG_POPS32();
                thing->actorParams.pPlayer->palEffectsIdx2 = NETMSG_POPS32();
            }

            // MOTS added
            if (sithComm_version == 0x7D6) {
                if (!NETMSG_POPS16()) {
                    thing->actorParams.pWeaponTemplate = NULL;
                }
            }
            break;
        case SITH_THING_WEAPON:
            thing->weaponParams.flags = NETMSG_POPU32();
            thing->weaponParams.unk8 = NETMSG_POPF32();
            thing->weaponParams.numRicochets = NETMSG_POPS16();
            break;
        case SITH_THING_EXPLOSION:
            thing->explosionParams.flags = NETMSG_POPU32();
            break;
        default:
            break;
    }
    if ( thing->moveType == SITH_MT_PHYSICS )
    {
        thing->physicsParams.flags = NETMSG_POPU32();
        thing->physicsParams.vel = NETMSG_POPVEC3();
        thing->physicsParams.angularVelocity = NETMSG_POPVEC3();
    }
    else if ( thing->moveType == SITH_MT_PATH )
    {
        thing->trackParams.flags = NETMSG_POPS16();
        thing->trackParams.vel = NETMSG_POPVEC3();
        thing->trackParams.field_1C = NETMSG_POPF32();
        thing->trackParams.moveVel = NETMSG_POPF32();
        thing->trackParams.field_54 = NETMSG_POPF32();
        thing->trackParams.field_58 = NETMSG_POPVEC3();
        thing->trackParams.moveFrameDeltaAngles = NETMSG_POPVEC3();
        thing->field_24C = NETMSG_POPF32();
        thing->field_250 = NETMSG_POPS16();
        thing->curframe = NETMSG_POPS16();
        thing->field_258 = NETMSG_POPS16();
        thing->goalframe = NETMSG_POPS16();
        thing->trackParams.curOrient = NETMSG_POPMAT34();
        thing->trackParams.orientation = NETMSG_POPVEC3();
        thing->trackParams.loadedFrames = NETMSG_POPS16();

        if (thing->trackParams.sizeFrames && thing->trackParams.loadedFrames < 0) {
            stdPlatform_Printf("OpenJKDF2: Serialized thing has underflowed trackParams.loadedFrames 0x%x, size 0x%x\n", thing->trackParams.loadedFrames, thing->trackParams.sizeFrames);
            return 0;
        }
        else if (!thing->trackParams.sizeFrames && thing->trackParams.loadedFrames < 0) {
            stdPlatform_Printf("OpenJKDF2: Serialized thing has underflowed trackParams.loadedFrames 0x%x, size 0x%x, recovering?\n", thing->trackParams.loadedFrames, thing->trackParams.sizeFrames);
#ifdef SITH_DEBUG_STRUCT_NAMES
            stdPlatform_Printf(
                "OpenJKDF2: Template ID %x, %s\n",
                v8,
                pTemplate->aName
            );
#endif
            thing->trackParams.loadedFrames = thing->trackParams.sizeFrames;
        }

        if ( thing->trackParams.loadedFrames )
        {
            // TODO: verify this doesn't leak memory
            thing->trackParams.sizeFrames = thing->trackParams.loadedFrames;

            // Prevent memleaks
            if (thing->trackParams.aFrames) {
                SITH_FREE(thing->trackParams.aFrames);
            }
            thing->trackParams.aFrames = (SithPathFrame*)SITH_ALLOC(sizeof(SithPathFrame) * thing->trackParams.sizeFrames);
        }

        for (int i = 0; i < thing->trackParams.loadedFrames; i++)
        {
            rdVector3 tmp1 = NETMSG_POPVEC3();
            rdVector3 tmp2 = NETMSG_POPVEC3();
            if (thing->trackParams.aFrames) {
                thing->trackParams.aFrames[i].pos = tmp1;
                thing->trackParams.aFrames[i].rot = tmp2;
            }
        }
    }
    sithThing_Initialize(thing);
    return 1;
}

void sithDSSThing_PathMove(SithThing *pThing, int16_t frame, flex32_t speed, int moveType, int idTo, int outstream)
{
    rdVector3 out;

    if (!pThing || pThing->moveType != SITH_MT_PATH || !pThing->type )
        return;
    if (!pThing->sector)
        return;

    NETMSG_START;

    NETMSG_PUSHS32(moveType);
    NETMSG_PUSHS32(pThing->guid);
    NETMSG_PUSHU32(jkPlayer_currentTickIdx);
    NETMSG_PUSHS16(pThing->sector->id);
    NETMSG_PUSHVEC3(pThing->position);
    rdMatrix_ExtractAngles34(&pThing->orient, &out);
    NETMSG_PUSHVEC3(out);
    NETMSG_PUSHS16(frame);
    NETMSG_PUSHF32(speed);

    NETMSG_END(DSS_PATHMOVE);

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, idTo, outstream, 1);
}

int sithDSSThing_ProcessPathMove(SithMessage *pMsg)
{
    NETMSG_IN_START(pMsg);

    int arg0 = NETMSG_POPS32();
    SithThing* pThing = sithThing_GetGuidThing(NETMSG_POPS32());
    if ( !pThing || pThing->moveType != SITH_MT_PATH )
        return 0;

    uint32_t arg2 = NETMSG_POPU32();
    if ( pThing->field_260 <= arg2 )
    {
        pThing->field_260 = arg2;
        SithSector* pSector = sithSector_GetPtrFromIdx(NETMSG_POPS16());
        if ( !pSector )
            return 0;

        pThing->position = NETMSG_POPVEC3();
        sithThing_SetSector(pThing, pSector, 0);
        rdVector3 lookAngles = NETMSG_POPVEC3();
        
        rdMatrix_BuildRotate34(&pThing->orient, &lookAngles);
        int arg9 = NETMSG_POPS16();
        flex32_t arg10 = NETMSG_POPF32();

        if ( arg0 )
        {
            if ( arg0 == 1 )
            {
                sithTrackThing_SkipToFrame(pThing, arg9, arg10);
                return 1;
            }
            if ( arg0 == 2 )
            {
                sithTrackThing_Stop(pThing);
                return 1;
            }
        }
        else
        {
            sithTrackThing_MoveToFrame(pThing, arg9, arg10);
        }
    }
    return 1;
}

void sithDSSThing_Attachment(SithThing *pThing, int idTo, int outstream, int sendFlags)
{
    NETMSG_START;
    
    NETMSG_PUSHS32(pThing->guid);
    NETMSG_PUSHU16(pThing->attach_flags);

    if (pThing->attach_flags & SITH_ATTACH_SURFACE)
    {
        NETMSG_PUSHU16(pThing->attachedSurface->index);
    }
    else if (pThing->attach_flags & (SITH_ATTACH_THING|SITH_ATTACH_THINGFACE))
    {
        SithThing* v7 = (SithThing *)pThing->attachedThing;
        NETMSG_PUSHS32(v7->guid)
        if ( (pThing->attach_flags & SITH_ATTACH_THINGFACE) != 0 )
        {
            NETMSG_PUSHS16(((intptr_t)pThing->attachedSufaceInfo - (intptr_t)v7->renderData.model3->aGeos[0].aMeshes->faces) / sizeof(sithSurfaceInfo));
        }
        else
        {
           NETMSG_PUSHVEC3(pThing->field_4C);
        }
    }
    
    NETMSG_END(DSS_SYNCTHINGATTACHMENT);
    
    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, idTo, outstream, sendFlags);
}

int sithDSSThing_ProcessAttachment(SithMessage *pMsg)
{    
    NETMSG_IN_START(pMsg);

    SithThing* v1 = sithThing_GetGuidThing(NETMSG_POPS32());
    if ( !v1 )
        return 0;
    int v3 = NETMSG_POPU16();
    if (v3 & SITH_ATTACH_SURFACE)
    {
        SithSurface* v5 = sithSurface_sub_4E63B0(NETMSG_POPS16());
        if ( v5 )
        {
            sithThing_AttachThingToSurface(v1, v5, 1);
            v1->attach_flags = v3;
            return 1;
        }
        return 0;
    }
    if (v3 & (SITH_ATTACH_THING|SITH_ATTACH_THINGFACE))
    {
        SithThing* v9 = sithThing_GetGuidThing(NETMSG_POPS32());
        if ( !v9 )
            return 0;
        if (v3 & SITH_ATTACH_THINGFACE)
        {
            sithThing_AttachThingToThingFace(
                v1,
                v9,
                &v9->renderData.model3->aGeos[0].aMeshes->faces[NETMSG_POPS16()],
                v9->renderData.model3->aGeos[0].aMeshes->aVertices,
                1);
            v1->attach_flags = v3;
            return 1;
        }
        else
        {
            sithThing_AttachThingToThing(v1, v9);
            v1->attach_flags = v3;
            v1->field_4C = NETMSG_POPVEC3();
            return 1;
        }
    }
    else
    {
        if ( v1->attach_flags )
            sithThing_DetachThing(v1);
        return 1;
    }
    return 0;
}

// TODO probably some weird inlining going on here
void sithDSSThing_Take(SithThing *pItem, SithThing *pThing, int outstream)
{
    int itemThingId; // edi
    int actorId; // edx
    SithThing *pItemThing2; // esi
    SithThing *pActor2; // edi

    itemThingId = pItem->guid;

    if (!pThing) // MOTS added
        actorId = -1;
    else
        actorId = pThing->guid;

    sithComm_netMsgTmp.pktData[0] = itemThingId;
    sithComm_netMsgTmp.pktData[1] = actorId;
    sithComm_netMsgTmp.netMsg.flag_maybe = 0;
    sithComm_netMsgTmp.netMsg.cogMsgId = DSS_TAKEITEM1;
    sithComm_netMsgTmp.netMsg.msg_size = 8;
    if ( !sithNet_isServer )
    {
        sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, sithNet_serverNetId, outstream, 1);
        return;
    }
    pItemThing2 = sithThing_GetGuidThing(itemThingId);
    if (!pItemThing2 && pItem->type == SITH_THING_ITEM && (pItem->itemParams.flags & SITH_ITEM_RESPAWN_MP)
        && !(pItem->flags & SITH_TF_DESTROYED) && (((uint32_t)itemThingId >> 16) - 1u) < JKPLAYER_NUM_INFOS)
        pItemThing2 = pItem; // An unindexed live respawning item still uses the ordinary take path.
    if ( !pItemThing2 && sithNet_isServer )
    {
        // Fixed: sithComm_netMsgTmp.netMsg.idx is stale on this local path;
        // broadcast cleanup and destroy unindexed dynamic items locally.
        int isDynamic = (((uint32_t)itemThingId >> 16) - 1u) < (uint32_t)JKPLAYER_NUM_INFOS;
        int toId = isDynamic ? -1 : sithComm_netMsgTmp.netMsg.idx;
        if ( isDynamic )
        {
            sithDSSThing_RemovedGuidOp(2, itemThingId, 0);
            pItem->flags |= SITH_TF_DESTROYED;
        }
        sithComm_netMsgTmp.pktData[0] = itemThingId;
        sithComm_netMsgTmp.netMsg.flag_maybe = 0;
        sithComm_netMsgTmp.netMsg.cogMsgId = DSS_DESTROYTHING;
        sithComm_netMsgTmp.netMsg.msg_size = 4;
        sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, toId, 255, 1);
        return;
    }
    pActor2 = sithThing_GetGuidThing(sithComm_netMsgTmp.pktData[1]);
    // MotS pickup COGs use TakeItem(item, -1) and apply their local effects
    // themselves. The host must still acknowledge the take and start respawn,
    // just as ProcessTake does for this sentinel on the receive path.
    if ( pItemThing2 && (pActor2 || (Main_bMotsCompat && actorId == -1)) )
    {
        if ( sithComm_netMsgTmp.netMsg.cogMsgId != DSS_TAKEITEM1 )
        {
            sithItem_SetItemTaken(pItemThing2, pActor2, 1);
            return;
        }
        if ( pItemThing2->type == SITH_THING_ITEM && (pItemThing2->flags & (SITH_TF_DISABLED|SITH_TF_DESTROYED)) == 0 )
        {
            sithComm_netMsgTmp.netMsg.cogMsgId = DSS_TAKEITEM2;
            sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, -1, 1, 1);
            sithItem_SetItemTaken(pItemThing2, pActor2, 1);
            return;
        }
    }
}

int sithDSSThing_ProcessTake(SithMessage *pMsg)
{
    int v1; // ebx
    SithThing *v2; // edi
    SithThing *v4; // eax
    int v6; // [esp-Ch] [ebp-1Ch]

    v1 = pMsg->pktData[0];
    v2 = sithThing_GetGuidThing(v1);
    if ( !v2 )
    {
        if ( sithNet_isServer )
        {
            int isDynamic = (((uint32_t)v1 >> 16) - 1u) < (uint32_t)JKPLAYER_NUM_INFOS;
            if (isDynamic && !sithDSSThing_RemovedGuidOp(3, v1, 1))
            {
                if (pMsg->netMsg.cogMsgId == DSS_TAKEITEM1)
                    sithDSSThing_QueueTake(pMsg);
                return 0;
            }
            v6 = pMsg->netMsg.idx;
            sithComm_netMsgTmp.pktData[0] = v1;
            sithComm_netMsgTmp.netMsg.flag_maybe = 0;
            sithComm_netMsgTmp.netMsg.cogMsgId = DSS_DESTROYTHING;
            sithComm_netMsgTmp.netMsg.msg_size = 4;
            sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, v6, 255, 1);
        }
        else if ( pMsg->netMsg.cogMsgId == DSS_TAKEITEM2 && pMsg->netMsg.idx == (uint32_t)sithNet_serverNetId )
        {
            sithDSSThing_RemovedGuidOp(2, v1, 1);
            // A respawning item still needs the confirmed take once created.
            sithDSSThing_QueueTake(pMsg);
        }
        return 0;
    }
    if (pMsg->pktData[1] == -1) // MOTS added
        v4 = NULL;
    else
        v4 = sithThing_GetGuidThing(pMsg->pktData[1]);
    if ( v2 /*&& v4*/ ) // MOTS removed nullptr check
    {
        if ( pMsg->netMsg.cogMsgId == DSS_TAKEITEM1 )
        {
            if ( v2->type != SITH_THING_ITEM )
                return 1;
            if ( v2->flags & SITH_TF_DESTROYED )
            {
                if ( sithNet_isServer )
                {
                    v6 = ((((uint32_t)v1 >> 16) - 1u) < (uint32_t)JKPLAYER_NUM_INFOS) ? -1 : pMsg->netMsg.idx;
                    sithComm_netMsgTmp.pktData[0] = v1;
                    sithComm_netMsgTmp.netMsg.flag_maybe = 0;
                    sithComm_netMsgTmp.netMsg.cogMsgId = DSS_DESTROYTHING;
                    sithComm_netMsgTmp.netMsg.msg_size = 4;
                    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, v6, 255, 1);
                }
                return 1;
            }
            if ( v2->flags & SITH_TF_DISABLED )
            {
                if ( sithNet_isServer )
                    sithDSSThing_UpdateState(v2, pMsg->netMsg.idx, 255);
                return 1;
            }
            pMsg->netMsg.cogMsgId = DSS_TAKEITEM2;
            sithComm_SendMsgToPlayer(pMsg, -1, 1, 1);
        }
        if (v2->type == SITH_THING_ITEM && !(v2->itemParams.flags & SITH_ITEM_RESPAWN_MP))
            sithDSSThing_RemovedGuidOp(2, v1, 0);
        sithItem_SetItemTaken(v2, v4, 1);
        return 1;
    }
    return 0;
}

void sithDSSThing_CreateThing(SithThing *pTemplate, SithThing *pNewThing, SithThing *pMarker, SithSector *pSector, rdVector3 *pos, rdVector3 *pyr, int outstream, int sendFlags)
{
    NETMSG_START;

    NETMSG_PUSHS16(pTemplate->idx);
    if ( pMarker )
    {
        NETMSG_PUSHS32(pMarker->guid);
    }
    else
    {
        NETMSG_PUSHS32(-1);
        NETMSG_PUSHS32(pSector->id);
        NETMSG_PUSHVEC3(*pos);
        NETMSG_PUSHVEC3(*pyr);
    }
    NETMSG_PUSHS32(pNewThing->guid);

    NETMSG_END(DSS_CREATETHING);
    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, -1, outstream, sendFlags);
}

int sithDSSThing_ProcessCreateThing(SithMessage *pMsg)
{
    rdMatrix34 lookOrient;

    NETMSG_IN_START(pMsg);

    SithThing* pCreated = NULL;
    SithThing* pThing = sithTemplate_GetTemplateByIndex(NETMSG_POPS16());
    if ( pThing )
    {
        int bRespawns = (pThing->type == SITH_THING_ITEM) && ((pThing->itemParams.flags & SITH_ITEM_RESPAWN_MP) != 0);
        int pThing2Id = NETMSG_POPS32();
        if ( pThing2Id < 0 )
        {
            // Fixed: sithDSSThing_CreateThing sends pSector->id as 32 bits
            // (matching JKM.EXE and tristamus/OpenJKDF2 f5897224). Reading 16
            // bits shifted pos, rot, and newGuid by two bytes for CreateThingAtPos
            // items such as Force-Pulled weapons.
            SithSector* pSector = sithSector_GetPtrFromIdx(NETMSG_POPS32());
            if ( !pSector )
                return 0;
            rdVector3 pos = NETMSG_POPVEC3();
            rdVector3 rot = NETMSG_POPVEC3();
            int32_t newGuid = NETMSG_POPS32();
            if ( sithDSSThing_RemovedGuidOp(3, newGuid, bRespawns) )
                return 1;
            if ( (((uint32_t)newGuid >> 16) - 1u) < (uint32_t)JKPLAYER_NUM_INFOS && sithThing_GetGuidThing(newGuid) )
                return 0;
            rdMatrix_BuildRotate34(&lookOrient, &rot);
            pCreated = sithThing_CreateThingAtPos(pThing, &pos, &lookOrient, pSector, 0);
            if ( pCreated )
            {
                pCreated->guid = newGuid;
                pCreated->flags |= SITH_TF_INVULN;
                sithDSSThing_ApplyPendingTake(pCreated);
                return 1;
            }
        }
        else
        {
            SithThing* pThing2 = sithThing_GetGuidThing(pThing2Id);
            if ( !pThing2 )
                return 0;
            int32_t newGuid = NETMSG_POPS32();
            if ( sithDSSThing_RemovedGuidOp(3, newGuid, bRespawns) )
                return 1;
            if ( (((uint32_t)newGuid >> 16) - 1u) < (uint32_t)JKPLAYER_NUM_INFOS && sithThing_GetGuidThing(newGuid) )
                return 0;
            pCreated = sithThing_CreateThing(pThing, pThing2);
            if ( pCreated )
            {
                pCreated->guid = newGuid;
                pCreated->flags |= SITH_TF_INVULN;
                sithDSSThing_ApplyPendingTake(pCreated);
                return 1;
            }
        }
    }
    return 0;
}

void sithDSSThing_DestroyThing(int guid, int idTo)
{
    NETMSG_START;

    NETMSG_PUSHS32(guid);
    NETMSG_END(DSS_DESTROYTHING);

    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, idTo, 255, 1);
}

int sithDSSThing_ProcessDestroyThing(SithMessage *pMsg)
{
    NETMSG_IN_START(pMsg);

    int32_t guid = NETMSG_POPS32();
    SithThing* pThing = sithThing_GetGuidThing(guid);
    if ( pThing )
    {
        sithDSSThing_RemovedGuidOp(2, guid, 0);
        sithThing_DestroyThing(pThing);
        return 1;
    }
    sithDSSThing_RemovedGuidOp(2, guid, 0);
    return 0;
}

void sithDSSThing_MoveToPos(SithThing *pThing, rdVector3 *pPos, SithSector *pSector)
{
    rdVector3 a1; // [esp+8h] [ebp-Ch] BYREF

#ifdef QOL_IMPROVEMENTS
    if ( pThing->moveType == SITH_MT_PHYSICS )
    {
        rdVector_Scale3(&a1, &pThing->physicsParams.vel, 0.25);
    }
    else if (pThing->moveType == SITH_MT_PATH) {
        stdPlatform_Printf("OpenJKDDF2: attempted sithDSSThing_MoveToPos on track thing! This would corrupt state in the original game.\n");
        //rdVector_Scale3(&a1, &pThing->trackParams.vel, 0.25); // TODO: idk if we want this?
    }
    else {
        stdPlatform_Printf("OpenJKDDF2: attempted sithDSSThing_MoveToPos on non-physics thing!\n");
    }
#else
    rdVector_Scale3(&a1, &pThing->physicsParams.vel, 0.25);
#endif

    rdVector_Add3Acc(&a1, pPos);
    rdVector_Sub3Acc(&a1, &pThing->position);
    flex_t v5 = rdVector_Len3(&a1);
    if ( v5 == 0.0 || v5 >= 0.5 )
    {
        rdVector_Copy3(&pThing->position, pPos);
        sithThing_SetSector(pThing, pSector, 0);
    }
    else
    {
#ifdef QOL_IMPROVEMENTS
    if ( pThing->moveType == SITH_MT_PHYSICS )
    {
        rdVector_Scale3(&pThing->physicsParams.vel, &a1, 4.0);
    }
    else if (pThing->moveType == SITH_MT_PATH) {
        stdPlatform_Printf("OpenJKDDF2: attempted sithDSSThing_MoveToPos on track thing! This would corrupt state in the original game.\n");
        //rdVector_Scale3(&a1, &pThing->trackParams.vel, 4.0); // TODO: idk if we want this?
    }
    else {
        stdPlatform_Printf("OpenJKDDF2: attempted sithDSSThing_MoveToPos on non-physics thing!\n");
    }
#else
        rdVector_Scale3(&pThing->physicsParams.vel, &a1, 4.0);
#endif
    }
}

// MOTS added
int sithDSSThing_ProcessMOTSNew1(SithMessage *msg)
{
    int guid;
    SithThing *psVar1;
    SithThing *psVar2;
    SithSector *sector;
    uint32_t uVar3;
    int puVar4;
    rdVector3 local_54;
    rdVector3 local_48;
    rdVector3 local_3c;
    rdMatrix34 local_30;

    if (!Main_bMotsCompat) return 0;

    NETMSG_IN_START(msg);

    psVar1 = sithTemplate_GetTemplateByIndex(NETMSG_POPS16());
    if (psVar1 == NULL) 
    {
        return 0;
    }
    int bRespawns = (psVar1->type == SITH_THING_ITEM) && ((psVar1->itemParams.flags & SITH_ITEM_RESPAWN_MP) != 0);
    guid = NETMSG_POPS32();
    puVar4 = NETMSG_POPS32();
    if (guid < 0)
    {
        sector = sithSector_GetPtrFromIdx(puVar4);
        if (sector == NULL)
        {
            return 0;
        }
        local_3c = NETMSG_POPVEC3();
        local_54 = NETMSG_POPVEC3();
        rdVector_Zero3(&local_48);

        rdMatrix_BuildRotate34(&local_30,&local_48);

        uVar3 = NETMSG_POPS32();
        psVar2 = sithThing_GetGuidThing(NETMSG_POPS32());
        if ( sithDSSThing_RemovedGuidOp(3, (int32_t)uVar3, bRespawns) )
            return 1;
        if ( (((uint32_t)uVar3 >> 16) - 1u) < (uint32_t)JKPLAYER_NUM_INFOS && sithThing_GetGuidThing((int32_t)uVar3) )
            return 0;
        psVar1 = sithThing_CreateThingAtPos(psVar1,&local_3c,&local_30,sector,psVar2);
        if (psVar1 && !rdVector_IsZero3(&local_54))
        {
            rdVector_Normalize3Acc(&local_54);
            rdMatrix_BuildFromLook34(&psVar1->orient,&local_54);
        }
    }
    else 
    {
        psVar2 = sithThing_GetGuidThing(guid);
        if (psVar2 == NULL)
        {
            return 0;
        }
        uVar3 = puVar4;
        if ( sithDSSThing_RemovedGuidOp(3, (int32_t)uVar3, bRespawns) )
            return 1;
        if ( (((uint32_t)uVar3 >> 16) - 1u) < (uint32_t)JKPLAYER_NUM_INFOS && sithThing_GetGuidThing((int32_t)uVar3) )
            return 0;
        psVar1 = sithThing_CreateThing(psVar1,psVar2);
    }

    if (psVar1 == NULL)
    {
        return 0;
    }
    psVar1->guid = uVar3;
    psVar1->flags |= SITH_TF_INVULN;
    sithDSSThing_ApplyPendingTake(psVar1);
    return 1;
}

// MOTS added
void sithDSSThing_SendMOTSNew1(SithThing* pThing1, SithThing* pThing2, SithThing* pThing3, SithSector* pSector, 
    rdVector3* pVec1, rdVector3* pVec2, int mpFlags, int param_8)
{
    if (!Main_bMotsCompat) return;

    NETMSG_START;

    NETMSG_PUSHS16(pThing1->idx);

    if (pThing3 == NULL)
    {
        NETMSG_PUSHS32(-1);
        NETMSG_PUSHS32(pSector->id);
        NETMSG_PUSHVEC3(*pVec1);
        NETMSG_PUSHVEC3(*pVec2);
    }
    else 
    {
        NETMSG_PUSHS32(pThing3->guid);
    }

    SithThing* psVar1 = pThing2->pParent;
    NETMSG_PUSHS32(pThing2->guid);
    NETMSG_PUSHS32(psVar1->guid);

    NETMSG_END(DSS_MOTS_NEW_1);
    sithComm_SendMsgToPlayer(&sithComm_netMsgTmp, -1, mpFlags, param_8);
}

