// Added: retail Jedi Knight TCP/IP provider alongside Valve GNS.
#include "stdComm_DirectPlay.h"

#include "General/stdString.h"
#include "Dss/sithMulti.h"
#include "Main/Main.h"
#include "Win95/stdComm.h"
#include "jk.h"
#include <opendplay.h>
#include <string.h>

// Jedi Knight application GUID in DirectPlay byte order.
static const uint8_t stdComm_DP_app[16] = {
    0xc0, 0x13, 0x06, 0xbf, 0x79, 0xde, 0xd0, 0x11,
    0x99, 0xc9, 0x00, 0xa0, 0x24, 0x76, 0xad, 0x4b
};

int stdComm_bDirectPlay;
static int stdComm_DP_index = -1;
static odp_context* stdComm_DP_ctx;
static odp_session stdComm_DP_session;
static jkMultiEntry stdComm_DP_host;

void stdComm_DP_Startup(void)
{
    stdComm_DP_index = -1;
    if (Main_bMotsCompat || Main_bDwCompat || Main_bDroidWorks)
        return;

    if (jkGuiMultiplayer_numConnections >= 32) return;
    stdComm_DP_index = jkGuiMultiplayer_numConnections++;
    jk_snwprintf(jkGuiMultiplayer_aConnections[stdComm_DP_index].name, 0x80, u"DirectPlay TCP/IP (retail JK)");
}

void stdComm_DP_Close(void)
{
    odp_close(stdComm_DP_ctx);
    stdComm_DP_ctx = NULL;
    memset(&stdComm_DP_session, 0, sizeof(stdComm_DP_session));
    memset(&stdComm_DP_host, 0, sizeof(stdComm_DP_host));
    DirectPlay_numPlayers = 0;
    dplay_dword_55D618 = 0;
    stdComm_dword_8321E0 = 0;
    stdComm_bIsServer = 0;
    stdComm_dplayIdSelf = 0;
}

void stdComm_DP_Select(int provider)
{
    if (stdComm_bDirectPlay)
        stdComm_DP_Close();

    stdComm_bDirectPlay = stdComm_DP_index >= 0 && provider == stdComm_DP_index;
    if (stdComm_bDirectPlay)
        dplay_dword_55D618 = 0;
}

// The retail session name is "server:episode:level". Only accept resource
// names which fit the engine's fields. Never accept a path from a server.
static int stdComm_DP_Resource(char* dst, const uint16_t** cursor, uint16_t delim)
{
    const uint16_t* src = *cursor;
    int n = 0;
    while (*src != delim)
    {
        if (n == 31 || *src < ' ' || *src > '~' || *src == '/' || *src == '\\' || *src == ':')
            return 0;
        dst[n++] = (char)*src++;
    }
    dst[n] = 0;
    *cursor = src + 1;
    return n && !strstr(dst, "..") && dst[0] != '.';
}

static int stdComm_DP_Parse(jkMultiEntry* entry)
{
    const odp_session* session = &stdComm_DP_session;
    const uint16_t* name = session->name;
    int n = 0;
    while (*name && *name != ':' && n < 31)
        entry->serverName[n++] = *name++;
    entry->serverName[n] = 0;
    if (!n || *name++ != ':' || !stdComm_DP_Resource(entry->episodeGobName, &name, ':')
        || !stdComm_DP_Resource(entry->mapJklFname, &name, 0))
        return 0;

    memcpy(&entry->guidInstance, session->instance, 16);
    entry->maxPlayers = session->max_players;
    entry->numPlayers = session->num_players;
    entry->sessionFlags = session->flags;
    entry->checksumSeed = session->user[0];
    entry->multiModeFlags = session->user[1];
    entry->field_E0 = session->user[2] & 0xffff;
    entry->maxRank = session->user[2] >> 16;
    entry->tickRateMs = session->user[3];
    return entry->maxRank <= 8 && entry->maxPlayers <= JKPLAYER_NUM_INFOS
        && entry->tickRateMs >= TICKRATE_MIN && entry->tickRateMs <= TICKRATE_MAX
        && !(entry->multiModeFlags & MULTIMODEFLAG_COOP);
}

int stdComm_DP_EnumSessions(const char16_t* ip)
{
    char address[16];
    dplay_dword_55D618 = 0;
    if (!stdComm_DP_ctx)
        stdComm_DP_ctx = odp_create();
    if (!stdComm_DP_ctx)
        return 0x80004005;

    if (_wcslen(ip) >= sizeof(address))
        return 0;
    stdString_WcharToChar(address, ip, sizeof(address));
    int result = odp_find(stdComm_DP_ctx, address, stdComm_DP_app, &stdComm_DP_session);
    if (result == ODP_E_IO)
        return 0x80004005;
    if (result == 1)
    {
        jkMultiEntry entry = {0};
        if (stdComm_DP_Parse(&entry))
        {
            jkGuiMultiplayer_aEntries[0] = entry;
            dplay_dword_55D618 = 1;
        }
    }
    return 0;
}

void stdComm_DP_EnumPlayers(void)
{
    odp_player players[ODP_MAX_PLAYERS];
    DirectPlay_numPlayers = (int)odp_players(stdComm_DP_ctx, players, ODP_MAX_PLAYERS);
    for (int i = 0; i < DirectPlay_numPlayers; i++)
    {
        sithDplayPlayer* player = &DirectPlay_aPlayers[i];
        memset(player, 0, sizeof(*player));
        player->dpId = players[i].id;
        memcpy(player->waName, players[i].name, sizeof(player->waName));
    }
}

static void stdComm_DP_Format(void)
{
    jk_snwprintf((char16_t*)stdComm_DP_session.name, 96, u"%s:%S:%S",
        stdComm_DP_host.serverName, stdComm_DP_host.episodeGobName, stdComm_DP_host.mapJklFname);
}

int stdComm_DP_Host(const jkMultiEntry* entry)
{
    uint32_t id;
    stdComm_DP_Close();
    stdComm_DP_ctx = odp_create();
    stdComm_DP_host = *entry;
    memset(stdComm_DP_host.wPassword, 0, sizeof(stdComm_DP_host.wPassword));
    stdComm_DP_Format();
    memcpy(stdComm_DP_session.application, stdComm_DP_app, 16);
    stdComm_DP_session.max_players = entry->maxPlayers;
    stdComm_DP_session.user[0] = entry->checksumSeed;
    stdComm_DP_session.user[1] = entry->multiModeFlags;
    stdComm_DP_session.user[2] = entry->field_E0 | (entry->maxRank << 16);
    stdComm_DP_session.user[3] = entry->tickRateMs;
    if (odp_host(stdComm_DP_ctx, &stdComm_DP_session, (const uint16_t*)entry->wPassword,
                 (const uint16_t*)jkPlayer_playerShortName, &id) != ODP_OK)
    {
        stdComm_DP_Close();
        return 0x80004005;
    }

    jkPlayer_maxPlayers = entry->maxPlayers;
    stdComm_dplayIdSelf = id;
    stdComm_bIsServer = 1;
    stdComm_dword_8321E0 = 1;
    return 0;
}

void stdComm_DP_SetMap(const char* map, uint32_t maxPlayers)
{
    if (!stdComm_bIsServer) return;
    stdString_SafeStrCopy(stdComm_DP_host.mapJklFname, map, sizeof(stdComm_DP_host.mapJklFname));
    stdComm_DP_Format();
    stdComm_DP_session.max_players = maxPlayers;
    odp_update(stdComm_DP_ctx, &stdComm_DP_session);
}

int stdComm_DP_AllowJoin(int allow)
{
    if (allow)
        stdComm_DP_session.flags &= ~ODP_JOIN_DISABLED;
    else
        stdComm_DP_session.flags |= ODP_JOIN_DISABLED;
    return odp_update(stdComm_DP_ctx, &stdComm_DP_session) == ODP_OK;
}

int stdComm_DP_Open(int idx, const char16_t* password)
{
    uint32_t id;
    if (idx != 0 || !dplay_dword_55D618) return 0x80004005;
    jkMultiEntry* entry = &jkGuiMultiplayer_aEntries[idx];
    int result = odp_join(stdComm_DP_ctx, (const uint8_t*)&entry->guidInstance,
        (const uint16_t*)password, (const uint16_t*)jkPlayer_playerShortName, &id);
    if (result != ODP_OK)
    {
        stdComm_DP_Close();
        if (result == ODP_E_PASSWORD) return 0x88770154;
        if (result == ODP_E_FULL) return 0x8877014A;
        return 0x80004005;
    }

    stdComm_dword_8321E8 = 0;
    stdComm_dword_8321E0 = 1;
    stdComm_dplayIdSelf = id;
    stdComm_bIsServer = 0;
    jkGuiMultiplayer_checksumSeed = entry->checksumSeed;
    return 0;
}

// Retail packets omit alignment padding. The rest of the engine (including
// saved games and GNS) keeps the existing layouts and reliable message IDs.
static uint32_t stdComm_DP_Read32(const uint8_t* src)
{
    uint32_t value;
    memcpy(&value, src, sizeof(value));
    return value;
}

static size_t stdComm_DP_Convert(uint8_t* dst, size_t capacity, const uint8_t* src, size_t size, int toRetail)
{
    if (size < 4 || size > sizeof(sithComm_netMsgTmp.pktData) + 4) return 0;
    uint16_t type;
    memcpy(&type, src, sizeof(type));

    if (type == DSS_LEAVEJOIN)
    {
        // Mode, server DPID, count, then flags and (for occupied slots)
        // DPID, name and scores. The team byte precedes the retail scores.
        if (size < 14 || capacity < 14) return 0;
        uint16_t count;
        memcpy(&count, src + 12, 2);
        if (!count || count > JKPLAYER_NUM_INFOS) return 0;
        memcpy(dst, src, 14);
        size_t in = 14, out = 14;
        for (int i = 0; i < count; i++)
        {
            if (size - in < 4 || capacity - out < 4) return 0;
            uint32_t flags = stdComm_DP_Read32(src + in);
            // Retail only sends to active slots, including a dedicated
            // host. Keep the host's spawn bit clear.
            if (toRetail && !i && sithNet_isServer && jkGuiNetHost_bIsDedicated)
                flags = (flags | 1u) & ~2u;
            memcpy(dst + out, &flags, 4);
            in += 4;
            out += 4;
            if (!(flags & 4)) continue;
            if (size - in < (toRetail ? 30 : 29) || capacity - out < (toRetail ? 29 : 30))
                return 0;
            memcpy(dst + out, src + in, 20);
            // Added: a retail host can still list a replaced DPID as active.
            // Keep its score and retire the slot as retail does on timeout.
            if (!toRetail && odp_is_previous_player(stdComm_DP_ctx, stdComm_DP_Read32(src + in)))
            {
                flags &= ~1u;
                memcpy(dst + out - 4, &flags, 4);
                memset(dst + out, 0, 4);
            }
            in += 20;
            out += 20;
            if (toRetail)
            {
                dst[out++] = src[in + 6];
                memcpy(dst + out, src + in, 6);
                out += 6;
                in += 8;
            }
            else
            {
                uint8_t team = src[in++];
                memcpy(dst + out, src + in, 6);
                in += 6;
                out += 6;
                dst[out++] = team;
                dst[out++] = 0;
            }
            memcpy(dst + out, src + in, 2);
            in += 2;
            out += 2;
        }
        size_t tail = (stdComm_DP_Read32(src + 4) & MULTIMODEFLAG_TEAMS) ? 10 : 0;
        if (size - in != tail || capacity - out < tail) return 0;
        memcpy(dst + out, src + in, tail);
        return out + tail;
    }
    if (type == DSS_SABERINFO3)
    {
        // A nonzero base radius adds two floats and two material names.
        // The final three powerup states are 16-bit in the original game.
        if (size < 28) return 0;
        size_t prefix = (stdComm_DP_Read32(src + 24) & 0x7fffffff) ? 112 : 40;
        size_t bytes = prefix + (toRetail ? 6 : 12);
        if (size != prefix + (toRetail ? 12 : 6) || capacity < bytes) return 0;
        memcpy(dst, src, prefix);
        for (int i = 0; i < 3; i++)
        {
            if (toRetail)
            {
                int16_t value = (int16_t)stdComm_DP_Read32(src + prefix + i * 4);
                memcpy(dst + prefix + i * 2, &value, 2);
            }
            else
            {
                int16_t value;
                memcpy(&value, src + prefix + i * 2, 2);
                int32_t extended = value;
                memcpy(dst + prefix + i * 4, &extended, 4);
            }
        }
        return bytes;
    }
    if (size > capacity) return 0;
    memcpy(dst, src, size);
    return size;
}

int stdComm_DP_Send(uint32_t to, const void* data, uint32_t size)
{
    uint8_t packet[sizeof(sithComm_netMsgTmp.pktData) + 4];
    size_t len = stdComm_DP_Convert(packet, sizeof(packet), data, size, 1);
    return len && odp_send(stdComm_DP_ctx, to, packet, len) == ODP_OK;
}

int stdComm_DP_Receive(int* from, void* data, int* size)
{
    odp_event event;
    switch (odp_poll(stdComm_DP_ctx, &event))
    {
        case ODP_DATA:
        {
            size_t len = stdComm_DP_Convert(data, *size, event.data, event.size, 0);
            if (!len) return -1;
            *from = event.player;
            *size = (int)len;
            return 0;
        }
        case ODP_PLAYER_JOINED:
            *from = event.player;
            return DPSYS_ADDPLAYER;
        // stdComm_Recv uses return value 2 for a lost player.
        case ODP_PLAYER_LEFT:
            *from = event.player;
            return 2;
        case ODP_SESSION_LOST:
            *from = sithNet_serverNetId;
            return 2;
        default:
            return -1;
    }
}
