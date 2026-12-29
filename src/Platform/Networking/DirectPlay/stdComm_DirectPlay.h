#ifndef _STDCOMM_DIRECTPLAY_H
#define _STDCOMM_DIRECTPLAY_H

#include "types.h"

#ifdef __cplusplus
extern "C" {
#endif

extern int stdComm_bDirectPlay;

void stdComm_DP_Startup(void);
void stdComm_DP_Select(int provider);
int stdComm_DP_Host(const jkMultiEntry* entry);
int stdComm_DP_Open(int idx, const char16_t* password);
int stdComm_DP_EnumSessions(const char16_t* ip);
void stdComm_DP_EnumPlayers(void);
int stdComm_DP_AllowJoin(int allow);
void stdComm_DP_SetMap(const char* map, uint32_t maxPlayers);
int stdComm_DP_Send(uint32_t to, const void* data, uint32_t size);
int stdComm_DP_Receive(int* from, void* data, int* size);
void stdComm_DP_Close(void);

#ifdef __cplusplus
}
#endif
#endif
