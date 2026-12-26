#ifndef _SITHSOUND_H
#define _SITHSOUND_H

#include "types.h"
#include "globals.h"

// Added: 0x8000 tags static sound IDs; keep 0xffff free for the -1 wire sentinel.
#define SITHSOUND_MAX_RECORDS 32767
#define SITHSOUND_PAGE_RECORDS 256

#define sithSound_Startup_ADDR (0x004EEE90)
#define sithSound_Shutdown_ADDR (0x004EEEC0)
#define sithSound_ReadSoundsListText_ADDR (0x004EEF00)
#define sithSound_FreeWorldSounds_ADDR (0x004EF0C0)
#define sithSound_New_ADDR (0x004EF170)
#define sithSound_Load_ADDR (0x004EF1D0)
#define sithSound_GetFromIdx_ADDR (0x004EF3F0)
#define sithSound_LoadFileData_ADDR (0x004EF430)
#define sithSound_UnloadData_ADDR (0x004EF5D0)
#define sithSound_LoadData_ADDR (0x004EF620)
#define sithSound_ReadDataFromFd_ADDR (0x004EF660)
#define sithSound_FreeUpMemory_ADDR (0x004EF6C0)
#define sithSound_InitFromPath_ADDR (0x004EF7E0)

int sithSound_Startup();
int sithSound_Shutdown();
int sithSound_ReadSoundsListText(SithWorld *pWorld, int bSkip);
void sithSound_FreeWorldSounds(SithWorld *pWorld);
int sithSound_New(SithWorld *world, int num);
sithSound* sithSound_Load(char *sound_fname, int a2);
sithSound* sithSound_GetFromIdx(int idx);
sithSound* sithSound_GetWorldSoundByIndex(SithWorld *world, int idx); // Added: overflow page accessor
int sithSound_LoadFileData(sithSound *sound);
int sithSound_UnloadData(sithSound *sound);
stdSound_buffer_t* sithSound_LoadData(sithSound *sound);
int sithSound_FreeUpMemory(uint32_t idk);
stdSound_buffer_t* sithSound_InitFromPath(char *path);
int sithSound_ReadDataFromFd(int fd, sithSound *sound);

//static int (*sithSound_ReadSoundsListText)(SithWorld *world, int a2) = (void*)sithSound_ReadSoundsListText_ADDR;
//static sithSound* (*sithSound_Load)(char *sound_fname, int a2) = (void*)sithSound_Load_ADDR;
//static int (*sithSound_LoadFileData)(sithSound *sound) = (void*)sithSound_LoadFileData_ADDR;
//static unsigned int (*sithSound_FreeUpMemory)(sithSound *sound) = (void*)sithSound_FreeUpMemory_ADDR;

#endif // _SITHSOUND_H
