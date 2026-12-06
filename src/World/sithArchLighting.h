#ifndef _WORLD_SITHARCHLIGHTING_H
#define _WORLD_SITHARCHLIGHTING_H

#include "types.h"

#ifdef JKM_LIGHTING

void sithArchLighting_Free(SithWorld* pWorld);
int sithArchLighting_ParseSection(SithWorld *pWorld, int unk);
#ifdef SITHRENDER_ARCH_LIGHT_SAMPLING
flex_t sithArchLighting_ThingAmbient(SithThing* pThing, flex_t ambient); // Added
#endif

#endif // JKM_LIGHTING

#endif // _WORLD_SITHARCHLIGHTING_H