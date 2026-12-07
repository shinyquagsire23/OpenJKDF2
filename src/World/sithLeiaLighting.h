#ifndef _WORLD_SITHLEIALIGHTING_H
#define _WORLD_SITHLEIALIGHTING_H

#include "types.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef SITHRENDER_LEIA_LIGHTING

typedef struct sithLeiaMeshRestore
{
    flex_t* red;
    flex_t* green;
    flex_t* blue;
    int bBoundRgb;
} sithLeiaMeshRestore;

// Added: Experimental real-time unbaked LEIA static point-light pipeline for Things & PoV weapons
void sithLeiaLighting_Load(SithWorld* pWorld);
void sithLeiaLighting_Free(SithWorld* pWorld);

int sithLeiaLighting_HasSectorLights(const SithSector* pSector);
flex_t sithLeiaLighting_EvalPointMono(SithSector* pSector, const rdVector3* pWorldPos);

void sithLeiaLighting_BeginDraw(SithSector* pSector, const rdVector3* pAnchorPos, int bPerVertexShadow);
void sithLeiaLighting_EndDraw(void);
int sithLeiaLighting_IsDrawActive(void);

void sithLeiaLighting_BindMesh(rdMesh* pMesh, const rdMatrix34* pOrient, const rdMatrix34* pMatInv, sithLeiaMeshRestore* pRestore);
void sithLeiaLighting_UnbindMesh(rdMesh* pMesh, const sithLeiaMeshRestore* pRestore);
flex_t sithLeiaLighting_EvalActiveMeshDiffuse(const rdMatrix34* pOrient);

#endif // SITHRENDER_LEIA_LIGHTING

#ifdef __cplusplus
}
#endif

#endif // _WORLD_SITHLEIALIGHTING_H
