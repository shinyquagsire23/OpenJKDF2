#include "World/sithLeiaLighting.h"

#ifdef SITHRENDER_LEIA_LIGHTING

#include "stdPlatform.h"
#include "jk.h"
#include "globals.h"
#include "Win95/std.h"
#include "Win95/stdDisplay.h"
#include "General/stdMath.h"
#include "General/stdString.h"
#include "Primitives/rdMatrix.h"
#include "Primitives/rdModel3.h"
#include "Primitives/rdVector.h"
#include "Engine/rdroid.h"
#include "Engine/rdColormap.h"
#include "Engine/rdMaterial.h"
#include "Raster/rdCache.h"
#include "World/jkPlayer.h"
#include "World/sithSector.h"
#include "World/sithWorld.h"
#include "external/fcaseopen/fcaseopen.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SITHLEIA_MAX_SECTOR_LIGHTS 24
#define SITHLEIA_MAX_PORTAL_HOPS   32

typedef struct sithLeiaLight
{
    rdVector3 pos;
    flex_t intensity;
    rdVector3 color;         // Exact JSON RGB * intensity, or (I, I, I)
    rdVector3 inferredColor; // Optional emissive-fixture tinted RGB * intensity
    flex_t cullRadius;
    int32_t sectorIdx;
    int32_t bHasJsonRgb;
    int32_t bHasInferredRgb;
} sithLeiaLight;

static SithWorld* sithLeia_pWorld = NULL;
static sithLeiaLight* sithLeia_aLights = NULL;
static int sithLeia_numLights = 0;

static int* sithLeia_aSectorStart = NULL;   // numSectors + 1 CSR offsets
static int* sithLeia_aSectorIndices = NULL; // packed light indices per sector

static flex_t* sithLeia_aScratchR = NULL;
static flex_t* sithLeia_aScratchG = NULL;
static flex_t* sithLeia_aScratchB = NULL;
static int sithLeia_scratchCap = 0;

// Active per-Thing / per-PoV draw scope
static int sithLeia_bDrawActive = 0;
static SithSector* sithLeia_pActiveSector = NULL;
static rdVector3 sithLeia_activeAnchorPos = {0, 0, 0};
static int sithLeia_bPerVertexShadow = 0;
static int sithLeia_savedVertexColorMode = 0;

// --- Minimal zero-dependency JSON reader for unbaker *_lights.json sidecars ---

typedef struct sithLeiaJsonCursor
{
    const char* p;
    const char* end;
} sithLeiaJsonCursor;

static void sithLeiaJson_SkipWs(sithLeiaJsonCursor* c)
{
    while (c->p < c->end && (*c->p == ' ' || *c->p == '\t' || *c->p == '\r' || *c->p == '\n'))
        c->p++;
}

static int sithLeiaJson_ParseString(sithLeiaJsonCursor* c, char* outBuf, size_t outCap)
{
    sithLeiaJson_SkipWs(c);
    if (c->p >= c->end || *c->p != '"')
        return 0;
    c->p++;
    size_t w = 0;
    while (c->p < c->end)
    {
        char ch = *c->p++;
        if (ch == '"')
        {
            if (outBuf && outCap > 0)
                outBuf[w < outCap ? w : (outCap - 1)] = '\0';
            return 1;
        }
        if (ch == '\\' && c->p < c->end)
            ch = *c->p++;
        if (outBuf && w + 1 < outCap)
            outBuf[w++] = ch;
    }
    return 0;
}

static int sithLeiaJson_ParseNumber(sithLeiaJsonCursor* c, double* outVal)
{
    sithLeiaJson_SkipWs(c);
    if (c->p >= c->end)
        return 0;
    char* endPtr = NULL;
    double val = strtod(c->p, &endPtr);
    if (!endPtr || endPtr == c->p)
        return 0;
    c->p = endPtr;
    if (outVal)
        *outVal = val;
    return 1;
}

static int sithLeiaJson_SkipValue(sithLeiaJsonCursor* c);

static int sithLeiaJson_ParseFloatArray(sithLeiaJsonCursor* c, double* outArr, int maxCount, int* outCount)
{
    if (outCount)
        *outCount = 0;
    sithLeiaJson_SkipWs(c);
    if (c->p >= c->end)
        return 0;
    if (c->end - c->p >= 4 && strncmp(c->p, "null", 4) == 0)
    {
        c->p += 4;
        return 1;
    }
    if (*c->p != '[')
        return sithLeiaJson_SkipValue(c);
    c->p++;
    int count = 0;
    while (c->p < c->end)
    {
        sithLeiaJson_SkipWs(c);
        if (c->p < c->end && *c->p == ']')
        {
            c->p++;
            if (outCount)
                *outCount = count;
            return 1;
        }
        double v = 0.0;
        if (!sithLeiaJson_ParseNumber(c, &v))
            return 0;
        if (count < maxCount && outArr)
            outArr[count] = v;
        count++;
        sithLeiaJson_SkipWs(c);
        if (c->p < c->end && *c->p == ',')
            c->p++;
    }
    return 0;
}

static int sithLeiaJson_SkipValue(sithLeiaJsonCursor* c)
{
    sithLeiaJson_SkipWs(c);
    if (c->p >= c->end)
        return 0;
    char ch = *c->p;
    if (ch == '"')
        return sithLeiaJson_ParseString(c, NULL, 0);
    if (ch == '{')
    {
        c->p++;
        while (c->p < c->end)
        {
            sithLeiaJson_SkipWs(c);
            if (c->p < c->end && *c->p == '}')
            {
                c->p++;
                return 1;
            }
            if (!sithLeiaJson_ParseString(c, NULL, 0))
                return 0;
            sithLeiaJson_SkipWs(c);
            if (c->p >= c->end || *c->p != ':')
                return 0;
            c->p++;
            if (!sithLeiaJson_SkipValue(c))
                return 0;
            sithLeiaJson_SkipWs(c);
            if (c->p < c->end && *c->p == ',')
                c->p++;
        }
        return 0;
    }
    if (ch == '[')
    {
        c->p++;
        while (c->p < c->end)
        {
            sithLeiaJson_SkipWs(c);
            if (c->p < c->end && *c->p == ']')
            {
                c->p++;
                return 1;
            }
            if (!sithLeiaJson_SkipValue(c))
                return 0;
            sithLeiaJson_SkipWs(c);
            if (c->p < c->end && *c->p == ',')
                c->p++;
        }
        return 0;
    }
    if (c->end - c->p >= 4 && (strncmp(c->p, "null", 4) == 0 || strncmp(c->p, "true", 4) == 0))
    {
        c->p += 4;
        return 1;
    }
    if (c->end - c->p >= 5 && strncmp(c->p, "false", 5) == 0)
    {
        c->p += 5;
        return 1;
    }
    return sithLeiaJson_ParseNumber(c, NULL);
}

static char* sithLeia_ReadTextFile(const char* path, size_t* outLen)
{
    if (outLen)
        *outLen = 0;
    FILE* fp = fcaseopen(path, "rb");
    if (fp)
    {
        if (fseek(fp, 0, SEEK_END) != 0)
        {
            fclose(fp);
            return NULL;
        }
        long sz = ftell(fp);
        if (sz <= 0 || sz > 32 * 1024 * 1024)
        {
            fclose(fp);
            return NULL;
        }
        rewind(fp);
        char* buf = (char*)SITH_ALLOC((uint32_t)sz + 1);
        if (!buf)
        {
            fclose(fp);
            return NULL;
        }
        size_t got = fread(buf, 1, (size_t)sz, fp);
        fclose(fp);
        buf[got] = '\0';
        if (outLen)
            *outLen = got;
        return buf;
    }

    if (pSithHS && pSithHS->fileOpen)
    {
        stdFile_t hf = pSithHS->fileOpen(path, "rb");
        if (hf)
        {
            size_t sz = (size_t)pSithHS->fileSize(hf);
            if (sz == 0 || sz > 32 * 1024 * 1024)
            {
                pSithHS->fileClose(hf);
                return NULL;
            }
            char* buf = (char*)SITH_ALLOC((uint32_t)sz + 1);
            if (!buf)
            {
                pSithHS->fileClose(hf);
                return NULL;
            }
            size_t got = (size_t)pSithHS->fileRead(hf, buf, sz);
            pSithHS->fileClose(hf);
            buf[got] = '\0';
            if (outLen)
                *outLen = got;
            return buf;
        }
    }
    return NULL;
}

static char* sithLeia_OpenSidecarForWorld(SithWorld* pWorld, size_t* outLen, char* outResolvedPath, size_t outPathCap)
{
    if (!pWorld || !pWorld->map_jkl_fname[0])
        return NULL;

    const char* base = pWorld->map_jkl_fname;
    for (const char* p = base; *p; p++)
    {
        if (*p == '/' || *p == '\\')
            base = p + 1;
    }

    char stem[64];
    stdString_SafeStrCopy(stem, base, sizeof(stem));
    char* dot = strrchr(stem, '.');
    if (dot)
        *dot = '\0';
    if (!stem[0] || !__strcmpi(stem, "static"))
        return NULL;

    char candidate[512];
    const char* envDir = getenv("OPENJKDF2_LEIA_DIR");
    if (envDir && envDir[0])
    {
        stdString_snprintf(candidate, sizeof(candidate), "%s/%s_lights.json", envDir, stem);
        char* data = sithLeia_ReadTextFile(candidate, outLen);
        if (data)
        {
            stdString_SafeStrCopy(outResolvedPath, candidate, outPathCap);
            return data;
        }
        stdString_snprintf(candidate, sizeof(candidate), "%s/%s.lights.json", envDir, stem);
        data = sithLeia_ReadTextFile(candidate, outLen);
        if (data)
        {
            stdString_SafeStrCopy(outResolvedPath, candidate, outPathCap);
            return data;
        }
    }

    static const char* const s_templates[] = {
        "resource/leia/%s_lights.json",
        "resource/leia/%s.lights.json",
        "jkl/%s_lights.json",
        "jkl/%s.lights.json",
        "leia/%s_lights.json",
        "leia/%s.lights.json",
    };

    for (size_t i = 0; i < sizeof(s_templates) / sizeof(s_templates[0]); i++)
    {
        stdString_snprintf(candidate, sizeof(candidate), s_templates[i], stem);
        char* data = sithLeia_ReadTextFile(candidate, outLen);
        if (data)
        {
            stdString_SafeStrCopy(outResolvedPath, candidate, outPathCap);
            return data;
        }
    }

    return NULL;
}

// --- Geometry, convex-sector portal visibility, and emissive color inference ---

static flex_t sithLeia_PointToAabbDistSq(const rdVector3* p, const rdVector3* bmin, const rdVector3* bmax)
{
    flex_t dx = (flex_t)0.0;
    if (p->x < bmin->x) dx = bmin->x - p->x;
    else if (p->x > bmax->x) dx = p->x - bmax->x;

    flex_t dy = (flex_t)0.0;
    if (p->y < bmin->y) dy = bmin->y - p->y;
    else if (p->y > bmax->y) dy = p->y - bmax->y;

    flex_t dz = (flex_t)0.0;
    if (p->z < bmin->z) dz = bmin->z - p->z;
    else if (p->z > bmax->z) dz = p->z - bmax->z;

    return dx * dx + dy * dy + dz * dz;
}

static int sithLeia_RayPortalHit(
    const SithWorld* pWorld,
    const SithSurface* pSurf,
    const rdVector3* orig,
    const rdVector3* dseg,
    flex_d_t dlen,
    flex_d_t curT,
    flex_d_t maxT,
    flex_d_t* outTHit)
{
    if (!pSurf || pSurf->surfaceInfo.face.numVertices < 3 || !pSurf->surfaceInfo.face.vertexPosIdx)
        return 0;

    const rdVector3* n = &pSurf->surfaceInfo.face.normal;
    flex_d_t ndot = (flex_d_t)dseg->x * n->x + (flex_d_t)dseg->y * n->y + (flex_d_t)dseg->z * n->z;
    // SithSurface normals point inward into pSurf->pSector; exiting rays satisfy dseg . n < 0.
    if (ndot >= -(1e-6 * dlen))
        return 0;

    const rdVector3* verts = pWorld->aVertices;
    const int32_t* idx = pSurf->surfaceInfo.face.vertexPosIdx;
    const rdVector3* v0 = &verts[idx[0]];
    const flex_d_t baryTol = 2e-4;
    const flex_d_t detEps = 1e-8;
    flex_d_t tTol = 1e-3 / (dlen > 1e-6 ? dlen : 1e-6);
    if (tTol > 0.05)
        tTol = 0.05;

    uint32_t nVerts = pSurf->surfaceInfo.face.numVertices;
    for (uint32_t k = 1; k + 1 < nVerts; k++)
    {
        const rdVector3* v1 = &verts[idx[k]];
        const rdVector3* v2 = &verts[idx[k + 1]];

        flex_d_t e1x = (flex_d_t)v1->x - v0->x;
        flex_d_t e1y = (flex_d_t)v1->y - v0->y;
        flex_d_t e1z = (flex_d_t)v1->z - v0->z;

        flex_d_t e2x = (flex_d_t)v2->x - v0->x;
        flex_d_t e2y = (flex_d_t)v2->y - v0->y;
        flex_d_t e2z = (flex_d_t)v2->z - v0->z;

        flex_d_t px = (flex_d_t)dseg->y * e2z - (flex_d_t)dseg->z * e2y;
        flex_d_t py = (flex_d_t)dseg->z * e2x - (flex_d_t)dseg->x * e2z;
        flex_d_t pz = (flex_d_t)dseg->x * e2y - (flex_d_t)dseg->y * e2x;

        flex_d_t det = e1x * px + e1y * py + e1z * pz;
        if (fabs(det) <= detEps)
            continue;

        flex_d_t invDet = 1.0 / det;
        flex_d_t tx = (flex_d_t)orig->x - v0->x;
        flex_d_t ty = (flex_d_t)orig->y - v0->y;
        flex_d_t tz = (flex_d_t)orig->z - v0->z;

        flex_d_t u = (tx * px + ty * py + tz * pz) * invDet;
        if (u < -baryTol || u > 1.0 + baryTol)
            continue;

        flex_d_t qx = ty * e1z - tz * e1y;
        flex_d_t qy = tz * e1x - tx * e1z;
        flex_d_t qz = tx * e1y - ty * e1x;

        flex_d_t v = ((flex_d_t)dseg->x * qx + (flex_d_t)dseg->y * qy + (flex_d_t)dseg->z * qz) * invDet;
        if (v < -baryTol || u + v > 1.0 + baryTol)
            continue;

        flex_d_t tHit = (e2x * qx + e2y * qy + e2z * qz) * invDet;
        if (tHit >= curT - tTol && tHit <= maxT + tTol)
        {
            *outTHit = tHit;
            return 1;
        }
    }
    return 0;
}

// Walk Sith's convex-sector portal graph from orig (in startSec) to dest (in tgtSec).
// Returns 1 if the segment passes cleanly through visible portals, 0 if occluded by opaque geometry.
static int sithLeia_TracePortalVis(
    const SithWorld* pWorld,
    int startSecIdx,
    const rdVector3* orig,
    int tgtSecIdx,
    const rdVector3* dest)
{
    if (startSecIdx < 0 || tgtSecIdx < 0 || startSecIdx >= (int)pWorld->numSectors || tgtSecIdx >= (int)pWorld->numSectors)
        return 0;
    if (startSecIdx == tgtSecIdx)
        return 1;

    rdVector3 dseg;
    rdVector_Sub3(&dseg, dest, orig);
    flex_d_t dlen = sqrt((flex_d_t)dseg.x * dseg.x + (flex_d_t)dseg.y * dseg.y + (flex_d_t)dseg.z * dseg.z);
    if (dlen <= 1e-5)
        return 1;

    flex_d_t tTol = 1e-3 / dlen;
    if (tTol > 0.05)
        tTol = 0.05;

    const SithSector* curSec = &pWorld->aSectors[startSecIdx];
    const SithSector* tgtSec = &pWorld->aSectors[tgtSecIdx];
    flex_d_t curT = 0.0;

    for (int hop = 0; hop < SITHLEIA_MAX_PORTAL_HOPS; hop++)
    {
        if (curSec == tgtSec)
            return 1;

        const SithSurfaceAdjoin* bestAdj = NULL;
        flex_d_t bestT = 1e9;

        for (const SithSurfaceAdjoin* adj = curSec->adjoins; adj; adj = adj->next)
        {
            if ((adj->flags & 1) == 0 || !adj->sector || !adj->surface)
                continue;

            flex_d_t tHit = 0.0;
            if (!sithLeia_RayPortalHit(pWorld, adj->surface, orig, &dseg, dlen, curT, 1.0, &tHit))
                continue;

            if (!bestAdj || tHit < bestT - 2.0 * tTol ||
                (fabs(tHit - bestT) <= 2.0 * tTol && adj->sector == tgtSec))
            {
                bestAdj = adj;
                bestT = tHit;
            }
        }

        if (!bestAdj)
            return 0;

        curSec = bestAdj->sector;
        if (bestT > curT)
            curT = bestT;
    }

    return (curSec == tgtSec) ? 1 : 0;
}

// Step from an interior anchor (e.g. camera lookPos or Thing center in pAnchorSec) to pTargetPos.
// Crosses open visible portals so a weapon barrel or outstretched arm entering a lit doorway picks up
// that doorway's sector, while clamping against opaque sector planes so viewmodels never poke into walls.
static SithSector* sithLeia_ResolveTargetSectorAndClamp(
    const SithWorld* pWorld,
    SithSector* pAnchorSec,
    const rdVector3* pAnchorPos,
    const rdVector3* pTargetPos,
    rdVector3* outPos)
{
    *outPos = *pTargetPos;
    if (!pWorld || !pAnchorSec)
        return pAnchorSec;

    rdVector3 dseg;
    rdVector_Sub3(&dseg, pTargetPos, pAnchorPos);
    flex_d_t dlen = sqrt((flex_d_t)dseg.x * dseg.x + (flex_d_t)dseg.y * dseg.y + (flex_d_t)dseg.z * dseg.z);
    if (dlen <= 1e-4)
        return pAnchorSec;

    SithSector* curSec = pAnchorSec;
    flex_d_t curT = 0.0;

    for (int hop = 0; hop < 8; hop++)
    {
        const SithSurfaceAdjoin* bestAdj = NULL;
        flex_d_t bestT = 1e9;
        for (const SithSurfaceAdjoin* adj = curSec->adjoins; adj; adj = adj->next)
        {
            if ((adj->flags & 1) == 0 || !adj->sector || !adj->surface)
                continue;
            flex_d_t tHit = 0.0;
            if (sithLeia_RayPortalHit(pWorld, adj->surface, pAnchorPos, &dseg, dlen, curT, 1.0, &tHit))
            {
                if (!bestAdj || tHit < bestT)
                {
                    bestAdj = adj;
                    bestT = tHit;
                }
            }
        }

        if (!bestAdj || bestT >= 1.0)
            break;

        curSec = bestAdj->sector;
        if (bestT > curT)
            curT = bestT;
    }

    // Clamp outPos against opaque planes of curSec so vertices rendered with cleared Z-buffer
    // (such as PoV guns pressed against walls) stay strictly inside curSec.
    const rdVector3* worldVerts = pWorld->aVertices;
    for (uint32_t s = 0; s < curSec->numSurfaces; s++)
    {
        const SithSurface* surf = &curSec->surfaces[s];
        if (surf->pAdjoin && (surf->pAdjoin->flags & 1) != 0)
            continue;
        if (surf->surfaceInfo.face.numVertices < 3 || !surf->surfaceInfo.face.vertexPosIdx)
            continue;

        const rdVector3* v0 = &worldVerts[surf->surfaceInfo.face.vertexPosIdx[0]];
        const rdVector3* n = &surf->surfaceInfo.face.normal;
        flex_t dist = (outPos->x - v0->x) * n->x + (outPos->y - v0->y) * n->y + (outPos->z - v0->z) * n->z;
        if (dist < (flex_t)0.002)
        {
            flex_t push = (flex_t)0.002 - dist;
            outPos->x += n->x * push;
            outPos->y += n->y * push;
            outPos->z += n->z * push;
        }
    }

    return curSec;
}

static void sithLeia_AccumEmissiveSectorSurfaces(
    const SithWorld* pWorld,
    const SithSector* pSec,
    const rdVector3* pLightPos,
    double* ioR,
    double* ioG,
    double* ioB,
    double* ioWeight)
{
    if (!pSec || !pSec->surfaces || !pSec->colormap || !pSec->colormap->lightlevel)
        return;

    const rdColormap* cmp = pSec->colormap;
    const uint8_t* darkTable = (const uint8_t*)cmp->lightlevel; // light level 0 (darkest)
    const rdVector3* worldVerts = pWorld->aVertices;

    for (uint32_t s = 0; s < pSec->numSurfaces; s++)
    {
        const SithSurface* surf = &pSec->surfaces[s];
        if (surf->pAdjoin && (surf->pAdjoin->flags & 1) != 0)
            continue;
        const rdFace* face = &surf->surfaceInfo.face;
        if (!face->material || face->numVertices < 3 || !face->vertexPosIdx)
            continue;

        rdVector3 centroid = {0, 0, 0};
        for (uint32_t v = 0; v < face->numVertices; v++)
        {
            const rdVector3* vp = &worldVerts[face->vertexPosIdx[v]];
            centroid.x += vp->x;
            centroid.y += vp->y;
            centroid.z += vp->z;
        }
        flex_t invN = (flex_t)1.0 / (flex_t)face->numVertices;
        centroid.x *= invN;
        centroid.y *= invN;
        centroid.z *= invN;

        flex_t distSq = rdVector_DistSquared3(pLightPos, &centroid);
        if (distSq > (flex_t)(1.35 * 1.35))
            continue;

        rdMaterial* mat = face->material;
        int cel = (int)face->wallCel;
        if (cel < 0 || cel >= (int)mat->num_texinfo || cel >= RDMATERIAL_MAX_TEXINFOS)
            cel = 0;
        if (mat->num_texinfo <= 0 || !mat->texinfos[cel])
            continue;

        rdTexinfo* texinfo = mat->texinfos[cel];
        if ((texinfo->header.texture_type & 8) == 0 || !texinfo->texture_ptr)
            continue;
        tVBuffer* vbuf = texinfo->texture_ptr->texture_struct[0];
        if (!vbuf || vbuf->format.format.is16bit || vbuf->format.width <= 0 || vbuf->format.height <= 0)
            continue;

        const uint8_t* pixels = (const uint8_t*)stdDisplay_VBufferGetPixels(vbuf);
        if (!pixels)
            continue;

        int w = (int)vbuf->format.width;
        int h = (int)vbuf->format.height;
        int stride = (int)vbuf->format.rowSize > 0 ? (int)vbuf->format.rowSize : w;
        int stepX = w > 16 ? (w / 16) : 1;
        int stepY = h > 16 ? (h / 16) : 1;

        double surfR = 0.0, surfG = 0.0, surfB = 0.0;
        int emissiveCount = 0;

        for (int y = 0; y < h; y += stepY)
        {
            const uint8_t* row = pixels + (size_t)y * stride;
            for (int x = 0; x < w; x += stepX)
            {
                uint8_t palIdx = row[x];
                if (palIdx == 0)
                    continue;
                uint8_t darkIdx = darkTable[palIdx];
                const rdColor24* cDark = &cmp->colors[darkIdx];
                const rdColor24* cFull = &cmp->colors[palIdx];
                int maxDark = cDark->r > cDark->g ? (cDark->r > cDark->b ? cDark->r : cDark->b) : (cDark->g > cDark->b ? cDark->g : cDark->b);
                int maxFull = cFull->r > cFull->g ? (cFull->r > cFull->b ? cFull->r : cFull->b) : (cFull->g > cFull->b ? cFull->g : cFull->b);
                if (maxDark >= 72 && maxFull > 0 && maxDark * 10 >= maxFull * 7)
                {
                    surfR += (double)cDark->r / 255.0;
                    surfG += (double)cDark->g / 255.0;
                    surfB += (double)cDark->b / 255.0;
                    emissiveCount++;
                }
            }
        }

        if (emissiveCount > 0)
        {
            double wSurf = 1.0 / (0.05 + (double)distSq);
            *ioR += (surfR / emissiveCount) * wSurf;
            *ioG += (surfG / emissiveCount) * wSurf;
            *ioB += (surfB / emissiveCount) * wSurf;
            *ioWeight += wSurf;
        }
    }
}

static void sithLeia_InferMonochromeLightColor(const SithWorld* pWorld, sithLeiaLight* pLight)
{
    pLight->inferredColor = pLight->color;
    pLight->bHasInferredRgb = pLight->bHasJsonRgb;
    if (pLight->bHasJsonRgb || pLight->sectorIdx < 0 || pLight->sectorIdx >= (int)pWorld->numSectors)
        return;

    const SithSector* homeSec = &pWorld->aSectors[pLight->sectorIdx];
    double sumR = 0.0, sumG = 0.0, sumB = 0.0, sumW = 0.0;

    sithLeia_AccumEmissiveSectorSurfaces(pWorld, homeSec, &pLight->pos, &sumR, &sumG, &sumB, &sumW);
    for (const SithSurfaceAdjoin* adj = homeSec->adjoins; adj; adj = adj->next)
    {
        if ((adj->flags & 1) == 0 || !adj->sector)
            continue;
        if (sithLeia_PointToAabbDistSq(&pLight->pos, &adj->sector->boundingbox_onecorner, &adj->sector->boundingbox_othercorner) <= (flex_t)1.0)
            sithLeia_AccumEmissiveSectorSurfaces(pWorld, adj->sector, &pLight->pos, &sumR, &sumG, &sumB, &sumW);
    }

    // Also fold in explicit sector colormap tint if non-neutral
    double tintR = 1.0, tintG = 1.0, tintB = 1.0;
    if (homeSec->colormap)
    {
        if (homeSec->colormap->tint.x > 0.0 || homeSec->colormap->tint.y > 0.0 || homeSec->colormap->tint.z > 0.0)
        {
            tintR = 1.0 + 0.5 * (double)homeSec->colormap->tint.x;
            tintG = 1.0 + 0.5 * (double)homeSec->colormap->tint.y;
            tintB = 1.0 + 0.5 * (double)homeSec->colormap->tint.z;
        }
    }

    double r = tintR, g = tintG, b = tintB;
    if (sumW > 1e-5)
    {
        double er = sumR / sumW;
        double eg = sumG / sumW;
        double eb = sumB / sumW;
        double luma = 0.2126 * er + 0.7152 * eg + 0.0722 * eb;
        if (luma > 1e-3)
        {
            er /= luma;
            eg /= luma;
            eb /= luma;
            // Blend 60% emissive fixture hue with 40% neutral white so skin tones stay natural
            r *= (0.40 + 0.60 * er);
            g *= (0.40 + 0.60 * eg);
            b *= (0.40 + 0.60 * eb);
        }
    }

    double finalLuma = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    if (finalLuma > 1e-4)
    {
        r /= finalLuma;
        g /= finalLuma;
        b /= finalLuma;
        double maxCh = r > g ? (r > b ? r : b) : (g > b ? g : b);
        double minCh = r < g ? (r < b ? r : b) : (g < b ? g : b);
        if (maxCh > 1.45)
        {
            double s = 1.45 / maxCh;
            r *= s; g *= s; b *= s;
        }
        if (maxCh - minCh > 0.03)
        {
            pLight->inferredColor.x = pLight->intensity * (flex_t)r;
            pLight->inferredColor.y = pLight->intensity * (flex_t)g;
            pLight->inferredColor.z = pLight->intensity * (flex_t)b;
            pLight->bHasInferredRgb = 1;
        }
    }
}

typedef struct sithLeiaSectorCand
{
    int lightIdx;
    flex_t score;
} sithLeiaSectorCand;

static void sithLeia_BuildSectorLightLists(SithWorld* pWorld)
{
    int numSectors = (int)pWorld->numSectors;
    if (numSectors <= 0 || sithLeia_numLights <= 0)
        return;

    int* secCounts = (int*)SITH_ALLOC((uint32_t)numSectors * sizeof(int));
    sithLeiaSectorCand* secCands = (sithLeiaSectorCand*)SITH_ALLOC((uint32_t)numSectors * SITHLEIA_MAX_SECTOR_LIGHTS * sizeof(sithLeiaSectorCand));
    int* visitedStamp = (int*)SITH_ALLOC((uint32_t)numSectors * sizeof(int));
    int* bfsQueue = (int*)SITH_ALLOC((uint32_t)numSectors * sizeof(int));

    if (!secCounts || !secCands || !visitedStamp || !bfsQueue)
    {
        if (secCounts) SITH_FREE(secCounts);
        if (secCands) SITH_FREE(secCands);
        if (visitedStamp) SITH_FREE(visitedStamp);
        if (bfsQueue) SITH_FREE(bfsQueue);
        return;
    }

    memset(secCounts, 0, (size_t)numSectors * sizeof(int));
    memset(visitedStamp, 0, (size_t)numSectors * sizeof(int));

    for (int li = 0; li < sithLeia_numLights; li++)
    {
        const sithLeiaLight* L = &sithLeia_aLights[li];
        if (L->sectorIdx < 0 || L->sectorIdx >= numSectors)
            continue;

        int stamp = li + 1;
        int qHead = 0, qTail = 0;
        bfsQueue[qTail++] = L->sectorIdx;
        visitedStamp[L->sectorIdx] = stamp;
        flex_t radSq = L->cullRadius * L->cullRadius;

        while (qHead < qTail)
        {
            int sIdx = bfsQueue[qHead++];
            const SithSector* sec = &pWorld->aSectors[sIdx];

            flex_t centerDistSq = rdVector_DistSquared3(&L->pos, &sec->center);
            flex_t score = L->intensity / ((flex_t)0.05 + centerDistSq);

            sithLeiaSectorCand* slotArr = &secCands[sIdx * SITHLEIA_MAX_SECTOR_LIGHTS];
            int cnt = secCounts[sIdx];
            if (cnt < SITHLEIA_MAX_SECTOR_LIGHTS)
            {
                slotArr[cnt].lightIdx = li;
                slotArr[cnt].score = score;
                secCounts[sIdx] = cnt + 1;
            }
            else
            {
                int worst = 0;
                for (int k = 1; k < SITHLEIA_MAX_SECTOR_LIGHTS; k++)
                {
                    if (slotArr[k].score < slotArr[worst].score)
                        worst = k;
                }
                if (score > slotArr[worst].score)
                {
                    slotArr[worst].lightIdx = li;
                    slotArr[worst].score = score;
                }
            }

            for (const SithSurfaceAdjoin* adj = sec->adjoins; adj; adj = adj->next)
            {
                if ((adj->flags & 1) == 0 || !adj->sector)
                    continue;
                int nextIdx = (int)adj->sector->id;
                if (nextIdx < 0 || nextIdx >= numSectors || visitedStamp[nextIdx] == stamp)
                    continue;

                const SithSector* nextSec = &pWorld->aSectors[nextIdx];
                if (sithLeia_PointToAabbDistSq(&L->pos, &nextSec->boundingbox_onecorner, &nextSec->boundingbox_othercorner) <= radSq)
                {
                    visitedStamp[nextIdx] = stamp;
                    bfsQueue[qTail++] = nextIdx;
                }
            }
        }
    }

    int totalRefs = 0;
    for (int s = 0; s < numSectors; s++)
        totalRefs += secCounts[s];

    sithLeia_aSectorStart = (int*)SITH_ALLOC((uint32_t)(numSectors + 1) * sizeof(int));
    sithLeia_aSectorIndices = totalRefs > 0 ? (int*)SITH_ALLOC((uint32_t)totalRefs * sizeof(int)) : NULL;

    if (sithLeia_aSectorStart && (totalRefs == 0 || sithLeia_aSectorIndices))
    {
        int cursor = 0;
        for (int s = 0; s < numSectors; s++)
        {
            sithLeia_aSectorStart[s] = cursor;
            sithLeiaSectorCand* slotArr = &secCands[s * SITHLEIA_MAX_SECTOR_LIGHTS];
            int cnt = secCounts[s];
            // Insertion-sort descending by score
            for (int a = 1; a < cnt; a++)
            {
                sithLeiaSectorCand key = slotArr[a];
                int b = a - 1;
                while (b >= 0 && slotArr[b].score < key.score)
                {
                    slotArr[b + 1] = slotArr[b];
                    b--;
                }
                slotArr[b + 1] = key;
            }
            for (int k = 0; k < cnt; k++)
                sithLeia_aSectorIndices[cursor++] = slotArr[k].lightIdx;
        }
        sithLeia_aSectorStart[numSectors] = cursor;
    }

    SITH_FREE(secCounts);
    SITH_FREE(secCands);
    SITH_FREE(visitedStamp);
    SITH_FREE(bfsQueue);
}

void sithLeiaLighting_Free(SithWorld* pWorld)
{
    (void)pWorld;
    if (sithLeia_aLights) SITH_FREE(sithLeia_aLights);
    if (sithLeia_aSectorStart) SITH_FREE(sithLeia_aSectorStart);
    if (sithLeia_aSectorIndices) SITH_FREE(sithLeia_aSectorIndices);
    if (sithLeia_aScratchR) SITH_FREE(sithLeia_aScratchR);
    if (sithLeia_aScratchG) SITH_FREE(sithLeia_aScratchG);
    if (sithLeia_aScratchB) SITH_FREE(sithLeia_aScratchB);

    sithLeia_aLights = NULL;
    sithLeia_numLights = 0;
    sithLeia_aSectorStart = NULL;
    sithLeia_aSectorIndices = NULL;
    sithLeia_aScratchR = NULL;
    sithLeia_aScratchG = NULL;
    sithLeia_aScratchB = NULL;
    sithLeia_scratchCap = 0;
    sithLeia_pWorld = NULL;
    sithLeia_bDrawActive = 0;
    sithLeia_pActiveSector = NULL;
}

void sithLeiaLighting_Load(SithWorld* pWorld)
{
    sithLeiaLighting_Free(pWorld);
    if (!pWorld || pWorld->numSectors <= 0)
        return;

    size_t jsonLen = 0;
    char resolvedPath[512] = {0};
    char* jsonText = sithLeia_OpenSidecarForWorld(pWorld, &jsonLen, resolvedPath, sizeof(resolvedPath));
    if (!jsonText)
        return;

    int capLights = 64;
    sithLeiaLight* parsed = (sithLeiaLight*)SITH_ALLOC((uint32_t)capLights * sizeof(sithLeiaLight));
    if (!parsed)
    {
        SITH_FREE(jsonText);
        return;
    }

    int countLights = 0;
    sithLeiaJsonCursor cur = { jsonText, jsonText + jsonLen };
    sithLeiaJson_SkipWs(&cur);
    if (cur.p < cur.end && *cur.p == '{')
    {
        cur.p++;
        char key[64];
        while (cur.p < cur.end)
        {
            sithLeiaJson_SkipWs(&cur);
            if (cur.p < cur.end && *cur.p == '}')
            {
                cur.p++;
                break;
            }
            if (!sithLeiaJson_ParseString(&cur, key, sizeof(key)))
                break;
            sithLeiaJson_SkipWs(&cur);
            if (cur.p >= cur.end || *cur.p != ':')
                break;
            cur.p++;

            if (strcmp(key, "lights") == 0)
            {
                sithLeiaJson_SkipWs(&cur);
                if (cur.p < cur.end && *cur.p == '[')
                {
                    cur.p++;
                    while (cur.p < cur.end)
                    {
                        sithLeiaJson_SkipWs(&cur);
                        if (cur.p < cur.end && *cur.p == ']')
                        {
                            cur.p++;
                            break;
                        }
                        if (cur.p >= cur.end || *cur.p != '{')
                            break;
                        cur.p++;

                        int sectorIdx = -1;
                        double pos[3] = {0.0, 0.0, 0.0};
                        int posCnt = 0;
                        double intensity = 0.0;
                        double rgb[3] = {1.0, 1.0, 1.0};
                        int rgbCnt = 0;
                        double channels[4] = {0.0, 0.0, 0.0, 0.0};
                        int chanCnt = 0;
                        double endFalloff = 0.0;

                        char lkey[64];
                        while (cur.p < cur.end)
                        {
                            sithLeiaJson_SkipWs(&cur);
                            if (cur.p < cur.end && *cur.p == '}')
                            {
                                cur.p++;
                                break;
                            }
                            if (!sithLeiaJson_ParseString(&cur, lkey, sizeof(lkey)))
                                break;
                            sithLeiaJson_SkipWs(&cur);
                            if (cur.p >= cur.end || *cur.p != ':')
                                break;
                            cur.p++;

                            if (strcmp(lkey, "sector") == 0)
                            {
                                double sv = -1.0;
                                sithLeiaJson_ParseNumber(&cur, &sv);
                                sectorIdx = (int)sv;
                            }
                            else if (strcmp(lkey, "position") == 0)
                            {
                                sithLeiaJson_ParseFloatArray(&cur, pos, 3, &posCnt);
                            }
                            else if (strcmp(lkey, "intensity") == 0)
                            {
                                sithLeiaJson_ParseNumber(&cur, &intensity);
                            }
                            else if (strcmp(lkey, "rgb") == 0)
                            {
                                sithLeiaJson_ParseFloatArray(&cur, rgb, 3, &rgbCnt);
                            }
                            else if (strcmp(lkey, "channels") == 0)
                            {
                                sithLeiaJson_ParseFloatArray(&cur, channels, 4, &chanCnt);
                            }
                            else if (strcmp(lkey, "end_falloff") == 0)
                            {
                                sithLeiaJson_ParseNumber(&cur, &endFalloff);
                            }
                            else
                            {
                                sithLeiaJson_SkipValue(&cur);
                            }

                            sithLeiaJson_SkipWs(&cur);
                            if (cur.p < cur.end && *cur.p == ',')
                                cur.p++;
                        }

                        if (posCnt == 3 && intensity > 1e-5)
                        {
                            if (countLights >= capLights)
                            {
                                int newCap = capLights * 2;
                                sithLeiaLight* grown = (sithLeiaLight*)SITH_REALLOC(parsed, (uint32_t)newCap * sizeof(sithLeiaLight));
                                if (!grown)
                                    break;
                                parsed = grown;
                                capLights = newCap;
                            }

                            sithLeiaLight* dst = &parsed[countLights];
                            memset(dst, 0, sizeof(*dst));
                            dst->pos.x = (flex_t)pos[0];
                            dst->pos.y = (flex_t)pos[1];
                            dst->pos.z = (flex_t)pos[2];
                            dst->intensity = (flex_t)intensity;

                            if (chanCnt >= 4)
                            {
                                dst->color.x = (flex_t)channels[1];
                                dst->color.y = (flex_t)channels[2];
                                dst->color.z = (flex_t)channels[3];
                                dst->bHasJsonRgb = (fabs(channels[1] - channels[2]) > 1e-3 || fabs(channels[2] - channels[3]) > 1e-3) ? 1 : 0;
                            }
                            else if (rgbCnt == 3)
                            {
                                dst->color.x = (flex_t)(intensity * rgb[0]);
                                dst->color.y = (flex_t)(intensity * rgb[1]);
                                dst->color.z = (flex_t)(intensity * rgb[2]);
                                dst->bHasJsonRgb = (fabs(rgb[0] - rgb[1]) > 1e-3 || fabs(rgb[1] - rgb[2]) > 1e-3) ? 1 : 0;
                            }
                            else
                            {
                                dst->color.x = (flex_t)intensity;
                                dst->color.y = (flex_t)intensity;
                                dst->color.z = (flex_t)intensity;
                                dst->bHasJsonRgb = 0;
                            }

                            if (sectorIdx < 0 || sectorIdx >= (int)pWorld->numSectors)
                            {
                                SithSector* found = sithSector_FindSectorAtPos(pWorld, &dst->pos);
                                sectorIdx = found ? (int)found->id : -1;
                            }
                            dst->sectorIdx = sectorIdx;

                            double maxCh = dst->color.x > dst->color.y
                                ? (dst->color.x > dst->color.z ? (double)dst->color.x : (double)dst->color.z)
                                : (dst->color.y > dst->color.z ? (double)dst->color.y : (double)dst->color.z);
                            double rad = endFalloff > 0.0 ? endFalloff : sqrt(200.0 * maxCh);
                            if (rad < 2.0) rad = 2.0;
                            if (rad > 20.0) rad = 20.0;
                            dst->cullRadius = (flex_t)rad;

                            if (dst->sectorIdx >= 0)
                            {
                                sithLeia_InferMonochromeLightColor(pWorld, dst);
                                countLights++;
                            }
                        }

                        sithLeiaJson_SkipWs(&cur);
                        if (cur.p < cur.end && *cur.p == ',')
                            cur.p++;
                    }
                }
                else
                {
                    sithLeiaJson_SkipValue(&cur);
                }
            }
            else
            {
                sithLeiaJson_SkipValue(&cur);
            }

            sithLeiaJson_SkipWs(&cur);
            if (cur.p < cur.end && *cur.p == ',')
                cur.p++;
        }
    }

    SITH_FREE(jsonText);

    if (countLights <= 0)
    {
        SITH_FREE(parsed);
        return;
    }

    sithLeia_pWorld = pWorld;
    sithLeia_aLights = parsed;
    sithLeia_numLights = countLights;
    sithLeia_BuildSectorLightLists(pWorld);

    stdPlatform_Printf("OpenJKDF2: Loaded %d unbaked LEIA static lights from `%s`\n", countLights, resolvedPath);
}

int sithLeiaLighting_HasSectorLights(const SithSector* pSector)
{
    if (!jkPlayer_bEnableLeiaLighting || !pSector || !sithLeia_pWorld || !sithLeia_aSectorStart)
        return 0;
    if (sithWorld_g_pCurrentWorld != sithLeia_pWorld)
        return 0;
    int sIdx = (int)pSector->id;
    if (sIdx < 0 || sIdx >= (int)sithLeia_pWorld->numSectors)
        return 0;
    return (sithLeia_aSectorStart[sIdx + 1] > sithLeia_aSectorStart[sIdx]) ? 1 : 0;
}

flex_t sithLeiaLighting_EvalPointMono(SithSector* pSector, const rdVector3* pWorldPos)
{
    if (!sithLeiaLighting_HasSectorLights(pSector) || !pWorldPos)
        return (flex_t)0.0;

    int tgtSecIdx = (int)pSector->id;
    int begin = sithLeia_aSectorStart[tgtSecIdx];
    int end = sithLeia_aSectorStart[tgtSecIdx + 1];
    flex_t total = (flex_t)0.0;

    for (int i = begin; i < end; i++)
    {
        const sithLeiaLight* L = &sithLeia_aLights[sithLeia_aSectorIndices[i]];
        rdVector3 diff;
        rdVector_Sub3(&diff, &L->pos, pWorldPos);
        flex_t d2 = rdVector_Dot3(&diff, &diff);
        flex_t cullSq = L->cullRadius * L->cullRadius;
        if (d2 > cullSq)
            continue;

        if (!sithLeia_TracePortalVis(sithLeia_pWorld, L->sectorIdx, &L->pos, tgtSecIdx, pWorldPos))
            continue;

        flex_t d = stdMath_Sqrt(d2);
        flex_t atten = (flex_t)1.0 / ((flex_t)0.05 + (flex_t)0.05 * d + d2);
        flex_t fadeStart = L->cullRadius * (flex_t)0.85;
        if (d > fadeStart)
            atten *= (L->cullRadius - d) / (L->cullRadius - fadeStart);
        // Isotropic directional average (~0.75) for sprites / flat-diffuse distant LODs
        total += L->intensity * atten * (flex_t)0.75;
    }

    return stdMath_Clamp(total, (flex_t)0.0, (flex_t)1.0);
}

void sithLeiaLighting_BeginDraw(SithSector* pSector, const rdVector3* pAnchorPos, int bPerVertexShadow)
{
    sithLeia_bDrawActive = 0;
    sithLeia_pActiveSector = NULL;
    if (!sithLeiaLighting_HasSectorLights(pSector) || !pAnchorPos)
        return;

    sithLeia_bDrawActive = 1;
    sithLeia_pActiveSector = pSector;
    sithLeia_activeAnchorPos = *pAnchorPos;
    sithLeia_bPerVertexShadow = bPerVertexShadow;
    sithLeia_savedVertexColorMode = rdGetVertexColorMode();

    int desiredMode = (rdroid_curAcceleration > 0) ? 1 : 0;
    if (desiredMode != sithLeia_savedVertexColorMode)
    {
        rdCache_Flush();
        rdSetVertexColorMode(desiredMode);
    }
}

void sithLeiaLighting_EndDraw(void)
{
    if (!sithLeia_bDrawActive)
        return;
    if (rdGetVertexColorMode() != sithLeia_savedVertexColorMode)
    {
        rdCache_Flush();
        rdSetVertexColorMode(sithLeia_savedVertexColorMode);
    }
    sithLeia_bDrawActive = 0;
    sithLeia_pActiveSector = NULL;
}

int sithLeiaLighting_IsDrawActive(void)
{
    return sithLeia_bDrawActive;
}

flex_t sithLeiaLighting_EvalActiveMeshDiffuse(const rdMatrix34* pOrient)
{
    if (!sithLeia_bDrawActive || !sithLeia_pActiveSector || !pOrient)
        return (flex_t)0.0;

    rdVector3 clampedPos;
    SithSector* meshSec = sithLeia_ResolveTargetSectorAndClamp(
        sithLeia_pWorld,
        sithLeia_pActiveSector,
        &sithLeia_activeAnchorPos,
        &pOrient->scale,
        &clampedPos);
    return sithLeiaLighting_EvalPointMono(meshSec ? meshSec : sithLeia_pActiveSector, &clampedPos);
}

static int sithLeia_EnsureScratch(int numVertices)
{
    if (numVertices <= sithLeia_scratchCap)
        return 1;

    int newCap = sithLeia_scratchCap > 0 ? sithLeia_scratchCap : 1024;
    while (newCap < numVertices)
        newCap *= 2;

    flex_t* r = (flex_t*)SITH_REALLOC(sithLeia_aScratchR, (uint32_t)newCap * sizeof(flex_t));
    flex_t* g = (flex_t*)SITH_REALLOC(sithLeia_aScratchG, (uint32_t)newCap * sizeof(flex_t));
    flex_t* b = (flex_t*)SITH_REALLOC(sithLeia_aScratchB, (uint32_t)newCap * sizeof(flex_t));
    if (!r || !g || !b)
    {
        if (r) sithLeia_aScratchR = r;
        if (g) sithLeia_aScratchG = g;
        if (b) sithLeia_aScratchB = b;
        return 0;
    }

    sithLeia_aScratchR = r;
    sithLeia_aScratchG = g;
    sithLeia_aScratchB = b;
    sithLeia_scratchCap = newCap;
    return 1;
}

void sithLeiaLighting_BindMesh(rdMesh* pMesh, const rdMatrix34* pOrient, const rdMatrix34* pMatInv, sithLeiaMeshRestore* pRestore)
{
    if (pRestore)
    {
        pRestore->red = pMesh ? pMesh->paRedIntensities : NULL;
        pRestore->green = pMesh ? pMesh->paGreenIntensities : NULL;
        pRestore->blue = pMesh ? pMesh->paBlueIntensities : NULL;
        pRestore->bBoundRgb = 0;
    }

    if (!sithLeia_bDrawActive || !sithLeia_pActiveSector || !pMesh || !pOrient || !pMatInv || pMesh->numVertices <= 0)
        return;

    int numVerts = pMesh->numVertices;
    int isRgb = (rdGetVertexColorMode() == 1);
    if (isRgb && !sithLeia_EnsureScratch(numVerts))
        return;

    // Resolve the HNode's world center (average up to 8 sample vertices for off-origin meshes)
    rdVector3 localCenter = {0, 0, 0};
    int nSample = numVerts < 8 ? numVerts : 8;
    for (int s = 0; s < nSample; s++)
    {
        localCenter.x += pMesh->aVertices[s].x;
        localCenter.y += pMesh->aVertices[s].y;
        localCenter.z += pMesh->aVertices[s].z;
    }
    flex_t invSample = (flex_t)1.0 / (flex_t)nSample;
    localCenter.x *= invSample;
    localCenter.y *= invSample;
    localCenter.z *= invSample;

    rdVector3 worldMeshCenter;
    rdMatrix_TransformPoint34(&worldMeshCenter, &localCenter, pOrient);

    rdVector3 clampedMeshCenter;
    SithSector* meshSec = sithLeia_ResolveTargetSectorAndClamp(
        sithLeia_pWorld,
        sithLeia_pActiveSector,
        &sithLeia_activeAnchorPos,
        &worldMeshCenter,
        &clampedMeshCenter);
    if (!meshSec || !sithLeiaLighting_HasSectorLights(meshSec))
        meshSec = sithLeia_pActiveSector;

    int meshSecIdx = (int)meshSec->id;
    int begin = sithLeia_aSectorStart[meshSecIdx];
    int end = sithLeia_aSectorStart[meshSecIdx + 1];

    typedef struct sithLeiaActiveMeshLight
    {
        const sithLeiaLight* pLight;
        rdVector3 localPos;
        rdVector3 color;
    } sithLeiaActiveMeshLight;

    sithLeiaActiveMeshLight activeLights[SITHLEIA_MAX_SECTOR_LIGHTS];
    int numActive = 0;
    int useInferred = jkPlayer_bLeiaInferColor;

    for (int i = begin; i < end && numActive < SITHLEIA_MAX_SECTOR_LIGHTS; i++)
    {
        const sithLeiaLight* L = &sithLeia_aLights[sithLeia_aSectorIndices[i]];
        flex_t reach = L->cullRadius + pMesh->radius;
        if (rdVector_DistSquared3(&L->pos, &worldMeshCenter) > reach * reach)
            continue;

        // Tier-1 per-HNode shadow test (when per-vertex shadow is disabled, skip occluded lights upfront)
        if (!sithLeia_bPerVertexShadow)
        {
            if (!sithLeia_TracePortalVis(sithLeia_pWorld, L->sectorIdx, &L->pos, meshSecIdx, &clampedMeshCenter))
                continue;
        }

        sithLeiaActiveMeshLight* slot = &activeLights[numActive++];
        slot->pLight = L;
        rdMatrix_TransformPoint34(&slot->localPos, &L->pos, pMatInv);
        slot->color = (useInferred && !L->bHasJsonRgb) ? L->inferredColor : L->color;
    }

    if (isRgb)
    {
        memset(sithLeia_aScratchR, 0, (size_t)numVerts * sizeof(flex_t));
        memset(sithLeia_aScratchG, 0, (size_t)numVerts * sizeof(flex_t));
        memset(sithLeia_aScratchB, 0, (size_t)numVerts * sizeof(flex_t));
    }

    if (numActive > 0)
    {
        const rdVector3* verts = pMesh->aVertices;
        const rdVector3* norms = pMesh->vertexNormals;
        flex_t sumLuma = (flex_t)0.0;

        for (int v = 0; v < numVerts; v++)
        {
            rdVector3 clampedWorldV = clampedMeshCenter;
            int vertSecIdx = meshSecIdx;
            if (sithLeia_bPerVertexShadow)
            {
                rdVector3 rawWorldV;
                rdMatrix_TransformPoint34(&rawWorldV, &verts[v], pOrient);
                SithSector* vs = sithLeia_ResolveTargetSectorAndClamp(
                    sithLeia_pWorld,
                    sithLeia_pActiveSector,
                    &sithLeia_activeAnchorPos,
                    &rawWorldV,
                    &clampedWorldV);
                vertSecIdx = vs ? (int)vs->id : meshSecIdx;
            }

            flex_t accR = (flex_t)0.0;
            flex_t accG = (flex_t)0.0;
            flex_t accB = (flex_t)0.0;

            for (int li = 0; li < numActive; li++)
            {
                const sithLeiaActiveMeshLight* ml = &activeLights[li];
                const sithLeiaLight* L = ml->pLight;

                rdVector3 diff;
                rdVector_Sub3(&diff, &ml->localPos, &verts[v]);
                flex_t d2 = rdVector_Dot3(&diff, &diff);
                flex_t cullSq = L->cullRadius * L->cullRadius;
                if (d2 > cullSq)
                    continue;

                flex_t d = stdMath_Sqrt(d2);
                flex_t c = (d > (flex_t)4e-4) ? (rdVector_Dot3(&norms[v], &diff) / d) : (flex_t)1.0;
                if (d > (flex_t)4e-4 && c <= (flex_t)1e-4)
                    continue;

                if (sithLeia_bPerVertexShadow && L->sectorIdx != vertSecIdx)
                {
                    if (!sithLeia_TracePortalVis(sithLeia_pWorld, L->sectorIdx, &L->pos, vertSecIdx, &clampedWorldV))
                        continue;
                }

                flex_t atten = (flex_t)1.0 / ((flex_t)0.05 + (flex_t)0.05 * d + d2);
                flex_t fadeStart = L->cullRadius * (flex_t)0.85;
                if (d > fadeStart)
                    atten *= (L->cullRadius - d) / (L->cullRadius - fadeStart);

                flex_t ang = (d <= (flex_t)4e-4) ? (flex_t)1.0
                           : (d < (flex_t)1.0)   ? (flex_t)1.0
                           : (c > (flex_t)0.2 ? c : (flex_t)0.2);

                flex_t w = atten * ang;
                accR += w * ml->color.x;
                accG += w * ml->color.y;
                accB += w * ml->color.z;
            }

            flex_t luma = (flex_t)0.2126 * accR + (flex_t)0.7152 * accG + (flex_t)0.0722 * accB;
            sumLuma += stdMath_Clamp(luma, (flex_t)0.0, (flex_t)1.0);

            if (isRgb)
            {
                sithLeia_aScratchR[v] = accR;
                sithLeia_aScratchG[v] = accG;
                sithLeia_aScratchB[v] = accB;
            }
            else
            {
                pMesh->vertices_unk[v] = stdMath_Clamp(pMesh->vertices_unk[v] + luma, (flex_t)0.0, (flex_t)1.0);
            }
        }

        pMesh->extraLight = sumLuma / (flex_t)numVerts;
    }

    if (isRgb)
    {
        pMesh->paRedIntensities = sithLeia_aScratchR;
        pMesh->paGreenIntensities = sithLeia_aScratchG;
        pMesh->paBlueIntensities = sithLeia_aScratchB;
        if (pRestore)
            pRestore->bBoundRgb = 1;
    }
}

void sithLeiaLighting_UnbindMesh(rdMesh* pMesh, const sithLeiaMeshRestore* pRestore)
{
    if (!pMesh || !pRestore || !pRestore->bBoundRgb)
        return;
    pMesh->paRedIntensities = pRestore->red;
    pMesh->paGreenIntensities = pRestore->green;
    pMesh->paBlueIntensities = pRestore->blue;
}

#endif // SITHRENDER_LEIA_LIGHTING
