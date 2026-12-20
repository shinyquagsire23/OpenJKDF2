#include "Platform/std3D.h"

// Added helpers
int std3D_HasAlpha()
{
    return d3d_device_ptr->hasAlpha;
}

int std3D_HasModulateAlpha()
{
    return d3d_device_ptr->hasModulateAlpha;
}

int std3D_HasAlphaFlatStippled()
{
    return d3d_device_ptr->hasAlphaFlatStippled;
}

void std3D_InitializeViewport(rdRect *viewRect)
{
    signed int v1; // ebx
    signed int height; // ebp

    flex_t viewXMax_2; // [esp+14h] [ebp+4h]
    flex_t viewRectYMax; // [esp+14h] [ebp+4h]

    std3D_rectViewIdk.x = viewRect->x;
    v1 = viewRect->width;
    std3D_rectViewIdk.y = viewRect->y;
    std3D_rectViewIdk.width = v1;
    height = viewRect->height;
    memset(std3D_aViewIdk, 0, sizeof(std3D_aViewIdk));
    std3D_aViewIdk[0] = (flex_t)std3D_rectViewIdk.x; // FLEXTODO
    std3D_aViewIdk[1] = (flex_t)std3D_rectViewIdk.y; // FLEXTODO
    std3D_rectViewIdk.height = height;
    std3D_aViewTris[0].v1 = 0;
    std3D_aViewTris[0].v2 = 1;
    viewXMax_2 = (flex_t)(v1 + std3D_rectViewIdk.x); // FLEXTODO
    std3D_aViewIdk[8] = viewXMax_2;
    std3D_aViewIdk[9] = std3D_aViewIdk[1];
    std3D_aViewIdk[16] = viewXMax_2;
    viewRectYMax = (flex_t)(height + std3D_rectViewIdk.y); // FLEXTODO
    std3D_aViewTris[0].texture = 0;
    std3D_aViewIdk[17] = viewRectYMax;
    std3D_aViewIdk[25] = viewRectYMax;
    std3D_aViewIdk[24] = std3D_aViewIdk[0];
    std3D_aViewTris[0].v3 = 2;
    std3D_aViewTris[0].flags = 0x8200;
    std3D_aViewTris[1].v1 = 0;
    std3D_aViewTris[1].v2 = 2;
    std3D_aViewTris[1].v3 = 3;
    std3D_aViewTris[1].texture = 0;
    std3D_aViewTris[1].flags = 0x8200;
}

int std3D_GetValidDimensions(int a1, int a2, int a3, int a4)
{
    int result; // eax

    std3D_gpuMaxTexSizeMaybe = a1;
    result = a4;
    std3D_dword_53D66C = a2;
    std3D_dword_53D670 = a3;
    std3D_dword_53D674 = a4;
    return result;
}

int std3D_SetRenderList(intptr_t a1)
{
    std3D_renderList = a1;
    return std3D_CreateExecuteBuffer();
}

intptr_t std3D_GetRenderList()
{
    return std3D_renderList;
}

const std3DCaps* std3D_GetCaps(void)
{
    static std3DCaps std3D_caps = { 0, 0, 0, 0, 256 };
    std3D_caps.maxTexSize = (std3D_gpuMaxTexSizeMaybe > 0) ? std3D_gpuMaxTexSizeMaybe : 256;
    return &std3D_caps;
}

uint32_t std3D_SyncVBuffer(tVBuffer* pVBuf)
{
    (void)pVBuf;
    return 0;
}

void std3D_ReleaseVBuffer(tVBuffer* pVBuf)
{
    (void)pVBuf;
}

int std3D_HasOffscreenCanvas(void)
{
    return 0;
}

void std3D_SetOffscreenCanvas(rdCanvas* pCanvas)
{
    (void)pCanvas;
}

int std3D_RecordVBufferComposite(tVBuffer* pDst, tVBuffer* pSrc, int dstX, int dstY, const rdRect* pSrcRect)
{
    (void)pDst;
    (void)pSrc;
    (void)dstX;
    (void)dstY;
    (void)pSrcRect;
    return 0;
}

void std3D_InvalidateVBufferComposite(tVBuffer* pDst, const rdRect* pOverwriteRect)
{
    (void)pDst;
    (void)pOverwriteRect;
}
