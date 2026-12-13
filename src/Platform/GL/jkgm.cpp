#include "jkgm.h"

#include "SDL2_helper.h"

#include <iostream>
#include <fstream>
#include <vector>
#include <cstring>
#include <stdlib.h>
#ifndef _WIN32
#include <unistd.h>
#endif
#include <nlohmann/json.hpp>
#include <filesystem>
#include <unordered_map>
#include "Platform/GL/jkgm_cache_lookup.hpp"
#include "General/md5.h"
#include "General/stdPng.h"
#include "Engine/rdMaterial.h"
#include "Platform/std3D.h"
#include "stdPlatform.h"
#include "jk.h"
#ifndef EXPERIMENTAL_FIXED_POINT
extern "C" {
#endif
#include "Win95/stdDisplay.h"
#ifndef EXPERIMENTAL_FIXED_POINT
}
#endif

namespace fs = std::filesystem;

extern "C" {

void* jkgm_alloc_aligned(size_t amt)
{
    return stdPng_AllocAligned(amt);
}

void jkgm_aligned_free(void* p)
{
    stdPng_FreeAligned(p);
}

}

#ifdef SDL2_RENDER
#if defined(TARGET_CAN_JKGM)

#include "Platform/GL/jkgm_pixel_unpack.hpp"

extern "C" {

#include <png.h>

extern void* worldpal_data;
extern rdDDrawSurface* std3D_aLoadedSurfaces[STD3D_MAX_TEXTURES];  // Changed: Match the renderer's texture cache capacity.
extern GLuint std3D_aLoadedTextures[STD3D_MAX_TEXTURES];  // Changed: Match the renderer's texture cache capacity.
extern size_t std3D_loadedTexturesAmt;
extern int jkPlayer_enableTextureFilter;
extern int jkPlayer_bEnableJkgm;
extern int jkPlayer_bEnableTexturePrecache;
extern int Main_bHeadless;
#ifdef OPENJKDF2_ENABLE_CAPTURE
extern int Window_bRenderProbe;
#endif
extern GLuint worldpal_texture;

int compare_hashstr(uint8_t *p, const char* str){
    char tmp[34];
    for(unsigned int i = 0; i < 16; ++i){
        snprintf(&tmp[i*2], 3, "%02x", p[i]);
    }
    tmp[32] = 0;

    return !strcmp(str, tmp);
}

void print_hash(uint8_t *p){
    for(unsigned int i = 0; i < 16; ++i){
        stdPlatform_Printf("%02x", p[i]);
    }
    stdPlatform_Printf("\n");
}

bool loadPngImage(const char *name, int* outWidth, int* outHeight, int* outHasAlpha, GLubyte **outData, int flip_bgr) {
    return stdPng_LoadFromPath(name, outWidth, outHeight, outHasAlpha, (uint8_t**)outData, flip_bgr) != 0;
}

// Added: PNG menu background support
bool jkgm_loadPngImage(
    const char* name,
    int* outWidth,
    int* outHeight,
    int* outHasAlpha,
    unsigned char** outData,
    int flip_bgr
)
{
    return stdPng_LoadFromPath(name, outWidth, outHeight, outHasAlpha, outData, flip_bgr) != 0;
}

} // extern "C"

static std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
  std::vector<uint8_t> bytes;

  for (unsigned int i = 0; i < hex.length(); i += 2) {
    std::string byteString = hex.substr(i, 2);
    uint8_t byte = (uint8_t) strtol(byteString.c_str(), NULL, 16);
    bytes.push_back(byte);
  }

  return bytes;
}

typedef struct jkgm_cache_entry_t
{
    std::string albedo_tex;
    std::string emissive_tex;
    std::string displacement_tex;
    float emissive_factor[3];
    float albedo_factor[4];
    float displacement_factor;

    void* albedo_data;
    void* emissive_data;
    void* displacement_data;

    int albedo_width;
    int albedo_height;
    int albedo_hasAlpha;

    int emissive_width;
    int emissive_height;
    int emissive_hasAlpha;

    int displacement_width;
    int displacement_height;
    int displacement_hasAlpha;
} jkgm_cache_entry_t;

static std::unordered_map<std::string, jkgm_cache_entry_t> jkgm_cache;
static std::unordered_map<std::string, jkgm_cache_entry_t> jkgm_cache_hash;
static bool jkgm_cache_once = false;
static bool jkgm_fastpath_disable = false;

void jkgm_startup()
{
    jkgm_cache_once = false;
    jkgm_fastpath_disable = false;

    for (auto i : jkgm_cache) {
        jkgm_free_cache_entry(&i.second);
    }
    for (auto i : jkgm_cache_hash) {
        jkgm_free_cache_entry(&i.second);
    }

    jkgm_cache.clear();
    jkgm_cache_hash.clear();
}

static std::string jkgm_hash_to_str(uint8_t *p) {
    char tmp[32+2];
    char* tmp_it = tmp;
    for(unsigned int i = 0; i < 16; ++i){
        snprintf(tmp_it, 3, "%02x", p[i]);
        tmp_it += 2;
    }
    *tmp_it = 0;
    return std::string(tmp);
}

const fs::path jkgm_materials_path{ "jkgm/materials/" };

void jkgm_populate_cache()
{
    if (jkgm_cache_once) return;

    if (!fs::exists(jkgm_materials_path)) {
        jkgm_fastpath_disable = true;
        return;
    }

    for (const auto& fs_entry : fs::directory_iterator(jkgm_materials_path)) {
        if (!fs_entry.is_directory()) {
            continue;
        }
        const auto dir_iter_str = fs_entry.path().filename().string();

        std::string base_path = "jkgm/materials/" + dir_iter_str + "/";
        std::string metadata_path = base_path + "metadata.json";

        try
        {
            std::ifstream i(metadata_path);
            nlohmann::json jkgm_metadata;
            i >> jkgm_metadata;
       
            for (auto it : jkgm_metadata["materials"])
            {
                jkgm_cache_entry_t entry;
                entry.emissive_tex = "";
                entry.albedo_tex = "";
                entry.displacement_tex = "";

                //TODO safety/bounds checks
                if (it["emissive_factor"].type() != nlohmann::json::value_t::null) {
                    auto json_emissive_factor = it["emissive_factor"];
                    entry.emissive_factor[0] = json_emissive_factor[0];
                    entry.emissive_factor[1] = json_emissive_factor[1];
                    entry.emissive_factor[2] = json_emissive_factor[2];
                }
                else
                {
                    entry.emissive_factor[0] = 0.0f;
                    entry.emissive_factor[1] = 0.0f;
                    entry.emissive_factor[2] = 0.0f;
                }

                entry.emissive_tex = it.value("emissive_map", "");
                if (entry.emissive_tex != "") {
                    entry.emissive_tex = base_path + entry.emissive_tex;
                }

                //TODO safety/bounds checks
                if (it["albedo_factor"].type() != nlohmann::json::value_t::null) {
                    auto json_albedo_factor = it["albedo_factor"];
                    entry.albedo_factor[0] = json_albedo_factor[0];
                    entry.albedo_factor[1] = json_albedo_factor[1];
                    entry.albedo_factor[2] = json_albedo_factor[2];
                    entry.albedo_factor[3] = json_albedo_factor[3];
                }
                else
                {
                    entry.albedo_factor[0] = 1.0f;
                    entry.albedo_factor[1] = 1.0f;
                    entry.albedo_factor[2] = 1.0f;
                    entry.albedo_factor[3] = 1.0f;
                }

                if (it["displacement_factor"].type() != nlohmann::json::value_t::null) {
                    auto json_displacement_factor = it["displacement_factor"];
                    entry.displacement_factor = json_displacement_factor;

                    entry.displacement_tex = it.value("displacement_map", "");
                    if (entry.displacement_tex != "") {
                        entry.displacement_tex = base_path + entry.displacement_tex;
                    }
                    //printf("%s %f\n", entry.displacement_tex.c_str(), entry.displacement_factor);
                }
                else
                {
                    entry.displacement_factor = 0.0f;
                    entry.displacement_tex = "";
                }
                    
                entry.albedo_tex = base_path + it.value("albedo_map", "");

                entry.albedo_data = NULL;
                entry.emissive_data = NULL;
                entry.displacement_data = NULL;

                entry.albedo_width = 0;
                entry.albedo_height = 0;
                entry.albedo_hasAlpha = 0;

                entry.emissive_width = 0;
                entry.emissive_height = 0;
                entry.emissive_hasAlpha = 0;

                entry.displacement_width = 0;
                entry.displacement_height = 0;
                entry.displacement_hasAlpha = 0;

                for (auto repl_it : it["replaces"]) {
                    int cel_idx = repl_it["cel"];
                    std::string name = repl_it["name"];

                    jkgm_cache[name + std::to_string(cel_idx)] = entry;
                }

                for (auto hash_it : it["replaces_signatures"]) {
                    //auto bytes = hex_to_bytes(hash_it);
                    
                    //print_hash(bytes.data());
                    //std::cout << hash_it << std::endl;
                    // Retain the first encountered material claiming this signature.
                    jkgm_register_signature(
                        jkgm_cache_hash, hash_it.get<std::string>(), entry);
                }
            }
        }
        catch(nlohmann::json::parse_error& e)
        {
            std::cout << "Parse error while reading metadata `" << metadata_path << "`:";
            std::cout << "message: " << e.what() << '\n'
                  << "exception id: " << e.id << '\n'
                  << "byte position of error: " << e.byte << std::endl;

            //found_replace = false;
        }
        catch(nlohmann::json::exception& e)
        {
            std::cout << "Exception while parsing metadata `" << metadata_path << "`:";
            std::cout << "message: " << e.what() << '\n'
                  << "exception id: " << e.id << '\n' << std::endl;

            //found_replace = false;
        }
    }
    jkgm_cache_once = true;
}

std::string jkgm_get_tex_hash(tVBuffer *vbuf, rdDDrawSurface *texture, rdMaterial* material, int is_alpha_tex)
{
    if (!vbuf || !texture) return "AAAAAAAAAA";

    uint8_t* image_8bpp = (uint8_t*)stdDisplay_VBufferGetPixels(vbuf);
    uint16_t* image_16bpp = (uint16_t*)image_8bpp;
    if (!image_8bpp) return "AAAAAAAAAA";
    
    uint32_t width, height;
    width = vbuf->format.width;
    height = vbuf->format.height;

    MD5Context ctx;
    md5Init(&ctx);
    md5Update(&ctx, (uint8_t *)&width, sizeof(uint32_t));
    md5Update(&ctx, (uint8_t *)&height, sizeof(uint32_t));

    // SDL pads narrow MAT rows. Only the logical pixels belong to the signature.
    const size_t rowBytes = (size_t)width * (vbuf->format.format.is16bit ? 2 : 1);
    const size_t pitch = vbuf->format.rowSize >= rowBytes ? vbuf->format.rowSize : rowBytes;

    if (!vbuf->format.format.is16bit)
    {
        // Use the appropriate scene colormap directly,
        // without falling back to an uninitialized or stale palette.
        rdColormap* colormap = std3D_GetSceneColormap();

        if (!colormap)
            return "AAAAAAAAAA";

        const uint8_t* pal_bytes =
            (const uint8_t*)colormap->colors;

        for (uint32_t y = 0; y < height; ++y)
        for (uint32_t x = 0; x < width; ++x)
        {
            uint8_t val = image_8bpp[y * pitch + x];
            uint8_t b = pal_bytes[val*3];
            uint8_t g = pal_bytes[(val*3)+1];
            uint8_t r = pal_bytes[(val*3)+2];

            if (is_alpha_tex) {
                uint16_t rgb565 = (((b >> 3) & 0x1F)<<0) | (((g >> 2) & 0x3F)<<5) | (((r >> 3) & 0x1F) << (6+5));
                md5Update(&ctx, (uint8_t*)&rgb565, sizeof(rgb565));
            }
            else
            {
                uint16_t rgb1555 = (((b >> 3) & 0x1F)<<0) | (((g >> 3) & 0x1F)<<5) | (((r >> 3) & 0x1F) << (5+5)) | ((val == 0) ? 0 : 0x8000);
                md5Update(&ctx, (uint8_t*)&rgb1555, sizeof(rgb1555));
            }
        }
    }
    else
    {
        for (uint32_t y = 0; y < height; ++y)
            md5Update(&ctx, image_8bpp + y * pitch, rowBytes);
    }
    //
    md5Finalize(&ctx);

    std::string hash = jkgm_hash_to_str(ctx.digest);
    return hash;
}

void jkgm_populate_shortcuts(tVBuffer *vbuf, rdDDrawSurface *texture, rdMaterial* material, int is_alpha_tex, int mipmap_level, int cel)
{
    if (Main_bHeadless) return;
    if (texture && texture->texture_loaded) return;

    // Also preload even if we have no jkgm stuff
    if ((sithWorld_g_pCurrentWorld != NULL && jkPlayer_bEnableTexturePrecache) && jkgm_fastpath_disable && vbuf && texture) {
        std3D_AddToTextureCache(vbuf, texture, is_alpha_tex, 0);
        return;
    }

    if (!vbuf || !texture || jkgm_fastpath_disable) return;

    jkgm_populate_cache();

    // Defer indexed texture signature resolution until
    // the appropriate scene colormap is available.
    if (!vbuf->format.format.is16bit)
    {
        texture->cache_entry = NULL;
        texture->skip_jkgm = 0;
        return;
    }

    std::string hash = jkgm_get_tex_hash(vbuf, texture, material, is_alpha_tex);

    std::string full_fpath_str = std::string(material->mat_full_fpath);
    std::string cache_key = full_fpath_str + std::to_string(cel);

    // Original texture identity takes precedence over the optional path/cel key.
    texture->cache_entry = jkgm_find_cache_entry(
        jkgm_cache, cache_key, jkgm_cache_hash, hash);
    texture->skip_jkgm = texture->cache_entry == NULL;

    // Also preload non-PNG textures
    if (texture->skip_jkgm) {
        if (sithWorld_g_pCurrentWorld != NULL && jkPlayer_bEnableTexturePrecache) {
            std3D_AddToTextureCache(vbuf, texture, is_alpha_tex, 0);
        }
        return;
    }

    rdTexture *pRdTexture = &material->textures[cel];

    if (sithWorld_g_pCurrentWorld != NULL && jkPlayer_bEnableTexturePrecache) {
        if (!jkgm_std3D_AddToTextureCache(vbuf, texture, is_alpha_tex, 0, material, pRdTexture, cel)) {
            std3D_AddToTextureCache(vbuf, texture, is_alpha_tex, 0);
        }
    }
}

// Initialize a new JKGM GPU texture only when needed.
static void jkgm_CreateGpuTexture(GLuint& texture_id)
{
    glGenTextures(1, &texture_id);
    glBindTexture(GL_TEXTURE_2D, texture_id);

    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_REPEAT);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_REPEAT);

    const GLint filter =
        jkPlayer_enableTextureFilter ? GL_LINEAR : GL_NEAREST;

    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, filter);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, filter);

    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_BASE_LEVEL, 0);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAX_LEVEL, 0);
}

// Reference-counted JKGM GPU texture sharing.
#if !defined(RDMATERIAL_LRU_LOAD_UNLOAD)

struct jkgm_shared_gpu_texture_t
{
    GLuint texture_id;
    size_t references;
};

static std::unordered_map<
    std::string,
    jkgm_shared_gpu_texture_t
> jkgm_shared_gpu_textures;

static std::unordered_map<
    GLuint,
    std::string
> jkgm_shared_gpu_keys;

// Reuse an existing compatible GPU texture or upload a new one.
static bool jkgm_AcquireGpuTexture(
    GLuint& texture_id,
    const char* kind,
    const std::string& path,
    int width,
    int height,
    int hasAlpha,
    GLenum sourceFormat,
    const void* data)
{
    const std::string key =
        std::string(kind) + "|" +
        std::to_string(width) + "|" +
        std::to_string(height) + "|" +
        std::to_string(hasAlpha != 0) + "|" +
        std::to_string((unsigned)sourceFormat) + "|" +
        path;

    auto it = jkgm_shared_gpu_textures.find(key);

    if (it != jkgm_shared_gpu_textures.end())
    {
        // Reuse the existing GPU texture without creating
        // or deleting a temporary OpenGL texture object.
        texture_id = it->second.texture_id;
        ++it->second.references;

        glBindTexture(GL_TEXTURE_2D, texture_id);

        return true;
    }

    // Create GPU storage only on a shared cache miss.
    jkgm_CreateGpuTexture(texture_id);

    glTexImage2D(
        GL_TEXTURE_2D,
        0,
        hasAlpha ? GL_RGBA8 : GL_RGB8,
        width,
        height,
        0,
        sourceFormat,
        GL_UNSIGNED_BYTE,
        data);

    jkgm_shared_gpu_textures.emplace(
        key,
        jkgm_shared_gpu_texture_t{ texture_id, 1 });

    jkgm_shared_gpu_keys.emplace(texture_id, key);

    return false;
}

// Delete a shared GPU texture only after its final reference.
int jkgm_ReleaseGpuTexture(uint32_t texture_id)
{
    auto key_it = jkgm_shared_gpu_keys.find(texture_id);

    if (key_it == jkgm_shared_gpu_keys.end())
        return 0;

    auto it = jkgm_shared_gpu_textures.find(key_it->second);

    if (it == jkgm_shared_gpu_textures.end())
        return 0;

    --it->second.references;

    if (it->second.references == 0)
    {
        GLuint id = it->second.texture_id;

        glDeleteTextures(1, &id);

        jkgm_shared_gpu_textures.erase(it);
        jkgm_shared_gpu_keys.erase(key_it);
    }

    return 1;
}

#endif // !RDMATERIAL_LRU_LOAD_UNLOAD

int jkgm_std3D_AddToTextureCache(tVBuffer *vbuf, rdDDrawSurface *texture, int is_alpha_tex, int no_alpha, rdMaterial* material, rdTexture* pRdTexture, int cel)
{
    if (Main_bHeadless) return 0;
    if (!std3D_IsReady()) return 0;
    if (texture->texture_loaded) return 1;

    // A MAT cel can refer to a different texture record, or share one.
    // Update the record that owns this surface.

    //printf("Cache %s\n", material->mat_full_fpath);

    texture->emissive_texture_id = 0;
    texture->emissive_factor[0] = 0.0f;
    texture->emissive_factor[1] = 0.0f;
    texture->emissive_factor[2] = 0.0f;
    texture->albedo_factor[0] = 1.0f;
    texture->albedo_factor[1] = 1.0f;
    texture->albedo_factor[2] = 1.0f;
    texture->albedo_factor[3] = 1.0f;
    texture->emissive_data = NULL;
    texture->displacement_texture_id = 0;
    texture->displacement_factor = 0.0;
    texture->displacement_data = NULL;
    texture->albedo_data = NULL;

    // If the player disabled Jkgm, free any textures that were loaded
    if (!jkPlayer_bEnableJkgm && texture->cache_entry) {
        pRdTexture->has_jkgm_override = 0;

        jkgm_free_cache_entry(texture->cache_entry);
        return 0;
    }

    if (!jkPlayer_bEnableJkgm || jkgm_fastpath_disable) {
        return 0;
    }

    // Resolve indexed texture replacements at upload time,
    // using the appropriate scene colormap when available.
    if (vbuf && !vbuf->format.format.is16bit)
    {
        jkgm_populate_cache();

        if (jkgm_fastpath_disable)
            return 0;

        std::string cache_key =
            std::string(material->mat_full_fpath) +
            std::to_string(cel);

        if (std3D_GetSceneColormap())
        {
            std::string hash = jkgm_get_tex_hash(
                vbuf, texture, material, is_alpha_tex);

            texture->cache_entry = jkgm_find_cache_entry(
                jkgm_cache, cache_key, jkgm_cache_hash, hash);
        }
        else
        {
            // Fall back to path/cel matching when the scene
            // colormap is unavailable.
            auto path_it = jkgm_cache.find(cache_key);

            texture->cache_entry =
                path_it != jkgm_cache.end()
                ? &path_it->second
                : NULL;
        }

        texture->skip_jkgm = texture->cache_entry == NULL;
    }

    if (texture->skip_jkgm) {
        return 0;
    }

    // same limit as std3D_AddToTextureCache
    if (std3D_loadedTexturesAmt >= STD3D_MAX_TEXTURES) {
        return 0;
    }

    if (!jkgm_cache_once) {
        if (!fs::exists(jkgm_materials_path)) {
            jkgm_fastpath_disable = true;
            return 0;
        }
    }
    
    uint32_t width, height;
    width = vbuf->format.width;
    height = vbuf->format.height;

    //std::string hash = jkgm_get_tex_hash(vbuf, texture, material, is_alpha_tex);

    jkgm_cache_entry_t* entry = NULL;

    std::string full_fpath_str = std::string(material->mat_full_fpath);
    std::string cache_key = full_fpath_str + std::to_string(cel);
    std::string albedo_tex = "";
    std::string emissive_tex = "";
    std::string displacement_tex = "";
    float emissive_factor[3] = {0.0f, 0.0f, 0.0f};
    float albedo_factor[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    float displacement_factor = 0.0;
    bool found_replace = false;
    bool has_emissive = false;
    bool has_displacement = false;

    jkgm_populate_cache();

    if (texture->cache_entry)
    {
        //printf("Path match!\n");
        entry = texture->cache_entry;
        albedo_tex = entry->albedo_tex;
        emissive_tex = entry->emissive_tex;
        emissive_factor[0] = entry->emissive_factor[0];
        emissive_factor[1] = entry->emissive_factor[1];
        emissive_factor[2] = entry->emissive_factor[2];
        albedo_factor[0] = entry->albedo_factor[0];
        albedo_factor[1] = entry->albedo_factor[1];
        albedo_factor[2] = entry->albedo_factor[2];
        albedo_factor[3] = entry->albedo_factor[3];
        has_emissive = (emissive_tex != "");
        displacement_tex = entry->displacement_tex;
        displacement_factor = entry->displacement_factor;
        has_displacement = (displacement_tex != "");
        found_replace = true;
    }

    if (found_replace) // saberpurple0.mat
    {
        // PNG rows are tightly packed even when width * channels is not a
        // multiple of 4, so GL's default 4-byte row alignment skewed or overran RGB
        // uploads.
        const JkgmScopedPixelUnpack pixel_unpack;
        // Defer GPU texture creation until after shared cache lookup.
        GLuint image_texture = 0;
        glActiveTexture(GL_TEXTURE0);

        texture->emissive_texture_id = 0;
        texture->displacement_texture_id = 0;
        texture->texture_id = 0;

        {
            const char* path = albedo_tex.c_str();

            GLubyte* data = (GLubyte*)entry->albedo_data;
#if !defined(TARGET_IOS) && !defined(TARGET_ANDROID) && !defined(ARCH_WASM)
#ifdef OPENJKDF2_ENABLE_CAPTURE
            const bool albedoWasCached = data != NULL;
#endif
#endif

            if (data) {
                //printf("Using precached %s\n", path);
            }

            if (data || loadPngImage(path, &entry->albedo_width, &entry->albedo_height, &entry->albedo_hasAlpha, &data, 0))
            {
                //printf("Loaded %s %p\n", path, data);
                //glTexStorage2D(GL_TEXTURE_2D, 1, entry->albedo_hasAlpha ? GL_RGBA8 : GL_RGB8, width, height);
                //glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, width, height, entry->albedo_hasAlpha ? GL_RGBA : GL_RGB, GL_UNSIGNED_INT_8_8_8_8_REV, data);
                // Share compatible JKGM albedo GPU textures.
                bool gpuReused = false;

#if !defined(RDMATERIAL_LRU_LOAD_UNLOAD)
                gpuReused = jkgm_AcquireGpuTexture(
                    image_texture,
                    "albedo",
                    albedo_tex,
                    entry->albedo_width,
                    entry->albedo_height,
                    entry->albedo_hasAlpha,
                    entry->albedo_hasAlpha ? GL_BGRA : GL_BGR,
                    data);
#else
                // Initialize GPU texture for the LRU upload path.
                jkgm_CreateGpuTexture(image_texture);

                glTexImage2D(
                    GL_TEXTURE_2D, 0,
                    entry->albedo_hasAlpha ? GL_RGBA8 : GL_RGB8,
                    entry->albedo_width,
                    entry->albedo_height,
                    0,
                    entry->albedo_hasAlpha ? GL_BGRA : GL_BGR,
                    GL_UNSIGNED_BYTE,
                    data);
#endif
                //glGetTexImage(GL_TEXTURE_2D, 0, entry->albedo_hasAlpha ? GL_BGRA : GL_BGR, GL_UNSIGNED_BYTE, data);
                //printf("%x\n", *(uint32_t*)data);
                texture->texture_id = image_texture;
                texture->albedo_data = data;
                entry->albedo_data = data;
#if !defined(TARGET_IOS) && !defined(TARGET_ANDROID) && !defined(ARCH_WASM)
                // Probe receipts use desktop texture queries, outside the GLES3.0 API.
#ifdef OPENJKDF2_ENABLE_CAPTURE
                if (Window_bRenderProbe) {
                    GLint gpuWidth = 0, gpuHeight = 0, gpuFormat = 0;
                    glGetTexLevelParameteriv(GL_TEXTURE_2D, 0, GL_TEXTURE_WIDTH, &gpuWidth);
                    glGetTexLevelParameteriv(GL_TEXTURE_2D, 0, GL_TEXTURE_HEIGHT, &gpuHeight);
                    glGetTexLevelParameteriv(GL_TEXTURE_2D, 0, GL_TEXTURE_INTERNAL_FORMAT, &gpuFormat);
                    const bool allocated = gpuWidth > 0 && gpuHeight > 0
                        && gpuWidth == entry->albedo_width && gpuHeight == entry->albedo_height;
                    const nlohmann::json receipt = {
                        {"status", allocated ? "uploaded" : "storage_mismatch"}, {"kind", "albedo"},
                        {"material", material->mat_full_fpath}, {"cel", cel}, {"path", path},
                        {"texture_id", image_texture}, {"cpu_cached", albedoWasCached},
                        { "gpu_reused", gpuReused },
                        {"decoded_width", entry->albedo_width}, {"decoded_height", entry->albedo_height},
                        {"has_alpha", entry->albedo_hasAlpha != 0},
                        {"gpu_width", gpuWidth}, {"gpu_height", gpuHeight}, {"gpu_internal_format", gpuFormat}
                    };
                    printf("RENDERPROBE_JKGM_UPLOAD %s\n", receipt.dump().c_str());
                    fflush(stdout);
                }
#endif
#endif
            }
            else
            {
#ifdef OPENJKDF2_ENABLE_CAPTURE
                if (Window_bRenderProbe) {
                    const nlohmann::json receipt = {
                        {"status", "decode_failed"}, {"kind", "albedo"},
                        {"material", material->mat_full_fpath}, {"cel", cel}, {"path", path}
                    };
                    printf("RENDERPROBE_JKGM_UPLOAD %s\n", receipt.dump().c_str());
                    fflush(stdout);
                }
#endif
                texture->albedo_data = NULL;
                entry->albedo_data = NULL;
                if (image_texture)
                    glDeleteTextures(1, &image_texture);
                if (data) {
                    free(data);
                }

                texture->emissive_texture_id = 0;
                texture->emissive_factor[0] = 0.0f;
                texture->emissive_factor[1] = 0.0f;
                texture->emissive_factor[2] = 0.0f;
                texture->albedo_factor[0] = 1.0f;
                texture->albedo_factor[1] = 1.0f;
                texture->albedo_factor[2] = 1.0f;
                texture->albedo_factor[3] = 1.0f;
                texture->emissive_data = NULL;
                texture->displacement_texture_id = 0;
                texture->displacement_factor = 0.0;
                texture->displacement_data = NULL;
                texture->albedo_data = NULL;

                return 0;
            }
        }

        if (has_emissive)
        {
            // Defer GPU texture creation until after shared cache lookup.
            GLuint emiss_texture = 0;

            const char* path = emissive_tex.c_str();

            GLubyte* data = (GLubyte*)entry->emissive_data;

            if (data) {
                //printf("Using precached %s\n", path);
            }

            if (data || loadPngImage(path, &entry->emissive_width, &entry->emissive_height, &entry->emissive_hasAlpha, &data, 0))
            {
                //printf("Loaded %s\n", path);
                //glTexStorage2D(GL_TEXTURE_2D, 1, entry->emissive_hasAlpha ? GL_RGBA8 : GL_RGB8, width, height);
                //glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, width, height, entry->emissive_hasAlpha ? GL_RGBA : GL_RGB, GL_UNSIGNED_INT_8_8_8_8_REV, data);
                // Share compatible JKGM emissive GPU textures.
#if !defined(RDMATERIAL_LRU_LOAD_UNLOAD)
                jkgm_AcquireGpuTexture(
                    emiss_texture,
                    "emissive",
                    emissive_tex,
                    entry->emissive_width,
                    entry->emissive_height,
                    entry->emissive_hasAlpha,
                    entry->emissive_hasAlpha ? GL_RGBA : GL_RGB,
                    data);
#else
                // Initialize GPU texture for the LRU upload path.
                jkgm_CreateGpuTexture(emiss_texture);

                glTexImage2D(
                    GL_TEXTURE_2D, 0,
                    entry->emissive_hasAlpha ? GL_RGBA8 : GL_RGB8,
                    entry->emissive_width,
                    entry->emissive_height,
                    0,
                    entry->emissive_hasAlpha ? GL_RGBA : GL_RGB,
                    GL_UNSIGNED_BYTE,
                    data);
#endif
                //glGetTexImage(GL_TEXTURE_2D, 0, entry->emissive_hasAlpha ? GL_BGRA : GL_BGR, GL_UNSIGNED_BYTE, data);
                //printf("%x\n", *(uint32_t*)data);
                texture->emissive_texture_id = emiss_texture;
                texture->emissive_data = data;
                entry->emissive_data = data;
            }
            else
            {
                texture->emissive_data = NULL;
                entry->emissive_data = NULL;
                if (emiss_texture)
                    glDeleteTextures(1, &emiss_texture);
                if (data) {
                    free(data);
                }
            }
        }

        if (has_displacement)
        {
            // Defer GPU texture creation until after shared cache lookup.
            GLuint displace_texture = 0;

            const char* path = displacement_tex.c_str();

            GLubyte* data = (GLubyte*)entry->displacement_data;

            if (data) {
                //printf("Using precached %s\n", path);
            }

            if (data || loadPngImage(path, &entry->displacement_width, &entry->displacement_height, &entry->displacement_hasAlpha, &data, 0))
            {
                //printf("Loaded %s\n", path);
                //glTexStorage2D(GL_TEXTURE_2D, 1, entry->displacement_hasAlpha ? GL_RGBA8 : GL_RGB8, width, height);
                //glTexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, width, height, entry->displacement_hasAlpha ? GL_RGBA : GL_RGB, GL_UNSIGNED_INT_8_8_8_8_REV, data);
                // Share compatible JKGM displacement GPU textures.
#if !defined(RDMATERIAL_LRU_LOAD_UNLOAD)
                jkgm_AcquireGpuTexture(
                    displace_texture,
                    "displacement",
                    displacement_tex,
                    entry->displacement_width,
                    entry->displacement_height,
                    entry->displacement_hasAlpha,
                    entry->displacement_hasAlpha ? GL_RGBA : GL_RGB,
                    data);
#else
                // Initialize GPU texture for the LRU upload path.
                jkgm_CreateGpuTexture(displace_texture);

                glTexImage2D(
                    GL_TEXTURE_2D, 0,
                    entry->displacement_hasAlpha ? GL_RGBA8 : GL_RGB8,
                    entry->displacement_width,
                    entry->displacement_height,
                    0,
                    entry->displacement_hasAlpha ? GL_RGBA : GL_RGB,
                    GL_UNSIGNED_BYTE,
                    data);
#endif
                //glGetTexImage(GL_TEXTURE_2D, 0, entry->displacement_hasAlpha ? GL_BGRA : GL_BGR, GL_UNSIGNED_BYTE, data);
                //printf("%x\n", *(uint32_t*)data);
                texture->displacement_texture_id = displace_texture;
                texture->displacement_data = data;
                entry->displacement_data = data;
            }
            else
            {
                texture->displacement_data = NULL;
                entry->displacement_data = NULL;
                if (displace_texture)
                    glDeleteTextures(1, &displace_texture);
                if (data) {
                    free(data);
                }
            }
        }

        texture->emissive_factor[0] = emissive_factor[0];
        texture->emissive_factor[1] = emissive_factor[1];
        texture->emissive_factor[2] = emissive_factor[2];
        texture->albedo_factor[0] = albedo_factor[0];
        texture->albedo_factor[1] = albedo_factor[1];
        texture->albedo_factor[2] = albedo_factor[2];
        texture->albedo_factor[3] = albedo_factor[3];
        texture->displacement_factor = displacement_factor;

        std3D_aLoadedSurfaces[std3D_loadedTexturesAmt] = texture;
        std3D_aLoadedTextures[std3D_loadedTexturesAmt++] = image_texture;

        texture->is_16bit = 1;
        texture->texture_loaded = 1;

        glBindTexture(GL_TEXTURE_2D, worldpal_texture);

        pRdTexture->has_jkgm_override = 1;
        return 1;
    }

    texture->skip_jkgm = 1;

    stdPlatform_Printf("Cache miss, %s\n", cache_key.c_str());

    return 0;
}

void jkgm_free_cache_entry(jkgm_cache_entry_t* entry)
{
    if (!entry) return;

    if (entry->albedo_data != NULL) {
        jkgm_aligned_free(entry->albedo_data);
        entry->albedo_data = NULL;
    }

    if (entry->emissive_data != NULL) {
        jkgm_aligned_free(entry->emissive_data);
        entry->emissive_data = NULL;
    }

    if (entry->displacement_data != NULL) {
        jkgm_aligned_free(entry->displacement_data);
        entry->displacement_data = NULL;
    }

    entry->albedo_width = 0;
    entry->albedo_height = 0;
    entry->albedo_hasAlpha = 0;

    entry->emissive_width = 0;
    entry->emissive_height = 0;
    entry->emissive_hasAlpha = 0;

    entry->displacement_width = 0;
    entry->displacement_height = 0;
    entry->displacement_hasAlpha = 0;
}

void jkgm_write_png(const char *pFname, int width, int height, uint8_t* paFramebuffer) 
{
    int y;

    FILE *fp = fopen(pFname, "wb");
    if(!fp) return;

    png_structp png = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
    if (!png) return;

    png_infop info = png_create_info_struct(png);
    if (!info) return;

    if (setjmp(png_jmpbuf(png))) abort();

    png_init_io(png, fp);

    // Output is 8bit depth, RGBA format.
    png_set_IHDR(
        png,
        info,
        width, height,
        8,
        PNG_COLOR_TYPE_RGB,
        PNG_INTERLACE_NONE,
        PNG_COMPRESSION_TYPE_DEFAULT,
        PNG_FILTER_TYPE_DEFAULT
    );
    png_write_info(png, info);

    // To remove the alpha channel for PNG_COLOR_TYPE_RGB format,
    // Use png_set_filler().
    //png_set_filler(png, 0, PNG_FILLER_AFTER);

    for(int y = height-1; y >= 0; y--) {
        png_write_row(png, paFramebuffer+(y*width*3));
    }

    png_write_end(png, NULL);

    fclose(fp);

    png_destroy_write_struct(&png, &info);
}

#endif // TARGET_CAN_JKGM
#endif //SDL2_RENDER
