#ifndef _OPENJKDF2_ENGINE_CONFIG_H
#define _OPENJKDF2_ENGINE_CONFIG_H

#include <float.h>
#include "types_enums.h"

// If I ever do demo recording, add it here
#define NEEDS_STEPPED_PHYS (!jkPlayer_bJankyPhysics || sithNet_isMulti)

// Settings for stepped physics
#ifdef TARGET_RETRO_HOMEBREW
#define TARGET_PHYSTICK_FPS (20.0)
#define DELTA_PHYSTICK_FPS (1.0/TARGET_PHYSTICK_FPS)
#else
#define TARGET_PHYSTICK_FPS (sithNet_isMulti ? (sithNet_tickrate < 100 ? 150.0 : 50.0) : 150.0)
#define DELTA_PHYSTICK_FPS (1.0/TARGET_PHYSTICK_FPS)
#endif

// Settings for the old stepped physics
#define OLDSTEP_TARGET_FPS (sithNet_isMulti ? (sithNet_tickrate < 100 ? 150.0 : 50.0) : 50.0)
#define OLDSTEP_DELTA_50FPS (1.0/OLDSTEP_TARGET_FPS)

// Default setting for canonical COG tickrate minimum.
// In the original game, sleeps < 0.02s will always round up to 0.02s
// in practice, because every COG execute tick was always 0.02s apart from
// the frame limiter.
// For consistency on some sector thrusts (Lv18's air shafts for example)
// we have to round up.
#define CANONICAL_COG_TICKRATE (1.0 / 50.0)

// Default setting for canonical physics tickrate minimum.
// In the original game, slopes drag the player downwards
// faster depending on the framerate.
// At high FPS, this causes the player to get stuck climbing
// up slopes, because the player falls more than they were
// able to climb, creating a barrier.
//
// This default is based on the boxes in Training.jkl in Droidworks
#define CANONICAL_PHYS_TICKRATE (Main_bDroidWorks ? (1.0 / 15.0) : (1.0 / 25.0))

// Use microsecond timing to calculate sithTime_deltaSecs/etc
#if defined(PLATFORM_POSIX) && !defined(TARGET_RETRO_HOMEBREW)
#define MICROSECOND_TIME
#endif

// Droidworks app layer (src/Dw/...): PLATFORM_DROIDWORKS is defined by CMake
// (TARGET_CAN_DROIDWORKS && OPENJKDF2_DROIDWORKS), never on TARGET_RETRO_HOMEBREW

// Original game will speed up if framerate is over 100?
#ifndef QOL_IMPROVEMENTS
#define SITHTIME_MINDELTA (10)
#define SITHTIME_MAXDELTA (500)
#define SITHTIME_MINDELTA_US (10*1000)
#define SITHTIME_MAXDELTA_US (500*1000)
#else
#define SITHTIME_MINDELTA (1)
#define SITHTIME_MAXDELTA (500)
#define SITHTIME_MINDELTA_US (1)
#define SITHTIME_MAXDELTA_US (500*1000)
#endif

#ifdef QOL_IMPROVEMENTS
#define MULTI_NEXTLEVEL_DELAY_MS (2000)
#define MULTI_LEAVEJOIN_DELAY_MS (1000)
#define MULTI_TIMEOUT_MS (30000)
#define MULTI_SCORE_UPDATE_INTERVAL_MS (5000)
#define MULTI_BIG_UPDATE_INTERVAL_MS (30)
#else // !QOL_IMPROVEMENTS
#define MULTI_NEXTLEVEL_DELAY_MS (10000)
#define MULTI_LEAVEJOIN_DELAY_MS (5000)
#define MULTI_TIMEOUT_MS (45000)
#define MULTI_SCORE_UPDATE_INTERVAL_MS (10000)
#define MULTI_BIG_UPDATE_INTERVAL_MS (60)
#endif

// Added: bit 15 tags static model IDs; cache growth must preserve that encoding.
#define SITHMODEL_MAX_MODELS 0x8000u
#define SITHMODEL_MIN_PAGE_MODELS 32u

// World limits
#if !defined(QOL_IMPROVEMENTS)
#define SITH_MAX_THINGS (641)
#define SITH_MAX_VISIBLE_SECTORS (0x80)
#define SITH_MAX_VISIBLE_SECTORS_2 (0xA0)
#define SITH_MAX_VISIBLE_ALPHA_SURFACES (32)
#define SITH_MAX_SURFACE_CLIP_ITERS (25) // not real
#elif defined(TARGET_RETRO_HOMEBREW)
#define SITH_MAX_THINGS (641)
#define SITH_MAX_VISIBLE_SECTORS (256)
#define SITH_MAX_VISIBLE_SECTORS_2 (256+32)
#define SITH_MAX_VISIBLE_ALPHA_SURFACES (32)
#define SITH_MAX_SURFACE_CLIP_ITERS (25)
#else // QOL_IMPROVEMENTS
#define SITH_MAX_THINGS (32000)
#define SITH_MAX_VISIBLE_SECTORS (1024)
#define SITH_MAX_VISIBLE_SECTORS_2 (1280)
#define SITH_MAX_VISIBLE_ALPHA_SURFACES (1024)
#define SITH_MAX_SURFACE_CLIP_ITERS (50)
#endif // QOL_IMPROVEMENTS

// COG resource limits
#if defined(QOL_IMPROVEMENTS) && !defined(TARGET_RETRO_HOMEBREW)
#define SITHCOGVM_MAX_STACKSIZE (0x10000)
#define SITHCOG_SYMBOL_LIMIT (2048) // JK was 512, MoTS/DW are 1024
#define SITHCOG_LINKED_SYMBOL_LIMIT (2048)
#define SITHCOG_MAX_LINKS (2048)
#define SITHCOG_NODE_STACKDEPTH (0x800) // JK was 0x200, MoTS is 0x400
#elif defined(TARGET_RETRO_HOMEBREW)

#define SITHCOGVM_MAX_STACKSIZE (64)
#define SITHCOG_SYMBOL_LIMIT (1024) // JK was 512, MoTS/DW are 1024
#define SITHCOG_LINKED_SYMBOL_LIMIT (256)
#define SITHCOG_MAX_LINKS (512)
#define SITHCOG_NODE_STACKDEPTH (0x400) // JK was 0x200, MoTS is 0x400

#else // !QOL_IMPROVEMENTS
#define SITHCOGVM_MAX_STACKSIZE (64)
#define SITHCOG_SYMBOL_LIMIT (1024) // JK was 512, MoTS/DW are 1024
#define SITHCOG_LINKED_SYMBOL_LIMIT (256)
#define SITHCOG_MAX_LINKS (512)
#define SITHCOG_NODE_STACKDEPTH (0x400) // JK was 0x200, MoTS is 0x400
#endif // QOL_IMPROVEMENTS

// Weapon-related limits
#define MAX_DEFLECTION_BOUNCES (6)

#if defined(TARGET_RETRO_HOMEBREW)
#define RDCACHE_MAX_TRIS (0x80) // theoretical max 0x800?
#define RDCACHE_MAX_VERTICES (0x180) // theoretical max 0x1800?

#define STD3D_MAX_TEXTURES (512) // theoretical max 2048
#define STD3D_MAX_UI_TRIS (0x100)
#define STD3D_MAX_UI_VERTICES (0x100)
#else
#if defined(NO_JK_MMAP)
// 0x400 forces frequent mid-model rdCache flushes/qsorts/glBufferData
// uploads on high-detail 3DOs; standalone builds own the cache arrays so we
// can hold 8x more faces while staying well under RDCACHE_MAX_VERTICES and
// GLushort index limits.
#define RDCACHE_MAX_TRIS (0x2000)
#else
#define RDCACHE_MAX_TRIS (0x400)
#endif
#define RDCACHE_MAX_VERTICES (0x8000)

#define STD3D_MAX_TEXTURES (4096)
#define STD3D_MAX_UI_TRIS (0x8000)
#define STD3D_MAX_UI_VERTICES (0x8000)
#endif

#if defined(QOL_IMPROVEMENTS) && !defined(TARGET_RETRO_HOMEBREW)
#define SITH_MAX_SYNC_THINGS (128)
#else
#define SITH_MAX_SYNC_THINGS (16)
#endif

#ifdef QOL_IMPROVEMENTS
    #define SITH_NUM_EVENTS (6)
#else // !QOL_IMPROVEMENTS
    #ifdef JKM_TYPES
        #define SITH_NUM_EVENTS (6)
    #else // !JKM_TYPES
        #define SITH_NUM_EVENTS (5)
    #endif // JKM_TYPES
#endif // QOL_IMPROVEMENTS

#define SITHCONTROL_NUM_HANDLERS (9)

// jkGuiMultiTally delay between maps
#define SCORE_DELAY_MS ((jkGuiNetHost_bIsDedicated && stdComm_bIsServer) ? 0 : 30000)

// UI tickrate limits
#ifdef QOL_IMPROVEMENTS
#define TICKRATE_MIN (1)
#define TICKRATE_MAX (1000)
#else
#define TICKRATE_MIN (100)
#define TICKRATE_MAX (300)
#endif

// Run game physics at a fixed timestep
#define FIXED_TIMESTEP_PHYS

// Backport MOTS RGB lighting and bone changes
#ifdef QOL_IMPROVEMENTS
#define JKM_LIGHTING
#define JKM_BONES
#define JKM_PARAMS
#define JKM_AI
#define JKM_SABER
#define JKM_DSS
#define JKM_CAMERA
#endif

// Backport Droidworks misc
#ifdef QOL_IMPROVEMENTS
#define DW_CAMERA
#ifndef DW_LASERS
#define DW_LASERS
#endif
#endif

#ifdef TARGET_RETRO_HOMEBREW
#define JKPLAYER_NUM_INFOS (11)
#else
#define JKPLAYER_NUM_INFOS (32)
#endif

#ifdef JKM_DSS
#define NUM_JKPLAYER_THINGS (64)
#else
#define NUM_JKPLAYER_THINGS (16)
#endif

#define SITHINVENTORY_NUM_POWERKEYBINDS (32+1)

#define SITHBIN_NUMBINS (200)

// Droidworks cameras
#ifdef DW_CAMERA
#define SITHCAMERA_NUMCAMERAS (8)
#else
#define SITHCAMERA_NUMCAMERAS (7)
#endif

#define SITHCAMERA_FOV (90.0)
#define SITHCAMERA_ASPECT (1.0)
#define SITHCAMERA_ATTENUATION_MIN (0.4)
#define SITHCAMERA_ATTENUATION_MAX (0.8)
#ifdef SDL2_RENDER
#define SITHCAMERA_ZNEAR_FIRSTPERSON (1.0 / 128.0)
#define SITHCAMERA_ZNEAR (1.0 / 64.0)
#define SITHCAMERA_ZFAR (128.0)
#elif defined(TARGET_RETRO_HOMEBREW)
#define SITHCAMERA_ZNEAR_FIRSTPERSON (1.0 / 64.0)
#define SITHCAMERA_ZNEAR (1.0 / 64.0)
#define SITHCAMERA_ZFAR (6.0)
#else
#define SITHCAMERA_ZNEAR_FIRSTPERSON (1.0 / 64.0)
#define SITHCAMERA_ZNEAR (1.0 / 64.0)
#define SITHCAMERA_ZFAR (64.0)
#endif

#define SITHPARTICLE_MAX_PARTICLES (64)

#ifdef TARGET_RETRO_HOMEBREW
#define RDCAMERA_MAX_LIGHTS (8)
#else
#define RDCAMERA_MAX_LIGHTS (64)
#endif

#ifdef TARGET_RETRO_HOMEBREW
#define STDGOB_MAX_GOBS (8)
#else
#define STDGOB_MAX_GOBS (64)
#endif

#define RDPUPPET_MAX_TRACKS (4)
#define RDPUPPET_MAX_NODES (64)

#ifdef SDL2_RENDER
#define JOYSTICK_MAX_STRS (6)
#else
#define JOYSTICK_MAX_STRS (3)
#endif

//
// Resource configuration
//
#define JKRES_GOB_EXT (Main_bMotsCompat ? "goo" : "gob")

#define JKRES_DF2_MAGIC_0 0x69973284
#define JKRES_DF2_MAGIC_1 0x699232C4
#define JKRES_DF2_MAGIC_2 0x69923384
#define JKRES_DF2_MAGIC_3 0x69923284

#define JKRES_MOTS_MAGIC_0 0x3B426929
#define JKRES_MOTS_MAGIC_1 0x3B426929
#define JKRES_MOTS_MAGIC_2 0x3B426929
#define JKRES_MOTS_MAGIC_3 0x3B426929

#define JKRES_MAGIC_0 (Main_bMotsCompat ? JKRES_MOTS_MAGIC_0 : JKRES_DF2_MAGIC_0)
#define JKRES_MAGIC_1 (Main_bMotsCompat ? JKRES_MOTS_MAGIC_1 : JKRES_DF2_MAGIC_1)
#define JKRES_MAGIC_2 (Main_bMotsCompat ? JKRES_MOTS_MAGIC_2 : JKRES_DF2_MAGIC_2)
#define JKRES_MAGIC_3 (Main_bMotsCompat ? JKRES_MOTS_MAGIC_3 : JKRES_DF2_MAGIC_3)

#define JKRES_IS_MOTS_MAGIC(kval) ((kval == JKRES_MOTS_MAGIC_0) || (kval == JKRES_MOTS_MAGIC_1) || (kval == JKRES_MOTS_MAGIC_2) || (kval == JKRES_MOTS_MAGIC_3))
#define JKRES_IS_DF2_MAGIC(kval) ((kval == JKRES_DF2_MAGIC_0) || (kval == JKRES_DF2_MAGIC_1) || (kval == JKRES_DF2_MAGIC_2) || (kval == JKRES_DF2_MAGIC_3))

#ifndef JKM_PARAMS
#define STDCONF_LINEBUFFER_LEN (1024)
#else
#define STDCONF_LINEBUFFER_LEN (2048)
#endif

#ifdef TARGET_RETRO_HOMEBREW
#define SITHAI_MAX_ACTORS (128)
#else
#define SITHAI_MAX_ACTORS (256)
#endif

#if defined(QOL_IMPROVEMENTS) && !defined(TARGET_RETRO_HOMEBREW)
#define SITH_MIXER_NUMPLAYINGSOUNDS (256)
#elif defined(TARGET_RETRO_HOMEBREW)
#define SITH_MIXER_NUMPLAYINGSOUNDS (32)
#else
#define SITH_MIXER_NUMPLAYINGSOUNDS (32)
#endif

#define RDMATERIAL_MAX_TEXINFOS (16)

//
// Misc optimizations/features
//
#define SITH_DEBUG_STRUCT_NAMES

#if defined(TARGET_RETRO_HOMEBREW)
#undef SITH_DEBUG_STRUCT_NAMES

// tHashTable memory optimizations
#ifdef TARGET_TWL
// Link aCurKfNodeEntryNums come from slab pools (freelist reuse) instead of thousands of
// tiny heap allocations; slabs are extram-suggested. Risk-free on TWL where
// extram is cacheable; not enabled on DC (small uncached arena -- lookup
// pointer-chasing there would cost more than the RAM is worth).
#define STDHASHTABLE_NODE_POOL
#endif
#define STDHASHTABLE_CRC32_KEYS
#define STDHASHTABLE_LOG2_BUCKETS
#define STDHASHTABLE_SINGLE_LINKLIST

// COG memory optimizations
#define COG_DYNAMIC_STACKS
#define COG_DYNAMIC_IDK
#define COG_DYNAMIC_TRIGGERS
#define COG_DYNAMIC_STACKS_INCREMENT (32)
#define COG_CRC32_SYMBOL_NAMES
#define COG_COMPRESS_VAR_SIZE

// Seal each script's symbol table after parsing: drop the parse-time pHashtbl
// and shrink the bucket array (allocated at SITHCOG_LINKED_SYMBOL_LIMIT
// entries) down to what the script actually uses. This restores the retail
// engine's post-parse ReallocSymboltable step, which the reimplementation
// registers but never calls. Runtime lookups are by index (GetSymbol) and
// per-instance copies are already exact-sized, so nothing needs the headroom;
// AddSymbol on a sealed table fails cleanly rather than growing.
// Kept RETRO-only until well-tested there; PC keeps the untrimmed behavior.
#define COG_SEAL_SYMBOLTABLES

// Heap-allocate each cog's jkl-provided symbol init strings (numSymbolRefs * 32 bytes,
// zeroed) instead of the fixed 4KB inline array (field_4BC, 128 * 32 chars).
// They are filled while parsing the jkl aCogs section, consumed exactly once by
// the level-load linking pass in sithCog_Open, then freed there. ~4KB saved per
// placed cog. Kept RETRO-only until well-tested.
#define COG_HEAP_INIT_ARGS

// Pool all of a mesh's per-face vertex/UV index arrays into a single
// allocation (rdModel3): the 3DO loader otherwise makes two tiny (12-16 byte)
// allocations per face -- 20k+ heap blocks per level, each with allocator
// header overhead. Faces briefly hold pool offsets during parsing (the pool
// can move while growing) and are resolved to pointers once the mesh is done.
// Kept RETRO-only until well-tested.
#define RDMODEL3_POOLED_FACE_INDICES

// Same pooling for world surfaces (SithSurface): vertexPosIdx, optional
// vertexUVIdx and the intensity arrays are otherwise 3 tiny allocations per
// surface (12k+ heap blocks per level). One world-owned pool, offsets during
// parse, pointer fixup after, freed as one block in sithSurface_FreeWorldSurfaces.
// Kept RETRO-only until well-tested.
#define SITHSURFACE_POOLED_ARRAYS

// Drop the 128-byte inline filename from in-memory GOB directory entries: the
// disk format keeps it, but a staging read feeds the name straight into the
// CRC-keyed lookup pHashtbl (which retains no key pointer) and nothing else
// reads it afterward. 136 -> 8 bytes per entry, ~0.5 MB across the loaded
// GOBs. Requires STDHASHTABLE_CRC32_KEYS. Kept RETRO-only until well-tested.
#define STDGOB_COMPACT_ENTRIES

// The 32-slot reliable-resend buffer (sithComm_MsgTmpBuf, ~66KB of .bss) is
// multiplayer-only: shadow the generated array with a heap buffer allocated on
// first reliable send and freed by sithComm_ClearMsgTmpBuf (MP session
// teardown). Single-player never allocates it; --gc-sections strips the
// unreferenced generated array. Kept RETRO-only until well-tested.
#define SITHCOMM_HEAP_MSGBUF

// Other memory optimizations
#define SITHAI_CRC32_INSTINCTS

// Suggest which heaps to place aThings in 
// (fast NWRAM, slow swap, etc)
#define STDPLATFORM_HEAP_SUGGESTIONS

// Deferred material loading and LRU unloading
#define RDMATERIAL_LRU_LOAD_UNLOAD
#define RDMATERIAL_MINIMIZE_STRUCTS

// Halve the x/y positions/sizes for all jkGui elements
#ifdef TARGET_TWL
#define JKGUI_SMOL_SCREEN
#endif // TARGET_TWL

// Keep rdClip buffers in stack (DTCM)
#define RDCLIP_WORK_BUFFERS_IN_STACK_MEM
//#define RDCLIP_COPY_VERTS_TO_STACK
#define RDCLIP_CLIP_ZFAR_FIRST
#define SITHRENDER_SPHERE_TEST_SURFACES

// DSi can render in n-gons instead of tris
#ifdef TARGET_TWL
#define RDCACHE_RENDER_NGONS
#endif // TARGET_TWL

#define STDBITMAP_PARTIAL_LOAD
#endif // defined(TARGET_RETRO_HOMEBREW)

#define RDCACHE_RENDER_LINES

// Software (CPU) rasterizer path (rdRaster/rdActive/rdAFRaster/rdNRaster/rdZRaster).
// This is the renderdroid scanline rasterizer that JK.EXE used as its non-hardware
// fallback; OpenJKDF2 originally only ever implemented the hardware std3D path, so it
// is being decompiled/ported separately. Default OFF: stdDisplay has no UI toggle for
// it yet, so it is a compile-time-selectable path only. See
// scripts/refactoring/rdraster_decomp/PROGRESS.md.
// Software (CPU) renderer — DESKTOP ONLY. TWL/DC (TARGET_RETRO_HOMEBREW) lack the CPU headroom
// to rasterize in software, so the whole feature (and its rdAFRaster/rdZRaster source files,
// which are entirely #ifdef'd on this define) gates off there.
#if !defined(TARGET_RETRO_HOMEBREW)
#define RDRASTER_SOFTWARE_RENDERER
#endif

// When the software renderer is on, use the perspective-correct z-buffered per-face path
// (rdZRaster) instead of the affine active-edge painter's path (rdActive/rdAFRaster). This
// fixes texture "swim" (true per-pixel perspective) and face overlap/sorting (per-pixel depth).
#ifdef RDRASTER_SOFTWARE_RENDERER
#define RDRASTER_SW_ZBUFFER
#endif

//
// Graphics & asset pipeline feature switches
//

// Sample baked 3DO architecture floor lighting onto a 2D height/light grid for
// dynamic things and POV weapons in single-sector ARCHLIGHTING maps (#536).
// Disabled by default on retro homebrew (tight RAM/CPU) and Win32/XP GL 1.1.
#if defined(JKM_LIGHTING) && !defined(TARGET_RETRO_HOMEBREW) && !defined(RENDER_GL11)
#define SITHRENDER_ARCH_LIGHT_SAMPLING
#endif

// Experimental: Real-time unbaked LEIA static point-light Gouraud + portal shadow
// lighting for non-architecture Things and first-person PoV weapons.
#if defined(JKM_LIGHTING) && !defined(TARGET_RETRO_HOMEBREW) && !defined(RENDER_GL11)
#define SITHRENDER_LEIA_LIGHTING
#endif

// Preload 3DO model materials into the std3D GPU texture cache at load time (#539)
// when full material residency is enabled (i.e. not using retro LRU streaming).
#if defined(SDL2_RENDER) && !defined(RDMATERIAL_LRU_LOAD_UNLOAD)
#define RDMODEL3_PRELOAD_MATERIALS
#endif

// Support optional PNG decoding (libpng) for HD menu backgrounds (#531), HD .SFT
// font atlases (#538), and RGBA8 stdBitmap attachments.
#if defined(SDL2_RENDER) && !defined(ARCH_WASM)
#define STD3D_SUPPORTS_HD_ASSETS
#endif

// Support developer-only render probes and post-composite window readback captures.
#if defined(OPENJKDF2_ENABLE_CAPTURE) && defined(SDL2_RENDER) && defined(TARGET_CAN_JKGM) && !defined(RENDER_GL11)
#define STD3D_SUPPORTS_CAPTURE
#endif

//#define RDMATERIAL_LRU_LOAD_UNLOAD
//#define JKGUI_SMOL_SCREEN
//#define STDHASHTABLE_CRC32_KEYS

#ifdef QOL_IMPROVEMENTS
#define JKDEV_NUM_CHEATS (64)
#else
#define JKDEV_NUM_CHEATS (32)
#endif

#define SITHCVAR_MAX_CVARS (256)
#define SITHCVAR_MAX_STRLEN (256)
#define SITHCVAR_MAX_NAME_STRLEN (64)

#ifdef ARCH_WASM
#define SITHCVAR_FNAME ("persist/openjkdf2_cvars.json")
#define SITHBINDS_FNAME ("persist/openjkdf2_binds.json")
#define REGISTRY_FNAME ("persist/registry.json")
#else
#define SITHCVAR_FNAME ("openjkdf2_cvars.json")
#define SITHBINDS_FNAME ("openjkdf2_binds.json")
#define REGISTRY_FNAME ("registry.json")
#endif

#define STDUPDATER_DEFAULT_URL ("https://api.github.com/repos/shinyquagsire23/OpenJKDF2/releases?per_page=1")
#define STDUPDATER_DEFAULT_WIN64_FILENAME ("win64-debug.zip")
#define STDUPDATER_DEFAULT_MACOS_FILENAME ("macos-debug.tar.gz")

#define DF2_ONLY_COND(cond) ( Main_bMotsCompat || (!Main_bMotsCompat && (cond)) )
#define MOTS_ONLY_COND(cond) ( !Main_bMotsCompat || (Main_bMotsCompat && (cond)) )
#define MOTS_ONLY_FLAG(_flag) (Main_bMotsCompat ? (_flag) : (0))

#define COMPAT_SAVE_VERSION (Main_bMotsCompat ? 0x7D6 : 0x6)
#define JKSAVE_FORMATSTR (Main_bMotsCompat ? "msav%04d.jks" : "save%04d.jks")

extern int Window_isHiDpi;
#ifdef WIN64_STANDALONE
#define WINDOW_DEFAULT_WIDTH  (640*2)
#define WINDOW_DEFAULT_HEIGHT (480*2)
#else // WIN64_STANDALONE
#define WINDOW_DEFAULT_WIDTH  (640)
#define WINDOW_DEFAULT_HEIGHT (480)
#endif // WIN64_STANDALONE

// The type to use for flex_t:
// - float for original game behavior
// - double to verify flex_t vs flex32_t vs cog_flex_t is working
// - TODO: fixed point support?
#ifdef TARGET_DREAMCAST
// All single precision, no double anywhere. TEST: on -m4-single the SH4 sits in single
// mode and flips FPSCR PR (+ float<->double converts) for every double op. flex_t=float
// with the collision code's many flex_d_t (double) locals means constant single/double
// mixing -- suspected cause of the DC-only floor-collision bug (the two configs that
// work, DC all-double and arm64 all-float, are the two with NO mixing). Making flex_d_t
// float too removes the mixing (and matches the working arm64 all-float run).
typedef float flex_t_type;
typedef float flex_d_t_type;
#else
typedef float flex_t_type; // _Float16
typedef double flex_d_t_type;
#endif

// Fixed point experiment
#ifdef EXPERIMENTAL_FIXED_POINT
#define FIXED_POINT_DECIMAL_BITS (16)
#define FIXED_POINT_WHOLE_BITS   (32-FIXED_POINT_DECIMAL_BITS)
//#define RENDER_ROUND_VERTICES
#define OPTIMIZE_AWAY_UNUSED_FIELDS
#endif

#define FLEX(n) ((flex_t)n)

// Disable warnings for Vegetable Studio
#if 1 && defined _MSC_VER
#pragma warning(disable: 4003) // not enough arguments for function-like macro invocation
#pragma warning(disable: 4005) // 'blahblah': macro redefinition
#pragma warning(disable: 4022) // pointer mismatch for actual parameter
#pragma warning(disable: 4024) // different types for formal and actual parameter
#pragma warning(disable: 4047) // 'blahblah *' differs in levels of indirection from 'blahblah (*)[blah]'
#pragma warning(disable: 4090) // different 'const' qualifiers
#pragma warning(disable: 4098) // 'void' function returning a value
#pragma warning(disable: 4113) // 'FARPROC' differs in parameter lists from 'blahblah'
#pragma warning(disable: 4133) // 'function': incompatible types - from 'blahblah [blah]' to 'const blah *'
#pragma warning(disable: 4190) // 'blahblah' has C-linkage specified, but returns UDT 'blahblahblahhhhh' which is incompatible with C
#pragma warning(disable: 4229) // anachronism used: modifiers on data are ignored
#pragma warning(disable: 4311) // 'type cast': pointer truncation from 'blah *' to 'blah'
#pragma warning(disable: 4312) // 'type cast': conversion from 'blah' to 'blah *' of greater size
#pragma warning(disable: 4700) // uninitialized local variable 'blahblah' used
#pragma warning(disable: 4715) // not all control paths return a value
#pragma warning(disable: 4716) // 'blahblah': must return a value
#pragma warning(disable: 5105) // macro expansion producing 'defined' has undefined behavior
#endif

// Optimize for math operations, depending on the architecture
// TODO: Have a TARGET_ARMvIDK or something
#ifdef TARGET_TWL
#define MATH_FUNC __attribute__((target("arm")))
#ifdef EXPERIMENTAL_FIXED_POINT
#define FAST_FUNC __attribute__((section(".itcm.text"), long_call))
#else
#define FAST_FUNC
#endif
#define FAST_DATA __attribute__((section(".itcm.data")))
#define NO_ALIAS __restrict__
#define LIKELY(cond)   __builtin_expect(!!(cond), 1)
#define UNLIKELY(cond) __builtin_expect(!!(cond), 0)


#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif
/*extern FAST_FUNC void* memcpy(void* dst, const void* src, size_t len);
extern FAST_FUNC void* _memcpy(void* dst, const void* src, size_t len);
extern FAST_FUNC void* __aeabi_memcpy(void* dst, const void* src, size_t len);
extern FAST_FUNC void* __aeabi_memcpy4(void* dst, const void* src, size_t len);
extern FAST_FUNC void* __aeabi_memcpy8(void* dst, const void* src, size_t len);*/
#ifdef __cplusplus
}
#endif
#else
#define MATH_FUNC
#define FAST_FUNC
#define NO_ALIAS
#define LIKELY(cond) (cond)
#define UNLIKELY(cond) (cond)
#endif

// How long the nested-menu loop (jkGuiRend_DisplayAndReturnClicked) tolerates a
// latched jkGuiRend_bStateChangePending/jkGuiRend_menuNestDepth pair before
// force-unwinding itself.
// Long enough that the single-frame transient behind the jkGUISingleTally ESC
// flicker never trips it, short enough that a real deadlock is not felt as a
// hang. Only used on the SDL/retro paths, which skip the immediate unwind.
#ifndef JKGUIREND_NESTED_UNWIND_MS
#define JKGUIREND_NESTED_UNWIND_MS (500)
#endif

#endif // _OPENJKDF2_ENGINE_CONFIG_H