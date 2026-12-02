# World sound cache

A source build with `NO_JK_MMAP` can load sounds beyond a world's initial reservation. Existing soundclass nodes, mixer voices and sectors retain their `sithSound*` pointers because the initial array and overflow pages stay at fixed addresses. The original executable can index the array directly and keeps its fixed capacity.

## Allocation and lookup

Each world owns its overflow pages. A page holds up to 256 sound headers. The 32,767-record limit preserves the static-world tag and the signed `-1` sentinel. `SITHSOUND_PAGE_RECORDS` and `SITHSOUND_MAX_RECORDS` are defined in `src/Devices/sithSound.h`. The MotS reservation counts toward the limit.

The loader stages a page, parses the WAV header and inserts the filename in the cache before publishing the page and increasing the loaded count. Failed loads release staged storage and close the file. An empty world can retain its initial single-slot reserve until teardown. File search, WAV header loading and close carry the pointer-sized `stdFile_t` handle throughout.

`sithSound_GetWorldSoundByIndex` resolves a loaded record across the initial array and all pages. COG lookup, world memory accounting, PCM eviction and teardown use the accessor. PCM buffers keep their existing audio-backend ownership. Teardown removes cached filename keys before releasing their headers and unlinks only the current owner's pages.

The fork keeps the focused host checks for allocation, eviction and teardown. [Sound cache validation at its tested revision](https://github.com/CodaLilitari/OpenJKDF2-MotS-Fixes/blob/d3e8cfd27a02a59c58bdc1bdbf744f9e2c2d08b2/src/Tests/run_sound_cache_test.py)
