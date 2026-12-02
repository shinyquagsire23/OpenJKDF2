# World model cache

A source build with `NO_JK_MMAP` can load additional models after a world's initial reservation fills. Existing `rdModel3*` pointers and filename keys stay valid because the initial array and all overflow pages retain their addresses. The original executable indexes its contiguous array directly and keeps its fixed capacity.

## Allocation and lookup

The world owns a sidecar describing its initial array and overflow pages. A zero reservation starts with 32 slots. Each new page doubles the current capacity where possible, with a minimum increment of 32 and a total limit of 32,768 records. `SITHMODEL_MIN_PAGE_MODELS` and `SITHMODEL_MAX_MODELS` are defined in `src/engine_config.h`. Bit 15 of a model ID selects the static world.

The loader publishes a new page after the model loads and its filename enters the cache. A cache-insertion failure frees the newly loaded geometry and staged page. Previously loaded models remain available. Current and static worlds own separate stores.

`sithModel_GetWorldModelByIndex` resolves records across the initial array and all pages. COG lookup and world memory accounting use the model accessors. Teardown removes filename keys before releasing model geometry and world-owned storage.

The fork keeps the focused host checks for allocation, lookup and teardown. [Model cache validation at its tested revision](https://github.com/CodaLilitari/OpenJKDF2-MotS-Fixes/blob/357374b589695be73da802aee3f46fe4d5ea341d/src/Tests/run_model_cache_test.py)
