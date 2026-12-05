# MotS lighting state boundaries

The world pass explicitly selects RGB or mono mode. Deferred alpha surfaces restore world vertex, UV and dynamic-light arrays after thing rendering, select local-corner RGB channel blocks (or scalar fallback), and use the world RGB clipper for both sphere outcomes. RGB Gouraud faces retain channel differences instead of taking the mono uniform-light shortcut.

Model RGB draws calculate dynamic-only scratch light; primitives add static channels once. Mono draws retain their per-vertex scalar base. Solid RGB cache values remain normalized until byte encoding, with a luminance attribute for SDL rendering. The existing scalar iterator and per-channel palette additions are preserved.

Level geometry temporarily binds world-owned ARCH channels after validating declared geosets, meshes, vertex coverage and channel presence. Bindings restore on success or rejected draws, and independently owned dynamic scratch stays separate. Invalid ARCH data uses scalar model fallback in RGB mode. Placed ARCH indices are applied after template inheritance and before initialization/named overrides. The ARCH reader and storage formats are unchanged. POV weapon and saber drawing explicitly selects mono mode before drawing/flushing.

Binding snapshots for up to 32 meshes use local storage. Larger scopes reuse idle overflow buffers, growing only when capacity is insufficient. Active buffers are reserved until their draw returns, so a nested scope cannot overwrite an enclosing snapshot. There is no mesh-count truncation. An allocation failure before a larger scope has sufficient capacity leaves all pointers unchanged and skips that draw, matching the previous failure policy. Renderer close/shutdown releases idle buffers. This avoids a recurring allocation/free pair for every visible model; it does not claim a measured frame-rate improvement or that the complete renderer is reentrant.

## Checking rendered output

Use a MotS scene with placed ARCH geometry to check opaque and translucent surfaces, clipped surfaces and two instances that share a model. Check the first-person weapon and saber when switching between world and POV rendering.

Adapted from andreipemberton's lighting changes in `9510c47`, preserved in fork revision `6fa54630a123485d8c7b602c47992613a1f397b5`.
