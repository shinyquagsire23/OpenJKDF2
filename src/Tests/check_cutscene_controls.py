"""Check jkPlayer_WriteConfSwap with in-memory profile and control stubs."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


STUBS = r"""
#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <string.h>
typedef struct jkPlayerInfo jkPlayerInfo;
static char jkPlayer_cutscenePath[32 * 32], jkPlayer_playerShortName[] = "test";
static int jkPlayer_aCutsceneVal[32], jkPlayer_setNumCutscenes, jkPlayer_setDiff;
static int opened, opens, closes, reads, attempts, finishes, openFails, writeFails, errors;
#define _strcmp strcmp
#define _strncpy strncpy
#define stdString_snprintf snprintf
#define stdString_WcharToChar(dst, src, n) strncpy(dst, src, n)
#define jkPlayer_WriteOptionsConf() ((void)0)
#define sithWeapon_WriteConf() ((void)0)
#define sithControl_WriteConf() ((void)0)
static int sithControl_IsOpen(void) { return opened; }
static int sithControl_Open(void) { ++opens; opened = 1; return 1; }
static void sithControl_Close(void) { ++closes; opened = 0; }
static void jkPlayer_ReadConf(const char *name) {
    (void)name;
    if (opened) ++errors;
    ++reads;
}
static int stdConffile_OpenWriteBypass(const char *path) {
    (void)path;
    ++attempts;
    return !openFails;
}
static int stdConffile_Printf(const char *fmt, ...) { (void)fmt; return !writeFails; }
static void stdConffile_CloseWrite(void) { ++finishes; }
"""

CHECKS = r"""
static void check(int active, int count, const char *scene, int append, int result) {
    int before = errors;
    opened = active;
    opens = closes = reads = attempts = finishes = 0;
    jkPlayer_setNumCutscenes = count;
    for (int i = 0; i < count; ++i) {
        snprintf(&jkPlayer_cutscenePath[32 * i], 32, "old%d.smk", i);
        jkPlayer_aCutsceneVal[i] = 1;
    }
    int rc = jkPlayer_WriteConfSwap(NULL, 2, (char *)scene);
    if (rc != result || opened != active || opens != active || closes != active ||
        reads != 1 || attempts != append || finishes != (append && !openFails) ||
        jkPlayer_setNumCutscenes != count + append)
        ++errors;
    if (append && (strcmp(&jkPlayer_cutscenePath[32 * count], scene) ||
                   jkPlayer_aCutsceneVal[count] != 2))
        ++errors;
    for (int i = 0; i < count; ++i) {
        char expected[32];
        snprintf(expected, sizeof(expected), "old%d.smk", i);
        if (strcmp(&jkPlayer_cutscenePath[32 * i], expected) || jkPlayer_aCutsceneVal[i] != 1)
            ++errors;
    }
    if (errors != before)
        fprintf(stderr, "%s count=%d controls=%d -> %d opens=%d closes=%d result=%d\n",
                scene, count, active, opened, opens, closes, rc);
}
int main(void) {
    for (int active = 0; active <= 1; ++active) {
        check(active, 0, "new.smk", 1, 1);
        check(active, 2, "old1.smk", 0, 1);
        check(active, 31, "last.smk", 1, 1);
        check(active, 32, "old31.smk", 0, 1);
        check(active, 32, "full.smk", 0, 0);
        openFails = 1;
        check(active, 2, "open.smk", 1, 1);
        openFails = 0;
        writeFails = 1;
        check(active, 2, "write.smk", 1, 1);
        writeFails = 0;
    }
    if (errors) return 1;
    puts("14 cutscene checks passed with controls initially open and closed");
    return 0;
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path, nargs="?", default=Path(__file__).resolve().parents[2])
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--cc", default=os.environ.get("CC", "clang"))
    parser.add_argument("--sanitize", action="store_true")
    args = parser.parse_args()
    root = args.overlay or args.engine
    source = (root / "src/World/jkPlayer.c").read_text(encoding="utf8")
    start = source.index("int jkPlayer_WriteConfSwap(")
    function = source[start:source.index("\n}", start) + 2]
    with tempfile.TemporaryDirectory() as td:
        unit = Path(td) / "cutscene.c"
        exe = Path(td) / ("cutscene.exe" if os.name == "nt" else "cutscene")
        unit.write_text("\n".join([STUBS, function, CHECKS]), encoding="utf8")
        flags = ["-std=c11", "-O2"]
        if args.sanitize:
            flags.extend(["-fsanitize=address,undefined", "-fno-sanitize-recover=all"])
        subprocess.run([args.cc, *flags, str(unit), "-o", str(exe)], check=True, timeout=30)
        return subprocess.run([str(exe)], timeout=10).returncode


if __name__ == "__main__":
    raise SystemExit(main())
