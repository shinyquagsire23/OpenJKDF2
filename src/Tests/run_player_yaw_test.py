"""Exercise player step rotations with a host C compiler, without game data."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

SRC = Path(__file__).resolve().parents[1]


def extract(path, name):
    text = (SRC / path).read_text(encoding="utf-8")
    start = re.search(r"^[\w *]+ " + name + r"\([^;{}]*\)\s*\{", text, re.M)
    if not start:
        raise ValueError(name)
    return text[start.start():text.index("\n}", start.end()) + 2]


PREAMBLE = r"""
#include <assert.h>
#include <math.h>
#include <string.h>
typedef float flex_t;
typedef struct { flex_t x, y, z; } rdVector3;
typedef struct { rdVector3 rvec, lvec, uvec, scale; } rdMatrix34;
typedef struct { int type; } SithThing;
enum { SITH_THING_PLAYER = 1 };
static int legacy;
void rdMatrix_Identity34(rdMatrix34 *m)
{
    memset(m, 0, sizeof(*m));
    m->rvec.x = m->lvec.y = m->uvec.z = 1;
}
static void rdMatrix_BuildRotate34(rdMatrix34 *m, const rdVector3 *v)
{
    (void)m;
    (void)v;
    ++legacy;
}
"""

MAIN = r"""
int main(void)
{
    SithThing player = {SITH_THING_PLAYER}, other = {0};
    rdMatrix34 m;
    rdVector3 y = {0, -0.01f, 0}, mixed = {1, -0.01f, 0};
    sithPhysics_BuildStepRotation(&m, &other, &y);
    sithPhysics_BuildStepRotation(&m, &player, &mixed);
    mixed.x = 0;
    mixed.z = 1;
    sithPhysics_BuildStepRotation(&m, &player, &mixed);
    assert(legacy == 3);
#if defined(QOL_IMPROVEMENTS) && !defined(EXPERIMENTAL_FIXED_POINT)
    const float steps[] = {0.0f, 0.001f, 0.01f, 0.0125f, 0.0625f, 0.1f, 0.4f, 2.5f, 45.0f, 90.0f, 180.0f};
    for (unsigned i = 0; i < sizeof(steps)/sizeof(*steps); ++i) {
        double net = 0;
        for (int j = 0; j < 1500; ++j) {
            y.y = j < 1000 ? -steps[i] : 2 * steps[i];
            memset(&m, 0x55, sizeof(m));
            sithPhysics_BuildStepRotation(&m, &player, &y);
            assert(legacy == 3);
            assert(m.rvec.x == m.lvec.y && m.rvec.y == -m.lvec.x);
            assert(!m.rvec.z && !m.lvec.z && !m.uvec.x && !m.uvec.y && m.uvec.z == 1);
            assert(!m.scale.x && !m.scale.y && !m.scale.z);
            double angle = atan2(m.rvec.y, m.rvec.x) * (180.0 / 3.14159265358979323846);
            assert(fabs(remainder(angle - y.y, 360.0)) < 0.00001);
            net += remainder(angle - y.y, 360.0);
        }
        assert(fabs(net) < 0.001);
    }
#else
    sithPhysics_BuildStepRotation(&m, &player, &y);
    assert(legacy == 4);
#endif
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
    parser.add_argument("--sanitize", action="store_true")
    args = parser.parse_args()
    yaw = extract("Primitives/rdMatrix.c", "rdMatrix_BuildPlayerYaw34")
    step = extract("Engine/sithPhysics.c", "sithPhysics_BuildStepRotation")
    with tempfile.TemporaryDirectory() as temp:
        exe = Path(temp) / ("yaw.exe" if os.name == "nt" else "yaw")
        test = Path(temp) / "yaw.c"
        flags = ["-std=c11", "-Wall", "-Wextra", "-Werror"]
        if args.sanitize:
            flags.extend(["-fsanitize=address,undefined", "-fno-sanitize-recover=all"])
        for defines in ([], ["-DQOL_IMPROVEMENTS", "-DEXPERIMENTAL_FIXED_POINT"], ["-DQOL_IMPROVEMENTS"]):
            # In the two compatibility configurations the new helper is unavailable.
            functions = [yaw, step] if len(defines) == 1 else [step]
            test.write_text("\n".join([PREAMBLE, *functions, MAIN]), encoding="utf-8")
            subprocess.run([args.cc, *flags, *defines, str(test), *([] if os.name == "nt" else ["-lm"]), "-o", str(exe)],
                           check=True, timeout=30)
            subprocess.run([str(exe)], check=True, timeout=10)
    print("Player yaw and compatibility dispatch passed")


if __name__ == "__main__":
    main()
