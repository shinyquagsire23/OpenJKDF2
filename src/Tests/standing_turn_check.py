"""Replay mouse reports against the checked-out OpenJKDF2 turn input and animation code.

Run python src/Tests/standing_turn_check.py [--fixed-point] from a checkout.
The overlay may contain just the changed src/ files. Python 3 and a host C/C++ compiler
are required. --csv records every case. Exit status is 1 when a case misses a pose.
The sampled signals are scripted. These results do not measure physical mouse feel.
"""
import argparse
import csv
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("repo", nargs="?", type=Path, default=Path(__file__).resolve().parents[2])
parser.add_argument("--overlay", type=Path)
parser.add_argument("--compiler", help="Path to the compiler executable")
parser.add_argument("--fixed-point", action="store_true")
parser.add_argument("--csv", type=Path)
args = parser.parse_args()
roots = [r / "src" for r in (args.overlay, args.repo) if r]
names = ("clang++", "c++", "g++") if args.fixed_point else ("clang", "cc", "gcc")
compiler = args.compiler or next((shutil.which(n) for n in names if shutil.which(n)), None)
if not compiler:
    parser.error("Provide a compiler with --compiler.")

def source(path):
    return next((r / path).read_text(encoding="utf-8") for r in roots if (r / path).is_file())

def function(unit, name):
    header = re.search(r"^[^\s#][^\n;]*\b" + name + r"\([^\n;]*\)\n\{", unit, re.M)
    if not header:
        raise ValueError(f"Missing function definition for {name}")
    return unit[header.start():unit.index("\n}", header.end()) + 2]

puppet = source("Engine/sithPuppet.c")
control = source("Devices/sithControl.c")
constants = "\n".join(re.findall(r"^#define SITHPUPPET_TURN_.*", puppet, re.M))
# The checked-out definitions supply the real engine flags, puppet layout and numeric
# types. Stubs implement only the axis source and the callbacks reached from a stationary
# attached player. Sound and animation playback are not required for pose classification.
stubs = r"""
#include "types.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
enum { SITH_SC_FALLING = 54 };
static int sithNet_isMulti, sithNet_tickrate, jkDev_bTurbo;
int32_t Main_bMotsCompat;
static int jkPlayer_currentTickIdx, sithControl_physStepsThisFrame;
static flex_t sithTime_g_fps, sithTime_g_frameTimeFlex, sithControl_turnAxisBank, mouseYaw;
static flex_t sithControl_GetAxis(int id) { return mouseYaw; }
#define SITH_ASSERTREL(x) assert(x)
static void sithSoundClass_PlayModeFirst(SithThing* t, int m) {}
static void sithSoundClass_StopMode(SithThing* t, int m) {}
static void sithPuppet_sub_4E4A20(SithThing* t, SithPuppetClassSubmode* m) { t->puppet->playingAnim = m; }
static int rdVector_IsZero3(const rdVector3* v) { return !v->x && !v->y && !v->z; }
static flex_t stdMath_Fabs(flex_t n) { return n < 0 ? -n : n; }
static void rdMatrix_TransformVectorOrtho34(rdVector3* d, const rdVector3* v, const rdMatrix34* m) { *d = *v; }
static void rdVector_Scale3Acc(rdVector3* v, flex_t f) { v->x *= f; v->y *= f; v->z *= f; }
"""
# Replay unzoomed input with either version of the engine helper.
turn = function(control, "sithControl_GetTurnAxisVelocity")
if "sithControl_TakeTurn(" in turn:
    turn = function(control, "sithControl_TakeTurn") + "\n" + turn
    turn += "\nstatic flex_t replayTurn(void) { return sithControl_GetTurnAxisVelocity(1.0); }"
else:
    turn += "\nstatic flex_t replayTurn(void) { return sithControl_GetTurnAxisVelocity(); }"

driver = r"""
// A sustained rate at the threshold should keep an already selected turn.
static int hold_turn(void) {
    sithPuppet puppet = {0};
    SithPuppetClass klass = {0};
    SithThing thing = {0};
    SithSector sector = {0};
    thing.attach_flags = 1; thing.type = SITH_THING_PLAYER; thing.moveType = SITH_MT_PHYSICS;
    thing.controlType = SITH_CT_PLAYER; thing.sector = &sector;
    thing.puppet = &puppet; thing.pPuppetClass = &klass; puppet.currentAnimation = SITH_ANIM_STAND;
    puppet.playingAnim = &klass.modes[0].keyframe[SITH_ANIM_STAND];
    sithTime_g_frameTimeFlex = (flex_t)(1. / 150);
    for (int i = 0; i < 900; ++i) {
        thing.physicsParams.angularVelocity.y = i < 150 ? 80 : 50;
        sithPuppet_UpdateThingMove(&thing);
        if (i >= 150 && puppet.currentAnimation != SITH_ANIM_TURNRIGHT)
            return 1;
    }
    return 0;
}
static int trial(int fps, int fixed, int poll, int speed, int jitter, int keyboard, int phase) {
    sithPuppet puppet = {0};
    SithPuppetClass klass = {0};
    SithThing thing = {0};
    SithSector sector = {0};
    thing.attach_flags = 1; thing.type = SITH_THING_PLAYER; thing.moveType = SITH_MT_PHYSICS;
    thing.controlType = SITH_CT_PLAYER; thing.sector = &sector;
    thing.puppet = &puppet; thing.pPuppetClass = &klass; puppet.currentAnimation = SITH_ANIM_STAND;
    puppet.playingAnim = &klass.modes[0].keyframe[SITH_ANIM_STAND];
    jkPlayer_currentTickIdx = 0; sithControl_turnAxisBank = 0;
    double t = 0, timebank = 0, first = -1, stopped = -1;
    int changes = 0, wrong = 0;
    for (int frame = 0; t < 9.2; ++frame) {
        double dt = (1 + (jitter ? 0.08 * sin(frame * 0.91) : 0)) / fps, next = t + dt;
        int reports = (int)floor((next + 1e-9) * poll + phase / 4.)
                    - (int)floor((t + 1e-9) * poll + phase / 4.);
        int sign = t < 3.5 ? 1 : t < 7 ? -1 : 0;
        mouseYaw = (flex_t)(keyboard ? 0 : reports * (speed / (double)poll) * sign);
        int steps = 1;
        if (fixed) { timebank += dt; steps = (int)round(timebank * 150); timebank -= steps / 150.; }
        sithControl_physStepsThisFrame = fixed ? steps : -1;
        sithTime_g_fps = (flex_t)(1 / dt);
        thing.physicsParams.angularVelocity.y = keyboard ? (flex_t)(sign * speed) : replayTurn();
        sithTime_g_frameTimeFlex = (flex_t)(fixed ? 1./150 : dt);
        int expected = speed <= 50 || !sign ? SITH_ANIM_STAND : sign > 0 ? SITH_ANIM_TURNRIGHT : SITH_ANIM_TURNLEFT;
        for (int k = 0; k < steps; ++k) {
            int before = puppet.currentAnimation;
            sithPuppet_UpdateThingMove(&thing);
            int after = puppet.currentAnimation;
            changes += before != after;
            // A new pose needs sustained excess yaw near the threshold.
            // At 50 a turn from rest should stay at rest. hold_turn() checks
            // the complementary case of a turn that is already playing.
            double settle = speed == 49 || speed == 51 ? 2.0 : speed == 50 ? .2 : .4;
            if ((t > settle && t < 3.5) || (t > 3.5 + settle && t < 7) || t > 7.15)
                wrong += after != expected;
            if (first < 0 && after == SITH_ANIM_TURNRIGHT) first = next;
            if (stopped < 0 && t >= 7 && after == SITH_ANIM_STAND) stopped = next - 7;
        }
        t = next; ++jkPlayer_currentTickIdx;
    }
    printf("%d,%d,%d,%d,%d,%d,%d,%d,%d,%.4f,%.4f\n",
           fps,fixed,poll,speed,jitter,keyboard,phase,wrong,changes,first,stopped);
    return wrong != 0 || changes > 4;
}
int main(void) {
    int rates[] = {60,143,144,200,500,1000}, speeds[] = {40,45,49,50,51,55,60,100,300};
    int failed = hold_turn();
    if (failed) fprintf(stderr, "An active turn failed to hold at the threshold.\n");
    puts("fps,fixed,poll,speed,jitter,keyboard,phase,wrong_ticks,changes,start_seconds,stop_seconds");
    for (int r = 0; r < 6; ++r) for (int f = 0; f < 2; ++f)
    for (int j = 0; j < 2; ++j) for (int s = 0; s < 9; ++s)
    for (int a = 0; a < 3; ++a) for (int phase = 0; phase < (a == 2 ? 1 : 4); ++phase)
        failed += trial(rates[r],f,a ? 1000 : 125,speeds[s],j,a == 2,phase);
    return failed != 0;
}
"""
with tempfile.TemporaryDirectory() as td:
    temporary = Path(td)
    unit = temporary / ("turn.cpp" if args.fixed_point else "turn.c")
    unit.write_text("\n".join([stubs, constants, turn,
                               function(puppet, "sithPuppet_UpdateThingMove"), driver]))
    binary = temporary / ("turn.exe" if os.name == "nt" else "turn")
    flags = ["-DWIN32", "-DPLATFORM_MINGW"] if os.name == "nt" else ["-DLINUX", "-DPLATFORM_POSIX"]
    if args.fixed_point:
        flags.extend(["-std=c++17", "-DEXPERIMENTAL_FIXED_POINT"])
        if "clang" in Path(compiler).name:
            flags.append("-Wno-microsoft-goto")
    argv = [compiler, "-O2", "-DSTDSOUND_NULL", "-DQOL_IMPROVEMENTS", *flags, *["-I" + str(r) for r in roots],
            str(unit), "-o", str(binary)]
    if os.name != "nt":
        argv.append("-lm")
    subprocess.run(argv, check=True, timeout=60)
    run = subprocess.run([str(binary)], stdout=subprocess.PIPE, text=True, timeout=45)
    if args.csv:
        args.csv.write_text(run.stdout)
    rows = list(csv.DictReader(io.StringIO(run.stdout)))
    if len(rows) != 1944:
        raise RuntimeError(f"Expected 1944 results, got {len(rows)}")
    for speed in sorted({int(r["speed"]) for r in rows}):
        group = [r for r in rows if int(r["speed"]) == speed]
        failures = sum(int(r["wrong_ticks"]) != 0 or int(r["changes"]) > 4 for r in group)
        print(f"{speed:3} deg/s  {len(group)-failures}/{len(group)} passed, max pose changes {max(int(r['changes']) for r in group)}")
    raise SystemExit(run.returncode)
