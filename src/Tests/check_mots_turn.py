from pathlib import Path
import argparse, re, subprocess, tempfile, os, sys

args = argparse.ArgumentParser(description="Test MotS turn handoffs without loading any game data.")
args.add_argument('engine', type=Path)
args.add_argument('--cc', default='clang')
args.add_argument('--overlay', type=Path)
cfg = args.parse_args()
roots = [p/'src' for p in (cfg.overlay, cfg.engine) if p]
src = next((r/'Devices/sithControl.c').read_text(encoding='utf8') for r in roots if (r/'Devices/sithControl.c').exists())
fns=['sithControl_GetTurnAxisVelocity','sithControl_PlayerMovementMots','sithControl_FreeCam']
if 'sithControl_TakeTurn(' in src:
    fns.insert(0,'sithControl_TakeTurn')
def fn(src,n):
 m=re.search(r'^(?:static )?(?:void|flex_t) '+n+r'\([^\n;]*\)\n\{',src,re.M)
 assert m,n
 return src[m.start():src.index('\n}',m.end())+2]
pre=r"""
#include "types.h"
#undef DELTA_PHYSTICK_FPS
#define DELTA_PHYSTICK_FPS (1.0/150.0)
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#define SITHCONTROL_MOUSE_AXIS_SECS (1.0 / 50.0)
#define SITH_SURFACE_VERYDEEPWATER 0x100000u
#define SITH_SURFACE_WATER 0x20000u
static flex_t sithControl_008d7f44;
static flex_t axis;
static int sithControl_008d7f4c,sithControl_008d7f50,sithControl_008d7f54,sithControl_008d7f58,sithControl_008d7f5c;
int32_t Main_bMotsCompat=1;
static int sithWeapon_controlOptions=4,g_debugmodeFlags=0,slide=0,veto=0;
static float sideways=0,keyYaw=0;
static int sithControl_physStepsThisFrame;
static flex_t sithControl_turnAxisBank, sithTime_g_fps=150;
#define sithControl_GetStrafeSpeedScale() 0.7
static int sithControl_GetKey(int key,int *num){if(num)*num=0;return key==INPUT_FUNC_SLIDETOGGLE?slide:0;}
static flex_t sithControl_GetAxis(int k){return k==INPUT_FUNC_TURN?axis:0;}
#define sithControl_GetKeyAsAxisNormalized(a) ((a)==INPUT_FUNC_SLIDE?sideways:0.)
#define sithControl_GetKeyAsAxis(a) ((a)==INPUT_FUNC_TURN?keyYaw:0.)
#define sithControl_GetMouseLook(a) 0.
#define sithPlayerActions_JumpWithVel(a,b) ((void)0)
#define sithControl_GetCrouchState(...) 0
static int starts,stops;
static int sithThing_MotsTick(int i,int j,flex_t k){
    if (i != 5) return 1;
    if (k) starts++;
    else stops++;
    return !veto;
}
#define rdVector_Zero3(a) ((void)0)
#define rdMatrix_BuildRotate34(a,b) ((void)0)
#define rdMatrix_TransformVector34Acc(a,b) ((void)0)
#define rdVector_ScaleAdd3Acc(a,b,c) ((void)0)
#define rdVector_Add3Acc(a,b) ((void)0)
"""
post=r"""
static SithThing player;
static SithSurface surface;
static void readTurn(int ground, float deg, float ratio, float seconds, int strafe){
  sithControl_008d7f44=ratio;
  sithControl_physStepsThisFrame=seconds>0 ? 1 : 0;
  axis=deg; slide=strafe;
  player.attachedSurface=&surface;
  player.attach_flags=ground?SITH_ATTACH_SURFACE:0;
  if(ground)sithControl_PlayerMovementMots(&player);
  else sithControl_FreeCam(&player);
}

static int errors;
#define CHECK(x) do { if (!(x)) { ++errors; fprintf(stderr,"line %d: %s failed\n",__LINE__,#x); } } while (0)
#define CLOSE(a,b) CHECK(fabs((a)-(b)) < 0.00001)
int main(void) {
    const float dt=DELTA_PHYSTICK_FPS, zoom=57.88f/90.f, wide=106.02f/90.f;
    player.type=SITH_THING_PLAYER;
    player.actorParams.maxThrust=2;
    player.actorParams.maxRotVelocity=150;
    // The next read may be airborne, zoomed out, or already strafing.
    for (int from=0; from<=1; from++)
    for (int to=0; to<=1; to++)
    for (int strafe=0; strafe<=1; strafe++)
    for (int sign=-1; sign<=1; sign+=2) {
        float expected=sign*(from?zoom:1);
        readTurn(from,sign,zoom,0,0);
        readTurn(to,0,wide,0,strafe);
        readTurn(to,0,wide,dt,strafe);
        CLOSE(player.physicsParams.angularVelocity.y*dt,expected);
        readTurn(to,0,wide,dt,0);
        CLOSE(player.physicsParams.angularVelocity.y,0);
    }
    readTurn(1,2,zoom,0,0);
    readTurn(1,-1,wide,dt,0);
    CLOSE(player.physicsParams.angularVelocity.y*dt,2*zoom-wide);
    readTurn(1,1,zoom,dt,0);
    readTurn(1,0,zoom,dt,1);
    CLOSE(player.physicsParams.angularVelocity.y,0);
    sideways=1;
    readTurn(1,1,zoom,0,0);
    readTurn(1,0,wide,dt,1);
    CLOSE(player.physicsParams.angularVelocity.y*dt,zoom);
    CHECK(player.physicsParams.acceleration.x<0);
    sideways=0;
    readTurn(1,1,zoom,0,0);
    veto=1;
    readTurn(1,0,wide,dt,1);
    CLOSE(player.physicsParams.angularVelocity.y,0);
    veto=0;
    readTurn(0,1,zoom,0,0);
    readTurn(0,0,zoom,dt,0);
    CLOSE(player.physicsParams.angularVelocity.y*dt,1);
    readTurn(1,0,wide,dt,0);
    starts=stops=0;
    readTurn(1,1,zoom,0,0);
    readTurn(1,0,wide,dt,1);
    CHECK(starts>=1 && !stops);
    readTurn(1,0,wide,dt,1);
    readTurn(1,0,wide,dt,1);
    CHECK(stops==1);
    for (int ground=0;ground<=1;ground++) {
        veto=1;
        readTurn(1,1,zoom,0,0);
        veto=0;
        readTurn(ground,0,wide,dt,1);
        CLOSE(player.physicsParams.angularVelocity.y,0);
        readTurn(ground,0,wide,dt,0);
        CLOSE(player.physicsParams.angularVelocity.y,0);
    }
    keyYaw=.5;
    readTurn(1,0,zoom,dt,0);
    CLOSE(player.physicsParams.angularVelocity.y,75*zoom);
    if (errors) return 1;
    puts("MotS ground, airborne, zoom, strafe, veto and keyboard turns passed");
    return 0;
}
"""

with tempfile.TemporaryDirectory() as td:
    unit = Path(td)/'turn.c'
    binary = Path(td)/('turn.exe' if os.name=='nt' else 'turn')
    unit.write_text('\n'.join([pre,*[fn(src,n) for n in fns],post]),encoding='utf8')
    platform = ['-DWIN32','-DPLATFORM_MINGW'] if os.name=='nt' else ['-DLINUX','-DPLATFORM_POSIX']
    subprocess.run([cfg.cc,'-O2','-DSTDSOUND_NULL','-DQOL_IMPROVEMENTS',*platform,*['-I'+str(r) for r in roots],str(unit),'-o',str(binary),*([] if os.name=='nt' else ['-lm'])],check=True,timeout=30)
    sys.exit(subprocess.run([str(binary)],timeout=10).returncode)
