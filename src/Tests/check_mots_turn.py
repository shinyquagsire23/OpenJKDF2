from pathlib import Path
import argparse, re, subprocess, tempfile, os, sys

args = argparse.ArgumentParser(description="Test MotS turn handoffs without loading any game data.")
args.add_argument('engine', type=Path)
args.add_argument('--cc', default='clang')
args.add_argument('--overlay', type=Path)
cfg = args.parse_args()
roots = [p/'src' for p in (cfg.overlay, cfg.engine) if p]
src = next((r/'Devices/sithControl.c').read_text(encoding='utf8') for r in roots if (r/'Devices/sithControl.c').exists())
cog = next((r/'Cog/sithCogFunctionThing.c').read_text(encoding='utf8') for r in roots if (r/'Cog/sithCogFunctionThing.c').exists())
fns=['sithControl_BeginPlayerTurn','sithControl_WriteTurn','sithControl_ReleaseTurnRate','sithControl_GetTurnAxisVelocity','sithControl_PlayerMovementMots','sithControl_FreeCam']
if 'sithControl_TakeTurn(' in src:
    fns.insert(0,'sithControl_TakeTurn')
if 'void sithControl_ClearPendingTurn(' in src:
    fns.append('sithControl_ClearPendingTurn')
fns.extend(['sithControl_Open','sithControl_Close'])
def fn(src,n):
 m=re.search(r'^(?:static )?(?:void|int|flex_t) '+n+r'\([^\n;]*\)\n\{',src,re.M)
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
static flex_t sithControl_yawWritten;
static SithThing *sithControl_turnPlayer, *sithPlayer_g_pLocalPlayerThing, *scriptTarget;
static uint32_t sithControl_turnSignature, sithControl_turnIndex;
static SithWorld *sithWorld_g_pCurrentWorld;
static int sithControl_msIdle, sithControl_bOpened;
#define stdControl_Open() 1
#define stdControl_Close() 1
static int sithControl_ownsYaw, sithNet_isMulti;
static rdVector3 scriptRate;
#define sithCogExec_PopVector(c,v) (*(v)=scriptRate)
#define sithCogExec_PopThing(c) scriptTarget
#define rdVector_Copy3(a,b) (*(a)=*(b))
#define COG_SHOULD_SYNC(c) 0
#define sithThing_SyncThing(a,b) ((void)0)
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
static SithWorld world;
static SithThing things[2];
#define player things[1]
static SithSurface surface;
static void readTurn(int ground, float deg, float ratio, float seconds, int strafe){
  sithControl_008d7f44=ratio;
  sithControl_physStepsThisFrame=seconds>0 ? 1 : 0;
  sithControl_BeginPlayerTurn(&player);
  if(player.actorParams.flags & SITH_AF_CONTROLSDISABLED) return;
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
    player.moveType=SITH_MT_PHYSICS;
    player.signature=11;
    sithPlayer_g_pLocalPlayerThing=&player;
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
    keyYaw=0;
    for (int ground=0;ground<=1;ground++)
    for (int strafe=0;strafe<=1;strafe++) {
        readTurn(ground,1,wide,0,0);
        player.actorParams.flags|=SITH_AF_CONTROLSDISABLED;
        readTurn(ground,0,wide,dt,0);
        player.actorParams.flags&=~SITH_AF_CONTROLSDISABLED;
        readTurn(ground,0,wide,dt,0);
        CLOSE(player.physicsParams.angularVelocity.y,0);
        readTurn(ground,1,wide,0,0);
        readTurn(ground,0,wide,dt,strafe);
        CHECK(player.physicsParams.angularVelocity.y!=0);
        player.actorParams.flags|=SITH_AF_CONTROLSDISABLED;
        readTurn(ground,0,wide,dt,0);
        CLOSE(player.physicsParams.angularVelocity.y,0);
        player.actorParams.flags&=~SITH_AF_CONTROLSDISABLED;
    }
    // Changing the controlled actor also drops an old no-step turn.
    readTurn(1,1,wide,0,0);
    player.signature++;
    readTurn(1,0,wide,dt,0);
    CLOSE(player.physicsParams.angularVelocity.y,0);
    SithThing other=player;
    // The only case where the previous input still owns the rate is
    // a script writing to a different target (i == 1).
    for(int i=0;i<6;i++) {
        readTurn(1,1,wide,dt,0);
        flex_t written=player.physicsParams.angularVelocity.y;
        if(i==0 || i==1) {
            scriptTarget=i==0?&player:&other;
            scriptRate.y=written;
            sithCogFunctionThing_SetThingRotVel(NULL);
        }
        if(i==2) player.signature++;
        if(i==3) player.physicsParams.angularVelocity.y=60;
        if(i==4) sithNet_isMulti=1;
        if(i==5) {
            sithPlayer_g_pLocalPlayerThing=&other;
            other.physicsParams.angularVelocity.y=written;
            other.actorParams.flags|=SITH_AF_CONTROLSDISABLED;
            sithControl_BeginPlayerTurn(&other);
            CLOSE(other.physicsParams.angularVelocity.y,written);
            sithPlayer_g_pLocalPlayerThing=&player;
        }
        player.actorParams.flags|=SITH_AF_CONTROLSDISABLED;
        readTurn(1,0,wide,dt,0);
        CLOSE(player.physicsParams.angularVelocity.y,i==1?0:i==3?60:written);
        readTurn(1,0,wide,dt,0);
        CLOSE(player.physicsParams.angularVelocity.y,i==1?0:i==3?60:written);
        player.actorParams.flags&=~SITH_AF_CONTROLSDISABLED;
        sithNet_isMulti=0;
    }
    // MotS can close and reopen controls on the same player. Exercise
    // both a pending turn and a rate already used for a physics step.
    enum { OWNED, SCRIPT, REPLACED, CHANGED, MULTI, NO_WORLD, NO_THINGS,
           BAD_INDEX, OTHER_WORLD_PLAYER, OTHER_LOCAL_PLAYER, DEAD, CASES };
    player.idx=1;
    CHECK(sithControl_Open());
    for(int stepped=0;stepped<=1;stepped++)
    for(int c=0;c<CASES;c++) {
        sithWorld_g_pCurrentWorld=&world;
        world.aThings=things;
        world.numThingsLoaded=2;
        world.pLocalPlayer=&player;
        readTurn(1,1,wide,stepped?dt:0,0);
        flex_t written=player.physicsParams.angularVelocity.y;
        CHECK(written!=0);
        if(c==SCRIPT) {
            scriptTarget=&player;
            scriptRate.y=written;
            sithCogFunctionThing_SetThingRotVel(NULL);
        }
        if(c==REPLACED) player.signature++;
        if(c==CHANGED) player.physicsParams.angularVelocity.y=60;
        if(c==MULTI) sithNet_isMulti=1;
        if(c==NO_WORLD) sithWorld_g_pCurrentWorld=NULL;
        if(c==NO_THINGS) world.aThings=NULL;
        if(c==BAD_INDEX) world.numThingsLoaded=1;
        if(c==OTHER_WORLD_PLAYER) world.pLocalPlayer=&things[0];
        if(c==OTHER_LOCAL_PLAYER) sithPlayer_g_pLocalPlayerThing=&things[0];
        if(c==DEAD) player.flags|=SITH_TF_DEAD;
        sithControl_Close();
        CHECK(!sithControl_bOpened);
        flex_t expected=c==OWNED?0:c==CHANGED?60:written;
        CLOSE(player.physicsParams.angularVelocity.y,expected);
        sithNet_isMulti=0;
        player.flags&=~SITH_TF_DEAD;
        sithPlayer_g_pLocalPlayerThing=&player;
        CHECK(sithControl_Open());
        if(c==OWNED || c==SCRIPT) {
            player.actorParams.flags|=SITH_AF_CONTROLSDISABLED;
            readTurn(1,0,wide,dt,0);
            CLOSE(player.physicsParams.angularVelocity.y,expected);
            player.actorParams.flags&=~SITH_AF_CONTROLSDISABLED;
            readTurn(1,0,wide,dt,0);
            CLOSE(player.physicsParams.angularVelocity.y,0);
        }
    }
    if (errors) return 1;
    puts("MotS ground, airborne, zoom, strafe, veto, keyboard, suspension and control reopen passed");
    return 0;
}
"""

with tempfile.TemporaryDirectory() as td:
    unit = Path(td)/'turn.c'
    binary = Path(td)/('turn.exe' if os.name=='nt' else 'turn')
    unit.write_text('\n'.join([pre,*[fn(src,n) for n in fns],fn(cog,'sithCogFunctionThing_SetThingRotVel'),post]),encoding='utf8')
    platform = ['-DWIN32','-DPLATFORM_MINGW'] if os.name=='nt' else ['-DLINUX','-DPLATFORM_POSIX']
    subprocess.run([cfg.cc,'-O2','-DSTDSOUND_NULL','-DQOL_IMPROVEMENTS',*platform,*['-I'+str(r) for r in roots],str(unit),'-o',str(binary),*([] if os.name=='nt' else ['-lm'])],check=True,timeout=30)
    sys.exit(subprocess.run([str(binary)],timeout=10).returncode)
