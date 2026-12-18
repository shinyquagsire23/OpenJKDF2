from pathlib import Path
import subprocess,tempfile,os,sys,re,argparse
a=argparse.ArgumentParser(description='Exercise the engine centering and MotS zoom functions without game assets.')
a.add_argument('engine',type=Path)
a.add_argument('--overlay',type=Path)
a.add_argument('--cc',default='clang')
args=a.parse_args()
roots=[p/'src' for p in (args.overlay,args.engine) if p]
s=next((r/'Engine/sithCamera.c').read_text(encoding='utf8') for r in roots if (r/'Engine/sithCamera.c').exists())
c=next((r/'Devices/sithControl.c').read_text(encoding='utf8') for r in roots if (r/'Devices/sithControl.c').exists())
i=c.index('void sithControl_PlayerLook(')
look=c[i:c.index('\n}',i)+2]
def func(n):
 i=s.index('void sithCamera_'+n+'(')
 return s[i:s.index('\n}',i)+2]
pre=r"""
#include "types.h"
#include <math.h>
#include <stdio.h>
#include <string.h>
static SithCamera a,b,*sithCamera_g_pCurCamera=&a;
int32_t Main_bMotsCompat=1;
static int jkPlayer_fovIsVertical;
static flex_t jkPlayer_fov=90, sithTime_g_frameTimeFlex=.002;
#define stdMath_Tan(x) tan((x)*3.141592653589793/180)
#define stdMath_ArcTan3(x,y) (-atan2((y),(x))*180/3.141592653589793)
static void rdCamera_SetFOV(rdCamera *c, flex_t angle){c->fov=angle;}
static int centering, sithWeapon_controlOptions=4;
static flex_t sithTime_g_fps, sithControl_008d7f44=1.0, pitchAxis;
static int sithControl_GetKey(int id, int *state) {return id==INPUT_FUNC_CENTER && centering;}
#define sithControl_GetAxis(id) pitchAxis
#define sithControl_GetKeyAsAxis(id) 0
#define sithControl_GetMouseLook(id) 0
#define SITHCONTROL_MOUSE_AXIS_SECS .02
#define stdMath_Clamp(a,l,h) fmax((l),fmin((h),(a)))
#define stdMath_ClampValue(a,m) stdMath_Clamp((a),-(m),(m))
#define stdMath_ClipNearZero(x) (fabs(x)<=.00001 ? 0 : (x))
#define sithActor_SetHeadPYR(p,vec) ((p)->actorParams.headPYR=*(vec))
#define sithThing_MotsTick(a,b,c) 1
#define sithPhysics_SetThingLook(a,b,c) ((void)0)
#define CHECK(expr) do { if (!(expr)) {fprintf(stderr,"failed %s at line %d\n",#expr,__LINE__);return 1;} }while(0)
"""
post=r"""
static int center(void){
    static SithThing p;
    p.type=SITH_THING_PLAYER;
    p.actorParams.minHeadPitch=-60;
    p.actorParams.maxHeadPitch=60;
    const int rates[]={30,50,60,120,144,240,500};
    for (int sign=-1;sign<=1;sign+=2) for (int k=0;k<7;k++){
        int rate=rates[k];
        sithTime_g_fps=rate;
        p.actorParams.flags=SITH_AF_CANROTATEHEAD;
        p.actorParams.headPYR.x=36*sign;
        for (int i=1;i<=rate/5+3;i++){
            centering=i==1;
            sithControl_PlayerLook(&p,1.0/rate);
            double target=sign*fmax(0,36.0-180.0*i/rate);
            CHECK(fabs(p.actorParams.headPYR.x-target)<.0001);
        }
        CHECK(!(p.actorParams.flags&SITH_AF_VIEWCENTRING));
    }
    p.actorParams.headPYR.x=30;
    centering=1;
    sithControl_PlayerLook(&p,0.0);
    CHECK(p.actorParams.headPYR.x==30);
    sithControl_PlayerLook(&p,0.01);
    centering=0;
    pitchAxis=1;
    sithControl_PlayerLook(&p,0.01);
    CHECK(fabs(p.actorParams.headPYR.x-29.2)<.0001);
    CHECK(!(p.actorParams.flags&SITH_AF_VIEWCENTRING));
    puts("Centering in both directions at 30 to 500 Hz and pitch interruption passed");
    return 0;
}
static int zoom(void){
    static rdCanvas canvas;
    a.rdCamera.pCanvas=b.rdCamera.pCanvas=&canvas;
    for (int v=0;v<2;v++){
        jkPlayer_fovIsVertical=v;
        a.rdCamera.aspectRatio=.75;b.rdCamera.aspectRatio=.5625;
        a.zoomScale=a.zoomScaleOrig=a.zoomFov=1;
        a.rdCamera.fov=90;
        sithCamera_SetZoom(&a,2,0);
        CHECK(a.rdCamera.fov==45);
        sithCamera_UpdateZoom(&a);
        CHECK(a.rdCamera.fov==45 && !a.bZoomed && a.invZoomScale==.5);
        sithCamera_SetZoom(&b,3,0);
        sithCamera_UpdateZoom(&b);
        CHECK(a.rdCamera.fov==45 && b.rdCamera.fov==30);
        a.rdCamera.aspectRatio=.5625;
        sithCamera_UpdateZoom(&a);
        CHECK(a.rdCamera.fov==45);
        sithCamera_SetZoom(&a,1,5);
        for(int n=0;n<600;n++) sithCamera_UpdateZoom(&a);
        CHECK(a.rdCamera.fov==90 && !a.bZoomed);
        sithCamera_SetZoom(&a,2,5);
        for(int n=0;n<40;n++) sithCamera_UpdateZoom(&a);
        CHECK(a.bZoomed && a.rdCamera.fov<90 && a.rdCamera.fov>45);
        sithCamera_SetZoom(&a,1.5,0);
        for(int n=0;n<600;n++) sithCamera_UpdateZoom(&a);
        CHECK(fabs(a.rdCamera.fov-60)<.0001 && !a.bZoomed);
        sithCamera_SetZoom(&a,0,0);
        sithCamera_SetZoom(&a,-1,1);
        CHECK(fabs(a.rdCamera.fov-60)<.0001 && !a.bZoomed);
    }
    puts("Zoom target, redraw, alternate camera, resize, animated interruption and invalid scale passed");
    return 0;
}
int main(void){
    int failed=center();
    return zoom() || failed;
}
"""
with tempfile.TemporaryDirectory() as td:
 unit=Path(td)/'zoom.c';binary=Path(td)/('zoom.exe'if os.name=='nt'else 'zoom')
 unit.write_text('\n'.join([pre,look,func('SetZoom'),func('UpdateZoom'),post]),encoding='utf8')
 platform=['-DWIN32','-DPLATFORM_MINGW'] if os.name=='nt' else ['-DLINUX','-DPLATFORM_POSIX']
 subprocess.run([args.cc,'-O2','-DSTDSOUND_NULL','-DQOL_IMPROVEMENTS',*platform,*['-I'+str(r)for r in roots],str(unit),'-o',str(binary),*([]if os.name=='nt'else['-lm'])],timeout=45,check=True)
 sys.exit(subprocess.run([str(binary)],timeout=12).returncode)
