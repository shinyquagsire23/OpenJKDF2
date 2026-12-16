uniform sampler2D tex;
uniform sampler2D tex2;
uniform sampler2D tex3;
uniform vec2 iResolution;
uniform float param1;
uniform float param2;
uniform float param3;
in vec4 f_color;
in vec2 f_uv;
in vec3 f_coord;
out vec4 fragColor;

#define PI 3.14159265359
#define AOradius 1.0
#define Samples 8.0

// --------------------------------------
// oldschool rand() from Visual Studio
// --------------------------------------
int   seed = 1;
void  srand(int s ) { seed = s; }
int   rand(void)  { seed=seed*0x343fd+0x269ec3; return (seed>>16)&32767; }
float frand(void) { return float(rand())/32767.0; }
// --------------------------------------
// hash by Hugo Elias
// --------------------------------------
int hash( int n ) { n=(n<<13)^n; return n*(n*n*15731+789221)+1376312589; }

// Color curve stuff
float gamma = 0.35;
float Cubic(float value)
{
    if (value < 0.5)
    {
        return value * value * value * value * value * 16.0;
    }

    value -= 1.0;

    return value * value * value * value * value * 16.0 + 1.0;
}

vec3 hemisphereVolumeRandPoint()
{
    vec3 p = vec3(frand() * 2.0 - 1.0, frand() * 2.0 - 1.0, frand());
    return normalize(p);
}

// Reconstruct originalZ = gl_FragCoord.z / gl_FragCoord.w from hardware depth d in [0, 1].
// default_v.glsl maps perspective coord3d.z in [0, 1) to z_ndc = coord3d.z - 1.0 in [-1, 0),
// so window-space depth is d = 0.5 * coord3d.z < 0.5 and gl_FragCoord.w = 1.0 - 2.0 * d.
float reconstructOriginalZ(float rawDepth)
{
    if (rawDepth >= 0.5)
    {
        return 1e6;
    }
    return rawDepth / max(1.0 - 2.0 * rawDepth, 1e-6);
}

float depth(vec2 coord)
{
    vec2 uv = coord * vec2(iResolution.y / iResolution.x, 1.0);
    return reconstructOriginalZ(texture(tex, uv).r);
}

float SSAO(vec2 coord, float cd)
{
    float screenRadius = 0.5 * (AOradius / max(cd, 1e-4)) / 0.53135;
    float li = 0.0;
    float count = 0.0;
    vec2 fragCoord = f_uv * iResolution.xy;

    // Decode packed view-space XY normal from RG8 and reconstruct hemisphere Z.
    vec2 nxy = texture(tex2, f_uv).rg * 2.0 - 1.0;
    vec3 normal = normalize(vec3(nxy, -sqrt(max(1e-4, 1.0 - dot(nxy, nxy)))));

    vec3 rvec = texture(tex3, fragCoord / vec2(4.0)).rgb;

    vec3 tangent = normalize(rvec - normal * dot(rvec, normal));
    vec3 bitangent = cross(normal, tangent);
    mat3 tbn = mat3(tangent, bitangent, normal);

    vec3 kernels[8];
    for (int i = 0; i < 8; i++)
    {
        kernels[i] = hemisphereVolumeRandPoint();

        // Sample points should concentrate near the center of the hemisphere
        float scale = float(i) / Samples;
        scale = mix(0.1, 1.0, scale * scale);
        kernels[i] *= scale;
    }

    ivec2 q = ivec2(fragCoord);
    srand(hash(q.x + hash(q.y + hash(1117 * int(param1)))));

    for (int i = 0; i < 8; i++)
    {
        vec3 p = kernels[i] * frand();

        // Rotate the hemisphere
        p = tbn * p;

        vec2 sp = vec2(coord.x + p.x * screenRadius, coord.y + p.y * screenRadius);
        float d = depth(sp);
        float dm1 = length(p) - 1.0;
        float at = dm1 * dm1;
        li += step(cd + p.z * AOradius, d) * at;
        count += at;
    }
    return li / count;
}

void main(void)
{
    float rawDepth = texture(tex, f_uv).r;
    if (rawDepth >= 0.5)
    {
        // Untouched/cleared depth: unoccluded (1.0). When param2 == 1.0 (POV weapon overlay pass),
        // alpha 0.0 preserves the already-computed world SSAO outside the weapon silhouette.
        fragColor = vec4(1.0, 1.0, 1.0, 1.0 - param2);
        return;
    }

    vec2 fragCoord = f_uv * iResolution.xy;
    srand(hash(1117 * int(param1)));

    vec2 coord = fragCoord / iResolution.y;
    float d = reconstructOriginalZ(rawDepth);
    float ao = 0.7 * SSAO(coord, d);
    float color = mix(1.0, ao, 1.0 - smoothstep(0.0, 0.99, d * d / 1e9));

    color = Cubic(color);
    color = pow(max(color, 0.0), gamma);

    fragColor = vec4(color, color, color, 1.0);
}
