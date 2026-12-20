uniform sampler2D tex;
uniform sampler2D tex2;
uniform sampler2D tex3;
uniform float param1;
uniform float param2;
uniform float param3;
in vec2 f_uv;
out vec4 fragColor;

#define AOradius 1.0

// Precomputed scaled hemisphere sample directions (seed = hash(1117), scale_i = mix(0.1, 1.0, (i/8)^2)).
// Hoisting and unrolling eliminates the 24-float local vec3[8] array, per-pixel kernel generation,
// dynamic register indexing / csel chains, and 8 per-tap length() square roots.
const vec3 K0 = vec3( 0.074530291,  0.045170415, 0.049039467);
const vec3 K1 = vec3(-0.058519679,  0.074083329, 0.064010635);
const vec3 K2 = vec3(-0.109603915, -0.100998926, 0.046906941);
const vec3 K3 = vec3( 0.128906604,  0.142110201, 0.120492093);
const vec3 K4 = vec3(-0.237564014,  0.031568172, 0.219526285);
const vec3 K5 = vec3( 0.179766909, -0.272866818, 0.311666889);
const vec3 K6 = vec3( 0.003362174, -0.460305115, 0.394521178);
const vec3 K7 = vec3( 0.500235946,  0.429773119, 0.433218990);

const float S0 = 0.1000000;
const float S1 = 0.1140625;
const float S2 = 0.1562500;
const float S3 = 0.2265625;
const float S4 = 0.3250000;
const float S5 = 0.4515625;
const float S6 = 0.6062500;
const float S7 = 0.7890625;

uint uhash(uint n)
{
    n = (n << 13u) ^ n;
    return n * (n * n * 15731u + 789221u) + 1376312589u;
}

float lcgFrand(uint s0, uint a, uint c)
{
    return float(((s0 * a + c) >> 16u) & 32767u) * (1.0 / 32767.0);
}

float Cubic(float value)
{
    bool lower = (value < 0.5);
    float v = lower ? value : (value - 1.0);
    float v2 = v * v;
    return v2 * v2 * v * 16.0 + (lower ? 0.0 : 1.0);
}

// Reconstruct originalZ = gl_FragCoord.z / gl_FragCoord.w from hardware depth d in [0, 0.5).
float reconstructOriginalZ(float rawDepth)
{
    return rawDepth / max(1.0 - 2.0 * rawDepth, 1e-6);
}

// Monotonic inverse of reconstructOriginalZ on [0, 0.5): rawDepth >= z/(1+2z) iff originalZ >= z.
// Works branchlessly across both geometry (rawDepth < 0.5) and cleared sky/weapon background (rawDepth >= 0.5).
float encodeThresholdDepth(float targetZ)
{
    float zPos = max(targetZ, 0.0);
    return zPos / (1.0 + 2.0 * zPos);
}

// Raw-depth tolerance of 2 DEPTH24 ULPs. Raw depth approaches 0.5 hyperbolically, so near the far plane
// (horizon/ceiling sky is pinned there) one ULP spans far more than AOradius in originalZ, and an unbiased
// compare turns quantization rounding into per-pixel noise. Negligible at normal range.
const float kRawDepthBias = 2.0 / 16777215.0;

void accumSsaoTap(float cd, vec3 p, float r, float scale, float rawSample, inout float li, inout float count)
{
    float dm1 = r * scale - 1.0;
    float at = dm1 * dm1;
    li += step(encodeThresholdDepth(cd + p.z * AOradius) - kRawDepthBias, rawSample) * at;
    count += at;
}

float SSAO(ivec2 halfPx, ivec2 fullPx, vec2 centerUv, vec2 invFullRes, float cd)
{
    float screenRadius = (0.5 * AOradius / 0.53135) / max(cd, 1e-4);
    vec2 radiusUv = vec2(screenRadius * (invFullRes.x / invFullRes.y), screenRadius);

    // Exact integer texelFetch avoids half-res UV landing on full-res GL_NEAREST texel boundaries.
    vec2 nxy = texelFetch(tex2, fullPx, 0).rg * 2.0 - 1.0;
    vec3 normal = normalize(vec3(nxy, -sqrt(max(1e-4, 1.0 - dot(nxy, nxy)))));
    vec3 rvec = texelFetch(tex3, halfPx & ivec2(3), 0).rgb;

    vec3 tangent = normalize(rvec - normal * dot(rvec, normal));
    vec3 bitangent = cross(normal, tangent);
    mat3 tbn = mat3(tangent, bitangent, normal);

    // Parallel closed-form LCG jumps (bit-identical to 8 sequential Visual Studio rand() steps from uhash(1117)=3281014653u).
    uvec2 q = uvec2(halfPx);
    uint s0 = uhash(q.x + uhash(q.y + 3281014653u));

    float r0 = lcgFrand(s0, 0x000343fdu, 0x00269ec3u);
    float r1 = lcgFrand(s0, 0xa9fc6809u, 0x1e278e7au);
    float r2 = lcgFrand(s0, 0x45c82be5u, 0xd2f65b55u);
    float r3 = lcgFrand(s0, 0xddff5051u, 0x098520c4u);
    float r4 = lcgFrand(s0, 0x284a930du, 0xa2974c77u);
    float r5 = lcgFrand(s0, 0x0f56bad9u, 0x2e15555eu);
    float r6 = lcgFrand(s0, 0x0c287375u, 0x20ad96a9u);
    float r7 = lcgFrand(s0, 0xf490b9a1u, 0x7e1dbec8u);

    vec3 p0 = (tbn * K0) * r0;
    vec3 p1 = (tbn * K1) * r1;
    vec3 p2 = (tbn * K2) * r2;
    vec3 p3 = (tbn * K3) * r3;
    vec3 p4 = (tbn * K4) * r4;
    vec3 p5 = (tbn * K5) * r5;
    vec3 p6 = (tbn * K6) * r6;
    vec3 p7 = (tbn * K7) * r7;

    // Issue all 8 independent depth fetches anchored around centerUv (exact center of fullPx).
    float raw0 = texture(tex, centerUv + p0.xy * radiusUv).r;
    float raw1 = texture(tex, centerUv + p1.xy * radiusUv).r;
    float raw2 = texture(tex, centerUv + p2.xy * radiusUv).r;
    float raw3 = texture(tex, centerUv + p3.xy * radiusUv).r;
    float raw4 = texture(tex, centerUv + p4.xy * radiusUv).r;
    float raw5 = texture(tex, centerUv + p5.xy * radiusUv).r;
    float raw6 = texture(tex, centerUv + p6.xy * radiusUv).r;
    float raw7 = texture(tex, centerUv + p7.xy * radiusUv).r;

    float li = 0.0;
    float count = 0.0;
    accumSsaoTap(cd, p0, r0, S0, raw0, li, count);
    accumSsaoTap(cd, p1, r1, S1, raw1, li, count);
    accumSsaoTap(cd, p2, r2, S2, raw2, li, count);
    accumSsaoTap(cd, p3, r3, S3, raw3, li, count);
    accumSsaoTap(cd, p4, r4, S4, raw4, li, count);
    accumSsaoTap(cd, p5, r5, S5, raw5, li, count);
    accumSsaoTap(cd, p6, r6, S6, raw6, li, count);
    accumSsaoTap(cd, p7, r7, S7, raw7, li, count);

    return li / count;
}

void main(void)
{
    // param1 = 1.0 / fullDepthW, param3 = 1.0 / fullDepthH.
    ivec2 halfPx = ivec2(gl_FragCoord.xy);
    ivec2 fullPx = halfPx * 2;
    float rawDepth = texelFetch(tex, fullPx, 0).r;
    if (rawDepth >= 0.5)
    {
        // Untouched/cleared depth: unoccluded (1.0). When param2 == 1.0 (POV weapon overlay pass),
        // alpha 0.0 preserves the already-computed world SSAO outside the weapon silhouette.
        fragColor = vec4(1.0, 1.0, 1.0, 1.0 - param2);
        return;
    }

    vec2 invFullRes = vec2(param1, param3);
    vec2 centerUv = (vec2(fullPx) + vec2(0.5)) * invFullRes;
    float d = reconstructOriginalZ(rawDepth);
    float ao = 0.7 * SSAO(halfPx, fullPx, centerUv, invFullRes, d);
    float color = mix(1.0, ao, 1.0 - smoothstep(0.0, 0.99, d * d * 1e-9));

    color = Cubic(color);
    color = pow(max(color, 0.0), 0.35);

    fragColor = vec4(color, color, color, 1.0);
}
