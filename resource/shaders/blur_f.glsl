uniform sampler2D tex;
uniform sampler2D tex2;
uniform vec2 iResolution;
uniform float param1;
uniform float param2;
uniform float param3;
in vec4 f_color;
in vec2 f_uv;
in vec3 f_coord;
out vec4 fragColor;

void main(void)
{
    // Mode 1 (param1 < 0.0): unclamped weighted upsample-combine (tex * param2 + tex2 * param3).
    if (param1 < 0.0)
    {
        fragColor = texture(tex, f_uv) * param2 + texture(tex2, f_uv) * param3;
        return;
    }

    // Mode 2 (param1 == 0.0 && param2 == 0.0): 5-tap 4x4 tent downsample to prevent sub-pixel shimmer.
    if (param1 == 0.0 && param2 == 0.0)
    {
        vec2 d = 0.5 / iResolution.xy;
        vec4 c = texture(tex, f_uv) * 0.5;
        c += texture(tex, f_uv + vec2(-d.x, -d.y)) * 0.125;
        c += texture(tex, f_uv + vec2( d.x, -d.y)) * 0.125;
        c += texture(tex, f_uv + vec2(-d.x,  d.y)) * 0.125;
        c += texture(tex, f_uv + vec2( d.x,  d.y)) * 0.125;
        fragColor = c * param3;
        return;
    }

    // Mode 3: Bilinear-optimized 9-tap separable 1D Gaussian (5 linear fetches), scaled by param3.
    vec2 stepUv = vec2(param1, param2) / iResolution.xy;
    vec2 off1 = stepUv * 1.3846153846;
    vec2 off2 = stepUv * 3.2307692308;

    vec4 c = texture(tex, f_uv) * 0.2270270270;
    c += (texture(tex, f_uv + off1) + texture(tex, f_uv - off1)) * 0.3162162162;
    c += (texture(tex, f_uv + off2) + texture(tex, f_uv - off2)) * 0.0702702703;
    fragColor = c * param3;
}
