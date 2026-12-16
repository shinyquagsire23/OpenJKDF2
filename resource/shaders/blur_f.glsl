uniform sampler2D tex;
uniform float param1;
uniform float param2;
uniform float param3;
in vec2 f_uv;
out vec4 fragColor;

void main(void)
{
#if defined(BLUR_KAWASE_DOWN)
    // 5-tap Dual Kawase 4x4 bilinear tent downsample; (param1, param2) = 0.5 / srcResolution.xy.
    vec2 d = vec2(param1, param2);
    vec3 c = texture(tex, f_uv).rgb * 0.5;
    c += (texture(tex, f_uv + vec2(-d.x, -d.y)).rgb
        + texture(tex, f_uv + vec2( d.x, -d.y)).rgb
        + texture(tex, f_uv + vec2(-d.x,  d.y)).rgb
        + texture(tex, f_uv + vec2( d.x,  d.y)).rgb) * 0.125;
    fragColor = vec4(c * param3, 1.0);
#elif defined(BLUR_KAWASE_UP)
    // 8-tap Dual Kawase bilinear tent upsample; (param1, param2) = 0.5 / coarseResolution.xy.
    // Accumulated onto finer mip via hardware GL_ONE / GL_CONSTANT_COLOR blend (no second texture read).
    vec2 d = vec2(param1, param2);
    vec2 d2 = d + d;
    vec3 c = (texture(tex, f_uv + vec2(-d.x, -d.y)).rgb
            + texture(tex, f_uv + vec2( d.x, -d.y)).rgb
            + texture(tex, f_uv + vec2(-d.x,  d.y)).rgb
            + texture(tex, f_uv + vec2( d.x,  d.y)).rgb) * (2.0 / 12.0);
    c += (texture(tex, f_uv + vec2(-d2.x,  0.0)).rgb
        + texture(tex, f_uv + vec2( d2.x,  0.0)).rgb
        + texture(tex, f_uv + vec2( 0.0, -d2.y)).rgb
        + texture(tex, f_uv + vec2( 0.0,  d2.y)).rgb) * (1.0 / 12.0);
    fragColor = vec4(c * param3, 1.0);
#else
    // Bilinear-optimized 9-tap separable 1D Gaussian on R8 SSAO; (param1, param2) = axis / srcResolution.xy.
    vec2 stepUv = vec2(param1, param2);
    vec2 off1 = stepUv * 1.3846153846;
    vec2 off2 = stepUv * 3.2307692308;

    float c = texture(tex, f_uv).r * 0.2270270270;
    c += (texture(tex, f_uv + off1).r + texture(tex, f_uv - off1).r) * 0.3162162162;
    c += (texture(tex, f_uv + off2).r + texture(tex, f_uv - off2).r) * 0.0702702703;
    c *= param3;
    fragColor = vec4(c, c, c, 1.0);
#endif
}
