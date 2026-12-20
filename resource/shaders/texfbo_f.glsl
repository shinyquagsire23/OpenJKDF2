uniform sampler2D tex;
#ifdef TEXFBO_ADD_TEX2
uniform sampler2D tex2;
#endif
uniform float param1;
uniform float param2;
uniform float param3;
in vec2 f_uv;
out vec4 fragColor;

void main(void)
{
    vec4 c = texture(tex, f_uv) * vec4(param2, param2, param2, param1);
#ifdef TEXFBO_ADD_TEX2
    c.rgb += texture(tex2, f_uv).rgb;
#endif
    if (param3 != 1.0)
    {
        c.rgb = pow(max(c.rgb, vec3(0.0)), vec3(1.0 / param3));
    }
    fragColor = clamp(c, 0.0, 1.0);
}
