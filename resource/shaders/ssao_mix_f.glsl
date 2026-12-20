uniform sampler2D tex;
uniform sampler2D tex2;
uniform float param3;
in vec2 f_uv;
out vec4 fragColor;

void main(void)
{
    float ao = texture(tex, f_uv).r;
    vec3 mixed = 1.1 * texture(tex2, f_uv).rgb * ao;
    if (param3 != 1.0)
    {
        mixed = pow(max(mixed, vec3(0.0)), vec3(1.0 / param3));
    }
    fragColor = vec4(mixed, 1.0);
}
