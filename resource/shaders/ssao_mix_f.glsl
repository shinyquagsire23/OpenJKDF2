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
    float ao = texture(tex, f_uv).r;
    vec4 sceneColor = texture(tex2, f_uv);

    float scaleFactor = 1.1;
    vec3 mixed = scaleFactor * sceneColor.rgb * ao;
    fragColor = vec4(pow(max(mixed, vec3(0.0)), vec3(1.0 / param3)), 1.0);
}
