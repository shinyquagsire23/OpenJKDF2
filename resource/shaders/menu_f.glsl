uniform sampler2D tex;
uniform sampler2D displayPalette;
uniform int rgbaMode;
uniform int menuBilinear;

in vec4 f_color;
in vec2 f_uv;
out vec4 fragColor;

void main(void)
{
    if (rgbaMode != 0)
    {
        fragColor = texture(tex, f_uv) * f_color;
        return;
    }

    if (menuBilinear != 0)
    {
        vec2 texSize = vec2(textureSize(tex, 0));
        vec2 texelPos = f_uv * texSize - 0.5;
        vec2 frac = fract(texelPos);
        vec2 base = (floor(texelPos) + 0.5) / texSize;
        vec2 stepUv = 1.0 / texSize;

        float i00 = texture(tex, base).r;
        float i10 = texture(tex, base + vec2(stepUv.x, 0.0)).r;
        float i01 = texture(tex, base + vec2(0.0, stepUv.y)).r;
        float i11 = texture(tex, base + stepUv).r;

        float w00 = (1.0 - frac.x) * (1.0 - frac.y);
        float w10 = frac.x * (1.0 - frac.y);
        float w01 = (1.0 - frac.x) * frac.y;
        float w11 = frac.x * frac.y;

        vec3 rgbSum = vec3(0.0);
        float wSum = 0.0;
        if (i00 != 0.0) { rgbSum += texture(displayPalette, vec2(i00, 0.5)).rgb * w00; wSum += w00; }
        if (i10 != 0.0) { rgbSum += texture(displayPalette, vec2(i10, 0.5)).rgb * w10; wSum += w10; }
        if (i01 != 0.0) { rgbSum += texture(displayPalette, vec2(i01, 0.5)).rgb * w01; wSum += w01; }
        if (i11 != 0.0) { rgbSum += texture(displayPalette, vec2(i11, 0.5)).rgb * w11; wSum += w11; }

        if (wSum < 0.01)
            discard;

        fragColor = vec4(rgbSum / wSum, wSum) * f_color;
        return;
    }

    float index = texture(tex, f_uv).r;
    if (index == 0.0)
        discard;

    vec4 palvald = texture(displayPalette, vec2(index, 0.5));
    fragColor = vec4(palvald.rgb, 1.0) * f_color;
}
