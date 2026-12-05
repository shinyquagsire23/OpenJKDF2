uniform sampler2D tex;
uniform sampler2D worldPalette;
uniform sampler2D displayPalette;

// PNG menu background support
uniform sampler2D pngMenuBackground;
uniform sampler2D pngMenuMask;
uniform int usePngMenuBackground;
uniform vec2 pngMenuUvScale;
uniform int pngMenuFullscreen;
uniform vec2 pngMenuCropScale;
// PNG menu background support - multiplayer character compositing.
uniform int pngMenuCharacterPreview;

// PNG font replacement - enable direct RGBA glyph rendering.
uniform int pngFontRendering;
uniform int menuBilinear;

in vec4 f_color;
in vec2 f_uv;
out vec4 fragColor;

void main(void)
{
    // PNG font replacement - render RGBA glyphs directly.
    if (pngFontRendering != 0)
    {
        fragColor = texture(tex, f_uv) * f_color;
        return;
    }

    // Draw a fullscreen PNG with centered, height-based cropping.
    if (pngMenuFullscreen != 0)
    {
        vec2 pngUv = vec2(
            0.5 + (f_uv.x - 0.5) * pngMenuCropScale.x,
            0.5 + (f_uv.y - 0.5) * pngMenuCropScale.y
        );

        // PNG menu background support
        // Display black borders instead of stretching the PNG's edge pixels.
        if (pngUv.x < 0.0 || pngUv.x > 1.0 ||
            pngUv.y < 0.0 || pngUv.y > 1.0)
        {
            fragColor = vec4(0.0, 0.0, 0.0, 1.0);
        }
        else
        {
            fragColor = texture(pngMenuBackground, pngUv);
        }
        return;
    }

    if (pngMenuCharacterPreview != 0)
    {
        fragColor = texture(tex, vec2(f_uv.x, 1.0 - f_uv.y));
        return;
    }
    vec4 palvald;
    float index;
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

        if (usePngMenuBackground != 0)
        {
            vec2 guiUv = f_uv * pngMenuUvScale;
            float mask = texture(pngMenuMask, guiUv).r;
            vec3 c = wSum > 0.0 ? (rgbSum / wSum) : vec3(0.0);
            vec4 guiColor = vec4(c, 1.0) * f_color;
            fragColor = vec4(guiColor.rgb, guiColor.a * mask);
            return;
        }

        if (wSum < 0.01)
            discard;

        fragColor = vec4(rgbSum / wSum, wSum) * f_color;
        return;
    }

    vec4 sampled = texture(tex, f_uv);
    index = sampled.r;
    palvald = texture(displayPalette, vec2(index, 0.5));

    if (usePngMenuBackground != 0)
    {
        // The original menu buffer may be larger than 640x480.
        // Convert its texture coordinates to the 640x480 GUI area.
        vec2 guiUv = f_uv * pngMenuUvScale;

        // The fullscreen PNG is already drawn behind the original GUI.
        float mask = texture(pngMenuMask, guiUv).r;

        vec4 guiColor = vec4(palvald.rgb, 1.0) * f_color;

        // Preserve GUI pixels while allowing the fullscreen PNG to show through.
        fragColor = vec4(guiColor.rgb, guiColor.a * mask);
        return;
    }

    // Original menu rendering behavior.
    if (index == 0.0)
        discard;

    fragColor = vec4(palvald.rgb, 1.0) * f_color;
}
