in vec2 coord3d;
in vec2 v_uv;
out vec2 f_uv;

void main(void)
{
    gl_Position = vec4(coord3d, -1.0, 1.0);
    f_uv = v_uv;
}
