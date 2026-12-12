/*

 QEMU VMware Super Video Graphics Array 2 [SVGA-II]

 Copyright (c) 2026 QEMU VMVGA (https://github.com/qemus/qemu-vmvga)

 Permission is hereby granted, free of charge, to any person obtaining a copy
 of this software and associated documentation files (the "Software"), to deal
 in the Software without restriction, including without limitation the rights
 to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 copies of the Software, and to permit persons to whom the Software is
 furnished to do so, subject to the following conditions:

 The above copyright notice and this permission notice shall be included in
 all copies or substantial portions of the Software.

 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 THE SOFTWARE.

*/

#include "include/vmware_vga_vgpu9.h"

#include <string.h>

/* D3D9 ABI values used by the protocol translator. */
enum {
    D3D9_FMT_UNKNOWN = 0,
    D3D9_FMT_A8R8G8B8 = 21,
    D3D9_FMT_X8R8G8B8 = 22,
    D3D9_FMT_R5G6B5 = 23,
    D3D9_FMT_X1R5G5B5 = 24,
    D3D9_FMT_A1R5G5B5 = 25,
    D3D9_FMT_A4R4G4B4 = 26,
    D3D9_FMT_A8 = 28,
    D3D9_FMT_A8B8G8R8 = 32,
    D3D9_FMT_G16R16 = 34,
    D3D9_FMT_A2R10G10B10 = 35,
    D3D9_FMT_A16B16G16R16 = 36,
    D3D9_FMT_L8 = 50,
    D3D9_FMT_A8L8 = 51,
    D3D9_FMT_A4L4 = 52,
    D3D9_FMT_V8U8 = 60,
    D3D9_FMT_L6V5U5 = 61,
    D3D9_FMT_X8L8V8U8 = 62,
    D3D9_FMT_Q8W8V8U8 = 63,
    D3D9_FMT_V16U16 = 64,
    D3D9_FMT_A2W10V10U10 = 67,
    D3D9_FMT_D32 = 71,
    D3D9_FMT_D15S1 = 73,
    D3D9_FMT_D24S8 = 75,
    D3D9_FMT_D24X8 = 77,
    D3D9_FMT_D16 = 80,
    D3D9_FMT_L16 = 81,
    D3D9_FMT_D24FS8 = 83,
    D3D9_FMT_R16F = 111,
    D3D9_FMT_G16R16F = 112,
    D3D9_FMT_A16B16G16R16F = 113,
    D3D9_FMT_R32F = 114,
    D3D9_FMT_G32R32F = 115,
    D3D9_FMT_A32B32G32R32F = 116,
    D3D9_FMT_CXV8U8 = 117,
};

enum {
    D3D9_RTYPE_SURFACE = 1,
    D3D9_RTYPE_TEXTURE = 3,
    D3D9_RTYPE_VOLUME_TEXTURE = 4,
    D3D9_RTYPE_CUBE_TEXTURE = 5,
    D3D9_RTYPE_VERTEX_BUFFER = 6,
    D3D9_RTYPE_INDEX_BUFFER = 7,
};

enum {
    D3D9_USAGE_RENDERTARGET = 0x00000001u,
    D3D9_USAGE_DEPTHSTENCIL = 0x00000002u,
    D3D9_USAGE_WRITEONLY = 0x00000008u,
    D3D9_USAGE_DYNAMIC = 0x00000200u,
    D3D9_USAGE_AUTOGENMIPMAP = 0x00000400u,
};

enum {
    D3D9_POOL_DEFAULT = 0,
    D3D9_POOL_SYSTEMMEM = 2,
    D3D9_FMT_INDEX16 = 101,
    D3D9_FMT_INDEX32 = 102,
};

enum {
    D3D9_RS_ZENABLE = 7,
    D3D9_RS_FILLMODE = 8,
    D3D9_RS_SHADEMODE = 9,
    D3D9_RS_ZWRITEENABLE = 14,
    D3D9_RS_ALPHATESTENABLE = 15,
    D3D9_RS_LASTPIXEL = 16,
    D3D9_RS_SRCBLEND = 19,
    D3D9_RS_DESTBLEND = 20,
    D3D9_RS_CULLMODE = 22,
    D3D9_RS_ZFUNC = 23,
    D3D9_RS_ALPHAREF = 24,
    D3D9_RS_ALPHAFUNC = 25,
    D3D9_RS_DITHERENABLE = 26,
    D3D9_RS_ALPHABLENDENABLE = 27,
    D3D9_RS_FOGENABLE = 28,
    D3D9_RS_SPECULARENABLE = 29,
    D3D9_RS_FOGCOLOR = 34,
    D3D9_RS_FOGTABLEMODE = 35,
    D3D9_RS_FOGSTART = 36,
    D3D9_RS_FOGEND = 37,
    D3D9_RS_FOGDENSITY = 38,
    D3D9_RS_RANGEFOGENABLE = 48,
    D3D9_RS_STENCILENABLE = 52,
    D3D9_RS_STENCILFAIL = 53,
    D3D9_RS_STENCILZFAIL = 54,
    D3D9_RS_STENCILPASS = 55,
    D3D9_RS_STENCILFUNC = 56,
    D3D9_RS_STENCILREF = 57,
    D3D9_RS_STENCILMASK = 58,
    D3D9_RS_STENCILWRITEMASK = 59,
    D3D9_RS_TEXTUREFACTOR = 60,
    D3D9_RS_WRAP0 = 128,
    D3D9_RS_CLIPPING = 136,
    D3D9_RS_LIGHTING = 137,
    D3D9_RS_AMBIENT = 139,
    D3D9_RS_FOGVERTEXMODE = 140,
    D3D9_RS_LOCALVIEWER = 142,
    D3D9_RS_NORMALIZENORMALS = 143,
    D3D9_RS_DIFFUSEMATERIALSOURCE = 145,
    D3D9_RS_SPECULARMATERIALSOURCE = 146,
    D3D9_RS_AMBIENTMATERIALSOURCE = 147,
    D3D9_RS_EMISSIVEMATERIALSOURCE = 148,
    D3D9_RS_VERTEXBLEND = 151,
    D3D9_RS_CLIPPLANEENABLE = 152,
    D3D9_RS_POINTSIZE = 154,
    D3D9_RS_POINTSIZE_MIN = 155,
    D3D9_RS_POINTSPRITEENABLE = 156,
    D3D9_RS_POINTSCALEENABLE = 157,
    D3D9_RS_POINTSCALE_A = 158,
    D3D9_RS_POINTSCALE_B = 159,
    D3D9_RS_POINTSCALE_C = 160,
    D3D9_RS_MULTISAMPLEANTIALIAS = 161,
    D3D9_RS_MULTISAMPLEMASK = 162,
    D3D9_RS_POINTSIZE_MAX = 166,
    D3D9_RS_INDEXEDVERTEXBLENDENABLE = 167,
    D3D9_RS_COLORWRITEENABLE = 168,
    D3D9_RS_TWEENFACTOR = 170,
    D3D9_RS_BLENDOP = 171,
    D3D9_RS_SCISSORTESTENABLE = 174,
    D3D9_RS_SLOPESCALEDEPTHBIAS = 175,
    D3D9_RS_ANTIALIASEDLINEENABLE = 176,
    D3D9_RS_TWOSIDEDSTENCILMODE = 185,
    D3D9_RS_CCW_STENCILFAIL = 186,
    D3D9_RS_CCW_STENCILZFAIL = 187,
    D3D9_RS_CCW_STENCILPASS = 188,
    D3D9_RS_CCW_STENCILFUNC = 189,
    D3D9_RS_COLORWRITEENABLE1 = 190,
    D3D9_RS_COLORWRITEENABLE2 = 191,
    D3D9_RS_COLORWRITEENABLE3 = 192,
    D3D9_RS_BLENDFACTOR = 193,
    D3D9_RS_DEPTHBIAS = 195,
    D3D9_RS_WRAP8 = 198,
    D3D9_RS_SEPARATEALPHABLENDENABLE = 206,
    D3D9_RS_SRCBLENDALPHA = 207,
    D3D9_RS_DESTBLENDALPHA = 208,
    D3D9_RS_BLENDOPALPHA = 209,
};

enum {
    D3D9_TSS_COLOROP = 1,
    D3D9_TSS_COLORARG1 = 2,
    D3D9_TSS_COLORARG2 = 3,
    D3D9_TSS_ALPHAOP = 4,
    D3D9_TSS_ALPHAARG1 = 5,
    D3D9_TSS_ALPHAARG2 = 6,
    D3D9_TSS_BUMPENVMAT00 = 7,
    D3D9_TSS_BUMPENVMAT01 = 8,
    D3D9_TSS_BUMPENVMAT10 = 9,
    D3D9_TSS_BUMPENVMAT11 = 10,
    D3D9_TSS_TEXCOORDINDEX = 11,
    D3D9_TSS_BUMPENVLSCALE = 22,
    D3D9_TSS_BUMPENVLOFFSET = 23,
    D3D9_TSS_TEXTURETRANSFORMFLAGS = 24,
    D3D9_TSS_COLORARG0 = 26,
    D3D9_TSS_ALPHAARG0 = 27,
};

enum {
    D3D9_SAMP_ADDRESSU = 1,
    D3D9_SAMP_ADDRESSV = 2,
    D3D9_SAMP_ADDRESSW = 3,
    D3D9_SAMP_BORDERCOLOR = 4,
    D3D9_SAMP_MAGFILTER = 5,
    D3D9_SAMP_MINFILTER = 6,
    D3D9_SAMP_MIPFILTER = 7,
    D3D9_SAMP_MIPMAPLODBIAS = 8,
    D3D9_SAMP_MAXMIPLEVEL = 9,
    D3D9_SAMP_MAXANISOTROPY = 10,
    D3D9_SAMP_SRGBTEXTURE = 11,
};

enum {
    D3D9_TOP_DISABLE = 1,
    D3D9_TOP_SELECTARG1 = 2,
    D3D9_TOP_SELECTARG2 = 3,
    D3D9_TOP_MODULATE = 4,
    D3D9_TOP_MODULATE2X = 5,
    D3D9_TOP_MODULATE4X = 6,
    D3D9_TOP_ADD = 7,
    D3D9_TOP_ADDSIGNED = 8,
    D3D9_TOP_ADDSIGNED2X = 9,
    D3D9_TOP_SUBTRACT = 10,
    D3D9_TOP_ADDSMOOTH = 11,
    D3D9_TOP_BLENDDIFFUSEALPHA = 12,
    D3D9_TOP_BLENDTEXTUREALPHA = 13,
    D3D9_TOP_BLENDFACTORALPHA = 14,
    D3D9_TOP_BLENDTEXTUREALPHAPM = 15,
    D3D9_TOP_BLENDCURRENTALPHA = 16,
    D3D9_TOP_PREMODULATE = 17,
    D3D9_TOP_MODULATEALPHA_ADDCOLOR = 18,
    D3D9_TOP_MODULATECOLOR_ADDALPHA = 19,
    D3D9_TOP_MODULATEINVALPHA_ADDCOLOR = 20,
    D3D9_TOP_MODULATEINVCOLOR_ADDALPHA = 21,
    D3D9_TOP_BUMPENVMAP = 22,
    D3D9_TOP_BUMPENVMAPLUMINANCE = 23,
    D3D9_TOP_DOTPRODUCT3 = 24,
    D3D9_TOP_MULTIPLYADD = 25,
    D3D9_TOP_LERP = 26,
};

enum {
    D3D9_TA_DIFFUSE = 0,
    D3D9_TA_CURRENT = 1,
    D3D9_TA_TEXTURE = 2,
    D3D9_TA_SPECULAR = 4,
    D3D9_TA_CONSTANT = 6,
};

enum {
    D3D9_TTFF_DISABLE = 0,
    D3D9_TTFF_COUNT1 = 1,
    D3D9_TTFF_COUNT2 = 2,
    D3D9_TTFF_COUNT3 = 3,
    D3D9_TTFF_COUNT4 = 4,
    D3D9_TTFF_PROJECTED = 256,
};

enum {
    D3D9_BLEND_ZERO = 1,
    D3D9_BLEND_ONE = 2,
    D3D9_BLEND_BLENDFACTOR = 14,
    D3D9_BLEND_INVBLENDFACTOR = 15,
    D3D9_CULL_NONE = 1,
    D3D9_CULL_CW = 2,
    D3D9_CULL_CCW = 3,
    D3D9_FOG_NONE = 0,
    D3D9_FOG_EXP = 1,
    D3D9_FOG_EXP2 = 2,
    D3D9_FOG_LINEAR = 3,
    D3D9_FILL_POINT = 1,
    D3D9_FILL_WIREFRAME = 2,
    D3D9_FILL_SOLID = 3,
    D3D9_LIGHT_POINT = 1,
    D3D9_LIGHT_SPOT = 2,
    D3D9_LIGHT_DIRECTIONAL = 3,
    D3D9_PT_POINTLIST = 1,
    D3D9_PT_LINELIST = 2,
    D3D9_PT_LINESTRIP = 3,
    D3D9_PT_TRIANGLELIST = 4,
    D3D9_PT_TRIANGLESTRIP = 5,
    D3D9_PT_TRIANGLEFAN = 6,
    D3D9_CLEAR_TARGET = 1,
    D3D9_CLEAR_ZBUFFER = 2,
    D3D9_CLEAR_STENCIL = 4,
};

#define D3D9_TS_VIEW 2u
#define D3D9_TS_PROJECTION 3u
#define D3D9_TS_TEXTURE0 16u
#define D3D9_TS_WORLD0 256u

static const uint32_t vmsvga3d_d3d9_format_map[SVGA3D_FORMAT_MAX] = {
      [SVGA3D_X8R8G8B8] = D3D9_FMT_X8R8G8B8,
      [SVGA3D_A8R8G8B8] = D3D9_FMT_A8R8G8B8,
      [SVGA3D_R5G6B5] = D3D9_FMT_R5G6B5,
      [SVGA3D_X1R5G5B5] = D3D9_FMT_X1R5G5B5,
      [SVGA3D_A1R5G5B5] = D3D9_FMT_A1R5G5B5,
      [SVGA3D_A4R4G4B4] = D3D9_FMT_A4R4G4B4,
      [SVGA3D_Z_D32] = D3D9_FMT_D32,
      [SVGA3D_Z_D16] = D3D9_FMT_D16,
      [SVGA3D_Z_D24S8] = D3D9_FMT_D24S8,
      [SVGA3D_Z_D15S1] = D3D9_FMT_D15S1,
      [SVGA3D_LUMINANCE8] = D3D9_FMT_L8,
      [SVGA3D_LUMINANCE4_ALPHA4] = D3D9_FMT_A4L4,
      [SVGA3D_LUMINANCE16] = D3D9_FMT_L16,
      [SVGA3D_LUMINANCE8_ALPHA8] = D3D9_FMT_A8L8,
      [SVGA3D_DXT1] = VMSVGA3D_D3D9_MAKE_FOURCC('D', 'X', 'T', '1'),
      [SVGA3D_DXT2] = VMSVGA3D_D3D9_MAKE_FOURCC('D', 'X', 'T', '2'),
      [SVGA3D_DXT3] = VMSVGA3D_D3D9_MAKE_FOURCC('D', 'X', 'T', '3'),
      [SVGA3D_DXT4] = VMSVGA3D_D3D9_MAKE_FOURCC('D', 'X', 'T', '4'),
      [SVGA3D_DXT5] = VMSVGA3D_D3D9_MAKE_FOURCC('D', 'X', 'T', '5'),
      [SVGA3D_BUMPU8V8] = D3D9_FMT_V8U8,
      [SVGA3D_BUMPL6V5U5] = D3D9_FMT_L6V5U5,
      [SVGA3D_BUMPX8L8V8U8] = D3D9_FMT_X8L8V8U8,
      [SVGA3D_ARGB_S10E5] = D3D9_FMT_A16B16G16R16F,
      [SVGA3D_ARGB_S23E8] = D3D9_FMT_A32B32G32R32F,
      [SVGA3D_A2R10G10B10] = D3D9_FMT_A2R10G10B10,
      [SVGA3D_V8U8] = D3D9_FMT_V8U8,
      [SVGA3D_Q8W8V8U8] = D3D9_FMT_Q8W8V8U8,
      [SVGA3D_CxV8U8] = D3D9_FMT_CXV8U8,
      [SVGA3D_X8L8V8U8] = D3D9_FMT_X8L8V8U8,
      [SVGA3D_A2W10V10U10] = D3D9_FMT_A2W10V10U10,
      [SVGA3D_ALPHA8] = D3D9_FMT_A8,
      [SVGA3D_R_S10E5] = D3D9_FMT_R16F,
      [SVGA3D_R_S23E8] = D3D9_FMT_R32F,
      [SVGA3D_RG_S10E5] = D3D9_FMT_G16R16F,
      [SVGA3D_RG_S23E8] = D3D9_FMT_G32R32F,
      [SVGA3D_Z_D24X8] = D3D9_FMT_D24X8,
      [SVGA3D_V16U16] = D3D9_FMT_V16U16,
      [SVGA3D_G16R16] = D3D9_FMT_G16R16,
      [SVGA3D_A16B16G16R16] = D3D9_FMT_A16B16G16R16,
      [SVGA3D_UYVY] = VMSVGA3D_D3D9_MAKE_FOURCC('U', 'Y', 'V', 'Y'),
      [SVGA3D_YUY2] = VMSVGA3D_D3D9_MAKE_FOURCC('Y', 'U', 'Y', '2'),
      [SVGA3D_NV12] = VMSVGA3D_D3D9_MAKE_FOURCC('N', 'V', '1', '2'),
      [SVGA3D_ATI1] = VMSVGA3D_D3D9_MAKE_FOURCC('A', 'T', 'I', '1'),
      [SVGA3D_ATI2] = VMSVGA3D_D3D9_MAKE_FOURCC('A', 'T', 'I', '2'),
      [SVGA3D_YV12] = VMSVGA3D_D3D9_MAKE_FOURCC('Y', 'V', '1', '2'),
      [SVGA3D_AYUV] = D3D9_FMT_UNKNOWN,
      [SVGA3D_R8G8B8A8_UNORM] = D3D9_FMT_A8B8G8R8,
      [SVGA3D_Z_DF16] = VMSVGA3D_D3D9_MAKE_FOURCC('D', 'F', '1', '6'),
      [SVGA3D_Z_DF24] = VMSVGA3D_D3D9_MAKE_FOURCC('D', 'F', '2', '4'),
      [SVGA3D_Z_D24S8_INT] = D3D9_FMT_D24S8,
      [SVGA3D_R8G8B8A8_SNORM] = D3D9_FMT_Q8W8V8U8,
      [SVGA3D_R16G16_UNORM] = D3D9_FMT_G16R16,
};

typedef struct vmsvga3d_d3d9_direct_render_state_s {
    uint16_t state;
    uint16_t d3d_state;
} VMSVGA3DD3D9DirectRenderState;

static const VMSVGA3DD3D9DirectRenderState vmsvga3d_d3d9_render_map[] = {
      {SVGA3D_RS_ZENABLE, D3D9_RS_ZENABLE},
      {SVGA3D_RS_ZWRITEENABLE, D3D9_RS_ZWRITEENABLE},
      {SVGA3D_RS_ALPHATESTENABLE, D3D9_RS_ALPHATESTENABLE},
      {SVGA3D_RS_DITHERENABLE, D3D9_RS_DITHERENABLE},
      {SVGA3D_RS_BLENDENABLE, D3D9_RS_ALPHABLENDENABLE},
      {SVGA3D_RS_FOGENABLE, D3D9_RS_FOGENABLE},
      {SVGA3D_RS_SPECULARENABLE, D3D9_RS_SPECULARENABLE},
      {SVGA3D_RS_STENCILENABLE, D3D9_RS_STENCILENABLE},
      {SVGA3D_RS_LIGHTINGENABLE, D3D9_RS_LIGHTING},
      {SVGA3D_RS_NORMALIZENORMALS, D3D9_RS_NORMALIZENORMALS},
      {SVGA3D_RS_POINTSPRITEENABLE, D3D9_RS_POINTSPRITEENABLE},
      {SVGA3D_RS_POINTSCALEENABLE, D3D9_RS_POINTSCALEENABLE},
      {SVGA3D_RS_STENCILREF, D3D9_RS_STENCILREF},
      {SVGA3D_RS_STENCILMASK, D3D9_RS_STENCILMASK},
      {SVGA3D_RS_STENCILWRITEMASK, D3D9_RS_STENCILWRITEMASK},
      {SVGA3D_RS_FOGSTART, D3D9_RS_FOGSTART},
      {SVGA3D_RS_FOGEND, D3D9_RS_FOGEND},
      {SVGA3D_RS_FOGDENSITY, D3D9_RS_FOGDENSITY},
      {SVGA3D_RS_POINTSIZE, D3D9_RS_POINTSIZE},
      {SVGA3D_RS_POINTSIZEMIN, D3D9_RS_POINTSIZE_MIN},
      {SVGA3D_RS_POINTSIZEMAX, D3D9_RS_POINTSIZE_MAX},
      {SVGA3D_RS_POINTSCALE_A, D3D9_RS_POINTSCALE_A},
      {SVGA3D_RS_POINTSCALE_B, D3D9_RS_POINTSCALE_B},
      {SVGA3D_RS_POINTSCALE_C, D3D9_RS_POINTSCALE_C},
      {SVGA3D_RS_FOGCOLOR, D3D9_RS_FOGCOLOR},
      {SVGA3D_RS_AMBIENT, D3D9_RS_AMBIENT},
      {SVGA3D_RS_CLIPPLANEENABLE, D3D9_RS_CLIPPLANEENABLE},
      {SVGA3D_RS_SHADEMODE, D3D9_RS_SHADEMODE},
      {SVGA3D_RS_BLENDEQUATION, D3D9_RS_BLENDOP},
      {SVGA3D_RS_ZFUNC, D3D9_RS_ZFUNC},
      {SVGA3D_RS_ALPHAFUNC, D3D9_RS_ALPHAFUNC},
      {SVGA3D_RS_STENCILFUNC, D3D9_RS_STENCILFUNC},
      {SVGA3D_RS_STENCILFAIL, D3D9_RS_STENCILFAIL},
      {SVGA3D_RS_STENCILZFAIL, D3D9_RS_STENCILZFAIL},
      {SVGA3D_RS_STENCILPASS, D3D9_RS_STENCILPASS},
      {SVGA3D_RS_RANGEFOGENABLE, D3D9_RS_RANGEFOGENABLE},
      {SVGA3D_RS_COLORWRITEENABLE, D3D9_RS_COLORWRITEENABLE},
      {SVGA3D_RS_VERTEXMATERIALENABLE, D3D9_RS_INDEXEDVERTEXBLENDENABLE},
      {SVGA3D_RS_DIFFUSEMATERIALSOURCE, D3D9_RS_DIFFUSEMATERIALSOURCE},
      {SVGA3D_RS_SPECULARMATERIALSOURCE, D3D9_RS_SPECULARMATERIALSOURCE},
      {SVGA3D_RS_AMBIENTMATERIALSOURCE, D3D9_RS_AMBIENTMATERIALSOURCE},
      {SVGA3D_RS_EMISSIVEMATERIALSOURCE, D3D9_RS_EMISSIVEMATERIALSOURCE},
      {SVGA3D_RS_TEXTUREFACTOR, D3D9_RS_TEXTUREFACTOR},
      {SVGA3D_RS_LOCALVIEWER, D3D9_RS_LOCALVIEWER},
      {SVGA3D_RS_SCISSORTESTENABLE, D3D9_RS_SCISSORTESTENABLE},
      {SVGA3D_RS_BLENDCOLOR, D3D9_RS_BLENDFACTOR},
      {SVGA3D_RS_STENCILENABLE2SIDED, D3D9_RS_TWOSIDEDSTENCILMODE},
      {SVGA3D_RS_CCWSTENCILFUNC, D3D9_RS_CCW_STENCILFUNC},
      {SVGA3D_RS_CCWSTENCILFAIL, D3D9_RS_CCW_STENCILFAIL},
      {SVGA3D_RS_CCWSTENCILZFAIL, D3D9_RS_CCW_STENCILZFAIL},
      {SVGA3D_RS_CCWSTENCILPASS, D3D9_RS_CCW_STENCILPASS},
      {SVGA3D_RS_VERTEXBLEND, D3D9_RS_VERTEXBLEND},
      {SVGA3D_RS_SLOPESCALEDEPTHBIAS, D3D9_RS_SLOPESCALEDEPTHBIAS},
      {SVGA3D_RS_DEPTHBIAS, D3D9_RS_DEPTHBIAS},
      {SVGA3D_RS_LASTPIXEL, D3D9_RS_LASTPIXEL},
      {SVGA3D_RS_CLIPPING, D3D9_RS_CLIPPING},
      {SVGA3D_RS_MULTISAMPLEANTIALIAS, D3D9_RS_MULTISAMPLEANTIALIAS},
      {SVGA3D_RS_MULTISAMPLEMASK, D3D9_RS_MULTISAMPLEMASK},
      {SVGA3D_RS_INDEXEDVERTEXBLENDENABLE, D3D9_RS_INDEXEDVERTEXBLENDENABLE},
      {SVGA3D_RS_TWEENFACTOR, D3D9_RS_TWEENFACTOR},
      {SVGA3D_RS_ANTIALIASEDLINEENABLE, D3D9_RS_ANTIALIASEDLINEENABLE},
      {SVGA3D_RS_COLORWRITEENABLE1, D3D9_RS_COLORWRITEENABLE1},
      {SVGA3D_RS_COLORWRITEENABLE2, D3D9_RS_COLORWRITEENABLE2},
      {SVGA3D_RS_COLORWRITEENABLE3, D3D9_RS_COLORWRITEENABLE3},
      {SVGA3D_RS_SEPARATEALPHABLENDENABLE, D3D9_RS_SEPARATEALPHABLENDENABLE},
      {SVGA3D_RS_BLENDEQUATIONALPHA, D3D9_RS_BLENDOPALPHA},
};

static bool vmsvga3d_d3d9_direct_render_state(uint32_t state,
                                               uint32_t *d3d_state)
{
    uint32_t i;

    for (i = 0; i < sizeof(vmsvga3d_d3d9_render_map) /
                            sizeof(vmsvga3d_d3d9_render_map[0]);
         i++) {
        if (vmsvga3d_d3d9_render_map[i].state == state) {
            *d3d_state = vmsvga3d_d3d9_render_map[i].d3d_state;
            return true;
        }
    }

    if (state >= SVGA3D_RS_WRAP0 && state <= SVGA3D_RS_WRAP7) {
        *d3d_state = D3D9_RS_WRAP0 + state - SVGA3D_RS_WRAP0;
        return true;
    }

    if (state >= SVGA3D_RS_WRAP8 && state <= SVGA3D_RS_WRAP15) {
        *d3d_state = D3D9_RS_WRAP8 + state - SVGA3D_RS_WRAP8;
        return true;
    }

    return false;
}

static uint32_t vmsvga3d_d3d9_blend(uint32_t value, uint32_t fallback)
{
    if (value >= SVGA3D_BLENDOP_ZERO && value <= SVGA3D_BLENDOP_SRCALPHASAT) {
        return value;
    }

    if (value == SVGA3D_BLENDOP_BLENDFACTOR) {
        return D3D9_BLEND_BLENDFACTOR;
    }

    if (value == SVGA3D_BLENDOP_INVBLENDFACTOR) {
        return D3D9_BLEND_INVBLENDFACTOR;
    }

    return fallback;
}

static bool vmsvga3d_d3d9_render_state_ignored(uint32_t state)
{
    switch (state) {
    case SVGA3D_RS_LINEPATTERN:
    case SVGA3D_RS_FRONTWINDING:
    case SVGA3D_RS_COORDINATETYPE:
    case SVGA3D_RS_ZBIAS:
    case SVGA3D_RS_OUTPUTGAMMA:
    case SVGA3D_RS_ZVISIBLE:
    case SVGA3D_RS_TRANSPARENCYANTIALIAS:
    case SVGA3D_RS_LINEWIDTH:
        return true;
    default:
        return false;
    }
}

static uint32_t vmsvga3d_d3d9_texture_combiner(uint32_t value)
{
    static const uint8_t map[SVGA3D_TC_MAX] = {
          [SVGA3D_TC_DISABLE] = D3D9_TOP_DISABLE,
          [SVGA3D_TC_SELECTARG1] = D3D9_TOP_SELECTARG1,
          [SVGA3D_TC_SELECTARG2] = D3D9_TOP_SELECTARG2,
          [SVGA3D_TC_MODULATE] = D3D9_TOP_MODULATE,
          [SVGA3D_TC_ADD] = D3D9_TOP_ADD,
          [SVGA3D_TC_ADDSIGNED] = D3D9_TOP_ADDSIGNED,
          [SVGA3D_TC_SUBTRACT] = D3D9_TOP_SUBTRACT,
          [SVGA3D_TC_BLENDTEXTUREALPHA] = D3D9_TOP_BLENDTEXTUREALPHA,
          [SVGA3D_TC_BLENDDIFFUSEALPHA] = D3D9_TOP_BLENDDIFFUSEALPHA,
          [SVGA3D_TC_BLENDCURRENTALPHA] = D3D9_TOP_BLENDCURRENTALPHA,
          [SVGA3D_TC_BLENDFACTORALPHA] = D3D9_TOP_BLENDFACTORALPHA,
          [SVGA3D_TC_MODULATE2X] = D3D9_TOP_MODULATE2X,
          [SVGA3D_TC_MODULATE4X] = D3D9_TOP_MODULATE4X,
          [SVGA3D_TC_DSDT] = D3D9_TOP_BUMPENVMAP,
          [SVGA3D_TC_DOTPRODUCT3] = D3D9_TOP_DOTPRODUCT3,
          [SVGA3D_TC_BLENDTEXTUREALPHAPM] = D3D9_TOP_BLENDTEXTUREALPHAPM,
          [SVGA3D_TC_ADDSIGNED2X] = D3D9_TOP_ADDSIGNED2X,
          [SVGA3D_TC_ADDSMOOTH] = D3D9_TOP_ADDSMOOTH,
          [SVGA3D_TC_PREMODULATE] = D3D9_TOP_PREMODULATE,
          [SVGA3D_TC_MODULATEALPHA_ADDCOLOR] = D3D9_TOP_MODULATEALPHA_ADDCOLOR,
          [SVGA3D_TC_MODULATECOLOR_ADDALPHA] = D3D9_TOP_MODULATECOLOR_ADDALPHA,
          [SVGA3D_TC_MODULATEINVALPHA_ADDCOLOR] =
              D3D9_TOP_MODULATEINVALPHA_ADDCOLOR,
          [SVGA3D_TC_MODULATEINVCOLOR_ADDALPHA] =
              D3D9_TOP_MODULATEINVCOLOR_ADDALPHA,
          [SVGA3D_TC_BUMPENVMAPLUMINANCE] = D3D9_TOP_BUMPENVMAPLUMINANCE,
          [SVGA3D_TC_MULTIPLYADD] = D3D9_TOP_MULTIPLYADD,
          [SVGA3D_TC_LERP] = D3D9_TOP_LERP,
    };

    if (value >= SVGA3D_TC_MAX || map[value] == 0) {
        return D3D9_TOP_DISABLE;
    }

    return map[value];
}

static uint32_t vmsvga3d_d3d9_texture_arg(uint32_t value)
{
    switch (value) {
    case SVGA3D_TA_CONSTANT:
        return D3D9_TA_CONSTANT;
    case SVGA3D_TA_PREVIOUS:
        return D3D9_TA_CURRENT;
    case SVGA3D_TA_DIFFUSE:
        return D3D9_TA_DIFFUSE;
    case SVGA3D_TA_TEXTURE:
        return D3D9_TA_TEXTURE;
    case SVGA3D_TA_SPECULAR:
        return D3D9_TA_SPECULAR;
    default:
        return D3D9_TA_DIFFUSE;
    }
}

static uint32_t vmsvga3d_d3d9_texture_transform(uint32_t value)
{
    switch (value) {
    case SVGA3D_TEX_TRANSFORM_OFF:
        return D3D9_TTFF_DISABLE;
    case SVGA3D_TEX_TRANSFORM_S:
        return D3D9_TTFF_COUNT1;
    case SVGA3D_TEX_TRANSFORM_T:
        return D3D9_TTFF_COUNT2;
    case SVGA3D_TEX_TRANSFORM_R:
        return D3D9_TTFF_COUNT3;
    case SVGA3D_TEX_TRANSFORM_Q:
        return D3D9_TTFF_COUNT4;
    case SVGA3D_TEX_PROJECTED:
        return D3D9_TTFF_PROJECTED;
    default:
        return D3D9_TTFF_DISABLE;
    }
}

uint32_t vmsvga3d_d3d9_surface_format(SVGA3dSurfaceFormat format)
{
    if ((uint32_t)format >= SVGA3D_FORMAT_MAX) {
        return D3D9_FMT_UNKNOWN;
    }

    /* VMVGA_X8_AS_A8=1: back guest X8R8G8B8 surfaces with A8R8G8B8.  DWM
     * copies a D3D app's back buffer into an X8R8G8B8 redirection surface
     * and draws it over the window with PS8, relying on the *stored* alpha
     * to leave the glass frame of DwmExtendFrameIntoClientArea windows
     * (Photo Viewer, Media Center, IE, Firefox) transparent.  A real X8
     * texture samples alpha = 1, so the frame was painted over with the
     * app's leftover pixels: dark edges, light title boxes, blocky caption
     * buttons.  VMware's host keeps the stored byte; so does A8R8G8B8. */
    if (format == SVGA3D_X8R8G8B8) {
        static int x8_as_a8 = -1;

        if (x8_as_a8 < 0) {
            x8_as_a8 = g_strcmp0(getenv("VMVGA_X8_AS_A8"), "1") == 0;
            if (x8_as_a8) {
                fprintf(stderr, "VMVGA-X8-AS-A8 enabled\n");
            }
        }
        if (x8_as_a8) {
            return D3D9_FMT_A8R8G8B8;
        }
    }

    return vmsvga3d_d3d9_format_map[format];
}

static bool vmsvga3d_d3d9_depth_format(uint32_t format)
{
    return format == D3D9_FMT_D24S8 || format == D3D9_FMT_D24X8 ||
           format == D3D9_FMT_D32 || format == D3D9_FMT_D16;
}

SVGA3dSurface1Flags vmsvga3d_d3d9_normalize_surface_flags(
    SVGA3dSurface1Flags flags, SVGA3dSurfaceFormat format)
{
    switch (format) {
    case SVGA3D_Z_D32:
    case SVGA3D_Z_D16:
    case SVGA3D_Z_D24S8:
    case SVGA3D_Z_D15S1:
    case SVGA3D_Z_D24X8:
    case SVGA3D_Z_DF16:
    case SVGA3D_Z_DF24:
    case SVGA3D_Z_D24S8_INT:
        flags |= (SVGA3dSurface1Flags)SVGA3D_SURFACE_HINT_DEPTHSTENCIL;
        break;
    case SVGA3D_DXT1:
    case SVGA3D_DXT2:
    case SVGA3D_DXT3:
    case SVGA3D_DXT4:
    case SVGA3D_DXT5:
    case SVGA3D_BUMPU8V8:
    case SVGA3D_BUMPL6V5U5:
    case SVGA3D_BUMPX8L8V8U8:
    case SVGA3D_V8U8:
    case SVGA3D_Q8W8V8U8:
    case SVGA3D_CxV8U8:
    case SVGA3D_X8L8V8U8:
    case SVGA3D_A2W10V10U10:
    case SVGA3D_V16U16:
    case SVGA3D_X8R8G8B8:
    case SVGA3D_A8R8G8B8:
    case SVGA3D_R5G6B5:
    case SVGA3D_X1R5G5B5:
    case SVGA3D_A1R5G5B5:
    case SVGA3D_A4R4G4B4:
        flags |= (SVGA3dSurface1Flags)SVGA3D_SURFACE_HINT_TEXTURE;
        break;
    default:
        break;
    }

    return flags;
}

uint32_t vmsvga3d_d3d9_surface_usage(SVGA3dSurface1Flags flags)
{
    uint32_t usage = 0;

    if (flags & SVGA3D_SURFACE_HINT_DYNAMIC) {
        usage |= D3D9_USAGE_DYNAMIC;
    }

    if (flags & SVGA3D_SURFACE_HINT_RENDERTARGET) {
        usage |= D3D9_USAGE_RENDERTARGET;
    }

    if (flags & SVGA3D_SURFACE_HINT_DEPTHSTENCIL) {
        usage |= D3D9_USAGE_DEPTHSTENCIL;
    }

    if (flags & SVGA3D_SURFACE_HINT_WRITEONLY) {
        usage |= D3D9_USAGE_WRITEONLY;
    }

    if (flags & SVGA3D_SURFACE_AUTOGENMIPMAPS) {
        usage |= D3D9_USAGE_AUTOGENMIPMAP;
    }

    return usage;
}

uint32_t vmsvga3d_d3d9_actual_format(
    uint32_t requested_format, const VMSVGA3DD3D9ResourceCaps *caps)
{
    if (caps == NULL) {
        return requested_format;
    }

    if (requested_format == VMSVGA3D_D3D9_MAKE_FOURCC('U', 'Y', 'V', 'Y') &&
        !caps->supports_uyvy) {
        return D3D9_FMT_A8R8G8B8;
    }

    if (requested_format == VMSVGA3D_D3D9_MAKE_FOURCC('Y', 'U', 'Y', '2') &&
        !caps->supports_yuy2) {
        return D3D9_FMT_A8R8G8B8;
    }

    if (requested_format == D3D9_FMT_A8B8G8R8 &&
        !caps->supports_a8b8g8r8) {
        return D3D9_FMT_A8R8G8B8;
    }

    return requested_format;
}

static void vmsvga3d_d3d9_create_desc(
    VMSVGA3DD3D9CreateDesc *desc, uint32_t resource_type,
    const VMSVGA3DD3D9SurfaceInfo *surface, uint32_t levels,
    uint32_t usage, uint32_t format, uint32_t pool)
{
    memset(desc, 0, sizeof(*desc));

    desc->valid = true;
    desc->resource_type = resource_type;
    desc->width = surface->size.width;
    desc->height = surface->size.height;
    desc->depth = surface->size.depth;
    desc->levels = levels;
    desc->usage = usage;
    desc->format = format;
    desc->pool = pool;
}

static void vmsvga3d_d3d9_surface_desc(
    VMSVGA3DD3D9CreateDesc *desc, const VMSVGA3DD3D9SurfaceInfo *surface,
    uint32_t usage, uint32_t format, bool lockable)
{
    vmsvga3d_d3d9_create_desc(desc, D3D9_RTYPE_SURFACE, surface, 1, usage,
                              format, D3D9_POOL_DEFAULT);

    desc->depth = 1;
    desc->multisample_type =
        vmsvga3d_d3d9_multisample_type(surface->multisample_count);
    desc->multisample_quality =
        desc->multisample_type != 0 && surface->multisample_quality_levels > 0
            ? surface->multisample_quality_levels - 1
            : 0;
    desc->lockable = lockable;
}

static void vmsvga3d_d3d9_texture_plan(
    const VMSVGA3DD3D9SurfaceInfo *surface,
    VMSVGA3DD3D9ResourcePlan *plan)
{
    /* UpdateTexture sources live in SYSTEMMEM and must not be DYNAMIC.  More
     * importantly, ordinary sampled textures must not be promoted to render
     * targets: compressed formats such as DXT5 and non-renderable legacy
     * formats such as A4R4G4B4 cannot be created with RENDERTARGET usage on
     * DXVK/Vulkan.  A color-target materialization already carries the RT bit
     * in base_usage, so retaining base_usage here preserves that path. */
    uint32_t fallback_usage =
        plan->base_usage & ~(D3D9_USAGE_RENDERTARGET | D3D9_USAGE_DYNAMIC);

    if (plan->normalized_surface_flags & SVGA3D_SURFACE_CUBEMAP) {
        vmsvga3d_d3d9_create_desc(&plan->primary, D3D9_RTYPE_CUBE_TEXTURE,
                                  surface, surface->mip_levels, plan->base_usage,
                                  plan->actual_format, D3D9_POOL_DEFAULT);
        plan->primary.height = plan->primary.width;
        plan->primary.depth = 1;
        plan->primary.shared_handle = true;
        plan->bounce = plan->primary;
        plan->bounce.usage = fallback_usage;
        plan->bounce.pool = D3D9_POOL_SYSTEMMEM;
        plan->bounce.shared_handle = false;
        plan->has_bounce = true;
        plan->fallback = plan->primary;
        plan->fallback.usage = fallback_usage;
        plan->has_fallback = true;
    } else if (vmsvga3d_d3d9_depth_format(plan->actual_format)) {
        vmsvga3d_d3d9_create_desc(&plan->primary, D3D9_RTYPE_TEXTURE, surface,
                                  1, D3D9_USAGE_DEPTHSTENCIL,
                                  VMSVGA3D_D3D9_MAKE_FOURCC('I', 'N', 'T', 'Z'),
                                  D3D9_POOL_DEFAULT);
        plan->primary.depth = 1;
        plan->primary.shared_handle = true;
        plan->stencil_as_texture = true;
    } else if ((plan->normalized_surface_flags & SVGA3D_SURFACE_VOLUME) != 0 ||
               surface->size.depth > 1) {
        vmsvga3d_d3d9_create_desc(&plan->primary, D3D9_RTYPE_VOLUME_TEXTURE,
                                  surface, surface->mip_levels, plan->base_usage,
                                  plan->actual_format, D3D9_POOL_DEFAULT);
        plan->primary.shared_handle = true;
        plan->bounce = plan->primary;
        plan->bounce.usage = fallback_usage;
        plan->bounce.pool = D3D9_POOL_SYSTEMMEM;
        plan->bounce.shared_handle = false;
        plan->has_bounce = true;
        plan->fallback = plan->primary;
        plan->fallback.usage = fallback_usage;
        plan->has_fallback = true;
    } else {
        vmsvga3d_d3d9_create_desc(&plan->primary, D3D9_RTYPE_TEXTURE, surface,
                                  surface->mip_levels,
                                  plan->base_usage,
                                  plan->actual_format, D3D9_POOL_DEFAULT);
        plan->primary.depth = 1;
        plan->primary.shared_handle = true;
        plan->bounce = plan->primary;
        plan->bounce.usage = fallback_usage;
        plan->bounce.pool = D3D9_POOL_SYSTEMMEM;
        plan->bounce.shared_handle = false;
        plan->has_bounce = true;
        plan->fallback = plan->primary;
        plan->fallback.usage = fallback_usage;
        plan->has_fallback = true;
        if (plan->actual_format != plan->requested_format) {
            plan->emulated = plan->primary;
            plan->emulated.shared_handle = false;
            plan->has_emulated = true;
            plan->needs_format_conversion = true;
        }
    }

    if (surface->autogen_filter != SVGA3D_TEX_FILTER_NONE) {
        plan->set_autogen_filter = true;
        plan->autogen_filter = (uint32_t)surface->autogen_filter;
    }
}

bool vmsvga3d_d3d9_resource_plan(
    const VMSVGA3DD3D9SurfaceInfo *surface, VMSVGA3DD3D9ResourceUse use,
    const VMSVGA3DD3D9ResourceCaps *caps, VMSVGA3DD3D9ResourcePlan *plan)
{
    if (surface == NULL || caps == NULL || plan == NULL) {
        return false;
    }

    memset(plan, 0, sizeof(*plan));

    plan->use = use;
    plan->normalized_surface_flags = vmsvga3d_d3d9_normalize_surface_flags(
        surface->surface_flags, surface->format);
    plan->requested_format = vmsvga3d_d3d9_surface_format(surface->format);
    plan->actual_format =
        vmsvga3d_d3d9_actual_format(plan->requested_format, caps);
    plan->base_usage =
        vmsvga3d_d3d9_surface_usage(plan->normalized_surface_flags);
    plan->post_surface_flags = plan->normalized_surface_flags;
    plan->post_usage = plan->base_usage;

    if (surface->multisample_count > 1 &&
        use != VMSVGA3D_D3D9_RESOURCE_USE_COLOR_TARGET &&
        use != VMSVGA3D_D3D9_RESOURCE_USE_DEPTH_TARGET) {
        return false;
    }

    if (use == VMSVGA3D_D3D9_RESOURCE_USE_VERTEX_BUFFER ||
        use == VMSVGA3D_D3D9_RESOURCE_USE_INDEX_BUFFER) {
        uint32_t type = use == VMSVGA3D_D3D9_RESOURCE_USE_VERTEX_BUFFER
                            ? D3D9_RTYPE_VERTEX_BUFFER
                            : D3D9_RTYPE_INDEX_BUFFER;
        vmsvga3d_d3d9_create_desc(&plan->primary, type, surface, 1,
                                  D3D9_USAGE_DYNAMIC | D3D9_USAGE_WRITEONLY,
                                  D3D9_FMT_UNKNOWN, D3D9_POOL_DEFAULT);
        plan->primary.length = surface->surface_bytes;
        plan->primary.width = 0;
        plan->primary.height = 0;
        plan->primary.depth = 0;
        if (use == VMSVGA3D_D3D9_RESOURCE_USE_INDEX_BUFFER) {
            plan->primary.format = surface->index_width == sizeof(uint16_t)
                                       ? D3D9_FMT_INDEX16
                                       : D3D9_FMT_INDEX32;
            plan->post_surface_flags |=
                (SVGA3dSurface1Flags)SVGA3D_SURFACE_HINT_INDEXBUFFER;
        } else {
            plan->post_surface_flags |=
                (SVGA3dSurface1Flags)SVGA3D_SURFACE_HINT_VERTEXBUFFER;
        }
        return true;
    }

    if (plan->requested_format == D3D9_FMT_UNKNOWN ||
        (surface->multisample_count > 1 &&
         vmsvga3d_d3d9_multisample_type(surface->multisample_count) == 0)) {
        return false;
    }

    if (use == VMSVGA3D_D3D9_RESOURCE_USE_TEXTURE) {
        vmsvga3d_d3d9_texture_plan(surface, plan);
        return true;
    }

    if (use == VMSVGA3D_D3D9_RESOURCE_USE_COLOR_TARGET) {
        plan->post_surface_flags |=
            (SVGA3dSurface1Flags)SVGA3D_SURFACE_HINT_RENDERTARGET;
        plan->post_usage |= D3D9_USAGE_RENDERTARGET;
        if (surface->multisample_count <= 1 &&
            (plan->normalized_surface_flags & SVGA3D_SURFACE_HINT_TEXTURE)) {
            vmsvga3d_d3d9_texture_plan(surface, plan);
            plan->use = use;
        } else {
            vmsvga3d_d3d9_surface_desc(&plan->primary, surface,
                                       D3D9_USAGE_RENDERTARGET,
                                       plan->actual_format,
                                       surface->multisample_count <= 1);
        }
        return true;
    }

    if (use == VMSVGA3D_D3D9_RESOURCE_USE_DEPTH_TARGET) {
        VMSVGA3DD3D9CreateDesc depth_surface;
        uint32_t ms = vmsvga3d_d3d9_multisample_type(surface->multisample_count);

        plan->post_surface_flags |=
            (SVGA3dSurface1Flags)SVGA3D_SURFACE_HINT_DEPTHSTENCIL;
        plan->post_usage |= D3D9_USAGE_DEPTHSTENCIL;
        vmsvga3d_d3d9_surface_desc(&depth_surface, surface,
                                   D3D9_USAGE_DEPTHSTENCIL,
                                   plan->actual_format, false);
        if (caps->supports_intz && ms == 0 &&
            vmsvga3d_d3d9_depth_format(plan->actual_format)) {
            vmsvga3d_d3d9_texture_plan(surface, plan);
            plan->use = use;
            plan->surface_fallback = depth_surface;
            plan->has_surface_fallback = true;
        } else {
            plan->primary = depth_surface;
        }
        return true;
    }

    return false;
}

uint32_t vmsvga3d_d3d9_multisample_type(uint32_t sample_count)
{
    return sample_count >= 2 && sample_count <= 16 ? sample_count : 0;
}

bool vmsvga3d_d3d9_transform_type(SVGA3dTransformType type,
                                   uint32_t *d3d_transform)
{
    if (d3d_transform == NULL) {
        return false;
    }

    switch (type) {
    case SVGA3D_TRANSFORM_VIEW:
        *d3d_transform = D3D9_TS_VIEW;
        return true;
    case SVGA3D_TRANSFORM_PROJECTION:
        *d3d_transform = D3D9_TS_PROJECTION;
        return true;
    case SVGA3D_TRANSFORM_WORLD:
    case SVGA3D_TRANSFORM_WORLD1:
    case SVGA3D_TRANSFORM_WORLD2:
    case SVGA3D_TRANSFORM_WORLD3:
        *d3d_transform = D3D9_TS_WORLD0 +
                         (type == SVGA3D_TRANSFORM_WORLD
                              ? 0
                              : type - SVGA3D_TRANSFORM_WORLD1 + 1);
        return true;
    case SVGA3D_TRANSFORM_TEXTURE0:
    case SVGA3D_TRANSFORM_TEXTURE1:
    case SVGA3D_TRANSFORM_TEXTURE2:
    case SVGA3D_TRANSFORM_TEXTURE3:
    case SVGA3D_TRANSFORM_TEXTURE4:
    case SVGA3D_TRANSFORM_TEXTURE5:
    case SVGA3D_TRANSFORM_TEXTURE6:
    case SVGA3D_TRANSFORM_TEXTURE7:
        *d3d_transform = D3D9_TS_TEXTURE0 + type - SVGA3D_TRANSFORM_TEXTURE0;
        return true;
    default:
        return false;
    }
}

void vmsvga3d_d3d9_apply_z_range(VMSVGA3DD3D9Viewport *viewport,
                                  const SVGA3dZRange *z_range)
{
    float min_z;
    float max_z;

    if (viewport == NULL || z_range == NULL) {
        return;
    }

    min_z = z_range->min;
    max_z = z_range->max;

    if (min_z < 0.0f) {
        min_z = 0.0f;
    }
    if (max_z > 1.0f) {
        max_z = 1.0f;
    }

    viewport->min_z = min_z;
    viewport->max_z = max_z;
}

VMSVGA3DD3D9TranslateResult
vmsvga3d_d3d9_render_state(const SVGA3dRenderState *state,
                            VMSVGA3DD3D9RenderStatePlan *plan)
{
    uint32_t d3d_state;

    if (state == NULL || plan == NULL || state->state >= SVGA3D_RS_MAX) {
        return VMSVGA3D_D3D9_TRANSLATE_INVALID;
    }

    memset(plan, 0, sizeof(*plan));

    if (state->state == SVGA3D_RS_INVALID ||
        vmsvga3d_d3d9_render_state_ignored(state->state)) {
        return VMSVGA3D_D3D9_TRANSLATE_IGNORE;
    }

    if (vmsvga3d_d3d9_direct_render_state(state->state, &d3d_state)) {
        plan->count = 1;
        plan->ops[0].state = d3d_state;
        plan->ops[0].value = state->uintValue;
        return VMSVGA3D_D3D9_TRANSLATE_EMIT;
    }

    plan->count = 1;

    switch (state->state) {
    case SVGA3D_RS_SRCBLEND:
        plan->ops[0].state = D3D9_RS_SRCBLEND;
        plan->ops[0].value = vmsvga3d_d3d9_blend(state->uintValue, D3D9_BLEND_ONE);
        break;
    case SVGA3D_RS_DSTBLEND:
        plan->ops[0].state = D3D9_RS_DESTBLEND;
        plan->ops[0].value = vmsvga3d_d3d9_blend(state->uintValue, D3D9_BLEND_ZERO);
        break;
    case SVGA3D_RS_SRCBLENDALPHA:
        plan->ops[0].state = D3D9_RS_SRCBLENDALPHA;
        plan->ops[0].value = vmsvga3d_d3d9_blend(state->uintValue, D3D9_BLEND_ONE);
        break;
    case SVGA3D_RS_DSTBLENDALPHA:
        plan->ops[0].state = D3D9_RS_DESTBLENDALPHA;
        plan->ops[0].value = vmsvga3d_d3d9_blend(state->uintValue, D3D9_BLEND_ZERO);
        break;
    case SVGA3D_RS_ALPHAREF:
        plan->ops[0].state = D3D9_RS_ALPHAREF;
        plan->ops[0].value = (uint8_t)(state->floatValue * 255.0f);
        break;
    case SVGA3D_RS_FILLMODE: {
          SVGA3dFillMode fill;
          fill.uintValue = state->uintValue;
          plan->ops[0].state = D3D9_RS_FILLMODE;
          switch (fill.mode) {
          case SVGA3D_FILLMODE_POINT:
              plan->ops[0].value = D3D9_FILL_POINT;
              break;
          case SVGA3D_FILLMODE_LINE:
              plan->ops[0].value = D3D9_FILL_WIREFRAME;
              break;
          case SVGA3D_FILLMODE_FILL:
              plan->ops[0].value = D3D9_FILL_SOLID;
              break;
          default:
              return VMSVGA3D_D3D9_TRANSLATE_INVALID;
          }
          break;
      }
    case SVGA3D_RS_CULLMODE:
        plan->ops[0].state = D3D9_RS_CULLMODE;
        switch (state->uintValue) {
        case SVGA3D_FACE_NONE:
            plan->ops[0].value = D3D9_CULL_NONE;
            break;
        case SVGA3D_FACE_FRONT:
        case SVGA3D_FACE_FRONT_BACK:
            plan->ops[0].value = D3D9_CULL_CW;
            break;
        case SVGA3D_FACE_BACK:
            plan->ops[0].value = D3D9_CULL_CCW;
            break;
        default:
            return VMSVGA3D_D3D9_TRANSLATE_INVALID;
        }
        break;
    case SVGA3D_RS_FOGMODE: {
          SVGA3dFogMode fog;
          uint32_t fog_value;
          uint32_t vertex_value = D3D9_FOG_NONE;
          uint32_t table_value = D3D9_FOG_NONE;

          fog.uintValue = state->uintValue;
          switch (fog.function) {
          case SVGA3D_FOGFUNC_INVALID:
              fog_value = D3D9_FOG_NONE;
              break;
          case SVGA3D_FOGFUNC_EXP:
              fog_value = D3D9_FOG_EXP;
              break;
          case SVGA3D_FOGFUNC_EXP2:
              fog_value = D3D9_FOG_EXP2;
              break;
          case SVGA3D_FOGFUNC_LINEAR:
              fog_value = D3D9_FOG_LINEAR;
              break;
          case SVGA3D_FOGFUNC_PER_VERTEX:
              if (fog.type != SVGA3D_FOGTYPE_VERTEX) {
                  return VMSVGA3D_D3D9_TRANSLATE_INVALID;
              }
              fog_value = D3D9_FOG_NONE;
              break;
          default:
              return VMSVGA3D_D3D9_TRANSLATE_INVALID;
          }
          if (fog.type == SVGA3D_FOGTYPE_VERTEX) {
              vertex_value = fog_value;
          } else if (fog.type == SVGA3D_FOGTYPE_PIXEL) {
              table_value = fog_value;
          } else {
              return VMSVGA3D_D3D9_TRANSLATE_INVALID;
          }

          plan->count = 0;
          if (fog.base == SVGA3D_FOGBASE_DEPTHBASED ||
              fog.base == SVGA3D_FOGBASE_RANGEBASED) {
              plan->ops[plan->count].state = D3D9_RS_RANGEFOGENABLE;
              plan->ops[plan->count].value =
                  fog.base == SVGA3D_FOGBASE_RANGEBASED ? 1u : 0u;
              plan->count++;
          }
          plan->ops[plan->count].state = D3D9_RS_FOGVERTEXMODE;
          plan->ops[plan->count].value = vertex_value;
          plan->count++;
          plan->ops[plan->count].state = D3D9_RS_FOGTABLEMODE;
          plan->ops[plan->count].value = table_value;
          plan->count++;
          break;
      }
    default:
        return VMSVGA3D_D3D9_TRANSLATE_INVALID;
    }

    return VMSVGA3D_D3D9_TRANSLATE_EMIT;
}

VMSVGA3DD3D9TranslateResult
vmsvga3d_d3d9_render_target(SVGA3dRenderTargetType type,
                             const SVGA3dSurfaceImageId *target,
                             VMSVGA3DD3D9RenderTargetPlan *plan)
{
    if (target == NULL || plan == NULL || (uint32_t)type >= SVGA3D_RT_MAX) {
        return VMSVGA3D_D3D9_TRANSLATE_INVALID;
    }

    memset(plan, 0, sizeof(*plan));
    plan->unbind = target->sid == SVGA3D_INVALID_ID;

    if (type == SVGA3D_RT_DEPTH) {
        plan->action = VMSVGA3D_D3D9_RT_ACTION_DEPTH_STENCIL;
        return VMSVGA3D_D3D9_TRANSLATE_EMIT;
    }

    if (type == SVGA3D_RT_STENCIL) {
        if (plan->unbind) {
            return VMSVGA3D_D3D9_TRANSLATE_IGNORE;
        }
        plan->action = VMSVGA3D_D3D9_RT_ACTION_DEPTH_STENCIL;
        return VMSVGA3D_D3D9_TRANSLATE_EMIT;
    }

    if (type >= SVGA3D_RT_COLOR0 && type <= SVGA3D_RT_COLOR7) {
        plan->action = VMSVGA3D_D3D9_RT_ACTION_COLOR;
        plan->color_index = type - SVGA3D_RT_COLOR0;
        plan->restore_viewport_zrange_scissor = !plan->unbind;
        return VMSVGA3D_D3D9_TRANSLATE_EMIT;
    }

    return VMSVGA3D_D3D9_TRANSLATE_INVALID;
}

uint32_t vmsvga3d_d3d9_sampler_index(uint32_t stage)
{
    if (stage < VMSVGA3D_D3D9_MAX_PIXEL_SAMPLERS) {
        return stage;
    }

    return VMSVGA3D_D3D9_DMAP_SAMPLER +
           stage - VMSVGA3D_D3D9_MAX_PIXEL_SAMPLERS;
}

VMSVGA3DD3D9TranslateResult
vmsvga3d_d3d9_texture_state(const SVGA3dTextureState *state,
                             VMSVGA3DD3D9TextureStatePlan *plan)
{
    uint32_t value;

    if (state == NULL || plan == NULL || state->name < SVGA3D_TS_MIN ||
        state->name >= SVGA3D_TS_MAX) {
        return VMSVGA3D_D3D9_TRANSLATE_INVALID;
    }

    memset(plan, 0, sizeof(*plan));

    if (state->name == SVGA3D_TS_BIND_TEXTURE) {
        if (state->stage >= VMSVGA3D_D3D9_MAX_SAMPLERS) {
            return VMSVGA3D_D3D9_TRANSLATE_IGNORE;
        }
        plan->action = VMSVGA3D_D3D9_TEXTURE_ACTION_BIND;
        plan->stage = vmsvga3d_d3d9_sampler_index(state->stage);
        plan->value = state->value;
        return VMSVGA3D_D3D9_TRANSLATE_EMIT;
    }

    switch (state->name) {
    case SVGA3D_TS_COLOROP:
        plan->state = D3D9_TSS_COLOROP;
        value = vmsvga3d_d3d9_texture_combiner(state->value);
        break;
    case SVGA3D_TS_COLORARG0:
        plan->state = D3D9_TSS_COLORARG0;
        value = vmsvga3d_d3d9_texture_arg(state->value);
        break;
    case SVGA3D_TS_COLORARG1:
        plan->state = D3D9_TSS_COLORARG1;
        value = vmsvga3d_d3d9_texture_arg(state->value);
        break;
    case SVGA3D_TS_COLORARG2:
        plan->state = D3D9_TSS_COLORARG2;
        value = vmsvga3d_d3d9_texture_arg(state->value);
        break;
    case SVGA3D_TS_ALPHAOP:
        plan->state = D3D9_TSS_ALPHAOP;
        value = vmsvga3d_d3d9_texture_combiner(state->value);
        break;
    case SVGA3D_TS_ALPHAARG0:
        plan->state = D3D9_TSS_ALPHAARG0;
        value = vmsvga3d_d3d9_texture_arg(state->value);
        break;
    case SVGA3D_TS_ALPHAARG1:
        plan->state = D3D9_TSS_ALPHAARG1;
        value = vmsvga3d_d3d9_texture_arg(state->value);
        break;
    case SVGA3D_TS_ALPHAARG2:
        plan->state = D3D9_TSS_ALPHAARG2;
        value = vmsvga3d_d3d9_texture_arg(state->value);
        break;
    case SVGA3D_TS_BUMPENVMAT00:
        plan->state = D3D9_TSS_BUMPENVMAT00;
        value = state->value;
        break;
    case SVGA3D_TS_BUMPENVMAT01:
        plan->state = D3D9_TSS_BUMPENVMAT01;
        value = state->value;
        break;
    case SVGA3D_TS_BUMPENVMAT10:
        plan->state = D3D9_TSS_BUMPENVMAT10;
        value = state->value;
        break;
    case SVGA3D_TS_BUMPENVMAT11:
        plan->state = D3D9_TSS_BUMPENVMAT11;
        value = state->value;
        break;
    case SVGA3D_TS_TEXCOORDINDEX:
        plan->state = D3D9_TSS_TEXCOORDINDEX;
        value = state->value;
        break;
    case SVGA3D_TS_BUMPENVLSCALE:
        plan->state = D3D9_TSS_BUMPENVLSCALE;
        value = state->value;
        break;
    case SVGA3D_TS_BUMPENVLOFFSET:
        plan->state = D3D9_TSS_BUMPENVLOFFSET;
        value = state->value;
        break;
    case SVGA3D_TS_TEXTURETRANSFORMFLAGS:
        plan->state = D3D9_TSS_TEXTURETRANSFORMFLAGS;
        value = vmsvga3d_d3d9_texture_transform(state->value);
        break;
    case SVGA3D_TS_TEXCOORDGEN:
    case SVGA3D_TS_CONSTANT:
    case SVGA3D_TS_COLOR_KEY_ENABLE:
    case SVGA3D_TS_COLOR_KEY:
        return VMSVGA3D_D3D9_TRANSLATE_IGNORE;
    default:
        goto sampler_state;
    }

    if (state->stage >= VMSVGA3D_D3D9_MAX_TEXTURE_STAGES) {
        return VMSVGA3D_D3D9_TRANSLATE_IGNORE;
    }

    plan->action = VMSVGA3D_D3D9_TEXTURE_ACTION_STAGE_STATE;
    plan->stage = state->stage;
    plan->value = value;

    return VMSVGA3D_D3D9_TRANSLATE_EMIT;

sampler_state:

    if (state->stage >= VMSVGA3D_D3D9_MAX_SAMPLERS) {
        return VMSVGA3D_D3D9_TRANSLATE_IGNORE;
    }

    plan->action = VMSVGA3D_D3D9_TEXTURE_ACTION_SAMPLER_STATE;
    plan->stage = vmsvga3d_d3d9_sampler_index(state->stage);
    plan->value = state->value;

    switch (state->name) {
    case SVGA3D_TS_ADDRESSU:
        plan->state = D3D9_SAMP_ADDRESSU;
        break;
    case SVGA3D_TS_ADDRESSV:
        plan->state = D3D9_SAMP_ADDRESSV;
        break;
    case SVGA3D_TS_ADDRESSW:
        plan->state = D3D9_SAMP_ADDRESSW;
        break;
    case SVGA3D_TS_MIPFILTER:
        plan->state = D3D9_SAMP_MIPFILTER;
        break;
    case SVGA3D_TS_MAGFILTER:
        plan->state = D3D9_SAMP_MAGFILTER;
        break;
    case SVGA3D_TS_MINFILTER:
        plan->state = D3D9_SAMP_MINFILTER;
        break;
    case SVGA3D_TS_BORDERCOLOR:
        plan->state = D3D9_SAMP_BORDERCOLOR;
        break;
    case SVGA3D_TS_TEXTURE_LOD_BIAS:
        plan->state = D3D9_SAMP_MIPMAPLODBIAS;
        break;
    case SVGA3D_TS_TEXTURE_MIPMAP_LEVEL:
        plan->state = D3D9_SAMP_MAXMIPLEVEL;
        break;
    case SVGA3D_TS_TEXTURE_ANISOTROPIC_LEVEL:
        plan->state = D3D9_SAMP_MAXANISOTROPY;
        break;
    case SVGA3D_TS_GAMMA:
        plan->state = D3D9_SAMP_SRGBTEXTURE;
        plan->value = state->floatValue == 1.0f ? 0u : 1u;
        break;
    default:
        memset(plan, 0, sizeof(*plan));
        return VMSVGA3D_D3D9_TRANSLATE_IGNORE;
    }

    return VMSVGA3D_D3D9_TRANSLATE_EMIT;
}

static void vmsvga3d_d3d9_color(const float input[4],
                                 VMSVGA3DD3D9Color *output)
{
    output->r = input[0];
    output->g = input[1];
    output->b = input[2];
    output->a = input[3];
}

bool vmsvga3d_d3d9_material(SVGA3dFace face,
                             const SVGA3dMaterial *material,
                             VMSVGA3DD3D9Material *d3d_material)
{
    if ((uint32_t)face >= SVGA3D_FACE_MAX || material == NULL ||
        d3d_material == NULL) {
        return false;
    }

    vmsvga3d_d3d9_color(material->diffuse, &d3d_material->diffuse);
    vmsvga3d_d3d9_color(material->ambient, &d3d_material->ambient);
    vmsvga3d_d3d9_color(material->specular, &d3d_material->specular);
    vmsvga3d_d3d9_color(material->emissive, &d3d_material->emissive);
    d3d_material->power = material->shininess;

    return true;
}

bool vmsvga3d_d3d9_light(const SVGA3dLightData *light,
                          VMSVGA3DD3D9Light *d3d_light)
{
    if (light == NULL || d3d_light == NULL) {
        return false;
    }

    switch (light->type) {
    case SVGA3D_LIGHTTYPE_POINT:
        d3d_light->type = D3D9_LIGHT_POINT;
        break;
    case SVGA3D_LIGHTTYPE_SPOT1:
        d3d_light->type = D3D9_LIGHT_SPOT;
        break;
    case SVGA3D_LIGHTTYPE_DIRECTIONAL:
        d3d_light->type = D3D9_LIGHT_DIRECTIONAL;
        break;
    default:
        return false;
    }

    vmsvga3d_d3d9_color(light->diffuse, &d3d_light->diffuse);
    vmsvga3d_d3d9_color(light->specular, &d3d_light->specular);
    vmsvga3d_d3d9_color(light->ambient, &d3d_light->ambient);

    d3d_light->position.x = light->position[0];
    d3d_light->position.y = light->position[1];
    d3d_light->position.z = light->position[2];
    d3d_light->direction.x = light->direction[0];
    d3d_light->direction.y = light->direction[1];
    d3d_light->direction.z = light->direction[2];
    d3d_light->range = light->range;
    d3d_light->falloff = light->falloff;
    d3d_light->attenuation0 = light->attenuation0;
    d3d_light->attenuation1 = light->attenuation1;
    d3d_light->attenuation2 = light->attenuation2;
    d3d_light->theta = light->theta;
    d3d_light->phi = light->phi;

    return true;
}

void vmsvga3d_d3d9_apply_viewport(VMSVGA3DD3D9Viewport *viewport,
                                   const SVGA3dRect *rect)
{
    if (viewport == NULL || rect == NULL) {
        return;
    }

    viewport->x = rect->x;
    viewport->y = rect->y;
    viewport->width = rect->w;
    viewport->height = rect->h;
}

void vmsvga3d_d3d9_rect(const SVGA3dRect *rect,
                         VMSVGA3DD3D9Rect *d3d_rect)
{
    uint32_t right;
    uint32_t bottom;

    if (rect == NULL || d3d_rect == NULL) {
        return;
    }

    right = rect->x + rect->w;
    bottom = rect->y + rect->h;

    d3d_rect->left = (int32_t)rect->x;
    d3d_rect->top = (int32_t)rect->y;
    d3d_rect->right = (int32_t)right;
    d3d_rect->bottom = (int32_t)bottom;
}

uint32_t vmsvga3d_d3d9_clear_flags(SVGA3dClearFlag flags)
{
    uint32_t d3d_flags = 0;

    if (flags & SVGA3D_CLEAR_COLOR) {
        d3d_flags |= D3D9_CLEAR_TARGET;
    }

    if (flags & SVGA3D_CLEAR_DEPTH) {
        d3d_flags |= D3D9_CLEAR_ZBUFFER;
    }

    if (flags & SVGA3D_CLEAR_STENCIL) {
        d3d_flags |= D3D9_CLEAR_STENCIL;
    }

    return d3d_flags;
}

bool vmsvga3d_d3d9_clear_plan(
    SVGA3dClearFlag flags, uint32_t color, float depth, uint32_t stencil,
    uint32_t rect_count, uint32_t target_width, uint32_t target_height,
    uint32_t active_render_target_mask, VMSVGA3DD3D9ClearPlan *plan)
{
    if (plan == NULL || target_width == 0 || target_height == 0 ||
        target_width > INT32_MAX || target_height > INT32_MAX) {
        return false;
    }

    memset(plan, 0, sizeof(*plan));

    plan->execution = VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED;
    plan->cpu_fallback_allowed = true;
    plan->require_color0 = true;
    plan->flags = vmsvga3d_d3d9_clear_flags(flags);
    plan->color = color;
    plan->depth = depth;
    plan->stencil = stencil;
    plan->rect_count = rect_count;
    plan->convert_rectangles = rect_count != 0;
    plan->save_scissor = true;
    plan->override_scissor = true;
    plan->clear_scissor.left = 0;
    plan->clear_scissor.top = 0;
    plan->clear_scissor.right = (int32_t)target_width;
    plan->clear_scissor.bottom = (int32_t)target_height;
    plan->restore_scissor = true;
    plan->clear = true;
    plan->track_active_render_targets = true;
    plan->active_render_target_mask = active_render_target_mask;

    return true;
}

bool vmsvga3d_d3d9_vertex_element(const SVGA3dVertexArrayIdentity *identity,
                                   uint32_t stream, uint32_t offset,
                                   VMSVGA3DD3D9VertexElement *element)
{
    if (identity == NULL || element == NULL) {
        return false;
    }

    /* D3DVERTEXELEMENT9 stores these fields as WORD/BYTE.  Preserve the ABI's
     * direct narrowing behavior when converting the wider SVGA fields. */
    element->stream = (uint16_t)stream;
    element->offset = (uint16_t)offset;
    element->type = (uint8_t)identity->type;
    element->method = (uint8_t)identity->method;
    element->usage = (uint8_t)identity->usage;
    element->usage_index = (uint8_t)identity->usageIndex;

    return true;
}

bool vmsvga3d_d3d9_vertex_layout(
    const SVGA3dVertexDecl *decls, uint32_t decl_count,
    const SVGA3dVertexDivisor *divisors, uint32_t divisor_count,
    VMSVGA3DD3D9VertexElement *elements, uint32_t element_capacity,
    VMSVGA3DD3D9VertexStream *streams, uint32_t stream_capacity,
    uint32_t *stream_count)
{
    uint32_t current = 0;
    uint32_t stream_id = 0;

    if (decls == NULL || elements == NULL || streams == NULL ||
        stream_count == NULL || decl_count == 0 || element_capacity < decl_count + 1 ||
        (divisor_count != 0 && (divisors == NULL || divisor_count != decl_count))) {
        return false;
    }

    while (current < decl_count) {
        uint32_t sid = decls[current].array.surfaceId;
        uint32_t stride = decls[current].array.stride;
        uint32_t min_offset = UINT32_MAX;
        uint32_t max_offset = 0;
        uint32_t end;

        if (stream_id >= stream_capacity) {
            return false;
        }

        for (end = current; end < decl_count; end++) {
            uint32_t offset;
            uint32_t new_min;
            uint32_t new_max;

            if (decls[end].array.surfaceId != sid ||
                decls[end].array.stride != stride ||
                (divisor_count != 0 &&
                 divisors[end].value != divisors[current].value)) {
                break;
            }
            offset = decls[end].array.offset;
            new_min = min_offset < offset ? min_offset : offset;
            new_max = max_offset > offset ? max_offset : offset;
            if (stride != 0 && new_max - new_min >= stride) {
                break;
            }
            min_offset = new_min;
            max_offset = new_max;
        }

        if (end == current) {
            return false;
        }

        streams[stream_id].surface_id = sid;
        streams[stream_id].source_offset = min_offset;
        streams[stream_id].stride = stride;
        streams[stream_id].frequency =
            divisor_count && divisors[current].value != 0 ?
            divisors[current].value : 1u;
        streams[stream_id].first_decl = current;
        streams[stream_id].decl_count = end - current;

        for (uint32_t i = current; i < end; i++) {
            if (!vmsvga3d_d3d9_vertex_element(&decls[i].identity, stream_id,
                                               decls[i].array.offset - min_offset,
                                               &elements[i])) {
                return false;
            }
        }

        current = end;
        stream_id++;
    }

    /* D3DDECL_END(): { 0xff, 0, D3DDECLTYPE_UNUSED(17), 0, 0, 0 }. */
    elements[decl_count].stream = VMSVGA3D_D3D9_DECL_END_STREAM;
    elements[decl_count].offset = 0;
    elements[decl_count].type = 17;
    elements[decl_count].method = 0;
    elements[decl_count].usage = 0;
    elements[decl_count].usage_index = 0;
    *stream_count = stream_id;

    return true;
}

uint32_t vmsvga3d_d3d9_index_format(uint32_t index_width)
{
    return index_width == sizeof(uint16_t) ? 101u : 102u;
}

bool vmsvga3d_d3d9_indexed_draw(const SVGA3dVertexDecl *first_decl,
                                 const SVGA3dPrimitiveRange *range,
                                 uint32_t vertex_buffer_bytes,
                                 VMSVGA3DD3D9IndexedDraw *draw)
{
    uint32_t stride;

    if (first_decl == NULL || range == NULL || draw == NULL ||
        range->indexWidth == 0) {
        return false;
    }

    stride = first_decl->array.stride;

    if (first_decl->rangeHint.last != 0) {
        draw->num_vertices = first_decl->rangeHint.last - first_decl->rangeHint.first;
    } else {
        if (stride == 0) {
            return false;
        }
        draw->num_vertices = vertex_buffer_bytes / stride -
                             first_decl->array.offset / stride -
                             first_decl->rangeHint.first - range->indexBias;
    }

    draw->base_vertex_index = (int32_t)range->indexBias;
    draw->min_vertex_index = 0;
    draw->start_index = range->indexArray.offset / range->indexWidth;
    draw->primitive_count = range->primitiveCount;

    return true;
}

bool vmsvga3d_d3d9_draw_range_plan(
    const SVGA3dVertexDecl *first_decl, const SVGA3dPrimitiveRange *range,
    uint32_t vertex_buffer_bytes, VMSVGA3DD3D9DrawRangePlan *plan)
{
    uint32_t primitive_type;

    if (first_decl == NULL || range == NULL || plan == NULL ||
        !vmsvga3d_d3d9_primitive_type(range->primType, range->primitiveCount,
                                      &primitive_type)) {
        return false;
    }

    memset(plan, 0, sizeof(*plan));

    plan->primitive_type = primitive_type;
    plan->primitive_count = range->primitiveCount;
    plan->index_surface_id = range->indexArray.surfaceId;

    if (range->indexArray.surfaceId == SVGA3D_INVALID_ID) {
        plan->action = VMSVGA3D_D3D9_DRAW_ACTION_NONINDEXED;
        plan->unbind_indices = true;
        /* VBox passes signed indexBias to D3D9's UINT StartVertex unchanged. */
        plan->start_vertex = (uint32_t)range->indexBias;
        return true;
    }

    if ((range->indexWidth != sizeof(uint16_t) &&
         range->indexWidth != sizeof(uint32_t)) ||
        !vmsvga3d_d3d9_indexed_draw(first_decl, range, vertex_buffer_bytes,
                                    &plan->indexed)) {
        return false;
    }

    plan->action = VMSVGA3D_D3D9_DRAW_ACTION_INDEXED;
    plan->sync_index_buffer = true;
    plan->index_format = vmsvga3d_d3d9_index_format(range->indexWidth);

    return true;
}

bool vmsvga3d_d3d9_draw_batch_plan(uint32_t stream_count,
                                    uint32_t vertex_decl_count,
                                    uint32_t divisor_count,
                                    VMSVGA3DD3D9DrawBatchPlan *plan)
{
    if (plan == NULL || stream_count == 0 ||
        stream_count > SVGA3D_MAX_VERTEX_ARRAYS || vertex_decl_count == 0 ||
        vertex_decl_count > SVGA3D_MAX_VERTEX_ARRAYS ||
        stream_count > vertex_decl_count ||
        (divisor_count != 0 && divisor_count != vertex_decl_count)) {
        return false;
    }

    memset(plan, 0, sizeof(*plan));

    plan->sync_vertex_buffers = true;
    plan->create_or_reuse_vertex_declaration = true;
    plan->begin_scene = true;
    plan->end_scene = true;
    plan->end_scene_after_draw_failure = true;
    plan->stream_count = stream_count;
    plan->reset_stream_sources = true;
    plan->reset_streams_after_draw_failure = true;
    plan->reset_stream_frequencies = divisor_count != 0;
    plan->clear_vertex_dirty_on_success = true;
    plan->clear_index_dirty_on_success = true;
    plan->track_context_usage_on_success = true;

    return true;
}

uint32_t vmsvga3d_d3d9_texture_filter(SVGA3dTextureFilter filter)
{
    return (uint32_t)filter;
}

bool vmsvga3d_d3d9_mipmap_plan(SVGA3dTextureFilter filter,
                                 VMSVGA3DD3D9MipmapPlan *plan)
{
    if (plan == NULL || filter < SVGA3D_TEX_FILTER_MIN ||
        filter >= SVGA3D_TEX_FILTER_MAX) {
        return false;
    }

    memset(plan, 0, sizeof(*plan));

    plan->filter = vmsvga3d_d3d9_texture_filter(filter);
    plan->store_filter = true;
    plan->require_associated_context = true;
    plan->create_texture_if_missing = true;
    plan->allow_texture = true;
    plan->allow_cube_texture = true;
    plan->allow_volume_texture = true;
    plan->set_autogen_filter = true;
    plan->filter_debug_assert =
        filter == SVGA3D_TEX_FILTER_FLATCUBIC ||
        filter == SVGA3D_TEX_FILTER_GAUSSIANCUBIC;
    plan->filter_failure_is_fatal = false;
    plan->generate_after_filter_failure = true;
    plan->generate_sublevels = true;

    return true;
}

static bool vmsvga3d_d3d9_transfer_texture(
    const VMSVGA3DD3D9TransferSurface *surface)
{
    return surface->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE ||
           surface->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE;
}

static bool vmsvga3d_d3d9_transfer_volume(
    const VMSVGA3DD3D9TransferSurface *surface)
{
    return surface->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE ||
           (surface->surface_flags & SVGA3D_SURFACE_VOLUME) != 0;
}

static bool vmsvga3d_d3d9_transfer_buffer(
    const VMSVGA3DD3D9TransferSurface *surface)
{
    return surface->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_VERTEX_BUFFER ||
           surface->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_INDEX_BUFFER;
}

bool vmsvga3d_d3d9_surface_copy_plan(
    const VMSVGA3DD3D9TransferSurface *source,
    const VMSVGA3DD3D9TransferSurface *destination,
    VMSVGA3DD3D9SurfaceCopyPlan *plan)
{
    bool source_gpu;
    bool destination_gpu;

    if (source == NULL || destination == NULL || plan == NULL) {
        return false;
    }

    memset(plan, 0, sizeof(*plan));

    plan->cpu_fallback_allowed = true;
    plan->reject_volume_texture = true;
    plan->require_identical_layout = true;
    plan->skip_identical_self_copy = true;
    plan->require_zero_z = true;

    if (vmsvga3d_d3d9_transfer_volume(source) ||
        vmsvga3d_d3d9_transfer_volume(destination)) {
        plan->execution = VMSVGA3D_D3D9_EXECUTION_CPU_ONLY;
        return true;
    }

    if (source->block_width != destination->block_width ||
        source->block_height != destination->block_height ||
        source->block_depth != destination->block_depth ||
        source->bytes_per_block != destination->bytes_per_block) {
        return false;
    }

    source_gpu = source->resident;
    destination_gpu = destination->resident;

    if (source_gpu && !destination_gpu &&
        (destination->surface_flags & SVGA3D_SURFACE_HINT_TEXTURE)) {
        plan->create_destination_texture = true;
        destination_gpu = true;
    }

    if (source_gpu && destination_gpu) {
        plan->execution = VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED;
        plan->flush_source = true;
        plan->flush_destination = true;
        plan->stretch_rect = true;
        plan->stretch_filter = 0; /* D3DTEXF_NONE */
        plan->track_source = true;
        plan->track_destination = true;
        if (source->has_bounce &&
            (source->usage & D3D9_USAGE_RENDERTARGET)) {
            plan->gpu_failure_fallback =
                VMSVGA3D_D3D9_COPY_FALLBACK_READBACK_UPDATE;
        } else if ((source->usage & D3D9_USAGE_RENDERTARGET) == 0 &&
                   (destination->usage & D3D9_USAGE_RENDERTARGET) == 0) {
            plan->gpu_failure_fallback = VMSVGA3D_D3D9_COPY_FALLBACK_LOCK_BOTH;
        }
        return true;
    }

    plan->execution = VMSVGA3D_D3D9_EXECUTION_CPU_ONLY;

    if (source_gpu || destination_gpu) {
        plan->lock_single_gpu_surface = true;
        plan->lock_source_readonly = source_gpu;
        plan->flush_source = source_gpu;
        plan->flush_destination = destination_gpu;
    }

    plan->mark_cpu_destination_dirty = !destination_gpu;

    if (destination_gpu && vmsvga3d_d3d9_transfer_texture(destination) &&
        destination->has_bounce) {
        plan->update_destination_texture = true;
        plan->track_destination = true;
    }

    return true;
}

bool vmsvga3d_d3d9_stretch_blt_plan(
    const VMSVGA3DD3D9TransferSurface *source,
    const VMSVGA3DD3D9TransferSurface *destination,
    SVGA3dStretchBltMode mode, VMSVGA3DD3D9StretchBltPlan *plan)
{
    if (source == NULL || destination == NULL || plan == NULL) {
        return false;
    }

    memset(plan, 0, sizeof(*plan));

    plan->execution = source->resident || destination->resident
                          ? VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED
                          : VMSVGA3D_D3D9_EXECUTION_CPU_ONLY;
    plan->cpu_fallback_allowed = true;
    plan->require_existing_context = true;
    plan->create_source_texture = !source->resident && destination->resident;
    plan->create_destination_texture = !destination->resident && source->resident;
    plan->reject_volume_texture = true;
    plan->flush_source = true;
    plan->flush_destination = true;
    plan->stretch_rect = true;
    plan->require_zero_z = true;
    plan->track_source = true;
    plan->track_destination = true;

    switch (mode) {
    case SVGA3D_STRETCH_BLT_POINT:
        plan->filter = 1; /* D3DTEXF_POINT */
        break;
    case SVGA3D_STRETCH_BLT_LINEAR:
        plan->filter = 2; /* D3DTEXF_LINEAR */
        break;
    default:
        plan->filter = 0; /* D3DTEXF_NONE */
        plan->filter_debug_assert = true;
        break;
    }

    if (vmsvga3d_d3d9_transfer_volume(source) ||
        vmsvga3d_d3d9_transfer_volume(destination)) {
        plan->execution = VMSVGA3D_D3D9_EXECUTION_CPU_ONLY;
    }

    return true;
}

bool vmsvga3d_d3d9_dma_plan(
    const VMSVGA3DD3D9TransferSurface *surface,
    SVGA3dTransferType transfer, bool first_box,
    VMSVGA3DD3D9DmaPlan *plan)
{
    bool texture;

    if (surface == NULL || plan == NULL ||
        (transfer != SVGA3D_WRITE_HOST_VRAM &&
         transfer != SVGA3D_READ_HOST_VRAM)) {
        return false;
    }

    memset(plan, 0, sizeof(*plan));

    plan->cpu_fallback_allowed = true;
    plan->gmr_transfer = true;
    plan->reject_volume_texture = true;

    if (!surface->resident) {
        if (transfer == SVGA3D_WRITE_HOST_VRAM &&
            (surface->surface_flags & SVGA3D_SURFACE_HINT_TEXTURE) != 0 &&
            (surface->surface_flags &
             (SVGA3D_SURFACE_CUBEMAP | SVGA3D_SURFACE_VOLUME)) == 0) {
            plan->execution = VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED;
            plan->path = VMSVGA3D_D3D9_DMA_PATH_GPU_SURFACE;
            plan->mark_mipmap_dirty = true;
            plan->mark_surface_dirty = true;
            return true;
        }
        plan->execution = VMSVGA3D_D3D9_EXECUTION_CPU_ONLY;
        plan->path = VMSVGA3D_D3D9_DMA_PATH_CPU_SHADOW;
        if (transfer == SVGA3D_WRITE_HOST_VRAM) {
            plan->mark_mipmap_dirty = true;
            plan->mark_surface_dirty = true;
        }
        return true;
    }

    if (vmsvga3d_d3d9_transfer_buffer(surface)) {
        plan->execution = VMSVGA3D_D3D9_EXECUTION_CPU_ONLY;
        plan->path = VMSVGA3D_D3D9_DMA_PATH_BUFFER_SHADOW;
        if (transfer == SVGA3D_WRITE_HOST_VRAM) {
            plan->mark_mipmap_dirty = true;
            plan->mark_surface_dirty = true;
        }
        return true;
    }

    if (vmsvga3d_d3d9_transfer_volume(surface)) {
        plan->execution = VMSVGA3D_D3D9_EXECUTION_CPU_ONLY;
        plan->path = VMSVGA3D_D3D9_DMA_PATH_CPU_SHADOW;
        return true;
    }

    if (surface->resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE &&
        !vmsvga3d_d3d9_transfer_texture(surface)) {
        return false;
    }

    texture = vmsvga3d_d3d9_transfer_texture(surface);
    plan->execution = VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED;
    plan->path = VMSVGA3D_D3D9_DMA_PATH_GPU_SURFACE;
    plan->flush_surface = true;
    plan->use_bounce_surface = texture && surface->has_bounce;
    plan->lock_readonly = transfer == SVGA3D_READ_HOST_VRAM;
    plan->readback_render_target_first_box =
        transfer == SVGA3D_READ_HOST_VRAM && texture && surface->has_bounce &&
        first_box && (surface->surface_flags & SVGA3D_SURFACE_HINT_RENDERTARGET);
    plan->update_texture_after_write =
        transfer == SVGA3D_WRITE_HOST_VRAM && texture && surface->has_bounce;
    plan->track_after_update = plan->update_texture_after_write;

    return true;
}

bool vmsvga3d_d3d9_screen_blit_plan(
    const VMSVGA3DD3D9TransferSurface *surface, uint32_t destination_screen,
    bool scaling, uint32_t clip_count, VMSVGA3DD3D9ScreenBlitPlan *plan)
{
    bool source_2d;

    if (surface == NULL || plan == NULL) {
        return false;
    }

    memset(plan, 0, sizeof(*plan));

    plan->cpu_fallback_allowed = destination_screen == 0 && !scaling;
    plan->destination_screen = destination_screen;
    plan->source_face = 0;
    plan->source_mipmap = 0;
    plan->clip_count = clip_count;
    plan->clips_relative_to_destination = true;
    plan->no_clips_means_full_destination = true;
    plan->force_source_face0_mip0 = true;
    plan->require_accelerated_screen = true;
    plan->require_2d_source = true;
    plan->supports_scaling = true;
    plan->scaling = scaling;
    plan->filter = 1; /* D3DTEXF_POINT / VBox GL_NEAREST. */
    plan->fallback_to_dma_readback = plan->cpu_fallback_allowed;

    source_2d = (surface->surface_flags &
                 (SVGA3D_SURFACE_CUBEMAP | SVGA3D_SURFACE_VOLUME)) == 0;

    if (!source_2d ||
        surface->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE ||
        surface->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE ||
        surface->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_VERTEX_BUFFER ||
        surface->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_INDEX_BUFFER) {
        plan->execution = VMSVGA3D_D3D9_EXECUTION_CPU_ONLY;
        return true;
    }

    plan->execution = VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED;
    plan->create_source_texture = !surface->resident;
    plan->flush_source = surface->resident;
    plan->direct_scanout_blit = true;
    plan->track_source = surface->resident;
    plan->update_scanout = true;

    return true;
}

bool vmsvga3d_d3d9_screen_blit_copy_rect(
    const SVGA3dCopyRect *rect, VMSVGA3DD3D9Rect *source,
    VMSVGA3DD3D9Rect *destination)
{
    uint64_t source_right;
    uint64_t source_bottom;
    uint64_t destination_right;
    uint64_t destination_bottom;

    if (rect == NULL || source == NULL || destination == NULL) {
        return false;
    }

    source_right = (uint64_t)rect->srcx + rect->w;
    source_bottom = (uint64_t)rect->srcy + rect->h;
    destination_right = (uint64_t)rect->x + rect->w;
    destination_bottom = (uint64_t)rect->y + rect->h;

    if (source_right > INT32_MAX || source_bottom > INT32_MAX ||
        destination_right > INT32_MAX || destination_bottom > INT32_MAX) {
        return false;
    }

    source->left = (int32_t)rect->srcx;
    source->top = (int32_t)rect->srcy;
    source->right = (int32_t)source_right;
    source->bottom = (int32_t)source_bottom;
    destination->left = (int32_t)rect->x;
    destination->top = (int32_t)rect->y;
    destination->right = (int32_t)destination_right;
    destination->bottom = (int32_t)destination_bottom;

    return true;
}

bool vmsvga3d_d3d9_present_plan(
    const VMSVGA3DD3D9TransferSurface *surface, uint32_t rect_count,
    uint32_t screen_width, uint32_t screen_height,
    VMSVGA3DD3D9PresentPlan *plan)
{
    if (surface == NULL || plan == NULL || screen_width == 0 ||
        screen_height == 0) {
        return false;
    }

    memset(plan, 0, sizeof(*plan));

    plan->cpu_fallback_allowed = true;
    plan->destination_screen = 0;
    plan->source_face = 0;
    plan->source_mipmap = 0;
    plan->input_rect_count = rect_count;
    plan->effective_rect_count = rect_count != 0 ? rect_count : 1;
    plan->synthesize_full_screen_rect = rect_count == 0;

    if (plan->synthesize_full_screen_rect) {
        plan->full_screen_rect.x = 0;
        plan->full_screen_rect.y = 0;
        plan->full_screen_rect.w = screen_width;
        plan->full_screen_rect.h = screen_height;
        plan->full_screen_rect.srcx = 0;
        plan->full_screen_rect.srcy = 0;
    }

    /* VBox's legacy D3D9 SurfaceBlitToScreen callback returns
     * VERR_NOT_IMPLEMENTED.  Preserve its DMA readback as the fallback, but
     * prefer a direct GPU screen blit when the final runtime can provide one. */
    plan->legacy_d3d9_screen_blit_unimplemented = true;

    if (!vmsvga3d_d3d9_screen_blit_plan(surface, 0, false, 0,
                                        &plan->screen_blit)) {
        return false;
    }

    plan->prefer_direct_screen_blit =
        plan->screen_blit.execution == VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED;
    plan->use_surface_dma_readback = true;
    plan->transfer = SVGA3D_READ_HOST_VRAM;
    plan->one_dma_per_rect = true;
    plan->dma_first_box_each_rect = true;
    plan->update_screen_after_each_rect = true;

    if (!vmsvga3d_d3d9_dma_plan(surface, SVGA3D_READ_HOST_VRAM, true,
                                 &plan->dma)) {
        return false;
    }

    plan->execution = plan->prefer_direct_screen_blit
                          ? VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED
                          : plan->dma.execution;

    return true;
}

bool vmsvga3d_d3d9_present_dma_box(const SVGA3dCopyRect *rect,
                                     SVGA3dCopyBox *box)
{
    if (rect == NULL || box == NULL) {
        return false;
    }

    memset(box, 0, sizeof(*box));

    /* SurfaceDMA names its copy-box source after the guest image even for a
     * READ_HOST_VRAM transfer.  PRESENT therefore places the host source in
     * x/y and the screen destination in srcx/srcy, exactly as VBox does. */
    box->x = rect->srcx;
    box->y = rect->srcy;
    box->z = 0;
    box->w = rect->w;
    box->h = rect->h;
    box->d = 1;
    box->srcx = rect->x;
    box->srcy = rect->y;
    box->srcz = 0;

    return true;
}

bool vmsvga3d_d3d9_present_readback_plan(
    VMSVGA3DD3D9PresentReadbackPlan *plan)
{
    if (plan == NULL) {
        return false;
    }

    memset(plan, 0, sizeof(*plan));

    plan->execution = VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED;
    plan->cpu_fallback_allowed = true;
    plan->destination_screen = 0;
    plan->readback_last_presented_content = true;
    plan->write_cpu_framebuffer = true;
    plan->clip_to_screen = true;
    plan->update_screen = false;
    plan->cpu_fallback_is_noop = true;
    plan->unavailable_requires_cpu_coherent = true;

    return true;
}

bool vmsvga3d_d3d9_query_plan(SVGA3dQueryType type,
                               VMSVGA3DD3D9QueryPlan *plan)
{
    if (plan == NULL || type != SVGA3D_QUERYTYPE_OCCLUSION) {
        return false;
    }

    plan->query_type = 9;    /* D3DQUERYTYPE_OCCLUSION */
    plan->issue_begin = 2;   /* D3DISSUE_BEGIN */
    plan->issue_end = 1;     /* D3DISSUE_END */
    plan->getdata_flags = 1; /* D3DGETDATA_FLUSH */
    plan->result_size = sizeof(uint32_t);
    plan->wait_until_ready = true; /* Loop while GetData returns S_FALSE. */

    return true;
}

bool vmsvga3d_d3d9_primitive_type(SVGA3dPrimitiveType type,
                                   uint32_t primitive_count,
                                   uint32_t *d3d_primitive)
{
    if (d3d_primitive == NULL) {
        return false;
    }

    switch (type) {
    case SVGA3D_PRIMITIVE_TRIANGLELIST:
        *d3d_primitive = D3D9_PT_TRIANGLELIST;
        break;
    case SVGA3D_PRIMITIVE_POINTLIST:
        *d3d_primitive = D3D9_PT_POINTLIST;
        break;
    case SVGA3D_PRIMITIVE_LINELIST:
        *d3d_primitive = D3D9_PT_LINELIST;
        break;
    case SVGA3D_PRIMITIVE_LINESTRIP:
        *d3d_primitive = D3D9_PT_LINESTRIP;
        break;
    case SVGA3D_PRIMITIVE_TRIANGLESTRIP:
        *d3d_primitive = D3D9_PT_TRIANGLESTRIP;
        break;
    case SVGA3D_PRIMITIVE_TRIANGLEFAN:
        *d3d_primitive = D3D9_PT_TRIANGLEFAN;
        break;
    default:
        return false;
    }

    if (primitive_count == 1 &&
        (*d3d_primitive == D3D9_PT_TRIANGLESTRIP ||
         *d3d_primitive == D3D9_PT_TRIANGLEFAN)) {
        *d3d_primitive = D3D9_PT_TRIANGLELIST;
    }

    return true;
}

VMSVGA3DD3D9ShaderStage vmsvga3d_d3d9_shader_stage(SVGA3dShaderType type)
{
    switch (type) {
    case SVGA3D_SHADERTYPE_VS:
        return VMSVGA3D_D3D9_SHADER_STAGE_VERTEX;
    case SVGA3D_SHADERTYPE_PS:
        return VMSVGA3D_D3D9_SHADER_STAGE_PIXEL;
    default:
        return VMSVGA3D_D3D9_SHADER_STAGE_INVALID;
    }
}

VMSVGA3DD3D9ShaderConstTarget
vmsvga3d_d3d9_shader_const_target(SVGA3dShaderType type,
                                   SVGA3dShaderConstType ctype)
{
    if (type == SVGA3D_SHADERTYPE_VS) {
        switch (ctype) {
        case SVGA3D_CONST_TYPE_FLOAT:
            return VMSVGA3D_D3D9_CONST_TARGET_VS_FLOAT;
        case SVGA3D_CONST_TYPE_INT:
            return VMSVGA3D_D3D9_CONST_TARGET_VS_INT;
        case SVGA3D_CONST_TYPE_BOOL:
            return VMSVGA3D_D3D9_CONST_TARGET_VS_BOOL;
        default:
            return VMSVGA3D_D3D9_CONST_TARGET_INVALID;
        }
    }

    if (type == SVGA3D_SHADERTYPE_PS) {
        switch (ctype) {
        case SVGA3D_CONST_TYPE_FLOAT:
            return VMSVGA3D_D3D9_CONST_TARGET_PS_FLOAT;
        case SVGA3D_CONST_TYPE_INT:
            return VMSVGA3D_D3D9_CONST_TARGET_PS_INT;
        case SVGA3D_CONST_TYPE_BOOL:
            return VMSVGA3D_D3D9_CONST_TARGET_PS_BOOL;
        default:
            return VMSVGA3D_D3D9_CONST_TARGET_INVALID;
        }
    }

    return VMSVGA3D_D3D9_CONST_TARGET_INVALID;
}


#ifdef VMSVGA3D_D3D9_RUNTIME_INTEGRATION

/*
 * VGPU9 execution boundary.  The protocol/FIFO layer owns command parsing and
 * CPU fallback; D3D9-specific host realization stays here and talks to the
 * shared renderer through vmware_vga_dxvk.c.
 */

bool vmsvga3d_d3d9_runtime_surface_info(
    struct vmsvga_state_s *s, struct vmsvga3d_surface_s *surface,
    VMSVGA3DD3D9TransferSurface *info)
{
    const struct svga3d_surface_desc *desc;

    if (surface == NULL || info == NULL) {
        return false;
    }

    desc = svga3dsurface_get_desc(surface->format);
    if (desc->format != surface->format || desc->bytes_per_block == 0 ||
        desc->block_size.width == 0 || desc->block_size.height == 0 ||
        desc->block_size.depth == 0) {
        return false;
    }

    memset(info, 0, sizeof(*info));
    info->surface_flags =
        vmsvga3d_d3d9_normalize_surface_flags(surface->surface_flags,
                                               surface->format);

    info->block_width = desc->block_size.width;
    info->block_height = desc->block_size.height;
    info->block_depth = desc->block_size.depth;
    info->bytes_per_block = desc->bytes_per_block;
    (void)s;

    return vmsvga3d_dxvk_surface_info(surface->dxvk_surface, info);
}

static bool vmsvga3d_d3d9_transfer_surface_info(
    struct vmsvga_state_s *s, VMSVGA3DSurface *surface,
    VMSVGA3DD3D9TransferSurface *info)
{
    return vmsvga3d_d3d9_runtime_surface_info(s, surface, info);
}


static bool vmsvga3d_dxvk_resource_plan(
    struct vmsvga_state_s *s, VMSVGA3DSurface *surface,
    VMSVGA3DD3D9ResourceUse use, VMSVGA3DD3D9ResourcePlan *plan)
{
    VMSVGA3DD3D9SurfaceInfo info = { 0 };
    VMSVGA3DD3D9ResourceCaps caps = { 0 };
    bool plan_ok;

    if (s == NULL || surface == NULL || plan == NULL ||
        surface->mip_count == 0 || surface->mips == NULL ||
        surface->face[0].numMipLevels == 0 ||
        surface->storage_bytes > UINT32_MAX) {
        return false;
    }

    /* Native D3D9 has no texture-array resource type.  A cube texture is one
     * six-face cube whose LevelCount is the per-face mip count, not VMware's
     * flattened face x mip subresource count. */
    if ((surface->surface_flags & SVGA3D_SURFACE_CUBEMAP) != 0) {
        if (surface->array_elements != SVGA3D_MAX_SURFACE_FACES ||
            surface->mips[0].size.width != surface->mips[0].size.height ||
            surface->mips[0].size.depth != 1) {
            return false;
        }
    } else if (surface->array_elements != 1) {
        return false;
    }

    info.surface_flags = surface->surface_flags;
    info.format = surface->format;
    info.size = surface->mips[0].size;
    info.mip_levels = surface->face[0].numMipLevels;
    info.multisample_count = surface->multisample_count;
    info.autogen_filter = surface->autogen_filter;
    info.surface_bytes = (uint32_t)surface->storage_bytes;
    caps.supports_intz = vmsvga3d_dxvk_d3d9_supports_intz(s->dxvk);
    /* Opt-in (VMVGA_D3D9_EXTRA_CAPS=1): the three remaining capability bits
     * were never written, so vmsvga3d_d3d9_actual_format() rewrote UYVY,
     * YUY2 and A8B8G8R8 to A8R8G8B8 and the whole plan was rejected.  Each
     * bit is only set when DXVK's own CheckDeviceFormat reports support. */
    if (g_strcmp0(getenv("VMVGA_D3D9_EXTRA_CAPS"), "1") == 0) {
        caps.supports_uyvy = vmsvga3d_dxvk_d3d9_supports_uyvy(s->dxvk);
        caps.supports_yuy2 = vmsvga3d_dxvk_d3d9_supports_yuy2(s->dxvk);
        caps.supports_a8b8g8r8 = vmsvga3d_dxvk_d3d9_supports_a8b8g8r8(s->dxvk);
    }

    plan_ok = vmsvga3d_d3d9_resource_plan(&info, use, &caps, plan);
    if (!plan_ok || plan->needs_format_conversion || plan->has_emulated) {
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "D3D9-PLAN reject sid=%u svga_format=%u use=%u "
            "requested=0x%08x actual=0x%08x plan_ok=%u conversion=%u "
            "emulated=%u",
            surface->sid, (uint32_t)surface->format, (uint32_t)use,
            plan->requested_format, plan->actual_format, plan_ok ? 1u : 0u,
            plan->needs_format_conversion ? 1u : 0u,
            plan->has_emulated ? 1u : 0u);
        return false;
    }

    return true;
}

static bool vmsvga3d_dxvk_upload_image(VMSVGA3DDxvk *dxvk,
                                        VMSVGA3DDxvkSurface *dxvk_surface,
                                        uint32_t level,
                                        VMSVGA3DSurfaceImage *image)
{
    uint32_t planes;
    uint32_t rows;

    if (image == NULL || !vmsvga3d_surface_image_ensure_data(image) ||
        image->pitch == 0 || image->plane_size == 0 || image->data_size == 0 ||
        image->plane_size % image->pitch != 0 ||
        image->data_size % image->plane_size != 0) {
        return false;
    }

    rows = image->plane_size / image->pitch;
    planes = image->data_size / image->plane_size;
    if (rows == 0 || planes == 0) {
        return false;
    }

    return vmsvga3d_dxvk_surface_upload_level(
        dxvk, dxvk_surface, level, image->data, image->pitch, rows,
        planes, image->plane_size);
}

static bool vmsvga3d_dxvk_readback_image(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *dxvk_surface, uint32_t level,
    VMSVGA3DSurfaceImage *image)
{
    uint32_t rows;

    if (image == NULL || !vmsvga3d_surface_image_ensure_data(image) ||
        image->pitch == 0 || image->plane_size == 0 || image->size.depth != 1 ||
        image->plane_size % image->pitch != 0) {
        return false;
    }

    rows = image->plane_size / image->pitch;

    return vmsvga3d_dxvk_surface_readback_level(
        dxvk, dxvk_surface, level, image->data, image->pitch, rows);
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_upload_surface_image(
    struct vmsvga_state_s *s, VMSVGA3DSurface *surface,
    VMSVGA3DSurfaceImage *image, uint32_t level, uint32_t offset,
    uint32_t size)
{
    VMSVGA3DD3D9TransferSurface info;

    if (s == NULL || surface == NULL || image == NULL ||
        !vmsvga3d_dxvk_ready(s->dxvk) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, surface, &info) ||
        !info.resident) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (surface->dxvk_surface == NULL || level >= surface->mip_count ||
        !vmsvga3d_surface_image_ensure_data(image) ||
        offset > image->data_size || size > image->data_size - offset) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    if (vmsvga3d_d3d9_transfer_buffer(&info)) {
        if (level != 0 || size == 0 ||
            !vmsvga3d_dxvk_surface_upload_buffer_range(
                s->dxvk, surface->dxvk_surface, offset, image->data + offset,
                size)) {
            return VMSVGA3D_D3D9_ACCEL_FAILED;
        }
        return VMSVGA3D_D3D9_ACCEL_COMPLETE;
    }

    if (info.resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE &&
        info.resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE &&
        info.resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE &&
        info.resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    if (!vmsvga3d_dxvk_upload_image(s->dxvk, surface->dxvk_surface, level,
                                    image)) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    return VMSVGA3D_D3D9_ACCEL_COMPLETE;
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_readback_surface_image(
    struct vmsvga_state_s *s, VMSVGA3DSurface *surface,
    VMSVGA3DSurfaceImage *image, uint32_t level)
{
    VMSVGA3DD3D9TransferSurface info;

    if (s == NULL || surface == NULL || image == NULL ||
        !vmsvga3d_dxvk_ready(s->dxvk) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, surface, &info) ||
        !info.resident) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (surface->dxvk_surface == NULL || level >= surface->mip_count ||
        !vmsvga3d_surface_image_ensure_data(image)) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    /* D3D9 vertex and index buffers are input-only in this backend.  Every
     * mutation originates in the CPU shadow and is uploaded explicitly, so
     * there is no newer GPU copy to read back. */
    if (vmsvga3d_d3d9_transfer_buffer(&info)) {
        return level == 0 ? VMSVGA3D_D3D9_ACCEL_COMPLETE
                          : VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    /* Planar/packed YUV surfaces (NV12/YV12/YUY2/UYVY) are uploaded one-way
     * through DXVK D3D9's format converter and are never D3D9 render targets.
     * Calling LockRect(READONLY) on them logs "Reading back ... is not
     * supported" and submits a broken copy that crashes MoltenVK's
     * MVKCmdBufferImageCopy::encode with a NULL dereference at +0x20.
     * Every guest write already resides in the canonical CPU shadow image. */
    if ((surface->format == SVGA3D_NV12 || surface->format == SVGA3D_YV12 ||
         surface->format == SVGA3D_YUY2 || surface->format == SVGA3D_UYVY) &&
        (surface->surface_flags & SVGA3D_SURFACE_HINT_RENDERTARGET) == 0) {
        return VMSVGA3D_D3D9_ACCEL_COMPLETE;
    }

    if (!vmsvga3d_dxvk_readback_image(s->dxvk, surface->dxvk_surface, level,
                                      image)) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    return VMSVGA3D_D3D9_ACCEL_COMPLETE;
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_readback_surface_rects(
    struct vmsvga_state_s *s, VMSVGA3DSurface *surface,
    VMSVGA3DSurfaceImage *image, uint32_t level, const SVGA3dRect *rects,
    uint32_t rect_count, uint32_t bytes_per_pixel, uint8_t *secondary_data,
    uint32_t secondary_row_pitch, uint32_t secondary_data_size)
{
    VMSVGA3DD3D9TransferSurface info;
    VMSVGA3DD3D9Rect *d3d_rects;
    uint32_t i;
    bool success;

    if (s == NULL || surface == NULL || image == NULL || rects == NULL ||
        rect_count == 0 || bytes_per_pixel == 0 ||
        !vmsvga3d_dxvk_ready(s->dxvk) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, surface, &info) ||
        !info.resident) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (surface->dxvk_surface == NULL || surface->multisample_count > 1 ||
        level >= surface->mip_count ||
        !vmsvga3d_surface_image_ensure_data(image) ||
        image->pitch == 0 || image->data_size == 0 || image->size.depth != 1 ||
        info.block_width != 1 || info.block_height != 1 ||
        info.block_depth != 1 || info.bytes_per_block != bytes_per_pixel) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    d3d_rects = g_try_new(VMSVGA3DD3D9Rect, rect_count);
    if (d3d_rects == NULL) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    for (i = 0; i < rect_count; i++) {
        uint64_t right = (uint64_t)rects[i].x + rects[i].w;
        uint64_t bottom = (uint64_t)rects[i].y + rects[i].h;

        if (rects[i].w == 0 || rects[i].h == 0 ||
            rects[i].x > INT32_MAX || rects[i].y > INT32_MAX ||
            right > INT32_MAX || bottom > INT32_MAX ||
            right > image->size.width || bottom > image->size.height) {
            g_free(d3d_rects);
            return VMSVGA3D_D3D9_ACCEL_FAILED;
        }
        vmsvga3d_d3d9_rect(&rects[i], &d3d_rects[i]);
    }

    success = vmsvga3d_dxvk_surface_readback_rects(
        s->dxvk, surface->dxvk_surface, level, d3d_rects, rect_count,
        image->size.width, image->size.height, image->data, bytes_per_pixel,
        image->pitch, image->data_size, secondary_data, secondary_row_pitch,
        secondary_data_size);
    g_free(d3d_rects);

    return success ? VMSVGA3D_D3D9_ACCEL_COMPLETE :
                     VMSVGA3D_D3D9_ACCEL_FAILED;
}

static bool vmsvga3d_surface_shadow_zero(const VMSVGA3DSurface *surface)
{
    uint32_t level;

    if (surface == NULL || surface->mips == NULL || surface->mip_count == 0) {
        return false;
    }

    for (level = 0; level < surface->mip_count; level++) {
        const VMSVGA3DSurfaceImage *image = &surface->mips[level];
        uint32_t i;

        if (image->data_size == 0) {
            return false;
        }
        if (image->data == NULL) {
            continue;
        }
        for (i = 0; i < image->data_size; i++) {
            if (image->data[i] != 0) {
                return false;
            }
        }
    }

    return true;
}

static bool vmsvga3d_dxvk_initialize_msaa_zero_color(
    struct vmsvga_state_s *s, VMSVGA3DSurface *surface)
{
    VMSVGA3DDxvkSurface *targets[8] = { 0 };
    uint32_t levels[8] = { 0 };
    VMSVGA3DD3D9Rect scissor;

    if (s == NULL || surface == NULL || surface->dxvk_surface == NULL ||
        surface->multisample_count <= 1 || surface->mips == NULL ||
        surface->mip_count == 0 ||
        surface->mips[0].size.width > INT32_MAX ||
        surface->mips[0].size.height > INT32_MAX ||
        !vmsvga3d_surface_shadow_zero(surface)) {
        return false;
    }

    targets[0] = surface->dxvk_surface;
    scissor.left = 0;
    scissor.top = 0;
    scissor.right = (int32_t)surface->mips[0].size.width;
    scissor.bottom = (int32_t)surface->mips[0].size.height;

    if (!vmsvga3d_dxvk_clear(
            s->dxvk, targets, levels, NULL, 0, NULL, 0, &scissor,
            D3D9_CLEAR_TARGET, 0, 0.0f, 0)) {
        return false;
    }

    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "D3D9-MSAA sid=%u samples=%u init=zero-shadow result=OK",
        surface->sid, surface->multisample_count);
    return true;
}

static void vmsvga3d_legacy_surface_bindings_dirty(
    struct vmsvga_state_s *s, uint32_t sid)
{
    struct vmsvga3d_state_s *state;
    uint32_t cid;

    if (s == NULL || (state = s->svga3d) == NULL ||
        sid >= SVGA3D_MAX_SURFACE_IDS) {
        return;
    }

    for (cid = 0; cid < SVGA3D_MAX_CONTEXT_IDS; cid++) {
        VMSVGA3DContext *context = state->contexts[cid];
        uint32_t i;

        if (context == NULL) {
            continue;
        }

        for (i = 0; i < VMSVGA3D_MAX_SAMPLERS; i++) {
            VMSVGA3DStateValue *binding =
                &context->texture_state[i][SVGA3D_TS_BIND_TEXTURE];

            if (binding->valid && binding->value == sid) {
                context->legacy_texture_state_dirty[i] |=
                    UINT64_C(1) << SVGA3D_TS_BIND_TEXTURE;
                context->legacy_pipeline_dirty |=
                    VMSVGA3D_LEGACY_PIPELINE_DIRTY_TEXTURES;
            }
        }

        for (i = 0; i < SVGA3D_RT_MAX; i++) {
            if (context->render_targets[i].sid == sid) {
                context->legacy_target_dirty |= UINT32_C(1) << i;
                context->legacy_pipeline_dirty |=
                    VMSVGA3D_LEGACY_PIPELINE_DIRTY_TARGETS;
                if (i >= SVGA3D_RT_COLOR0 && i <= SVGA3D_RT_COLOR3) {
                    context->legacy_viewport_dirty = true;
                    context->legacy_scissor_dirty = true;
                    context->legacy_pipeline_dirty |=
                        VMSVGA3D_LEGACY_PIPELINE_DIRTY_FIXED;
                }
            }
        }
    }
}

/* Every eviction is logged (rate-limited, always on: evictions are rare) with
 * its call site.  VMVGA_PRESERVE_GPU_CONTENT=1 reads the resident D3D9
 * contents back into the CPU shadow first: the shadow is not kept in sync
 * with GPU rendering, so evicting and later re-materialising from it
 * replaced DWM's GPU-rendered window/caption content with stale pixels. */
static void vmsvga3d_legacy_surface_evict_at(struct vmsvga_state_s *s,
                                              VMSVGA3DSurface *surface,
                                              const char *file, int line)
{
    static int preserve = -1;
    static unsigned long events;
    VMSVGA3DD3D9TransferSurface info = { 0 };
    bool resident;
    uint32_t level;
    uint32_t saved = 0;

    if (surface == NULL || surface->dxvk_surface == NULL) {
        return;
    }

    if (preserve < 0) {
        preserve = g_strcmp0(getenv("VMVGA_PRESERVE_GPU_CONTENT"), "1") == 0;
    }
    resident = vmsvga3d_d3d9_transfer_surface_info(s, surface, &info) &&
               info.resident;
    if (preserve && resident) {
        for (level = 0; level < surface->mip_count; level++) {
            if (vmsvga3d_dxvk_readback_image(s->dxvk, surface->dxvk_surface,
                                             level, &surface->mips[level])) {
                saved++;
            }
        }
    }
    events++;
    if (events <= 200 || events % 500 == 0) {
        const char *base = strrchr(file, '/');

        fprintf(stderr,
                "VMVGA-EVICT n=%lu site=%s:%d sid=%u format=%u %ux%u mips=%u "
                "resident=%u usage=0x%x preserved=%u/%u\n",
                events, base ? base + 1 : file, line, surface->sid,
                surface->format,
                surface->mip_count ? surface->mips[0].size.width : 0,
                surface->mip_count ? surface->mips[0].size.height : 0,
                surface->mip_count, resident, info.usage, saved,
                preserve && resident ? surface->mip_count : 0);
    }

    vmsvga3d_legacy_surface_bindings_dirty(s, surface->sid);
    vmsvga3d_dxvk_surface_evict(surface->dxvk_surface);
}

static void vmsvga3d_dxvk_sync_surface_from_cpu(struct vmsvga_state_s *s,
                                                VMSVGA3DSurface *surface)
{
    VMSVGA3DD3D9TransferSurface info;
    uint32_t level;

    if (s == NULL || surface == NULL || surface->dxvk_surface == NULL ||
        !vmsvga3d_dxvk_ready(s->dxvk) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, surface, &info) ||
        !info.resident) {
        return;
    }

    if (info.resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE ||
        info.resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE ||
        info.resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE) {
        for (level = 0; level < surface->mip_count; level++) {
            if ((info.usage & D3D9_USAGE_RENDERTARGET) != 0 &&
                surface->mips[level].data == NULL) {
                continue;
            }
            if (!vmsvga3d_dxvk_upload_image(s->dxvk, surface->dxvk_surface, level,
                                            &surface->mips[level])) {
                vmsvga3d_legacy_surface_evict(s, surface);
                return;
            }
        }
        return;
    }

    /* Vertex/index buffers: the CPU shadow is authoritative (only the guest
     * writes buffers), so upload in place with DISCARD instead of evicting.
     * Evicting destroyed and re-created DWM's dynamic vertex buffer on every
     * frame.  VMVGA_BUFFER_EVICT=1 restores the old behaviour. */
    if ((info.resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_VERTEX_BUFFER ||
         info.resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_INDEX_BUFFER) &&
        surface->mip_count == 1 &&
        vmsvga3d_surface_image_ensure_data(&surface->mips[0]) &&
        g_strcmp0(getenv("VMVGA_BUFFER_EVICT"), "1") != 0 &&
        vmsvga3d_dxvk_surface_upload_buffer(
            s->dxvk, surface->dxvk_surface, surface->mips[0].data,
            (uint32_t)MIN(surface->storage_bytes,
                          (size_t)surface->mips[0].data_size))) {
        return;
    }

    if (info.resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE &&
        surface->mip_count == 1) {
        if ((info.usage & D3D9_USAGE_RENDERTARGET) != 0 &&
            surface->mips[0].data == NULL) {
            return;
        }
        if (vmsvga3d_dxvk_upload_image(s->dxvk, surface->dxvk_surface, 0,
                                       &surface->mips[0])) {
            return;
        }
    }

    vmsvga3d_legacy_surface_evict(s, surface);
}

static void vmsvga3d_dxvk_sync_clear_targets_from_cpu(
    struct vmsvga_state_s *s, uint32_t cid, SVGA3dClearFlag clear_flags)
{
    VMSVGA3DContext *context = vmsvga3d_context(s, cid);
    uint32_t type;

    if (context == NULL || s->svga3d == NULL) {
        return;
    }

    if (clear_flags & SVGA3D_CLEAR_COLOR) {
        for (type = SVGA3D_RT_COLOR0; type <= SVGA3D_RT_COLOR7; type++) {
            uint32_t sid = context->render_targets[type].sid;

            if (sid != SVGA3D_INVALID_ID && sid < SVGA3D_MAX_SURFACE_IDS) {
                vmsvga3d_dxvk_sync_surface_from_cpu(s, s->svga3d->surfaces[sid]);
            }
        }
    }

    if (clear_flags & SVGA3D_CLEAR_DEPTH) {
        uint32_t sid = context->render_targets[SVGA3D_RT_DEPTH].sid;

        if (sid != SVGA3D_INVALID_ID && sid < SVGA3D_MAX_SURFACE_IDS) {
            vmsvga3d_dxvk_sync_surface_from_cpu(s, s->svga3d->surfaces[sid]);
        }
    }

    if (clear_flags & SVGA3D_CLEAR_STENCIL) {
        uint32_t sid = context->render_targets[SVGA3D_RT_STENCIL].sid;

        if (sid != SVGA3D_INVALID_ID && sid < SVGA3D_MAX_SURFACE_IDS &&
            (!(clear_flags & SVGA3D_CLEAR_DEPTH) ||
             sid != context->render_targets[SVGA3D_RT_DEPTH].sid)) {
            vmsvga3d_dxvk_sync_surface_from_cpu(s, s->svga3d->surfaces[sid]);
        }
    }
}

static bool vmsvga3d_dxvk_handoff_d3d11_to_shadow(
    struct vmsvga_state_s *s, VMSVGA3DSurface *surface)
{
    uint32_t subresource;
    int64_t start_us;
    bool result = false;

    if (s == NULL || surface == NULL || surface->dxvk_surface == NULL ||
        !vmsvga3d_dxvk_d3d11_surface_resident(surface->dxvk_surface)) {
        return true;
    }

    s->perf.handoff_d3d11_to_shadow++;
    start_us = g_get_monotonic_time();

    if (s->svga3d != NULL &&
        s->svga3d->active_screen_target_sid == surface->sid) {
        s->perf.quiesce_reason_handoff_d3d11++;
    }
    if (s->svga3d != NULL &&
        s->svga3d->active_screen_target_sid == surface->sid &&
        !vmsvga3d_screen_target_quiesce_live(s)) {
        goto out;
    }

    if (surface->mips == NULL) {
        goto out;
    }

    if (vmsvga3d_dxvk_surface_authoritative_backend(
            surface->dxvk_surface, true) == VMSVGA3D_DXVK_BACKEND_D3D9) {
        for (subresource = 0; subresource < surface->mip_count; subresource++) {
            if (vmsvga3d_d3d9_runtime_readback_surface_image(
                    s, surface, &surface->mips[subresource], subresource) !=
                VMSVGA3D_D3D9_ACCEL_COMPLETE) {
                goto out;
            }
        }
    } else {
        for (subresource = 0; subresource < surface->mip_count; subresource++) {
            if (!vmsvga3d_d3d11_readback_shadow_image(
                    s, surface, &surface->mips[subresource], subresource)) {
                VMVGA_TRACE_LOCAL(
                    VMVGA_TRACE_3D,
                    "COHERENCE op=handoff sid=%u from=d3d11 to=d3d9 sub=%u result=FAIL",
                    surface->sid, subresource);
                goto out;
            }
        }
    }

    if (s->svga3d != NULL &&
        s->svga3d->active_dx_context_id != SVGA3D_INVALID_ID &&
        s->svga3d->active_dx_context_id < SVGA3D_MAX_CONTEXT_IDS) {
        VMSVGA3DDXContext *dx_ctx =
            vmsvga3d_dx_context(s, s->svga3d->active_dx_context_id);
        if (dx_ctx != NULL) {
            dx_ctx->renderer_dirty |= VMSVGA3D_DX_CTX_F_STATE_ALL;
        }
    }
    vmsvga3d_legacy_surface_evict(s, surface);
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "COHERENCE op=handoff sid=%u from=d3d11 to=d3d9 subresources=%u result=OK",
        surface->sid, surface->mip_count);
    result = true;

out:
    s->perf.handoff_d3d11_to_shadow_us +=
        g_get_monotonic_time() - start_us;
    return result;
}

/* VMVGA_PRESERVE_ON_RECREATE=1: switching a resident surface to an
 * incompatible use (texture <-> render target) evicts its D3D9 resource and
 * re-creates it from the CPU shadow.  The shadow is not kept in sync with
 * GPU writes (draws, GPU SURFACE_COPY/StretchRect), so whatever the GPU put
 * there - DWM's caption/glow caches, D3D app frames - was replaced by stale
 * pixels.  Read every level back into the shadow before the eviction. */
static bool vmsvga3d_preserve_before_recreate(
    struct vmsvga_state_s *s, VMSVGA3DSurface *surface,
    VMSVGA3DD3D9ResourceUse use, const VMSVGA3DD3D9TransferSurface *before)
{
    static int enabled = -1;
    static unsigned long events;
    uint32_t level;
    uint32_t ok = 0;

    if (enabled < 0) {
        const char *value = getenv("VMVGA_PRESERVE_ON_RECREATE");

        enabled = value == NULL || g_strcmp0(value, "0") != 0;
        if (enabled) {
            fprintf(stderr, "VMVGA-PRESERVE-ON-RECREATE enabled\n");
        }
    }
    if (!enabled || surface->dxvk_surface == NULL) {
        return true;
    }

    for (level = 0; level < surface->mip_count; level++) {
        VMSVGA3DContentOwner owner = surface->mips[level].content_owner;

        if (owner != VMSVGA3D_CONTENT_D3D9 &&
            owner != VMSVGA3D_CONTENT_D3D11 &&
            owner != VMSVGA3D_CONTENT_SYNCHRONIZED) {
            continue;
        }
        vmsvga3d_transition_capture_get()->preserve_attempts++;
        vmsvga3d_transition_dump(surface, level, "recreate-before");
        if (vmsvga3d_dxvk_readback_image(s->dxvk, surface->dxvk_surface,
                                         level, &surface->mips[level])) {
            ok++;
            vmsvga3d_content_set(surface, level,
                                 VMSVGA3D_CONTENT_SYNCHRONIZED,
                                 "recreate-readback");
            vmsvga3d_transition_dump(surface, level, "recreate-preserved");
        } else {
            vmsvga3d_transition_capture_get()->preserve_failures++;
            fprintf(stderr,
                    "VMVGA-RECREATE-PRESERVE sid=%u sub=%u use=%u result=FAIL\n",
                    surface->sid, level, (unsigned)use);
            return false;
        }
    }

    events++;
    if (events <= 64 || events % 256 == 0) {
        fprintf(stderr,
                "VMVGA-RECREATE n=%lu sid=%u use=%u from-type=%u "
                "from-usage=0x%x format=%u %ux%u mips=%u readback=%u/%u\n",
                events, surface->sid, (unsigned)use,
                (unsigned)before->resource_type, before->usage,
                surface->format,
                surface->mip_count ? surface->mips[0].size.width : 0,
                surface->mip_count ? surface->mips[0].size.height : 0,
                surface->mip_count, ok, surface->mip_count);
    }
    return true;
}

static bool vmsvga3d_surface_cross_api_gpu_eligible(
    const VMSVGA3DSurface *surface)
{
    const struct svga3d_surface_desc *desc;

    if (surface == NULL || surface->dxvk_surface == NULL ||
        surface->format == SVGA3D_BUFFER ||
        surface->multisample_count > 1 ||
        surface->array_elements != 1 ||
        surface->mip_count == 0 || surface->mips == NULL ||
        surface->mips[0].size.depth != 1 ||
        (surface->surface_flags &
         (SVGA3D_SURFACE_1D | SVGA3D_SURFACE_VOLUME |
          SVGA3D_SURFACE_CUBEMAP)) != 0) {
        return false;
    }

    desc = svga3dsurface_get_desc(surface->format);
    if (desc == NULL ||
        (desc->block_desc &
         (SVGA3DBLOCKDESC_DEPTH | SVGA3DBLOCKDESC_STENCIL)) != 0) {
        return false;
    }

    return true;
}

static bool vmsvga3d_dxvk_d3d9_plan_compatible(
    VMSVGA3DD3D9ResourceUse use, const VMSVGA3DD3D9TransferSurface *before,
    const VMSVGA3DD3D9ResourcePlan *plan)
{
    if (before == NULL || plan == NULL || !before->resident) {
        return false;
    }

    switch (use) {
    case VMSVGA3D_D3D9_RESOURCE_USE_TEXTURE:
        switch (plan->primary.resource_type) {
        case D3D9_RTYPE_TEXTURE:
            return before->resource_type ==
                   VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE;
        case D3D9_RTYPE_CUBE_TEXTURE:
            return before->resource_type ==
                   VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE;
        case D3D9_RTYPE_VOLUME_TEXTURE:
            return before->resource_type ==
                   VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE;
        default:
            return false;
        }
    case VMSVGA3D_D3D9_RESOURCE_USE_COLOR_TARGET:
        return (before->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE ||
                before->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE) &&
               (before->usage & D3D9_USAGE_RENDERTARGET) != 0;
    case VMSVGA3D_D3D9_RESOURCE_USE_DEPTH_TARGET:
        if (plan->primary.resource_type == D3D9_RTYPE_TEXTURE) {
            return (before->resource_type ==
                        VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE &&
                    before->format == plan->primary.format &&
                    (before->usage & D3D9_USAGE_DEPTHSTENCIL) != 0) ||
                   (plan->has_surface_fallback &&
                    plan->surface_fallback.valid &&
                    before->resource_type ==
                        VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE &&
                    before->format == plan->surface_fallback.format &&
                    (before->usage & D3D9_USAGE_DEPTHSTENCIL) != 0);
        }
        return before->resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE &&
               before->format == plan->primary.format &&
               (before->usage & D3D9_USAGE_DEPTHSTENCIL) != 0;
    default:
        return false;
    }
}

static bool vmsvga3d_dxvk_materialize_surface(
    struct vmsvga_state_s *s, VMSVGA3DSurface *surface,
    VMSVGA3DD3D9ResourceUse use, bool upload_cpu)
{
    VMSVGA3DD3D9ResourcePlan plan;
    VMSVGA3DD3D9TransferSurface before = { 0 };
    VMSVGA3DD3D9TransferSurface info;
    bool compatible = false;

    if (s == NULL || surface == NULL || surface->dxvk_surface == NULL) {
        return false;
    }

    /*
     * Cross-API GPU-to-GPU fast path (Win7 Aero D3D9Ex <-> D3D11 shared
     * surfaces): keep D3D11 and D3D9 co-resident and synchronize in VRAM via
     * same-MTLDevice Metal blit instead of per-frame CPU readback + eviction.
     */
    if (vmsvga3d_dxvk_d3d11_surface_resident(surface->dxvk_surface) &&
        vmsvga3d_dxvk_cross_api_gpu_sync_enabled() &&
        vmsvga3d_surface_cross_api_gpu_eligible(surface) &&
        vmsvga3d_d3d9_transfer_surface_info(s, surface, &before) &&
        vmsvga3d_dxvk_resource_plan(s, surface, use, &plan)) {
        bool need_sync = vmsvga3d_dxvk_surface_needs_d3d11_to_d3d9_sync(
            surface->dxvk_surface);

        compatible = vmsvga3d_dxvk_d3d9_plan_compatible(use, &before, &plan);
        if (before.resident && compatible) {
            if (!need_sync) {
                s->perf.cross_api_d3d9_hit++;
                return true;
            }
            if (s->svga3d != NULL &&
                s->svga3d->active_screen_target_sid == surface->sid) {
                if (!vmsvga3d_screen_target_quiesce_live(s)) {
                    return false;
                }
            }
            {
                int64_t t0 = g_get_monotonic_time();

                if (vmsvga3d_dxvk_cross_api_sync_d3d11_to_d3d9(
                        s->dxvk, surface->dxvk_surface)) {
                    s->perf.cross_api_gpu_d3d11_to_d3d9++;
                    s->perf.cross_api_gpu_d3d11_to_d3d9_us +=
                        g_get_monotonic_time() - t0;
                    return true;
                }
            }
        } else {
            bool preserve_ok = true;

            if (before.resident && !compatible) {
                /* If D3D9 currently holds newer writes than D3D11, copy them
                 * into D3D11 first so recreating D3D9 does not lose them. */
                if (!need_sync &&
                    vmsvga3d_dxvk_surface_needs_d3d9_to_d3d11_sync(
                        surface->dxvk_surface)) {
                    preserve_ok = vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(
                        s->dxvk, surface->dxvk_surface);
                }
                if (preserve_ok) {
                    vmsvga3d_legacy_surface_bindings_dirty(s, surface->sid);
                }
            }
            if (preserve_ok &&
                (s->svga3d == NULL ||
                 s->svga3d->active_screen_target_sid != surface->sid ||
                 vmsvga3d_screen_target_quiesce_live(s)) &&
                vmsvga3d_dxvk_surface_materialize(s->dxvk,
                                                  surface->dxvk_surface,
                                                  &plan)) {
                int64_t t0 = g_get_monotonic_time();

                if (vmsvga3d_dxvk_cross_api_sync_d3d11_to_d3d9(
                        s->dxvk, surface->dxvk_surface)) {
                    s->perf.cross_api_gpu_d3d11_to_d3d9++;
                    s->perf.cross_api_gpu_d3d11_to_d3d9_us +=
                        g_get_monotonic_time() - t0;
                    for (uint32_t level = 0; level < surface->mip_count;
                         level++) {
                        vmsvga3d_content_set(surface, level,
                                             VMSVGA3D_CONTENT_D3D9,
                                             "cross-api-gpu-sync");
                    }
                    return true;
                }
                /* Metal GPU copy unsupported for this surface; drop the newly
                 * created D3D9 shell and fall back cleanly to CPU shadow. */
                vmsvga3d_dxvk_surface_evict_d3d9_only(surface->dxvk_surface);
            }
        }
    }

    if (!vmsvga3d_dxvk_handoff_d3d11_to_shadow(s, surface) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, surface, &before) ||
        !vmsvga3d_dxvk_resource_plan(s, surface, use, &plan)) {
        return false;
    }

    compatible = vmsvga3d_dxvk_d3d9_plan_compatible(use, &before, &plan);

    if (before.resident && !compatible) {
        vmsvga3d_legacy_surface_bindings_dirty(s, surface->sid);
        if (!vmsvga3d_preserve_before_recreate(s, surface, use, &before)) {
            return false;
        }
    }

    if (!vmsvga3d_dxvk_surface_materialize(s->dxvk, surface->dxvk_surface,
                                           &plan) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, surface, &info) ||
        !info.resident) {
        return false;
    }

    if (upload_cpu && (!before.resident || !compatible)) {
        bool native_depth_fallback =
            use == VMSVGA3D_D3D9_RESOURCE_USE_DEPTH_TARGET &&
            plan.has_surface_fallback && plan.surface_fallback.valid &&
            info.resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE &&
            info.format == plan.surface_fallback.format &&
            (info.usage & D3D9_USAGE_DEPTHSTENCIL) != 0;

        if (native_depth_fallback) {
            return true;
        }
        if (surface->multisample_count > 1 &&
            use == VMSVGA3D_D3D9_RESOURCE_USE_COLOR_TARGET &&
            !info.has_bounce) {
            if (vmsvga3d_dxvk_initialize_msaa_zero_color(s, surface)) {
                return true;
            }
            VMVGA_TRACE_LOCAL(
                VMVGA_TRACE_3D,
                "D3D9-MSAA sid=%u samples=%u init=cpu-shadow "
                "result=UNSUPPORTED",
                surface->sid, surface->multisample_count);
        }
        vmsvga3d_dxvk_sync_surface_from_cpu(s, surface);
        if (!vmsvga3d_d3d9_transfer_surface_info(s, surface, &info) ||
            !info.resident) {
            return false;
        }
    }

    for (uint32_t level = 0; level < surface->mip_count; level++) {
        vmsvga3d_content_set(surface, level,
                             VMSVGA3D_CONTENT_SYNCHRONIZED,
                             "materialize-upload");
    }

    return true;
}

static bool vmsvga3d_dxvk_materialize_texture(struct vmsvga_state_s *s,
                                               VMSVGA3DSurface *surface)
{
    return vmsvga3d_dxvk_materialize_surface(
        s, surface, VMSVGA3D_D3D9_RESOURCE_USE_TEXTURE, true);
}

static bool vmsvga3d_dxvk_materialize_buffer(
    struct vmsvga_state_s *s, VMSVGA3DSurface *surface,
    VMSVGA3DD3D9ResourceUse use, uint32_t index_width)
{
    VMSVGA3DD3D9SurfaceInfo info = { 0 };
    VMSVGA3DD3D9ResourceCaps caps = { 0 };
    VMSVGA3DD3D9ResourcePlan plan;
    VMSVGA3DD3D9TransferSurface before = { 0 };
    bool compatible = false;
    bool index_buffer;
    uint32_t native_format;

    if (s == NULL || surface == NULL || surface->dxvk_surface == NULL ||
        surface->storage_bytes == 0 || surface->storage_bytes > UINT32_MAX ||
        (use != VMSVGA3D_D3D9_RESOURCE_USE_VERTEX_BUFFER &&
         use != VMSVGA3D_D3D9_RESOURCE_USE_INDEX_BUFFER)) {
        return false;
    }

    index_buffer = use == VMSVGA3D_D3D9_RESOURCE_USE_INDEX_BUFFER;
    if (index_buffer && index_width != sizeof(uint16_t) &&
        index_width != sizeof(uint32_t)) {
        return false;
    }
    native_format = index_buffer ? vmsvga3d_d3d9_index_format(index_width) : 0;

    /* The overwhelmingly common draw path already has the requested native
     * D3D9 buffer resident.  Check that directly before walking the D3D11
     * handoff, CPU shadow, resource-plan and materialization machinery.
     * Resident buffer writes are uploaded in place; CPU-only fallback writes
     * evict the resource, so a compatible resident buffer is authoritative. */
    if (vmsvga3d_dxvk_d3d9_buffer_compatible(
            surface->dxvk_surface, index_buffer,
            (uint32_t)surface->storage_bytes, native_format)) {
        return true;
    }

    if (!vmsvga3d_dxvk_handoff_d3d11_to_shadow(s, surface) ||
        surface->mip_count != 1 || surface->mips == NULL ||
        !vmsvga3d_surface_image_ensure_data(&surface->mips[0]) ||
        surface->mips[0].data_size < surface->storage_bytes ||
        !vmsvga3d_d3d9_transfer_surface_info(s, surface, &before)) {
        return false;
    }

    info.surface_flags = surface->surface_flags;
    info.format = surface->format;
    info.size = surface->mips[0].size;
    info.mip_levels = 1;
    info.multisample_count = surface->multisample_count;
    info.autogen_filter = surface->autogen_filter;
    info.surface_bytes = (uint32_t)surface->storage_bytes;
    info.index_width = index_width;

    if (!vmsvga3d_d3d9_resource_plan(&info, use, &caps, &plan)) {
        return false;
    }

    if (before.resident) {
        if (use == VMSVGA3D_D3D9_RESOURCE_USE_VERTEX_BUFFER) {
            compatible = before.resource_type ==
                         VMSVGA3D_D3D9_HOST_RESOURCE_VERTEX_BUFFER;
        } else {
            compatible = before.resource_type ==
                             VMSVGA3D_D3D9_HOST_RESOURCE_INDEX_BUFFER &&
                         before.format == plan.primary.format;
        }
    }

    if (!vmsvga3d_dxvk_surface_materialize(s->dxvk, surface->dxvk_surface,
                                           &plan)) {
        return false;
    }

    /* A compatible resident D3D9 buffer already contains the authoritative
     * contents. Guest writes update resident buffers explicitly, while CPU-only
     * fallback writes evict them before the next draw. Re-uploading the full
     * CPU shadow here would therefore discard/rename an unchanged dynamic
     * buffer on every draw. */
    if (compatible) {
        return true;
    }

    if (!vmsvga3d_dxvk_surface_upload_buffer(
            s->dxvk, surface->dxvk_surface, surface->mips[0].data,
            (uint32_t)surface->storage_bytes)) {
        /* Do not leave a newly materialized but uninitialized buffer resident;
         * the next draw must recreate it from the authoritative CPU shadow. */
        vmsvga3d_dxvk_surface_evict(surface->dxvk_surface);
        return false;
    }

    return true;
}

static bool vmsvga3d_dxvk_surface_level_index(
    VMSVGA3DSurface *surface, const SVGA3dSurfaceImageId *image_id,
    VMSVGA3DSurfaceImage **image, uint32_t *level)
{
    if (surface == NULL || image_id == NULL || image == NULL || level == NULL ||
        !vmsvga3d_surface_image(surface, image_id, image) ||
        *image < surface->mips || *image >= surface->mips + surface->mip_count) {
        return false;
    }

    *level = (uint32_t)(*image - surface->mips);

    return true;
}

static bool vmsvga3d_dxvk_box_rect(uint32_t x, uint32_t y, uint32_t width,
                                   uint32_t height,
                                   VMSVGA3DD3D9Rect *rect)
{
    uint64_t right = (uint64_t)x + width;
    uint64_t bottom = (uint64_t)y + height;

    if (rect == NULL || x > INT32_MAX || y > INT32_MAX ||
        right > INT32_MAX || bottom > INT32_MAX) {
        return false;
    }

    rect->left = (int32_t)x;
    rect->top = (int32_t)y;
    rect->right = (int32_t)right;
    rect->bottom = (int32_t)bottom;

    return true;
}

static bool vmsvga3d_dxvk_bind_context_target(
    struct vmsvga_state_s *s, const SVGA3dSurfaceImageId *target,
    VMSVGA3DD3D9ResourceUse use, uint32_t color_index, bool depth_stencil,
    bool allow_unbind)
{
    VMSVGA3DSurface *surface;
    VMSVGA3DSurfaceImage *image;
    uint32_t level;

    if (s == NULL || target == NULL || s->svga3d == NULL) {
        return false;
    }

    if (target->sid == SVGA3D_INVALID_ID) {
        if (!allow_unbind) {
            return false;
        }
        return depth_stencil
                   ? vmsvga3d_dxvk_set_depth_stencil(s->dxvk, NULL, 0)
                   : vmsvga3d_dxvk_set_render_target(s->dxvk, color_index, NULL,
                                                      0);
    }

    if (target->sid >= SVGA3D_MAX_SURFACE_IDS) {
        return false;
    }

    surface = s->svga3d->surfaces[target->sid];
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "D3D9-TARGET bind sid=%u face=%u mip=%u use=%u depth=%u surface=%p",
        target->sid, target->face, target->mipmap, use, depth_stencil, surface);

    if (!vmsvga3d_dxvk_surface_level_index(surface, target, &image, &level)) {
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "D3D9-TARGET fail sid=%u stage=surface-level-index", target->sid);
        return false;
    }

    VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D, "D3D9-TARGET image sid=%u level=%u image=%p",
            target->sid, level, image);

    if (!vmsvga3d_dxvk_materialize_surface(s, surface, use, true)) {
        VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D, "D3D9-TARGET fail sid=%u stage=materialize", target->sid);
        return false;
    }

    VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D, "D3D9-TARGET materialized sid=%u dxvk_surface=%p",
            target->sid, surface->dxvk_surface);

    if (depth_stencil) {
        if (!vmsvga3d_dxvk_set_depth_stencil(s->dxvk,
                                             surface->dxvk_surface, level)) {
            VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                               "D3D9-TARGET fail sid=%u stage=set-depth",
                               target->sid);
            return false;
        }
    } else {
        if (!vmsvga3d_dxvk_set_render_target(s->dxvk, color_index,
                                             surface->dxvk_surface, level)) {
            VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                               "D3D9-TARGET fail sid=%u stage=set-color",
                               target->sid);
            return false;
        }
    }

    return true;
}

static uint32_t vmsvga3d_legacy_dirty_first_bit(uint64_t value)
{
    uint32_t bit = 0;

    while ((value & UINT64_C(1)) == 0) {
        value >>= 1;
        bit++;
    }
    return bit;
}

static bool vmsvga3d_dxvk_apply_context_targets(
    struct vmsvga_state_s *s, VMSVGA3DContext *context, bool full_replay)
{
    const SVGA3dSurfaceImageId *depth;
    const SVGA3dSurfaceImageId *stencil;
    uint32_t dirty;
    uint32_t type;

    if (s == NULL || context == NULL) {
        return false;
    }

    dirty = context->legacy_target_dirty;
    for (type = SVGA3D_RT_COLOR0; type <= SVGA3D_RT_COLOR3; type++) {
        if (!full_replay && (dirty & (UINT32_C(1) << type)) == 0) {
            continue;
        }
        if (!vmsvga3d_dxvk_bind_context_target(
                s, &context->render_targets[type],
                VMSVGA3D_D3D9_RESOURCE_USE_COLOR_TARGET,
                type - SVGA3D_RT_COLOR0, false, type != SVGA3D_RT_COLOR0)) {
            return false;
        }
    }

    depth = &context->render_targets[SVGA3D_RT_DEPTH];
    stencil = &context->render_targets[SVGA3D_RT_STENCIL];

    /* DEPTH and STENCIL share the one native D3D9 depth/stencil slot.  If
     * either guest binding changes, replay the pair in VMware enum order so a
     * valid STENCIL target still wins after DEPTH. */
    if (full_replay ||
        (dirty & ((UINT32_C(1) << SVGA3D_RT_DEPTH) |
                  (UINT32_C(1) << SVGA3D_RT_STENCIL))) != 0) {
        if (!vmsvga3d_dxvk_bind_context_target(
                s, depth, VMSVGA3D_D3D9_RESOURCE_USE_DEPTH_TARGET, 0, true,
                true)) {
            return false;
        }

        if (stencil->sid != SVGA3D_INVALID_ID &&
            !vmsvga3d_dxvk_bind_context_target(
                s, stencil, VMSVGA3D_D3D9_RESOURCE_USE_DEPTH_TARGET, 0, true,
                false)) {
            return false;
        }
    }

    context->legacy_target_dirty = 0;
    context->legacy_pipeline_dirty &=
        ~VMSVGA3D_LEGACY_PIPELINE_DIRTY_TARGETS;
    return true;
}

static bool vmsvga3d_dxvk_apply_context_viewport(
    struct vmsvga_state_s *s, VMSVGA3DContext *context)
{
    VMSVGA3DD3D9Viewport viewport = { .min_z = 0.0f, .max_z = 1.0f };
    const SVGA3dSurfaceImageId *target;
    VMSVGA3DSurface *surface;
    VMSVGA3DSurfaceImage *image;

    if (context->viewport_valid) {
        vmsvga3d_d3d9_apply_viewport(&viewport, &context->viewport);
    } else if (context->z_range_valid) {
        target = &context->render_targets[SVGA3D_RT_COLOR0];
        if (s == NULL || s->svga3d == NULL || target->sid == SVGA3D_INVALID_ID ||
            target->sid >= SVGA3D_MAX_SURFACE_IDS) {
            return false;
        }
        surface = s->svga3d->surfaces[target->sid];
        if (!vmsvga3d_surface_image(surface, target, &image)) {
            return false;
        }
        viewport.width = image->size.width;
        viewport.height = image->size.height;
    } else {
        return true;
    }

    if (context->z_range_valid) {
        vmsvga3d_d3d9_apply_z_range(&viewport, &context->z_range);
    }

    return viewport.width != 0 && viewport.height != 0 &&
           vmsvga3d_dxvk_set_viewport(s->dxvk, &viewport);
}

static bool vmsvga3d_dxvk_apply_context_fixed_state(
    struct vmsvga_state_s *s, VMSVGA3DContext *context, bool full_replay)
{
    bool render_state_dirty = false;
    uint32_t i;

    for (i = 0; i < VMSVGA3D_LEGACY_RS_DIRTY_WORDS; i++) {
        render_state_dirty |= context->legacy_render_state_dirty[i] != 0;
    }
    if (!full_replay && !context->legacy_viewport_dirty &&
        !context->legacy_scissor_dirty && context->legacy_transform_dirty == 0 &&
        !render_state_dirty && context->legacy_material_dirty == 0 &&
        context->legacy_light_data_dirty == 0 &&
        context->legacy_light_enable_dirty == 0 &&
        context->legacy_clip_plane_dirty == 0) {
        return true;
    }

    if (full_replay || context->legacy_viewport_dirty) {
        if (!vmsvga3d_dxvk_apply_context_viewport(s, context)) {
            static unsigned long vp_fail;
            if (++vp_fail <= 50 || vp_fail % 500 == 0) {
                fprintf(stderr, "VMVGA-VIEWPORT-FAIL n=%lu vp=%d,%d/%ux%u valid=%u\n",
                        vp_fail, (int)context->viewport.x, (int)context->viewport.y,
                        context->viewport.w, context->viewport.h,
                        context->viewport_valid);
            }
            VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D, "D3D9-FIXED fail stage=viewport");
            return false;
        }
    }

    if ((full_replay || context->legacy_scissor_dirty) &&
        context->scissor_valid) {
        VMSVGA3DD3D9Rect rect;

        vmsvga3d_d3d9_rect(&context->scissor, &rect);
        if (!vmsvga3d_dxvk_set_scissor(s->dxvk, &rect)) {
            static unsigned long sc_fail;
            if (++sc_fail <= 50 || sc_fail % 500 == 0) {
                fprintf(stderr, "VMVGA-SCISSOR-FAIL n=%lu rect=%d,%d-%d,%d\n",
                        sc_fail, rect.left, rect.top, rect.right, rect.bottom);
            }
            VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                    "D3D9-FIXED fail stage=scissor rect=%d,%d-%d,%d",
                    rect.left, rect.top, rect.right, rect.bottom);
            return false;
        }
    }

    if (full_replay || context->legacy_transform_dirty != 0) {
        for (i = SVGA3D_TRANSFORM_MIN; i < SVGA3D_TRANSFORM_MAX; i++) {
            uint32_t d3d_transform;

            if (!context->transform[i].valid ||
                (!full_replay &&
                 (context->legacy_transform_dirty &
                  (UINT64_C(1) << i)) == 0)) {
                continue;
            }

            if (!vmsvga3d_d3d9_transform_type((SVGA3dTransformType)i,
                                              &d3d_transform)) {
                VMVGA_TRACE_LOCAL(
                    VMVGA_TRACE_3D,
                    "D3D9-FIXED fail stage=transform-translate "
                    "svga_transform=%u",
                    i);
                return false;
            }

            if (!vmsvga3d_dxvk_set_transform(
                    s->dxvk, d3d_transform, context->transform[i].matrix)) {
                VMVGA_TRACE_LOCAL(
                    VMVGA_TRACE_3D,
                    "D3D9-FIXED fail stage=transform-set svga_transform=%u "
                    "d3d_transform=%u",
                    i, d3d_transform);
                return false;
            }
        }
    }

    if (full_replay || render_state_dirty) {
        for (i = SVGA3D_RS_MIN; i < SVGA3D_RS_MAX; i++) {
        VMSVGA3DD3D9RenderStatePlan plan;
        SVGA3dRenderState state = { 0 };
        VMSVGA3DD3D9TranslateResult translated;
        uint32_t op;

        if (!context->render_state[i].valid ||
            (!full_replay &&
             (context->legacy_render_state_dirty[i / 64u] &
              (UINT64_C(1) << (i % 64u))) == 0)) {
            continue;
        }

        state.state = i;
        state.uintValue = context->render_state[i].value;
        translated = vmsvga3d_d3d9_render_state(&state, &plan);

        if (translated == VMSVGA3D_D3D9_TRANSLATE_INVALID) {
            VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                    "D3D9-FIXED fail stage=render-translate svga_state=%u "
                    "value=0x%08x",
                    i, state.uintValue);
            return false;
        }

        if (translated == VMSVGA3D_D3D9_TRANSLATE_IGNORE) {
            continue;
        }

        for (op = 0; op < plan.count; op++) {
            if (!vmsvga3d_dxvk_set_render_state(s->dxvk, plan.ops[op].state,
                                                plan.ops[op].value)) {
                VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                        "D3D9-FIXED fail stage=render-set svga_state=%u "
                        "svga_value=0x%08x d3d_state=%u d3d_value=0x%08x "
                        "op=%u/%u",
                        i, state.uintValue, plan.ops[op].state,
                        plan.ops[op].value, op, plan.count);
                return false;
            }
        }
    }
    }

    if (full_replay || context->legacy_material_dirty != 0) {
        if (context->material[SVGA3D_FACE_FRONT].valid ||
            context->material[SVGA3D_FACE_FRONT_BACK].valid ||
            context->material[SVGA3D_FACE_BACK].valid) {
            SVGA3dFace face = context->material[SVGA3D_FACE_FRONT].valid
                                  ? SVGA3D_FACE_FRONT
                                  : (context->material[SVGA3D_FACE_FRONT_BACK].valid
                                         ? SVGA3D_FACE_FRONT_BACK
                                         : SVGA3D_FACE_BACK);
            VMSVGA3DD3D9Material material;

            if (!vmsvga3d_d3d9_material(face, &context->material[face].material,
                                         &material)) {
                VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                        "D3D9-FIXED fail stage=material-translate face=%u",
                        face);
                return false;
            }

            if (!vmsvga3d_dxvk_set_material(s->dxvk, &material)) {
                VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                        "D3D9-FIXED fail stage=material-set face=%u", face);
                return false;
            }
        }
    }

    if (full_replay || context->legacy_light_data_dirty != 0 ||
        context->legacy_light_enable_dirty != 0) {
        for (i = 0; i < SVGA3D_NUM_LIGHTS; i++) {
        if (context->light[i].data_valid &&
            (full_replay ||
             (context->legacy_light_data_dirty & (UINT32_C(1) << i)) != 0)) {
            VMSVGA3DD3D9Light light;

            if (!vmsvga3d_d3d9_light(&context->light[i].data, &light)) {
                VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                        "D3D9-FIXED fail stage=light-translate index=%u", i);
                return false;
            }

            if (!vmsvga3d_dxvk_set_light(s->dxvk, i, &light)) {
                VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                        "D3D9-FIXED fail stage=light-set index=%u", i);
                return false;
            }
        }

        if (context->light[i].enabled_valid &&
            (full_replay ||
             (context->legacy_light_enable_dirty & (UINT32_C(1) << i)) != 0) &&
            !vmsvga3d_dxvk_light_enable(s->dxvk, i,
                                        context->light[i].enabled != 0)) {
            VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                    "D3D9-FIXED fail stage=light-enable index=%u enabled=%u",
                    i, context->light[i].enabled != 0);
            return false;
        }
    }
    }

    if (full_replay || context->legacy_clip_plane_dirty != 0) {
        for (i = 0; i < VMSVGA3D_MAX_CLIP_PLANES; i++) {
        if (context->clip_plane[i].valid &&
            (full_replay ||
             (context->legacy_clip_plane_dirty & (UINT32_C(1) << i)) != 0) &&
            !vmsvga3d_dxvk_set_clip_plane(s->dxvk, i,
                                          context->clip_plane[i].plane)) {
            VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                    "D3D9-FIXED fail stage=clip-plane index=%u", i);
            return false;
        }
    }
    }

    context->legacy_viewport_dirty = false;
    context->legacy_scissor_dirty = false;
    context->legacy_transform_dirty = 0;
    memset(context->legacy_render_state_dirty, 0,
           sizeof(context->legacy_render_state_dirty));
    context->legacy_material_dirty = 0;
    context->legacy_light_data_dirty = 0;
    context->legacy_light_enable_dirty = 0;
    context->legacy_clip_plane_dirty = 0;
    context->legacy_pipeline_dirty &= ~VMSVGA3D_LEGACY_PIPELINE_DIRTY_FIXED;
    return true;
}

static bool vmsvga3d_dxvk_apply_context_textures(
    struct vmsvga_state_s *s, VMSVGA3DContext *context, bool trace_3d,
    bool full_replay)
{
    uint32_t stage;
    uint32_t name;

    for (stage = 0; stage < VMSVGA3D_MAX_SAMPLERS; stage++) {
        if (!full_replay && context->legacy_texture_state_dirty[stage] == 0) {
            continue;
        }
        for (name = SVGA3D_TS_MIN; name < SVGA3D_TS_MAX; name++) {
            VMSVGA3DD3D9TextureStatePlan plan;
            SVGA3dTextureState state = { 0 };
            VMSVGA3DD3D9TranslateResult translated;

            if (!context->texture_state[stage][name].valid ||
                (!full_replay &&
                 (context->legacy_texture_state_dirty[stage] &
                  (UINT64_C(1) << name)) == 0)) {
                continue;
            }

            state.stage = stage;
            state.name = name;
            state.value = context->texture_state[stage][name].value;

            translated = vmsvga3d_d3d9_texture_state(&state, &plan);

            if (translated == VMSVGA3D_D3D9_TRANSLATE_INVALID) {
                return false;
            }

            if (translated == VMSVGA3D_D3D9_TRANSLATE_IGNORE) {
                continue;
            }

            switch (plan.action) {
            case VMSVGA3D_D3D9_TEXTURE_ACTION_BIND:
                if (plan.value == SVGA3D_INVALID_ID) {
                    if (!vmsvga3d_dxvk_set_texture(s->dxvk, plan.stage, NULL)) {
                        VMVGA_TRACE_LOCAL_CACHED(
                            trace_3d,
                            "D3D9-TEXTURE stage=unbind sampler=%u result=FAIL",
                            plan.stage);
                        return false;
                    }
                    VMVGA_TRACE_LOCAL_CACHED(
                        trace_3d,
                        "D3D9-TEXTURE stage=unbind sampler=%u result=OK",
                        plan.stage);
                } else {
                    VMSVGA3DSurface *surface;

                    if (s->svga3d == NULL ||
                        plan.value >= SVGA3D_MAX_SURFACE_IDS) {
                        VMVGA_TRACE_LOCAL_CACHED(
                            trace_3d,
                            "D3D9-TEXTURE stage=lookup sampler=%u sid=%u "
                            "result=FAIL",
                            plan.stage, plan.value);
                        return false;
                    }

                    surface = s->svga3d->surfaces[plan.value];
                    if (surface == NULL) {
                        VMVGA_TRACE_LOCAL_CACHED(
                            trace_3d,
                            "D3D9-TEXTURE stage=lookup sampler=%u sid=%u "
                            "result=FAIL",
                            plan.stage, plan.value);
                        return false;
                    }

                    if (!vmsvga3d_dxvk_materialize_texture(s, surface)) {
                        VMVGA_TRACE_LOCAL_CACHED(
                            trace_3d,
                            "D3D9-TEXTURE stage=materialize sampler=%u sid=%u "
                            "format=%u result=FAIL",
                            plan.stage, surface->sid, (uint32_t)surface->format);
                        return false;
                    }

                    if (!vmsvga3d_dxvk_set_texture(
                            s->dxvk, plan.stage, surface->dxvk_surface)) {
                        VMVGA_TRACE_LOCAL_CACHED(
                            trace_3d,
                            "D3D9-TEXTURE stage=bind sampler=%u sid=%u "
                            "format=%u result=FAIL",
                            plan.stage, surface->sid, (uint32_t)surface->format);
                        return false;
                    }

                    if (trace_3d) {
                        VMSVGA3DD3D9TransferSurface trace_info = { 0 };
                        const VMSVGA3DSurfaceImage *trace_image =
                            surface->mip_count != 0 && surface->mips != NULL
                                ? &surface->mips[0]
                                : NULL;
                        bool trace_info_ok =
                            vmsvga3d_d3d9_transfer_surface_info(
                                s, surface, &trace_info);

                        VMVGA_TRACE_LOCAL_CACHED(
                            true,
                            "D3D9-TEXTURE stage=bind sampler=%u sid=%u "
                            "format=%u size=%ux%ux%u pitch=%u data=%u "
                            "mips=%u storage=%llu resident=%u host_type=%u "
                            "host_format=%u result=OK",
                            plan.stage, surface->sid, (uint32_t)surface->format,
                            trace_image != NULL ? trace_image->size.width : 0,
                            trace_image != NULL ? trace_image->size.height : 0,
                            trace_image != NULL ? trace_image->size.depth : 0,
                            trace_image != NULL ? trace_image->pitch : 0,
                            trace_image != NULL ? trace_image->data_size : 0,
                            surface->mip_count,
                            (unsigned long long)surface->storage_bytes,
                            (trace_info_ok && trace_info.resident) ? 1u : 0u,
                            trace_info_ok
                                ? (uint32_t)trace_info.resource_type
                                : 0u,
                            trace_info_ok ? trace_info.format : 0);
                    }
                }
                break;
            case VMSVGA3D_D3D9_TEXTURE_ACTION_STAGE_STATE:
                if (!vmsvga3d_dxvk_set_texture_stage_state(
                        s->dxvk, plan.stage, plan.state, plan.value)) {
                    return false;
                }
                break;
            case VMSVGA3D_D3D9_TEXTURE_ACTION_SAMPLER_STATE:
                if (!vmsvga3d_dxvk_set_sampler_state(
                        s->dxvk, plan.stage, plan.state, plan.value)) {
                    return false;
                }
                break;
            default:
                break;
            }
        }
    }

    memset(context->legacy_texture_state_dirty, 0,
           sizeof(context->legacy_texture_state_dirty));
    context->legacy_pipeline_dirty &=
        ~VMSVGA3D_LEGACY_PIPELINE_DIRTY_TEXTURES;
    return true;
}

/*
 * Work around a MoltenVK / SPIRV-Cross descriptor aliasing bug in DXVK's
 * precompiled fixed-function fragment shader (d3d9_ff_frag.spv), which emits
 * both OpImageSampleImplicitLod and OpImageSampleDrefImplicitLod on the same
 * Set=1/Binding=0 `t2d` texture array.  SPIRV-Cross statically promotes the
 * aliased array to `depth2d<float>`, collapsing every fixed-function 2D color
 * texture sample (such as ANGLE D3D9 / vm3dum.dll StretchRect swapchain blits
 * in Chromium/Supermium on Windows XP) into single-channel red grayscale
 * `(R, R, R, 1)`.
 *
 * When a draw uses the fixed-function pixel pipeline (ps == INVALID) with a
 * standard single-stage 2D color texture, bind an equivalent cached ps_2_0
 * shader compiled via dxbc-spirv (where color descriptors remain strictly
 * `texture2d<float>`).  Set VMVGA_FF_COLOR_PS=0 to opt out.
 */
static void *vmsvga3d_d3d9_select_ff_color_ps(
    struct vmsvga_state_s *s, const VMSVGA3DContext *context,
    uint32_t vertex_decl_count, const SVGA3dVertexDecl *vertex_decls)
{
    static int enabled = -1;
    uint32_t tex0_sid;
    VMSVGA3DSurface *tex0;
    uint32_t color_op, color_arg1, color_arg2;
    uint32_t alpha_op, alpha_arg1, alpha_arg2;
    bool has_diffuse = false;
    bool has_texcoord0 = false;
    bool need_diffuse_mul = false;
    bool force_opaque_alpha = false;
    uint32_t slot;
    uint32_t i;

    if (enabled < 0) {
        enabled = g_strcmp0(getenv("VMVGA_FF_COLOR_PS"), "0") != 0;
    }
    if (!enabled || s == NULL || s->svga3d == NULL || s->dxvk == NULL ||
        context == NULL) {
        return NULL;
    }

    if (!context->texture_state[0][SVGA3D_TS_BIND_TEXTURE].valid) {
        return NULL;
    }
    tex0_sid = context->texture_state[0][SVGA3D_TS_BIND_TEXTURE].value;
    if (tex0_sid == SVGA3D_INVALID_ID || tex0_sid >= SVGA3D_MAX_SURFACE_IDS) {
        return NULL;
    }
    tex0 = s->svga3d->surfaces[tex0_sid];
    if (tex0 == NULL || tex0->mip_count == 0 ||
        tex0->mips[0].size.depth != 1 ||
        (tex0->surface_flags & SVGA3D_SURFACE_CUBEMAP) != 0 ||
        vmsvga3d_d3d9_depth_format(vmsvga3d_d3d9_surface_format(tex0->format))) {
        return NULL;
    }

    if ((context->render_state[SVGA3D_RS_FOGENABLE].valid &&
         context->render_state[SVGA3D_RS_FOGENABLE].value != 0) ||
        (context->render_state[SVGA3D_RS_ALPHATESTENABLE].valid &&
         context->render_state[SVGA3D_RS_ALPHATESTENABLE].value != 0) ||
        (context->render_state[SVGA3D_RS_SPECULARENABLE].valid &&
         context->render_state[SVGA3D_RS_SPECULARENABLE].value != 0)) {
        return NULL;
    }

    if (context->texture_state[0][SVGA3D_TS_TEXTURETRANSFORMFLAGS].valid &&
        context->texture_state[0][SVGA3D_TS_TEXTURETRANSFORMFLAGS].value !=
            SVGA3D_TEX_TRANSFORM_OFF) {
        return NULL;
    }
    if (context->texture_state[0][SVGA3D_TS_TEXCOORDINDEX].valid &&
        context->texture_state[0][SVGA3D_TS_TEXCOORDINDEX].value != 0) {
        return NULL;
    }

    for (i = 1; i < VMSVGA3D_D3D9_MAX_TEXTURE_STAGES; i++) {
        if (context->texture_state[i][SVGA3D_TS_COLOROP].valid &&
            context->texture_state[i][SVGA3D_TS_COLOROP].value !=
                SVGA3D_TC_DISABLE) {
            return NULL;
        }
        if (context->texture_state[i][SVGA3D_TS_ALPHAOP].valid &&
            context->texture_state[i][SVGA3D_TS_ALPHAOP].value !=
                SVGA3D_TC_DISABLE) {
            return NULL;
        }
    }

    /* D3D9 stage-0 defaults: COLOROP=MODULATE(TEXTURE, CURRENT/DIFFUSE),
     * ALPHAOP=SELECTARG1(TEXTURE). */
    color_op = context->texture_state[0][SVGA3D_TS_COLOROP].valid
                   ? context->texture_state[0][SVGA3D_TS_COLOROP].value
                   : SVGA3D_TC_MODULATE;
    color_arg1 = context->texture_state[0][SVGA3D_TS_COLORARG1].valid
                     ? context->texture_state[0][SVGA3D_TS_COLORARG1].value
                     : SVGA3D_TA_TEXTURE;
    color_arg2 = context->texture_state[0][SVGA3D_TS_COLORARG2].valid
                     ? context->texture_state[0][SVGA3D_TS_COLORARG2].value
                     : SVGA3D_TA_PREVIOUS;

    alpha_op = context->texture_state[0][SVGA3D_TS_ALPHAOP].valid
                   ? context->texture_state[0][SVGA3D_TS_ALPHAOP].value
                   : SVGA3D_TC_SELECTARG1;
    alpha_arg1 = context->texture_state[0][SVGA3D_TS_ALPHAARG1].valid
                     ? context->texture_state[0][SVGA3D_TS_ALPHAARG1].value
                     : SVGA3D_TA_TEXTURE;
    alpha_arg2 = context->texture_state[0][SVGA3D_TS_ALPHAARG2].valid
                     ? context->texture_state[0][SVGA3D_TS_ALPHAARG2].value
                     : SVGA3D_TA_PREVIOUS;

    if (color_op == SVGA3D_TC_SELECTARG1) {
        if (color_arg1 != SVGA3D_TA_TEXTURE) {
            return NULL;
        }
    } else if (color_op == SVGA3D_TC_MODULATE) {
        bool t1 = (color_arg1 == SVGA3D_TA_TEXTURE) &&
                  (color_arg2 == SVGA3D_TA_DIFFUSE ||
                   color_arg2 == SVGA3D_TA_PREVIOUS);
        bool t2 = (color_arg2 == SVGA3D_TA_TEXTURE) &&
                  (color_arg1 == SVGA3D_TA_DIFFUSE ||
                   color_arg1 == SVGA3D_TA_PREVIOUS);
        if (!t1 && !t2) {
            return NULL;
        }
    } else {
        return NULL;
    }

    if (alpha_op == SVGA3D_TC_SELECTARG1) {
        if (alpha_arg1 == SVGA3D_TA_DIFFUSE ||
            alpha_arg1 == SVGA3D_TA_PREVIOUS) {
            force_opaque_alpha = true;
        } else if (alpha_arg1 != SVGA3D_TA_TEXTURE) {
            return NULL;
        }
    } else if (alpha_op == SVGA3D_TC_MODULATE) {
        bool t1 = (alpha_arg1 == SVGA3D_TA_TEXTURE) &&
                  (alpha_arg2 == SVGA3D_TA_DIFFUSE ||
                   alpha_arg2 == SVGA3D_TA_PREVIOUS);
        bool t2 = (alpha_arg2 == SVGA3D_TA_TEXTURE) &&
                  (alpha_arg1 == SVGA3D_TA_DIFFUSE ||
                   alpha_arg1 == SVGA3D_TA_PREVIOUS);
        if (!t1 && !t2) {
            return NULL;
        }
    } else if (alpha_op == SVGA3D_TC_DISABLE) {
        force_opaque_alpha = true;
    } else {
        return NULL;
    }

    for (i = 0; i < vertex_decl_count; i++) {
        if (vertex_decls[i].identity.usage == SVGA3D_DECLUSAGE_COLOR &&
            vertex_decls[i].identity.usageIndex == 0) {
            has_diffuse = true;
        } else if (vertex_decls[i].identity.usage == SVGA3D_DECLUSAGE_TEXCOORD &&
                   vertex_decls[i].identity.usageIndex == 0) {
            has_texcoord0 = true;
        }
    }
    if (!has_texcoord0 &&
        context->bound_shader[SVGA3D_SHADERTYPE_VS - SVGA3D_SHADERTYPE_MIN] ==
            SVGA3D_INVALID_ID) {
        return NULL;
    }

    if (has_diffuse && (color_op == SVGA3D_TC_MODULATE ||
                        alpha_op == SVGA3D_TC_MODULATE)) {
        if (force_opaque_alpha) {
            return NULL;
        }
        need_diffuse_mul = true;
    } else if (has_diffuse && force_opaque_alpha) {
        return NULL;
    }

    if (need_diffuse_mul) {
        slot = 2;
    } else if (force_opaque_alpha) {
        slot = 1;
    } else {
        slot = 0;
    }

    if (s->svga3d->d3d9_ff_color_ps[slot] == NULL) {
        static const uint32_t ps_tex2d[] = {
            UINT32_C(0xffff0200),                               /* ps_2_0           */
            UINT32_C(0x0200001f), UINT32_C(0x80000000),
            UINT32_C(0xb0030000),                               /* dcl t0.xy        */
            UINT32_C(0x0200001f), UINT32_C(0x90000000),
            UINT32_C(0xa00f0800),                               /* dcl_2d s0        */
            UINT32_C(0x03000042), UINT32_C(0x800f0000),
            UINT32_C(0xb0e40000), UINT32_C(0xa0e40800),         /* texld r0, t0, s0 */
            UINT32_C(0x02000001), UINT32_C(0x800f0800),
            UINT32_C(0x80e40000),                               /* mov oC0, r0      */
            UINT32_C(0x0000ffff),                               /* end              */
        };
        static const uint32_t ps_tex2d_opaque[] = {
            UINT32_C(0xffff0200),                               /* ps_2_0           */
            UINT32_C(0x05000051), UINT32_C(0xa00f0000),
            UINT32_C(0x3f800000), UINT32_C(0x3f800000),
            UINT32_C(0x3f800000), UINT32_C(0x3f800000),         /* def c0, 1,1,1,1  */
            UINT32_C(0x0200001f), UINT32_C(0x80000000),
            UINT32_C(0xb0030000),                               /* dcl t0.xy        */
            UINT32_C(0x0200001f), UINT32_C(0x90000000),
            UINT32_C(0xa00f0800),                               /* dcl_2d s0        */
            UINT32_C(0x03000042), UINT32_C(0x800f0000),
            UINT32_C(0xb0e40000), UINT32_C(0xa0e40800),         /* texld r0, t0, s0 */
            UINT32_C(0x02000001), UINT32_C(0x80080000),
            UINT32_C(0xa0000000),                               /* mov r0.w, c0.x   */
            UINT32_C(0x02000001), UINT32_C(0x800f0800),
            UINT32_C(0x80e40000),                               /* mov oC0, r0      */
            UINT32_C(0x0000ffff),                               /* end              */
        };
        static const uint32_t ps_tex2d_diffuse[] = {
            UINT32_C(0xffff0200),                               /* ps_2_0           */
            UINT32_C(0x0200001f), UINT32_C(0x80000000),
            UINT32_C(0x900f0000),                               /* dcl v0           */
            UINT32_C(0x0200001f), UINT32_C(0x80000000),
            UINT32_C(0xb0030000),                               /* dcl t0.xy        */
            UINT32_C(0x0200001f), UINT32_C(0x90000000),
            UINT32_C(0xa00f0800),                               /* dcl_2d s0        */
            UINT32_C(0x03000042), UINT32_C(0x800f0000),
            UINT32_C(0xb0e40000), UINT32_C(0xa0e40800),         /* texld r0, t0, s0 */
            UINT32_C(0x03000005), UINT32_C(0x800f0000),
            UINT32_C(0x80e40000), UINT32_C(0x90e40000),         /* mul r0, r0, v0   */
            UINT32_C(0x02000001), UINT32_C(0x800f0800),
            UINT32_C(0x80e40000),                               /* mov oC0, r0      */
            UINT32_C(0x0000ffff),                               /* end              */
        };
        const uint32_t *bc = (slot == 2) ? ps_tex2d_diffuse :
                             (slot == 1) ? ps_tex2d_opaque : ps_tex2d;
        s->svga3d->d3d9_ff_color_ps[slot] = vmsvga3d_dxvk_shader_create(
            s->dxvk, VMSVGA3D_D3D9_SHADER_STAGE_PIXEL, bc);
    }

    return s->svga3d->d3d9_ff_color_ps[slot];
}

static bool vmsvga3d_dxvk_apply_context_shaders(
    struct vmsvga_state_s *s, VMSVGA3DContext *context, bool full_replay)
{
    uint32_t type_index;

    for (type_index = 0; type_index < SVGA3D_NUM_SHADERTYPE_PREDX;
         type_index++) {
        SVGA3dShaderType type =
            (SVGA3dShaderType)(SVGA3D_SHADERTYPE_MIN + type_index);
        VMSVGA3DD3D9ShaderStage stage = vmsvga3d_d3d9_shader_stage(type);
        uint32_t shid = context->bound_shader[type_index];
        VMSVGA3DShader *bound_shader = NULL;
        uint32_t ctype;

        if (stage == VMSVGA3D_D3D9_SHADER_STAGE_INVALID) {
            return false;
        }

        if (full_replay ||
            (context->legacy_shader_dirty & (UINT32_C(1) << type_index)) != 0) {
            void *native_shader = NULL;

            if (shid != SVGA3D_INVALID_ID) {
                VMSVGA3DShader *shader;

                if (shid >= SVGA3D_MAX_SHADERIDS ||
                    (shader = context->shader[type_index][shid]) == NULL ||
                    shader->bytecode == NULL || shader->bytecode_size == 0) {
                    return false;
                }

                if (shader->d3d9_native_shader == NULL) {
                    shader->d3d9_native_shader =
                        vmsvga3d_dxvk_shader_create(s->dxvk, stage,
                                                    shader->bytecode);
                    if (shader->d3d9_native_shader == NULL) {
                        return false;
                    }
                }
                native_shader = shader->d3d9_native_shader;
            }

            if (!vmsvga3d_dxvk_shader_bind(s->dxvk, stage, native_shader)) {
                return false;
            }
        }

        /* D3D9 applies a shader's own `def` values when the shader is set.
         * The constant replay below must therefore leave those registers
         * alone, or a value the guest set for a previously bound shader will
         * overwrite them.  Win7 Aero's PS 8 defines its own opaque alpha this
         * way.  Set VMVGA_SHADER_DEF_COMPAT=0 to restore the old behavior. */
        {
            static int shader_def_compat = -1;
            if (shader_def_compat < 0) {
                shader_def_compat =
                    g_strcmp0(getenv("VMVGA_SHADER_DEF_COMPAT"), "0") != 0;
            }
            if (shid != SVGA3D_INVALID_ID && shid < SVGA3D_MAX_SHADERIDS &&
                shader_def_compat) {
                bound_shader = context->shader[type_index][shid];
            }
        }

        for (ctype = SVGA3D_CONST_TYPE_MIN; ctype < SVGA3D_CONST_TYPE_MAX;
             ctype++) {
            VMSVGA3DShaderConstant *constants =
                vmsvga3d_shader_const_array(context, type_index,
                                            (SVGA3dShaderConstType)ctype);
            uint32_t limit =
                vmsvga3d_shader_const_limit((SVGA3dShaderConstType)ctype);
            VMSVGA3DD3D9ShaderConstTarget target =
                vmsvga3d_d3d9_shader_const_target(
                    type, (SVGA3dShaderConstType)ctype);
            uint64_t *dirty = NULL;
            uint32_t reg;
            uint32_t batch_vals[SVGA3D_CONSTREG_MAX][4];

            if (constants == NULL || limit == 0 ||
                target == VMSVGA3D_D3D9_CONST_TARGET_INVALID) {
                return false;
            }

            switch (ctype) {
            case SVGA3D_CONST_TYPE_FLOAT:
                dirty = context->legacy_shader_float_dirty[type_index];
                break;
            case SVGA3D_CONST_TYPE_INT:
                dirty = context->legacy_shader_int_dirty[type_index];
                break;
            case SVGA3D_CONST_TYPE_BOOL:
                dirty = context->legacy_shader_bool_dirty[type_index];
                break;
            default:
                return false;
            }

            /* Coalesce contiguous valid (or dirty) registers into batched
             * Set*ShaderConstant* calls so 16-reg matrices / full-replay runs
             * issue 1 COM call instead of 16+ individual calls. */
            reg = 0;
            while (reg < limit) {
                if (!full_replay) {
                    uint32_t word = reg / 64u;
                    uint64_t mask = dirty[word] >> (reg % 64u);
                    if (mask == 0) {
                        reg = (word + 1u) * 64u;
                        continue;
                    }
                    if ((mask & 1u) == 0) {
                        reg += vmsvga3d_legacy_dirty_first_bit(mask);
                        if (reg >= limit) {
                            break;
                        }
                    }
                }
                if (!constants[reg].valid ||
                    vmsvga3d_shader_const_is_shader_defined(
                        bound_shader, (SVGA3dShaderConstType)ctype, reg)) {
                    reg++;
                    continue;
                }
                uint32_t run_start = reg;
                uint32_t run_len = 0;
                while (reg < limit && run_len < G_N_ELEMENTS(batch_vals) &&
                       (full_replay ||
                        (dirty[reg / 64u] & (UINT64_C(1) << (reg % 64u))) != 0) &&
                       constants[reg].valid &&
                       !vmsvga3d_shader_const_is_shader_defined(
                           bound_shader, (SVGA3dShaderConstType)ctype, reg)) {
                    memcpy(batch_vals[run_len], constants[reg].values, 16u);
                    run_len++;
                    reg++;
                }
                if (!vmsvga3d_dxvk_shader_constants_range(
                        s->dxvk, target, run_start, run_len,
                        (const uint32_t (*)[4])batch_vals)) {
                    return false;
                }
            }
        }
    }

    context->legacy_shader_dirty = 0;
    memset(context->legacy_shader_float_dirty, 0,
           sizeof(context->legacy_shader_float_dirty));
    memset(context->legacy_shader_int_dirty, 0,
           sizeof(context->legacy_shader_int_dirty));
    memset(context->legacy_shader_bool_dirty, 0,
           sizeof(context->legacy_shader_bool_dirty));
    context->legacy_pipeline_dirty &=
        ~VMSVGA3D_LEGACY_PIPELINE_DIRTY_SHADERS;
    return true;
}

static uint32_t vmsvga3d_artifact_fnv1a32(const void *data, size_t size)
{
    const uint8_t *bytes = data;
    uint32_t hash = UINT32_C(2166136261);
    size_t i;

    for (i = 0; i < size; i++) {
        hash ^= bytes[i];
        hash *= UINT32_C(16777619);
    }
    return hash;
}

static uint32_t vmsvga3d_artifact_ps_constants_hash(
    const VMSVGA3DContext *context)
{
    const uint32_t ps = SVGA3D_SHADERTYPE_PS - SVGA3D_SHADERTYPE_MIN;
    uint32_t hash = UINT32_C(2166136261);
    uint32_t reg;
    uint32_t component;

    for (reg = 0; reg < SVGA3D_CONSTREG_MAX; reg++) {
        if (!context->shader_float[ps][reg].valid) {
            continue;
        }
        hash ^= reg;
        hash *= UINT32_C(16777619);
        for (component = 0; component < 4; component++) {
            hash ^= context->shader_float[ps][reg].values[component];
            hash *= UINT32_C(16777619);
        }
    }
    return hash;
}

/* ---------------------------------------------------------------------------
 * Bounded PS8 vertex/shader/constant evidence (VMVGA_ARTIFACT_PS8_VERTEX=1).
 *
 * The PS8 direct-copy diagnostic proved surface 5 holds correct pixels and
 * that the guest scissor is only a damage bound, so the remaining suspect is
 * the vertex/UV or shader translation.  These helpers dump the guest quad,
 * the bound shader bytecode and the live float constants exactly once per
 * distinct payload, with hard caps, because the debug log is already enormous.
 * Nothing here changes rendering semantics.
 * ------------------------------------------------------------------------ */

#define VMSVGA3D_ARTIFACT_SEEN_MAX 32u
#define VMSVGA3D_ARTIFACT_SHADER_WORD_MAX 512u
#define VMSVGA3D_ARTIFACT_CONST_REG_MAX 64u
#define VMSVGA3D_ARTIFACT_ELEMENT_MAX 8u

typedef struct vmsvga3d_artifact_seen_s {
    uint32_t hashes[VMSVGA3D_ARTIFACT_SEEN_MAX];
    uint32_t count;
} VMSVGA3DArtifactSeen;

/* ------------------------------------------------------------------
 * PS8 artifact-gate anchoring.
 *
 * The PS8 pixel/trace diagnostics were originally hard-wired to the exact
 * ids discovered in an earlier session: pixel shader 8, desktop render
 * targets 4 and 6, and sampled surface 5.  Those ids come from DWM's own
 * allocation order and are not guaranteed to survive a different boot or a
 * different DXVK library.  When any of them shifts, the diagnostic simply
 * emits nothing, which is indistinguishable from "no corruption found" --
 * the dead-counter trap this project has already paid for.
 *
 * These helpers keep the previous defaults exactly (8 / 4,6 / 5), make each
 * one overridable, and let the caller report the ids actually observed when
 * the gate does not match, so a zero is never silent.
 * ------------------------------------------------------------------ */

/* Reads a uint32 from an environment variable, or returns fallback. */
static uint32_t vmsvga3d_artifact_env_u32(const char *name, uint32_t fallback)
{
    const char *value = getenv(name);
    char *end = NULL;
    unsigned long parsed;

    if (value == NULL || value[0] == '\0') {
        return fallback;
    }
    parsed = strtoul(value, &end, 0);
    if (end == value || *end != '\0' || parsed > UINT32_MAX) {
        return fallback;
    }
    return (uint32_t)parsed;
}

/* The pixel shader id the PS8 diagnostics anchor on (default 8). */
static uint32_t vmsvga3d_artifact_ps8_shader_id(void)
{
    return vmsvga3d_artifact_env_u32("VMVGA_ARTIFACT_PS8_SHADER", 8u);
}

/* The sampled texture sid the PS8 diagnostics anchor on (default 5). */
static uint32_t vmsvga3d_artifact_ps8_texture_id(void)
{
    return vmsvga3d_artifact_env_u32("VMVGA_ARTIFACT_PS8_TEXTURE", 5u);
}

/* The two ping-pong desktop render targets (defaults 4 and 6). */
static uint32_t vmsvga3d_artifact_ps8_target_a(void)
{
    return vmsvga3d_artifact_env_u32("VMVGA_ARTIFACT_PS8_TARGET_A", 4u);
}

static uint32_t vmsvga3d_artifact_ps8_target_b(void)
{
    return vmsvga3d_artifact_env_u32("VMVGA_ARTIFACT_PS8_TARGET_B", 6u);
}

static bool vmsvga3d_artifact_ps8_is_target(uint32_t sid)
{
    return sid == vmsvga3d_artifact_ps8_target_a() ||
           sid == vmsvga3d_artifact_ps8_target_b();
}

/* Returns true when this hash was already emitted.  Otherwise records it (if
 * the table still has room) and returns false.  Once the table is full every
 * new hash reports "seen", which is the intended hard output bound. */
static bool vmsvga3d_artifact_seen(VMSVGA3DArtifactSeen *seen, uint32_t hash)
{
    uint32_t i;

    for (i = 0; i < seen->count; i++) {
        if (seen->hashes[i] == hash) {
            return true;
        }
    }
    if (seen->count >= VMSVGA3D_ARTIFACT_SEEN_MAX) {
        return true;
    }
    /* The only update site for VMSVGA3DArtifactSeen::count and ::hashes. */
    seen->hashes[seen->count] = hash;
    seen->count++;
    return false;
}

static float vmsvga3d_artifact_float(uint32_t bits)
{
    float value;

    memcpy(&value, &bits, sizeof(value));
    return value;
}

static uint32_t vmsvga3d_artifact_shader_constants_hash(
    const VMSVGA3DContext *context, uint32_t type_index)
{
    uint32_t hash = UINT32_C(2166136261);
    uint32_t reg;
    uint32_t component;

    for (reg = 0; reg < SVGA3D_CONSTREG_MAX; reg++) {
        if (!context->shader_float[type_index][reg].valid) {
            continue;
        }
        hash ^= reg;
        hash *= UINT32_C(16777619);
        for (component = 0; component < 4; component++) {
            hash ^= context->shader_float[type_index][reg].values[component];
            hash *= UINT32_C(16777619);
        }
    }
    return hash;
}

/* Emits VMVGA-PS8-SHADER lines for one shader, at most once per distinct
 * (stage, bytecode) pair.  `seen` supplies the dedupe and the hard cap. */
static void vmsvga3d_artifact_dump_shader(const char *stage, uint32_t shid,
                                          const VMSVGA3DShader *shader,
                                          VMSVGA3DArtifactSeen *seen)
{
    uint32_t hash;
    uint32_t words;
    uint32_t i;

    if (shader == NULL || shader->bytecode == NULL ||
        shader->bytecode_size == 0) {
        return;
    }
    hash = vmsvga3d_artifact_fnv1a32(shader->bytecode,
                                     shader->bytecode_size);
    hash ^= shid;
    hash *= UINT32_C(16777619);
    if (vmsvga3d_artifact_seen(seen, hash)) {
        return;
    }

    words = shader->bytecode_size / 4u;
    if (words > VMSVGA3D_ARTIFACT_SHADER_WORD_MAX) {
        words = VMSVGA3D_ARTIFACT_SHADER_WORD_MAX;
    }
    fprintf(stderr,
            "VMVGA-PS8-SHADER stage=%s shid=%u bytes=%u words=%u "
            "logged_words=%u hash=%08x\n",
            stage, shid, shader->bytecode_size, shader->bytecode_size / 4u,
            words, vmsvga3d_artifact_fnv1a32(shader->bytecode,
                                             shader->bytecode_size));
    for (i = 0; i < words; i += 8u) {
        char line[160];
        int used = 0;
        uint32_t j;

        for (j = i; j < words && j < i + 8u; j++) {
            int written = snprintf(line + used, sizeof(line) - used,
                                   "%s%08x",
                                   j == i ? "" : " ", shader->bytecode[j]);

            if (written <= 0 || (size_t)(used + written) >= sizeof(line)) {
                break;
            }
            used += written;
        }
        fprintf(stderr, "VMVGA-PS8-SHADER stage=%s shid=%u word=%u %s\n",
                stage, shid, i, line);
    }
}

/* Emits VMVGA-PS8-CONST lines for every valid float constant of one shader
 * stage, at most once per distinct constants hash. */
static void vmsvga3d_artifact_dump_constants(const char *stage,
                                             const VMSVGA3DContext *context,
                                             uint32_t type_index,
                                             VMSVGA3DArtifactSeen *seen)
{
    uint32_t hash = vmsvga3d_artifact_shader_constants_hash(context,
                                                            type_index);
    uint32_t logged = 0;
    uint32_t reg;

    hash ^= type_index;
    hash *= UINT32_C(16777619);
    if (vmsvga3d_artifact_seen(seen, hash)) {
        return;
    }

    for (reg = 0; reg < SVGA3D_CONSTREG_MAX; reg++) {
        const VMSVGA3DShaderConstant *constant =
            &context->shader_float[type_index][reg];

        if (!constant->valid) {
            continue;
        }
        if (logged >= VMSVGA3D_ARTIFACT_CONST_REG_MAX) {
            fprintf(stderr,
                    "VMVGA-PS8-CONST stage=%s hash=%08x truncated=1\n",
                    stage, hash);
            break;
        }
        fprintf(stderr,
                "VMVGA-PS8-CONST stage=%s hash=%08x c%u="
                "%.6f,%.6f,%.6f,%.6f raw=%08x,%08x,%08x,%08x\n",
                stage, hash, reg,
                (double)vmsvga3d_artifact_float(constant->values[0]),
                (double)vmsvga3d_artifact_float(constant->values[1]),
                (double)vmsvga3d_artifact_float(constant->values[2]),
                (double)vmsvga3d_artifact_float(constant->values[3]),
                constant->values[0], constant->values[1],
                constant->values[2], constant->values[3]);
        /* The only update site for `logged`. */
        logged++;
    }
}

/* Decodes one vertex element into `text` using the declared SVGA3D
 * declaration type, so a mistranslated semantic shows up as-is rather than
 * being hidden by an assumed layout. */
static void vmsvga3d_artifact_format_element(
    const VMSVGA3DD3D9VertexElement *element, const uint8_t *vertex,
    uint32_t stride, char *text, size_t text_size)
{
    uint32_t offset = element->offset;
    uint32_t floats = 0;
    float value[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
    uint32_t raw = 0;
    uint32_t i;

    switch (element->type) {
    case SVGA3D_DECLTYPE_FLOAT1:
        floats = 1;
        break;
    case SVGA3D_DECLTYPE_FLOAT2:
        floats = 2;
        break;
    case SVGA3D_DECLTYPE_FLOAT3:
        floats = 3;
        break;
    case SVGA3D_DECLTYPE_FLOAT4:
        floats = 4;
        break;
    default:
        floats = 0;
        break;
    }

    if (floats != 0) {
        if (offset + floats * 4u > stride) {
            snprintf(text, text_size, "out-of-stride");
            return;
        }
        for (i = 0; i < floats; i++) {
            memcpy(&value[i], vertex + offset + i * 4u, sizeof(float));
        }
        switch (floats) {
        case 1:
            snprintf(text, text_size, "%.6f", (double)value[0]);
            break;
        case 2:
            snprintf(text, text_size, "%.6f,%.6f",
                     (double)value[0], (double)value[1]);
            break;
        case 3:
            snprintf(text, text_size, "%.6f,%.6f,%.6f",
                     (double)value[0], (double)value[1], (double)value[2]);
            break;
        default:
            snprintf(text, text_size, "%.6f,%.6f,%.6f,%.6f",
                     (double)value[0], (double)value[1], (double)value[2],
                     (double)value[3]);
            break;
        }
        return;
    }

    if (offset + 4u > stride) {
        snprintf(text, text_size, "out-of-stride");
        return;
    }
    memcpy(&raw, vertex + offset, sizeof(raw));
    snprintf(text, text_size, "0x%08x", raw);
}

/* Fetches one 32-bit pixel from a readback CPU shadow, honoring its pitch. */
static bool vmsvga3d_artifact_pixel(const VMSVGA3DSurfaceImage *image,
                                    uint32_t x, uint32_t y, uint32_t *out)
{
    size_t offset;

    if (image == NULL || image->data == NULL || out == NULL ||
        x >= image->size.width || y >= image->size.height ||
        image->pitch < (x + 1u) * 4u) {
        return false;
    }
    offset = (size_t)y * image->pitch + (size_t)x * 4u;
    if (offset + 4u > image->data_size) {
        return false;
    }
    memcpy(out, image->data + offset, 4u);
    return true;
}

/* Decodes the stage-0 texture/sampler states PS 8 actually depends on, so the
 * previously opaque sampler hash is replaced by named values. */
static void vmsvga3d_artifact_dump_sampler(const VMSVGA3DContext *context,
                                           VMSVGA3DArtifactSeen *seen)
{
    static const struct {
        uint32_t name;
        const char *label;
    } interesting[] = {
        { SVGA3D_TS_ADDRESSU, "addressu" },
        { SVGA3D_TS_ADDRESSV, "addressv" },
        { SVGA3D_TS_MAGFILTER, "magfilter" },
        { SVGA3D_TS_MINFILTER, "minfilter" },
        { SVGA3D_TS_MIPFILTER, "mipfilter" },
        { SVGA3D_TS_GAMMA, "gamma" },
        { SVGA3D_TS_TEXCOORDINDEX, "texcoordindex" },
        { SVGA3D_TS_TEXTURETRANSFORMFLAGS, "texxformflags" },
    };
    uint32_t hash = UINT32_C(2166136261);
    uint32_t i;

    for (i = 0; i < G_N_ELEMENTS(interesting); i++) {
        const VMSVGA3DStateValue *value =
            &context->texture_state[0][interesting[i].name];

        hash ^= value->valid ? value->value : UINT32_C(0xffffffff);
        hash *= UINT32_C(16777619);
    }
    if (vmsvga3d_artifact_seen(seen, hash)) {
        return;
    }

    for (i = 0; i < G_N_ELEMENTS(interesting); i++) {
        const VMSVGA3DStateValue *value =
            &context->texture_state[0][interesting[i].name];
        float as_float;

        memcpy(&as_float, &value->value, sizeof(as_float));
        fprintf(stderr,
                "VMVGA-PS8-SAMPLER hash=%08x %s valid=%u value=%u "
                "raw=0x%08x asfloat=%.6f\n",
                hash, interesting[i].label, value->valid, value->value,
                value->value, (double)as_float);
    }
    fprintf(stderr,
            "VMVGA-PS8-SAMPLER hash=%08x blend=%u src=%u dst=%u eq=%u "
            "separate=%u srca=%u dsta=%u alphatest=%u alpharef=%u "
            "colorwrite=%u valid_cw=%u\n",
            hash,
            context->render_state[SVGA3D_RS_BLENDENABLE].value,
            context->render_state[SVGA3D_RS_SRCBLEND].value,
            context->render_state[SVGA3D_RS_DSTBLEND].value,
            context->render_state[SVGA3D_RS_BLENDEQUATION].value,
            context->render_state[SVGA3D_RS_SEPARATEALPHABLENDENABLE].value,
            context->render_state[SVGA3D_RS_SRCBLENDALPHA].value,
            context->render_state[SVGA3D_RS_DSTBLENDALPHA].value,
            context->render_state[SVGA3D_RS_ALPHATESTENABLE].value,
            context->render_state[SVGA3D_RS_ALPHAREF].value,
            context->render_state[SVGA3D_RS_COLORWRITEENABLE].value,
            context->render_state[SVGA3D_RS_COLORWRITEENABLE].valid);
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_draw_primitives(
    struct vmsvga_state_s *s, uint32_t cid, uint32_t vertex_decl_count,
    const SVGA3dVertexDecl *vertex_decls, uint32_t range_count,
    const SVGA3dPrimitiveRange *ranges, uint32_t divisor_count,
    const SVGA3dVertexDivisor *divisors)
{
    VMSVGA3DContext *context;
    VMSVGA3DD3D9VertexElement elements[SVGA3D_MAX_VERTEX_ARRAYS + 1];
    VMSVGA3DD3D9VertexStream streams[SVGA3D_MAX_VERTEX_ARRAYS];
    VMSVGA3DD3D9DrawBatchPlan batch;
    void *declaration = NULL;
    uint32_t stream_count = 0;
    uint32_t vertex_buffer_bytes;
    uint32_t i;
    bool scene_started = false;
    bool success = false;
    bool reset_state = false;
    uint32_t force_mask = 0;
    bool full_replay = false;
    bool ps8_trace = false;
    bool ps8_input_ok = false;
    bool ps8_before_ok = false;
    bool ps8_after_ok = false;
    uint32_t ps8_texture_sid = SVGA3D_INVALID_ID;
    uint32_t ps8_target_sid = SVGA3D_INVALID_ID;
    uint32_t ps8_input_hash = 0;
    uint32_t ps8_before_hash = 0;
    uint32_t ps8_after_hash = 0;
    uint32_t ps8_shader_hash = 0;
    uint32_t ps8_constants_hash = 0;
    uint32_t ps8_sampler_hash = 0;
    VMSVGA3DSurface *ps8_texture = NULL;
    VMSVGA3DSurface *ps8_target = NULL;
    bool ps8_pixels = false;
    bool grey_scan = false;
    uint32_t grey_before_grey = 0;
    uint32_t grey_before_total = 0;
    uint32_t grey_ps = 0;
    uint32_t ps8_px_count = 0;
    uint32_t ps8_px_x[5];
    uint32_t ps8_px_y[5];
    uint32_t ps8_px_src[5];
    uint32_t ps8_px_before[5];
    bool trace = VMVGA_TRACE_LOCAL_ENABLED(VMVGA_TRACE_3D);
    const char *failure_stage = NULL;
    uint32_t failure_range = UINT32_MAX;

    if (s == NULL || !vmsvga3d_dxvk_ready(s->dxvk) || s->svga3d == NULL ||
        vertex_decls == NULL || ranges == NULL || vertex_decl_count == 0 ||
        range_count == 0 ||
        (divisor_count != 0 && divisors == NULL) ||
        (context = vmsvga3d_context(s, cid)) == NULL) {
        if (trace) {
            fprintf(stderr,
                    "VMVGA-D3D9-DRAW unavailable cid=%u decls=%u ranges=%u "
                    "divisors=%u state=%u dxvk=%u vertex=%u range=%u "
                    "divisor_ptr=%u context=%u\n",
                    cid, vertex_decl_count, range_count, divisor_count,
                    s != NULL && s->svga3d != NULL,
                    s != NULL && vmsvga3d_dxvk_ready(s->dxvk),
                    vertex_decls != NULL, ranges != NULL,
                    divisor_count == 0 || divisors != NULL,
                    s != NULL && s->svga3d != NULL &&
                        vmsvga3d_context(s, cid) != NULL);
        }
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (trace) {
        fprintf(stderr,
                "VMVGA-D3D9-DRAW begin cid=%u decls=%u ranges=%u divisors=%u "
                "rt0=%u:%u:%u depth=%u:%u:%u viewport=%u,%u/%ux%u "
                "viewport_valid=%u scissor=%u,%u/%ux%u scissor_valid=%u "
                "vs=%u ps=%u\n",
                cid, vertex_decl_count, range_count, divisor_count,
                context->render_targets[SVGA3D_RT_COLOR0].sid,
                context->render_targets[SVGA3D_RT_COLOR0].face,
                context->render_targets[SVGA3D_RT_COLOR0].mipmap,
                context->render_targets[SVGA3D_RT_DEPTH].sid,
                context->render_targets[SVGA3D_RT_DEPTH].face,
                context->render_targets[SVGA3D_RT_DEPTH].mipmap,
                context->viewport.x, context->viewport.y,
                context->viewport.w, context->viewport.h,
                context->viewport_valid,
                context->scissor.x, context->scissor.y,
                context->scissor.w, context->scissor.h,
                context->scissor_valid,
                context->bound_shader[SVGA3D_SHADERTYPE_VS -
                                      SVGA3D_SHADERTYPE_MIN],
                context->bound_shader[SVGA3D_SHADERTYPE_PS -
                                      SVGA3D_SHADERTYPE_MIN]);

        if (g_strcmp0(getenv("VMVGA_ARTIFACT_DRAW_STATE"), "1") == 0) {
            fprintf(stderr,
                    "VMVGA-AERO-DRAW-STATE cid=%u rt=%u ps=%u "
                    "scissor=%u,%u/%ux%u blend=%u src=%u dst=%u eq=%u "
                    "separate=%u srca=%u dsta=%u eqa=%u "
                    "tex0=%u tex1=%u tex2=%u tex3=%u\n",
                    cid, context->render_targets[SVGA3D_RT_COLOR0].sid,
                    context->bound_shader[SVGA3D_SHADERTYPE_PS -
                                          SVGA3D_SHADERTYPE_MIN],
                    context->scissor.x, context->scissor.y,
                    context->scissor.w, context->scissor.h,
                    context->render_state[SVGA3D_RS_BLENDENABLE].value,
                    context->render_state[SVGA3D_RS_SRCBLEND].value,
                    context->render_state[SVGA3D_RS_DSTBLEND].value,
                    context->render_state[SVGA3D_RS_BLENDEQUATION].value,
                    context->render_state[
                        SVGA3D_RS_SEPARATEALPHABLENDENABLE].value,
                    context->render_state[SVGA3D_RS_SRCBLENDALPHA].value,
                    context->render_state[SVGA3D_RS_DSTBLENDALPHA].value,
                    context->render_state[
                        SVGA3D_RS_BLENDEQUATIONALPHA].value,
                    context->texture_state[0][SVGA3D_TS_BIND_TEXTURE].value,
                    context->texture_state[1][SVGA3D_TS_BIND_TEXTURE].value,
                    context->texture_state[2][SVGA3D_TS_BIND_TEXTURE].value,
                    context->texture_state[3][SVGA3D_TS_BIND_TEXTURE].value);
        }

        for (i = 0; i < vertex_decl_count; i++) {
            fprintf(stderr,
                    "VMVGA-D3D9-DRAW decl[%u] sid=%u offset=%u stride=%u "
                    "type=%u method=%u usage=%u usage_index=%u "
                    "range_hint=%u:%u\n",
                    i, vertex_decls[i].array.surfaceId,
                    vertex_decls[i].array.offset,
                    vertex_decls[i].array.stride,
                    vertex_decls[i].identity.type,
                    vertex_decls[i].identity.method,
                    vertex_decls[i].identity.usage,
                    vertex_decls[i].identity.usageIndex,
                    vertex_decls[i].rangeHint.first,
                    vertex_decls[i].rangeHint.last);
        }

        for (i = 0; i < range_count; i++) {
            fprintf(stderr,
                    "VMVGA-D3D9-DRAW range[%u] prim=%u count=%u index_sid=%u "
                    "index_offset=%u index_stride=%u index_width=%u bias=%d\n",
                    i, ranges[i].primType, ranges[i].primitiveCount,
                    ranges[i].indexArray.surfaceId,
                    ranges[i].indexArray.offset,
                    ranges[i].indexArray.stride,
                    ranges[i].indexWidth, ranges[i].indexBias);
        }

        for (i = 0; i < divisor_count; i++) {
            fprintf(stderr,
                    "VMVGA-D3D9-DRAW divisor[%u] value=0x%08x count=%u "
                    "indexed=%u instance=%u\n",
                    i, divisors[i].value, divisors[i].count,
                    divisors[i].indexedData, divisors[i].instanceData);
        }
    }

    if (g_strcmp0(getenv("VMVGA_ARTIFACT_TEXTURE_BARRIER"), "1") == 0) {
        uint32_t texture_sid =
            context->texture_state[0][SVGA3D_TS_BIND_TEXTURE].value;

        if (texture_sid != SVGA3D_INVALID_ID &&
            texture_sid < SVGA3D_MAX_SURFACE_IDS) {
            VMSVGA3DSurface *texture = s->svga3d->surfaces[texture_sid];
            bool barrier_ok =
                texture != NULL && texture->mip_count != 0 &&
                texture->dxvk_surface != NULL &&
                vmsvga3d_dxvk_readback_image(
                    s->dxvk, texture->dxvk_surface, 0, &texture->mips[0]);

            fprintf(stderr,
                    "VMVGA-ARTIFACT-BISECT texture-barrier=%s sid=%u "
                    "cid=%u ps=%u rt=%u\n",
                    barrier_ok ? "OK" : "FAIL", texture_sid, cid,
                    context->bound_shader[SVGA3D_SHADERTYPE_PS -
                                          SVGA3D_SHADERTYPE_MIN],
                    context->render_targets[SVGA3D_RT_COLOR0].sid);
        }
    }

    /* Diagnostic only: the Win7 Aero trace repeatedly shows an opaque PS 8
     * pass immediately after the blended glass pass, over the same scissor
     * rectangles on the two desktop render targets.  Suppress only that pass
     * when explicitly requested so one boot can establish whether it creates
     * the flat grey/blue blocks.  This is not intended as a rendering fix. */
    if (g_strcmp0(getenv("VMVGA_ARTIFACT_SKIP_PS8"), "1") == 0 &&
        context->bound_shader[SVGA3D_SHADERTYPE_PS -
                              SVGA3D_SHADERTYPE_MIN] == 8 &&
        (context->render_targets[SVGA3D_RT_COLOR0].sid == 4 ||
         context->render_targets[SVGA3D_RT_COLOR0].sid == 6)) {
        fprintf(stderr,
                "VMVGA-ARTIFACT-BISECT skip-ps=8 cid=%u rt=%u "
                "scissor=%u,%u/%ux%u\n",
                cid, context->render_targets[SVGA3D_RT_COLOR0].sid,
                context->scissor.x, context->scissor.y,
                context->scissor.w, context->scissor.h);
        return VMSVGA3D_D3D9_ACCEL_COMPLETE;
    }

    if (!vmsvga3d_d3d9_vertex_layout(
            vertex_decls, vertex_decl_count, divisors, divisor_count, elements,
            G_N_ELEMENTS(elements), streams, G_N_ELEMENTS(streams),
            &stream_count)) {
        failure_stage = "vertex-layout";
        goto out;
    }

    if (trace) {
        fprintf(stderr, "VMVGA-D3D9-DRAW layout streams=%u\n", stream_count);
        for (i = 0; i < vertex_decl_count; i++) {
            fprintf(stderr,
                    "VMVGA-D3D9-DRAW element[%u] stream=%u offset=%u type=%u "
                    "method=%u usage=%u usage_index=%u\n",
                    i, elements[i].stream, elements[i].offset,
                    elements[i].type, elements[i].method,
                    elements[i].usage, elements[i].usage_index);
        }
        for (i = 0; i < stream_count; i++) {
            fprintf(stderr,
                    "VMVGA-D3D9-DRAW stream[%u] sid=%u source_offset=%u "
                    "stride=%u frequency=0x%08x first_decl=%u decl_count=%u\n",
                    i, streams[i].surface_id, streams[i].source_offset,
                    streams[i].stride, streams[i].frequency,
                    streams[i].first_decl, streams[i].decl_count);
        }
    }

    if (!vmsvga3d_d3d9_draw_batch_plan(stream_count, vertex_decl_count,
                                        divisor_count, &batch)) {
        failure_stage = "batch-plan";
        goto out;
    }

    /* A new context still needs a pristine native D3D9 state and a complete
     * replay.  Shader bindings and constants are independent D3D9 state, so a
     * shader switch only needs the dirty shader stage rather than replaying
     * render targets, fixed-function state, and all texture stages. */
    /* VMVGA_REPLAY_MASK forces only some state classes every draw:
     *   1 device reset   2 render targets   4 fixed (viewport/scissor/RS/TS
     *   transforms)      8 textures+samplers   16 shaders
     * VMVGA_ARTIFACT_FULL_REPLAY=1 is the same as mask 31. */
    {
        static int replay_mask = -1;

        if (replay_mask < 0) {
            const char *m = getenv("VMVGA_REPLAY_MASK");
            replay_mask = m ? (int)strtol(m, NULL, 0) : 0;
            if (g_strcmp0(getenv("VMVGA_ARTIFACT_FULL_REPLAY"), "1") == 0) {
                replay_mask = 31;
            }
            /* VMVGA_REPLAY_NORESET=1: same border fix without the expensive
             * device reset (measured: mask 30 fixes the borders too). */
            if (replay_mask == 31 &&
                g_strcmp0(getenv("VMVGA_REPLAY_NORESET"), "1") == 0) {
                replay_mask = 30;
            }
            fprintf(stderr, "VMVGA-REPLAY-MASK %d\n", replay_mask);
        }
        force_mask = (uint32_t)replay_mask;
    }
    /* Smart replay (VMVGA_REPLAY_SMART=1; default off = force every draw):
     * nothing but state-sets and draws ran since this context's last draw,
     * so the context's own dirty flags are exact and the forced classes can
     * be skipped. */
    {
        static int smart = -1;

        if (smart < 0) {
            /* Opt-in: measured 2026-09-23 the forced replay costs ~1.5 us
             * per draw, so this saves little; suspected in a 3DMark
             * DEVICE_LOST. */
            smart = g_strcmp0(getenv("VMVGA_REPLAY_SMART"), "1") == 0;
            fprintf(stderr, "VMVGA-REPLAY-SMART %d\n", smart);
        }
        if (force_mask != 0) {
            if (smart && context->legacy_replay_epoch == vmsvga3d_native_epoch &&
                s->svga3d->active_legacy_context_id == cid) {
                force_mask = 0;
            } else {
                s->perf.prof2d_draw_forced++;
            }
        }
    }
    reset_state = context->legacy_full_replay ||
                  s->svga3d->active_legacy_context_id != cid ||
                  (force_mask & 1u) != 0;
    full_replay = context->legacy_full_replay ||
                  s->svga3d->active_legacy_context_id != cid ||
                  force_mask == 31u;
    if (reset_state && !vmsvga3d_dxvk_reset_state(s->dxvk)) {
        failure_stage = "reset-state-before";
        goto out;
    }
    if ((full_replay || (force_mask & 2u) ||
         (context->legacy_pipeline_dirty &
          VMSVGA3D_LEGACY_PIPELINE_DIRTY_TARGETS) != 0) &&
        !vmsvga3d_dxvk_apply_context_targets(
            s, context, full_replay || (force_mask & 2u))) {
        failure_stage = "apply-targets";
        goto out;
    }
    if ((full_replay || (force_mask & 4u) ||
         (context->legacy_pipeline_dirty &
          VMSVGA3D_LEGACY_PIPELINE_DIRTY_FIXED) != 0) &&
        !vmsvga3d_dxvk_apply_context_fixed_state(
            s, context, full_replay || (force_mask & 4u))) {
        failure_stage = "apply-fixed-state";
        goto out;
    }
    if ((full_replay || (force_mask & 8u) ||
         (context->legacy_pipeline_dirty &
          VMSVGA3D_LEGACY_PIPELINE_DIRTY_TEXTURES) != 0) &&
        !vmsvga3d_dxvk_apply_context_textures(
            s, context, trace, full_replay || (force_mask & 8u))) {
        failure_stage = "apply-textures";
        goto out;
    }
    if ((full_replay || (force_mask & 16u) ||
         (context->legacy_pipeline_dirty &
          VMSVGA3D_LEGACY_PIPELINE_DIRTY_SHADERS) != 0) &&
        !vmsvga3d_dxvk_apply_context_shaders(
            s, context, full_replay || (force_mask & 16u))) {
        failure_stage = "apply-shaders";
        goto out;
    }

    if (context->bound_shader[SVGA3D_SHADERTYPE_PS - SVGA3D_SHADERTYPE_MIN] ==
        SVGA3D_INVALID_ID) {
        void *ff_ps = vmsvga3d_d3d9_select_ff_color_ps(
            s, context, vertex_decl_count, vertex_decls);
        if (!vmsvga3d_dxvk_shader_bind(
                s->dxvk, VMSVGA3D_D3D9_SHADER_STAGE_PIXEL, ff_ps)) {
            failure_stage = "apply-ff-color-ps";
            goto out;
        }
    }

    ps8_target_sid = context->render_targets[SVGA3D_RT_COLOR0].sid;
    {
        static int ps8_trace_env = -1;
        if (ps8_trace_env < 0) {
            ps8_trace_env =
                g_strcmp0(getenv("VMVGA_ARTIFACT_PS8_TRACE"), "1") == 0;
        }
        ps8_trace = ps8_trace_env &&
                    context->bound_shader[SVGA3D_SHADERTYPE_PS -
                                          SVGA3D_SHADERTYPE_MIN] ==
                        vmsvga3d_artifact_ps8_shader_id() &&
                    vmsvga3d_artifact_ps8_is_target(ps8_target_sid);
    }
    if (ps8_trace) {
        const uint32_t ps =
            SVGA3D_SHADERTYPE_PS - SVGA3D_SHADERTYPE_MIN;
        VMSVGA3DShader *shader =
            context->shader[ps][vmsvga3d_artifact_ps8_shader_id()];
        uint32_t state;

        ps8_texture_sid =
            context->texture_state[0][SVGA3D_TS_BIND_TEXTURE].value;
        if (ps8_texture_sid < SVGA3D_MAX_SURFACE_IDS) {
            ps8_texture = s->svga3d->surfaces[ps8_texture_sid];
        }
        if (ps8_target_sid < SVGA3D_MAX_SURFACE_IDS) {
            ps8_target = s->svga3d->surfaces[ps8_target_sid];
        }
        if (shader != NULL && shader->bytecode != NULL) {
            ps8_shader_hash = vmsvga3d_artifact_fnv1a32(
                shader->bytecode, shader->bytecode_size);
        }
        ps8_constants_hash =
            vmsvga3d_artifact_ps_constants_hash(context);
        ps8_sampler_hash = UINT32_C(2166136261);
        for (state = 0; state < SVGA3D_TS_MAX; state++) {
            if (!context->texture_state[0][state].valid) {
                continue;
            }
            ps8_sampler_hash ^= state;
            ps8_sampler_hash *= UINT32_C(16777619);
            ps8_sampler_hash ^=
                context->texture_state[0][state].value;
            ps8_sampler_hash *= UINT32_C(16777619);
        }
        if (ps8_texture != NULL && ps8_texture->mip_count != 0 &&
            ps8_texture->dxvk_surface != NULL) {
            ps8_input_ok = vmsvga3d_dxvk_readback_image(
                s->dxvk, ps8_texture->dxvk_surface, 0,
                &ps8_texture->mips[0]);
            if (ps8_input_ok) {
                ps8_input_hash = vmsvga3d_artifact_fnv1a32(
                    ps8_texture->mips[0].data,
                    ps8_texture->mips[0].data_size);
            }
        }
        if (ps8_target != NULL && ps8_target->mip_count != 0 &&
            ps8_target->dxvk_surface != NULL) {
            ps8_before_ok = vmsvga3d_dxvk_readback_image(
                s->dxvk, ps8_target->dxvk_surface, 0,
                &ps8_target->mips[0]);
            if (ps8_before_ok) {
                ps8_before_hash = vmsvga3d_artifact_fnv1a32(
                    ps8_target->mips[0].data,
                    ps8_target->mips[0].data_size);
            }
        }
    }

    /* Diagnostic only (VMVGA_ARTIFACT_GREY_SCAN=1).  Assumption-free: forget
     * source-to-destination mapping entirely and just ask, for EVERY pixel
     * shader drawing to a desktop target, how many pixels in its scissor are
     * greyscale (r==g==b) before and after the draw.  Stripping
     * `mov r0.w, c0.x` did not restore colour, which leaves PS 8 differing
     * from PS 9 only by an unused `def` -- implausible enough that the
     * inference "PS 9 writes colour" must be measured rather than trusted. */
    if (g_strcmp0(getenv("VMVGA_ARTIFACT_GREY_SCAN"), "1") == 0 &&
        (context->render_targets[SVGA3D_RT_COLOR0].sid == 4 ||
         context->render_targets[SVGA3D_RT_COLOR0].sid == 6) &&
        context->scissor.w != 0 && context->scissor.h != 0) {
        uint32_t rt_sid = context->render_targets[SVGA3D_RT_COLOR0].sid;
        VMSVGA3DSurface *target =
            rt_sid < SVGA3D_MAX_SURFACE_IDS ?
            s->svga3d->surfaces[rt_sid] : NULL;

        grey_ps = context->bound_shader[SVGA3D_SHADERTYPE_PS -
                                        SVGA3D_SHADERTYPE_MIN];
        if (target != NULL && target->mip_count != 0 &&
            target->dxvk_surface != NULL &&
            vmsvga3d_dxvk_readback_image(s->dxvk, target->dxvk_surface, 0,
                                         &target->mips[0])) {
            uint32_t row;

            for (row = 0; row < context->scissor.h; row++) {
                uint32_t column;

                for (column = 0; column < context->scissor.w; column++) {
                    uint32_t pixel;

                    if (!vmsvga3d_artifact_pixel(
                            &target->mips[0], context->scissor.x + column,
                            context->scissor.y + row, &pixel)) {
                        continue;
                    }
                    /* Sole update site for grey_before_total. */
                    grey_before_total++;
                    if (((pixel >> 16) & 0xffu) == ((pixel >> 8) & 0xffu) &&
                        ((pixel >> 8) & 0xffu) == (pixel & 0xffu)) {
                        /* Sole update site for grey_before_grey. */
                        grey_before_grey++;
                    }
                }
            }
            grey_scan = grey_before_total != 0;
        }
    }

    /* Diagnostic only (VMVGA_ARTIFACT_PS8_PIXELS=1): every logged PS 8 quad
     * maps texture to destination 1:1 (UV * texsize == position, exactly), so
     * a correct PS 8 must leave target(x,y) == surface5(x,y) inside its
     * scissor.  Snapshot the source and the pre-draw destination at five
     * sample points now, and compare the whole rect after the draw.  This
     * separates "PS 8 writes wrong pixels" from "PS 8 is right and a later
     * pass ruins it" without any further guessing. */
    /* The gate below anchors on three guest-allocated ids.  If any of them
     * has shifted, the gate emits nothing at all, which looks exactly like
     * "no corruption was found".  Report the ids actually observed instead,
     * bounded by the usual seen-table, so the same boot that misses also
     * says what to re-anchor to.  Observational only; no rendering state is
     * touched and no profile counter is added. */
    if (g_strcmp0(getenv("VMVGA_ARTIFACT_PS8_PIXELS"), "1") == 0 &&
        context->scissor.w != 0 && context->scissor.h != 0) {
        const uint32_t observed_ps =
            context->bound_shader[SVGA3D_SHADERTYPE_PS -
                                  SVGA3D_SHADERTYPE_MIN];
        const uint32_t observed_tex =
            context->texture_state[0][SVGA3D_TS_BIND_TEXTURE].value;
        const bool gate_matches =
            observed_ps == vmsvga3d_artifact_ps8_shader_id() &&
            vmsvga3d_artifact_ps8_is_target(ps8_target_sid) &&
            observed_tex == vmsvga3d_artifact_ps8_texture_id();

        if (!gate_matches) {
            static VMSVGA3DArtifactSeen ps8_gate_seen;
            uint32_t key = observed_ps;

            key = (key * UINT32_C(16777619)) ^ ps8_target_sid;
            key = (key * UINT32_C(16777619)) ^ observed_tex;
            if (!vmsvga3d_artifact_seen(&ps8_gate_seen, key)) {
                fprintf(stderr,
                        "VMVGA-PS8-GATE miss ps=%u rt=%u tex0=%u "
                        "want_ps=%u want_rt=%u,%u want_tex0=%u "
                        "scissor=%u,%u/%ux%u\n",
                        observed_ps, ps8_target_sid, observed_tex,
                        vmsvga3d_artifact_ps8_shader_id(),
                        vmsvga3d_artifact_ps8_target_a(),
                        vmsvga3d_artifact_ps8_target_b(),
                        vmsvga3d_artifact_ps8_texture_id(),
                        context->scissor.x, context->scissor.y,
                        context->scissor.w, context->scissor.h);
            }
        }
    }

    if (g_strcmp0(getenv("VMVGA_ARTIFACT_PS8_PIXELS"), "1") == 0 &&
        context->bound_shader[SVGA3D_SHADERTYPE_PS -
                              SVGA3D_SHADERTYPE_MIN] ==
            vmsvga3d_artifact_ps8_shader_id() &&
        vmsvga3d_artifact_ps8_is_target(ps8_target_sid) &&
        context->texture_state[0][SVGA3D_TS_BIND_TEXTURE].value ==
            vmsvga3d_artifact_ps8_texture_id() &&
        context->scissor.w != 0 && context->scissor.h != 0) {
        static VMSVGA3DArtifactSeen ps8_sampler_seen;
        VMSVGA3DSurface *source =
            vmsvga3d_artifact_ps8_texture_id() < SVGA3D_MAX_SURFACE_IDS ?
            s->svga3d->surfaces[vmsvga3d_artifact_ps8_texture_id()] : NULL;
        VMSVGA3DSurface *target =
            ps8_target_sid < SVGA3D_MAX_SURFACE_IDS ?
            s->svga3d->surfaces[ps8_target_sid] : NULL;

        vmsvga3d_artifact_dump_sampler(context, &ps8_sampler_seen);

        /* The measured PS 8 output is (src.r, src.r, src.r, 1) -- a channel
         * broadcast, which is what a luminance/single-channel view produces.
         * Print each participating surface's declared SVGA3D format and the
         * D3D9 format it is created with, once, so the mapping is evidence
         * rather than inference. */
        {
            static VMSVGA3DArtifactSeen ps8_format_seen;
            const uint32_t interesting_sids[3] = {
                vmsvga3d_artifact_ps8_texture_id(),
                vmsvga3d_artifact_ps8_target_a(),
                vmsvga3d_artifact_ps8_target_b(),
            };
            uint32_t fi;

            for (fi = 0; fi < G_N_ELEMENTS(interesting_sids); fi++) {
                uint32_t sid = interesting_sids[fi];
                VMSVGA3DSurface *surface =
                    sid < SVGA3D_MAX_SURFACE_IDS ?
                    s->svga3d->surfaces[sid] : NULL;
                uint32_t key;

                if (surface == NULL || surface->mip_count == 0) {
                    continue;
                }
                key = (sid << 24) ^ (uint32_t)surface->format;
                if (vmsvga3d_artifact_seen(&ps8_format_seen, key)) {
                    continue;
                }
                fprintf(stderr,
                        "VMVGA-PS8-FORMAT sid=%u svga_format=%u "
                        "d3d9_format=%u size=%ux%u pitch=%u data_size=%u "
                        "flags=0x%llx mips=%u\n",
                        sid, (uint32_t)surface->format,
                        vmsvga3d_d3d9_surface_format(surface->format),
                        surface->mips[0].size.width,
                        surface->mips[0].size.height,
                        surface->mips[0].pitch,
                        surface->mips[0].data_size,
                        (unsigned long long)surface->surface_flags,
                        surface->mip_count);
            }
        }

        if (source != NULL && target != NULL && source->mip_count != 0 &&
            target->mip_count != 0 && source->dxvk_surface != NULL &&
            target->dxvk_surface != NULL &&
            vmsvga3d_dxvk_readback_image(s->dxvk, source->dxvk_surface, 0,
                                         &source->mips[0]) &&
            vmsvga3d_dxvk_readback_image(s->dxvk, target->dxvk_surface, 0,
                                         &target->mips[0])) {
            uint32_t candidates[5][2] = {
                { context->scissor.x, context->scissor.y },
                { context->scissor.x + context->scissor.w - 1u,
                  context->scissor.y },
                { context->scissor.x,
                  context->scissor.y + context->scissor.h - 1u },
                { context->scissor.x + context->scissor.w - 1u,
                  context->scissor.y + context->scissor.h - 1u },
                { context->scissor.x + context->scissor.w / 2u,
                  context->scissor.y + context->scissor.h / 2u },
            };
            uint32_t i;

            for (i = 0; i < 5u; i++) {
                uint32_t src_pixel;
                uint32_t dst_pixel;

                if (!vmsvga3d_artifact_pixel(&source->mips[0], candidates[i][0],
                                             candidates[i][1], &src_pixel) ||
                    !vmsvga3d_artifact_pixel(&target->mips[0], candidates[i][0],
                                             candidates[i][1], &dst_pixel)) {
                    continue;
                }
                /* The only update site for ps8_px_count and the four arrays. */
                ps8_px_x[ps8_px_count] = candidates[i][0];
                ps8_px_y[ps8_px_count] = candidates[i][1];
                ps8_px_src[ps8_px_count] = src_pixel;
                ps8_px_before[ps8_px_count] = dst_pixel;
                ps8_px_count++;
            }
            ps8_pixels = ps8_px_count != 0;
        }
    }

    /* Diagnostic only: replace the dominant PS8 background-restoration draw
     * with an equal-coordinate point copy from the full-screen texture.  This
     * preserves the guest's dirty/scissor region while bypassing only the
     * shader, vertex declaration, and texture-coordinate path. */
    if (g_strcmp0(getenv("VMVGA_ARTIFACT_PS8_DIRECT_COPY"), "1") == 0 &&
        context->bound_shader[SVGA3D_SHADERTYPE_PS -
                              SVGA3D_SHADERTYPE_MIN] == 8 &&
        vmsvga3d_artifact_ps8_is_target(ps8_target_sid) &&
        ps8_target_sid < SVGA3D_MAX_SURFACE_IDS &&
        context->texture_state[0][SVGA3D_TS_BIND_TEXTURE].value == 5) {
        VMSVGA3DSurface *source = s->svga3d->surfaces[5];
        VMSVGA3DSurface *destination =
            s->svga3d->surfaces[ps8_target_sid];
        VMSVGA3DD3D9Rect rect;
        bool copy_ok = false;

        vmsvga3d_d3d9_rect(&context->scissor, &rect);
        if (source != NULL && destination != NULL &&
            source->mip_count != 0 && destination->mip_count != 0 &&
            source->dxvk_surface != NULL &&
            destination->dxvk_surface != NULL &&
            context->scissor.x + context->scissor.w <=
                source->mips[0].size.width &&
            context->scissor.y + context->scissor.h <=
                source->mips[0].size.height &&
            context->scissor.x + context->scissor.w <=
                destination->mips[0].size.width &&
            context->scissor.y + context->scissor.h <=
                destination->mips[0].size.height) {
            copy_ok = vmsvga3d_dxvk_surface_stretch_rect(
                s->dxvk, source->dxvk_surface, 0, &rect,
                destination->dxvk_surface, 0, &rect, 1);
        }
        fprintf(stderr,
                "VMVGA-ARTIFACT-BISECT ps8-direct-copy=%s src=5 dst=%u "
                "rect=%u,%u/%ux%u\n",
                copy_ok ? "OK" : "FAIL", ps8_target_sid,
                context->scissor.x, context->scissor.y,
                context->scissor.w, context->scissor.h);
        if (!copy_ok) {
            failure_stage = "ps8-direct-copy";
            goto out;
        }
        success = true;
        goto out;
    }

    declaration = vmsvga3d_dxvk_vertex_declaration_get_cached(s->dxvk,
                                                               elements);
    if (declaration == NULL) {
        failure_stage = "get-vertex-declaration";
        goto out;
    }
    if (!vmsvga3d_dxvk_vertex_declaration_bind(s->dxvk, declaration)) {
        failure_stage = "bind-vertex-declaration";
        goto out;
    }

    for (i = 0; i < stream_count; i++) {
        VMSVGA3DSurface *surface;

        if (streams[i].surface_id >= SVGA3D_MAX_SURFACE_IDS) {
            failure_stage = "stream-sid-range";
            goto out;
        }
        surface = s->svga3d->surfaces[streams[i].surface_id];
        if (surface == NULL) {
            failure_stage = "stream-surface-missing";
            goto out;
        }
        if (!vmsvga3d_dxvk_materialize_buffer(
                s, surface, VMSVGA3D_D3D9_RESOURCE_USE_VERTEX_BUFFER, 0)) {
            failure_stage = "materialize-vertex-buffer";
            goto out;
        }
        if (trace) {
            const uint8_t *bytes = surface->mips[0].data;
            uint32_t byte_count = (uint32_t)surface->storage_bytes;
            uint32_t checksum = UINT32_C(2166136261);
            uint32_t j;

            /* This byte walk is deliberately inside the exact runtime trace
             * guard.  The baseline already had this per-stream trace branch,
             * so disabled tracing gains no extra hot-path branch here. */
            for (j = 0; j < byte_count; j++) {
                checksum ^= bytes[j];
                checksum *= UINT32_C(16777619);
            }

            fprintf(stderr,
                    "VMVGA-D3D9-DRAW stream-bind[%u] sid=%u storage=%llu "
                    "dxvk=%p offset=%u stride=%u frequency=0x%08x\n",
                    i, streams[i].surface_id,
                    (unsigned long long)surface->storage_bytes,
                    surface->dxvk_surface, streams[i].source_offset,
                    streams[i].stride, streams[i].frequency);
            fprintf(stderr,
                    "VMVGA-D3D9-BUFFER sid=%u role=vertex bytes=%u "
                    "checksum=fnv1a32:%08x result=OK\n",
                    surface->sid, byte_count, checksum);
        }
        if (!vmsvga3d_dxvk_set_stream_source(
                s->dxvk, i, surface->dxvk_surface, streams[i].source_offset,
                streams[i].stride)) {
            failure_stage = "set-stream-source";
            goto out;
        }
        if (!vmsvga3d_dxvk_set_stream_frequency(
                s->dxvk, i, streams[i].frequency)) {
            failure_stage = "set-stream-frequency";
            goto out;
        }
    }

    /* Diagnostic only (VMVGA_ARTIFACT_PS8_VERTEX=1): dump the guest quad that
     * feeds the dominant PS8 desktop replacement draw, plus the bound VS/PS
     * bytecode and float constants.  Placed after every stream is materialized
     * so mips[0].data holds the current guest vertex bytes, and before any
     * draw is issued so nothing observed here can be a post-draw artifact.
     * This reads memory and prints; it changes no rendering state. */
    if (g_strcmp0(getenv("VMVGA_ARTIFACT_PS8_VERTEX"), "1") == 0 &&
        context->bound_shader[SVGA3D_SHADERTYPE_PS -
                              SVGA3D_SHADERTYPE_MIN] == 8 &&
        (context->render_targets[SVGA3D_RT_COLOR0].sid == 4 ||
         context->render_targets[SVGA3D_RT_COLOR0].sid == 6) &&
        context->texture_state[0][SVGA3D_TS_BIND_TEXTURE].value == 5) {
        static VMSVGA3DArtifactSeen ps8_quad_seen;
        static VMSVGA3DArtifactSeen ps8_shader_seen;
        static VMSVGA3DArtifactSeen ps8_const_seen;
        const uint32_t vs_index =
            SVGA3D_SHADERTYPE_VS - SVGA3D_SHADERTYPE_MIN;
        const uint32_t ps_index =
            SVGA3D_SHADERTYPE_PS - SVGA3D_SHADERTYPE_MIN;
        uint32_t vs_shid = context->bound_shader[vs_index];
        uint32_t rt_sid = context->render_targets[SVGA3D_RT_COLOR0].sid;
        VMSVGA3DSurface *rt_surface =
            rt_sid < SVGA3D_MAX_SURFACE_IDS ?
            s->svga3d->surfaces[rt_sid] : NULL;
        VMSVGA3DSurface *tex_surface = s->svga3d->surfaces[5];
        uint32_t stream;

        vmsvga3d_artifact_dump_shader(
            "ps", 8, context->shader[ps_index][8], &ps8_shader_seen);
        if (vs_shid < SVGA3D_MAX_SHADERIDS) {
            vmsvga3d_artifact_dump_shader(
                "vs", vs_shid, context->shader[vs_index][vs_shid],
                &ps8_shader_seen);
        }
        vmsvga3d_artifact_dump_constants("ps", context, ps_index,
                                         &ps8_const_seen);
        vmsvga3d_artifact_dump_constants("vs", context, vs_index,
                                         &ps8_const_seen);

        for (stream = 0; stream < stream_count; stream++) {
            const VMSVGA3DD3D9VertexStream *info = &streams[stream];
            VMSVGA3DSurface *buffer;
            const uint8_t *base;
            uint32_t available;
            uint32_t quad_hash;
            uint32_t vertex;

            if (info->surface_id >= SVGA3D_MAX_SURFACE_IDS ||
                info->stride == 0) {
                continue;
            }
            buffer = s->svga3d->surfaces[info->surface_id];
            if (buffer == NULL || buffer->mip_count == 0 ||
                buffer->mips[0].data == NULL ||
                buffer->storage_bytes > UINT32_MAX) {
                continue;
            }
            available = (uint32_t)buffer->storage_bytes;
            if (info->source_offset >= available ||
                available - info->source_offset < info->stride * 4u) {
                fprintf(stderr,
                        "VMVGA-PS8-VERTEX cid=%u rt=%u stream=%u sid=%u "
                        "offset=%u stride=%u bytes=%u short-read=1\n",
                        cid, rt_sid, stream, info->surface_id,
                        info->source_offset, info->stride, available);
                continue;
            }
            base = buffer->mips[0].data + info->source_offset;

            /* Dedupe on the quad bytes plus the scissor so repeated identical
             * draws do not flood the log; the table also hard-caps output. */
            quad_hash = vmsvga3d_artifact_fnv1a32(base, info->stride * 4u);
            quad_hash ^= context->scissor.x;
            quad_hash *= UINT32_C(16777619);
            quad_hash ^= context->scissor.y;
            quad_hash *= UINT32_C(16777619);
            quad_hash ^= context->scissor.w;
            quad_hash *= UINT32_C(16777619);
            quad_hash ^= context->scissor.h;
            quad_hash *= UINT32_C(16777619);
            if (vmsvga3d_artifact_seen(&ps8_quad_seen, quad_hash)) {
                continue;
            }

            for (vertex = 0; vertex < 4u; vertex++) {
                const uint8_t *data = base + vertex * info->stride;
                char fields[320];
                int used = 0;
                uint32_t decl;

                fields[0] = '\0';
                for (decl = 0;
                     decl < info->decl_count &&
                     decl < VMSVGA3D_ARTIFACT_ELEMENT_MAX;
                     decl++) {
                    const VMSVGA3DD3D9VertexElement *element =
                        &elements[info->first_decl + decl];
                    char text[128];
                    int written;

                    vmsvga3d_artifact_format_element(element, data,
                                                     info->stride, text,
                                                     sizeof(text));
                    written = snprintf(fields + used, sizeof(fields) - used,
                                       " e%u[usage=%u uidx=%u type=%u off=%u]"
                                       "=%s",
                                       decl, element->usage,
                                       element->usage_index, element->type,
                                       element->offset, text);
                    if (written <= 0 ||
                        (size_t)(used + written) >= sizeof(fields)) {
                        break;
                    }
                    used += written;
                }

                fprintf(stderr,
                        "VMVGA-PS8-VERTEX cid=%u rt=%u tex=5 vs=%u quad=%08x "
                        "stream=%u sid=%u offset=%u stride=%u decls=%u v=%u "
                        "scissor=%u,%u/%ux%u rtsize=%ux%u texsize=%ux%u"
                        "%s\n",
                        cid, rt_sid, vs_shid, quad_hash, stream,
                        info->surface_id, info->source_offset, info->stride,
                        info->decl_count, vertex,
                        context->scissor.x, context->scissor.y,
                        context->scissor.w, context->scissor.h,
                        rt_surface != NULL && rt_surface->mip_count != 0 ?
                            rt_surface->mips[0].size.width : 0,
                        rt_surface != NULL && rt_surface->mip_count != 0 ?
                            rt_surface->mips[0].size.height : 0,
                        tex_surface != NULL && tex_surface->mip_count != 0 ?
                            tex_surface->mips[0].size.width : 0,
                        tex_surface != NULL && tex_surface->mip_count != 0 ?
                            tex_surface->mips[0].size.height : 0,
                        fields);
            }
        }
    }

    if (vertex_decls[0].array.surfaceId >= SVGA3D_MAX_SURFACE_IDS) {
        failure_stage = "vertex-buffer-sid-range";
        goto out;
    }
    if (s->svga3d->surfaces[vertex_decls[0].array.surfaceId] == NULL) {
        failure_stage = "vertex-buffer-missing";
        goto out;
    }
    if (s->svga3d->surfaces[vertex_decls[0].array.surfaceId]->storage_bytes >
        UINT32_MAX) {
        failure_stage = "vertex-buffer-too-large";
        goto out;
    }

    vertex_buffer_bytes = (uint32_t)s->svga3d
                              ->surfaces[vertex_decls[0].array.surfaceId]
                              ->storage_bytes;
    if (trace) {
        fprintf(stderr,
                "VMVGA-D3D9-DRAW batch streams=%u begin_scene=%u end_scene=%u "
                "vertex_buffer_bytes=%u\n",
                batch.stream_count, batch.begin_scene, batch.end_scene,
                vertex_buffer_bytes);
    }
    if (batch.begin_scene && !vmsvga3d_dxvk_begin_scene(s->dxvk)) {
        failure_stage = "begin-scene";
        goto out;
    }
    scene_started = batch.begin_scene;

    for (i = 0; i < range_count; i++) {
        VMSVGA3DD3D9DrawRangePlan plan;

        if (!vmsvga3d_d3d9_draw_range_plan(&vertex_decls[0], &ranges[i],
                                            vertex_buffer_bytes, &plan)) {
            failure_range = i;
            failure_stage = "range-plan";
            goto out;
        }

        if (trace) {
            fprintf(stderr,
                    "VMVGA-D3D9-DRAW plan[%u] action=%u prim=%u count=%u "
                    "start_vertex=%u index_sid=%u unbind=%u sync_index=%u "
                    "index_format=%u base=%d min=%u vertices=%u start_index=%u "
                    "indexed_count=%u\n",
                    i, plan.action, plan.primitive_type,
                    plan.primitive_count, plan.start_vertex,
                    plan.index_surface_id, plan.unbind_indices,
                    plan.sync_index_buffer, plan.index_format,
                    plan.indexed.base_vertex_index,
                    plan.indexed.min_vertex_index,
                    plan.indexed.num_vertices, plan.indexed.start_index,
                    plan.indexed.primitive_count);
        }

        if (plan.action == VMSVGA3D_D3D9_DRAW_ACTION_NONINDEXED) {
            if (plan.unbind_indices &&
                !vmsvga3d_dxvk_set_indices(s->dxvk, NULL)) {
                failure_range = i;
                failure_stage = "unbind-indices";
                goto out;
            }
            if (!vmsvga3d_dxvk_draw_primitive(
                    s->dxvk, plan.primitive_type, plan.start_vertex,
                    plan.primitive_count)) {
                failure_range = i;
                failure_stage = "draw-primitive";
                goto out;
            }
            if (trace) {
                fprintf(stderr,
                        "VMVGA-D3D9-DRAW issued[%u] nonindexed prim=%u "
                        "start=%u count=%u\n",
                        i, plan.primitive_type, plan.start_vertex,
                        plan.primitive_count);
            }
        } else {
            VMSVGA3DSurface *index_surface;

            if (plan.index_surface_id >= SVGA3D_MAX_SURFACE_IDS) {
                failure_range = i;
                failure_stage = "index-sid-range";
                goto out;
            }
            index_surface = s->svga3d->surfaces[plan.index_surface_id];
            if (index_surface == NULL) {
                failure_range = i;
                failure_stage = "index-surface-missing";
                goto out;
            }
            if (!vmsvga3d_dxvk_materialize_buffer(
                    s, index_surface,
                    VMSVGA3D_D3D9_RESOURCE_USE_INDEX_BUFFER,
                    ranges[i].indexWidth)) {
                failure_range = i;
                failure_stage = "materialize-index-buffer";
                goto out;
            }
            if (trace) {
                const uint8_t *bytes = index_surface->mips[0].data;
                uint32_t byte_count = (uint32_t)index_surface->storage_bytes;
                uint32_t checksum = UINT32_C(2166136261);
                uint32_t j;

                /* As above, checksum preparation is trace-only and remains
                 * behind the pre-existing per-index-buffer trace branch. */
                for (j = 0; j < byte_count; j++) {
                    checksum ^= bytes[j];
                    checksum *= UINT32_C(16777619);
                }

                fprintf(stderr,
                        "VMVGA-D3D9-DRAW index-bind[%u] sid=%u storage=%llu "
                        "dxvk=%p width=%u\n",
                        i, plan.index_surface_id,
                        (unsigned long long)index_surface->storage_bytes,
                        index_surface->dxvk_surface, ranges[i].indexWidth);
                fprintf(stderr,
                        "VMVGA-D3D9-BUFFER sid=%u role=index bytes=%u "
                        "index_width=%u checksum=fnv1a32:%08x result=OK\n",
                        index_surface->sid, byte_count, ranges[i].indexWidth,
                        checksum);
            }
            if (!vmsvga3d_dxvk_set_indices(s->dxvk,
                                           index_surface->dxvk_surface)) {
                failure_range = i;
                failure_stage = "set-indices";
                goto out;
            }
            if (!vmsvga3d_dxvk_draw_indexed_primitive(
                    s->dxvk, plan.primitive_type,
                    plan.indexed.base_vertex_index,
                    plan.indexed.min_vertex_index, plan.indexed.num_vertices,
                    plan.indexed.start_index,
                    plan.indexed.primitive_count)) {
                failure_range = i;
                failure_stage = "draw-indexed-primitive";
                goto out;
            }
            if (trace) {
                fprintf(stderr,
                        "VMVGA-D3D9-DRAW issued[%u] indexed prim=%u base=%d "
                        "min=%u vertices=%u start=%u count=%u\n",
                        i, plan.primitive_type,
                        plan.indexed.base_vertex_index,
                        plan.indexed.min_vertex_index,
                        plan.indexed.num_vertices, plan.indexed.start_index,
                        plan.indexed.primitive_count);
            }
        }
    }

    if (batch.end_scene) {
        if (!vmsvga3d_dxvk_end_scene(s->dxvk)) {
            scene_started = false;
            failure_stage = "end-scene";
            goto out;
        }
        scene_started = false;
    }

    /* Successful draws make the native D3D9 render targets authoritative.
     * The CPU shadow is deliberately lazy and must not be used to recreate or
     * partially modify these resources until a readback synchronizes it. */
    for (i = SVGA3D_RT_COLOR0; i < SVGA3D_RT_MAX; i++) {
        uint32_t sid = context->render_targets[i].sid;
        VMSVGA3DSurface *target;
        uint32_t level;

        if (sid == SVGA3D_INVALID_ID || sid >= SVGA3D_MAX_SURFACE_IDS ||
            (target = s->svga3d->surfaces[sid]) == NULL) {
            continue;
        }
        level = context->render_targets[i].mipmap;
        if (level < target->mip_count) {
            vmsvga3d_content_set(target, level, VMSVGA3D_CONTENT_D3D9,
                                 "draw");
        }
    }

    if (grey_scan) {
        /* At most 4 lines per pixel shader id, so every shader that draws to a
         * desktop target gets represented without any one flooding the log.
         * Sole update site for grey_logged[] is the increment below. */
        static uint32_t grey_logged[256];
        uint32_t rt_sid = context->render_targets[SVGA3D_RT_COLOR0].sid;
        VMSVGA3DSurface *target =
            rt_sid < SVGA3D_MAX_SURFACE_IDS ?
            s->svga3d->surfaces[rt_sid] : NULL;

        if (grey_ps < G_N_ELEMENTS(grey_logged) &&
            grey_logged[grey_ps] < 4u && target != NULL &&
            target->mip_count != 0 && target->dxvk_surface != NULL &&
            vmsvga3d_dxvk_readback_image(s->dxvk, target->dxvk_surface, 0,
                                         &target->mips[0])) {
            uint32_t after_grey = 0;
            uint32_t after_total = 0;
            uint32_t tex_grey = 0;
            uint32_t tex_total = 0;
            uint32_t row;

            grey_logged[grey_ps]++;

            for (row = 0; row < context->scissor.h; row++) {
                uint32_t column;

                for (column = 0; column < context->scissor.w; column++) {
                    uint32_t pixel;

                    if (!vmsvga3d_artifact_pixel(
                            &target->mips[0], context->scissor.x + column,
                            context->scissor.y + row, &pixel)) {
                        continue;
                    }
                    /* Sole update site for after_total. */
                    after_total++;
                    if (((pixel >> 16) & 0xffu) == ((pixel >> 8) & 0xffu) &&
                        ((pixel >> 8) & 0xffu) == (pixel & 0xffu)) {
                        /* Sole update site for after_grey. */
                        after_grey++;
                    }
                }
            }

            /* Also measure the greyness of the SAMPLED texture itself.  A
             * greyscale OUTPUT only proves sampling is broken if the INPUT
             * was coloured; surfaces 10/12 may simply hold grey content.
             * This is the comparison that decides it. */
            {
                uint32_t tex_sid =
                    context->texture_state[0][SVGA3D_TS_BIND_TEXTURE].value;
                VMSVGA3DSurface *tex =
                    tex_sid < SVGA3D_MAX_SURFACE_IDS ?
                    s->svga3d->surfaces[tex_sid] : NULL;

                tex_grey = 0;
                tex_total = 0;
                if (tex != NULL && tex->mip_count != 0 &&
                    tex->dxvk_surface != NULL &&
                    vmsvga3d_dxvk_readback_image(s->dxvk, tex->dxvk_surface,
                                                 0, &tex->mips[0])) {
                    uint32_t ty;

                    for (ty = 0; ty < tex->mips[0].size.height; ty++) {
                        uint32_t tx;

                        for (tx = 0; tx < tex->mips[0].size.width; tx++) {
                            uint32_t pixel;

                            if (!vmsvga3d_artifact_pixel(&tex->mips[0], tx, ty,
                                                         &pixel)) {
                                continue;
                            }
                            /* Sole update site for tex_total. */
                            tex_total++;
                            if (((pixel >> 16) & 0xffu) ==
                                    ((pixel >> 8) & 0xffu) &&
                                ((pixel >> 8) & 0xffu) == (pixel & 0xffu)) {
                                /* Sole update site for tex_grey. */
                                tex_grey++;
                            }
                        }
                    }
                }
            }

            fprintf(stderr,
                    "VMVGA-GREY-SCAN ps=%u vs=%u rt=%u tex0=%u "
                    "texgrey=%u/%u "
                    "scissor=%u,%u/%ux%u before_grey=%u/%u after_grey=%u/%u\n",
                    grey_ps,
                    context->bound_shader[SVGA3D_SHADERTYPE_VS -
                                          SVGA3D_SHADERTYPE_MIN],
                    rt_sid,
                    context->texture_state[0][SVGA3D_TS_BIND_TEXTURE].value,
                    tex_grey, tex_total,
                    context->scissor.x, context->scissor.y,
                    context->scissor.w, context->scissor.h,
                    grey_before_grey, grey_before_total,
                    after_grey, after_total);
        }
    }

    if (ps8_pixels) {
        static VMSVGA3DArtifactSeen ps8_pixel_seen;
        VMSVGA3DSurface *source =
            vmsvga3d_artifact_ps8_texture_id() < SVGA3D_MAX_SURFACE_IDS ?
            s->svga3d->surfaces[vmsvga3d_artifact_ps8_texture_id()] : NULL;
        VMSVGA3DSurface *target = s->svga3d->surfaces[ps8_target_sid];
        uint32_t scissor_hash = vmsvga3d_artifact_fnv1a32(&context->scissor,
                                                          sizeof(context->scissor));

        scissor_hash ^= ps8_target_sid;
        scissor_hash *= UINT32_C(16777619);

        if (source != NULL && target != NULL &&
            !vmsvga3d_artifact_seen(&ps8_pixel_seen, scissor_hash) &&
            vmsvga3d_dxvk_readback_image(s->dxvk, target->dxvk_surface, 0,
                                         &target->mips[0])) {
            uint32_t match = 0;
            uint32_t differ = 0;
            uint32_t unreadable = 0;
            uint32_t row;
            uint32_t i;

            for (row = 0; row < context->scissor.h; row++) {
                uint32_t column;

                for (column = 0; column < context->scissor.w; column++) {
                    uint32_t x = context->scissor.x + column;
                    uint32_t y = context->scissor.y + row;
                    uint32_t src_pixel;
                    uint32_t dst_pixel;

                    if (!vmsvga3d_artifact_pixel(&source->mips[0], x, y,
                                                 &src_pixel) ||
                        !vmsvga3d_artifact_pixel(&target->mips[0], x, y,
                                                 &dst_pixel)) {
                        /* Sole update site for unreadable. */
                        unreadable++;
                        continue;
                    }
                    if ((src_pixel & UINT32_C(0x00ffffff)) ==
                        (dst_pixel & UINT32_C(0x00ffffff))) {
                        /* Sole update site for match. */
                        match++;
                    } else {
                        /* Sole update site for differ. */
                        differ++;
                    }
                }
            }

            fprintf(stderr,
                    "VMVGA-PS8-PIXELS rt=%u scissor=%u,%u/%ux%u rgb_match=%u "
                    "rgb_differ=%u unreadable=%u\n",
                    ps8_target_sid, context->scissor.x, context->scissor.y,
                    context->scissor.w, context->scissor.h, match, differ,
                    unreadable);

            /* The desktop ping-pongs between targets 4 and 6.  If DWM only
             * redraws damaged regions and expects the target it is drawing
             * into to already hold the previous frame, then whatever QEMU
             * fails to carry across the alternation shows up as transient
             * wrong-colour rectangles on an idle desktop -- and disappears
             * when something forces continuous full redraw, such as a playing
             * video.  Measure that divergence directly. */
            {
                uint32_t other_sid =
                    ps8_target_sid == vmsvga3d_artifact_ps8_target_a() ?
                    vmsvga3d_artifact_ps8_target_b() :
                    vmsvga3d_artifact_ps8_target_a();
                VMSVGA3DSurface *other =
                    other_sid < SVGA3D_MAX_SURFACE_IDS ?
                    s->svga3d->surfaces[other_sid] : NULL;

                if (other != NULL && other->mip_count != 0 &&
                    other->dxvk_surface != NULL &&
                    vmsvga3d_dxvk_readback_image(
                        s->dxvk, other->dxvk_surface, 0, &other->mips[0])) {
                    uint32_t pp_match = 0;
                    uint32_t pp_differ = 0;
                    uint32_t pp_row;

                    for (pp_row = 0; pp_row < context->scissor.h; pp_row++) {
                        uint32_t pp_col;

                        for (pp_col = 0; pp_col < context->scissor.w;
                             pp_col++) {
                            uint32_t x = context->scissor.x + pp_col;
                            uint32_t y = context->scissor.y + pp_row;
                            uint32_t a_pixel;
                            uint32_t b_pixel;

                            if (!vmsvga3d_artifact_pixel(&target->mips[0], x,
                                                         y, &a_pixel) ||
                                !vmsvga3d_artifact_pixel(&other->mips[0], x, y,
                                                         &b_pixel)) {
                                continue;
                            }
                            if ((a_pixel & UINT32_C(0x00ffffff)) ==
                                (b_pixel & UINT32_C(0x00ffffff))) {
                                /* Sole update site for pp_match. */
                                pp_match++;
                            } else {
                                /* Sole update site for pp_differ. */
                                pp_differ++;
                            }
                        }
                    }
                    fprintf(stderr,
                            "VMVGA-PS8-PIXELS pingpong rt=%u other=%u "
                            "scissor=%u,%u/%ux%u match=%u differ=%u\n",
                            ps8_target_sid, other_sid, context->scissor.x,
                            context->scissor.y, context->scissor.w,
                            context->scissor.h, pp_match, pp_differ);
                }
            }

            for (i = 0; i < ps8_px_count; i++) {
                uint32_t after_pixel = 0;

                (void)vmsvga3d_artifact_pixel(&target->mips[0], ps8_px_x[i],
                                              ps8_px_y[i], &after_pixel);
                fprintf(stderr,
                        "VMVGA-PS8-PIXELS rt=%u at=%u,%u src=0x%08x "
                        "before=0x%08x after=0x%08x same_as_src=%u\n",
                        ps8_target_sid, ps8_px_x[i], ps8_px_y[i],
                        ps8_px_src[i], ps8_px_before[i], after_pixel,
                        (after_pixel & UINT32_C(0x00ffffff)) ==
                            (ps8_px_src[i] & UINT32_C(0x00ffffff)));
            }
        }
    }

    if (ps8_trace && ps8_target != NULL && ps8_target->mip_count != 0 &&
        ps8_target->dxvk_surface != NULL) {
        ps8_after_ok = vmsvga3d_dxvk_readback_image(
            s->dxvk, ps8_target->dxvk_surface, 0, &ps8_target->mips[0]);
        if (ps8_after_ok) {
            ps8_after_hash = vmsvga3d_artifact_fnv1a32(
                ps8_target->mips[0].data, ps8_target->mips[0].data_size);
        }
        fprintf(stderr,
                "VMVGA-PS8-TRACE cid=%u rt=%u tex=%u "
                "scissor=%u,%u/%ux%u shader=%08x constants=%08x "
                "sampler=%08x input=%s:%08x before=%s:%08x "
                "after=%s:%08x changed=%u\n",
                cid, ps8_target_sid, ps8_texture_sid,
                context->scissor.x, context->scissor.y,
                context->scissor.w, context->scissor.h,
                ps8_shader_hash, ps8_constants_hash, ps8_sampler_hash,
                ps8_input_ok ? "OK" : "FAIL", ps8_input_hash,
                ps8_before_ok ? "OK" : "FAIL", ps8_before_hash,
                ps8_after_ok ? "OK" : "FAIL", ps8_after_hash,
                ps8_before_ok && ps8_after_ok &&
                    ps8_before_hash != ps8_after_hash);
    }

    success = true;

out:
    if (trace && !success) {
        if (failure_range == UINT32_MAX) {
            fprintf(stderr,
                    "VMVGA-D3D9-DRAW fail cid=%u stage=%s\n",
                    cid, failure_stage != NULL ? failure_stage : "unknown");
        } else {
            fprintf(stderr,
                    "VMVGA-D3D9-DRAW fail cid=%u range=%u stage=%s\n",
                    cid, failure_range,
                    failure_stage != NULL ? failure_stage : "unknown");
        }
    }

    if (scene_started) {
        if (trace) {
            fprintf(stderr,
                    "VMVGA-D3D9-DRAW cleanup cid=%u forced-end-scene\n",
                    cid);
        }
        (void)vmsvga3d_dxvk_end_scene(s->dxvk);
    }

    if (success) {
        context->legacy_full_replay = false;
        context->legacy_replay_epoch = vmsvga3d_native_epoch;
        s->svga3d->active_legacy_context_id = cid;
    } else {
        context->legacy_full_replay = true;
        s->svga3d->active_legacy_context_id = SVGA3D_INVALID_ID;
        if (!vmsvga3d_dxvk_reset_state(s->dxvk) && trace) {
            fprintf(stderr,
                    "VMVGA-D3D9-DRAW fail cid=%u stage=reset-state-after\n",
                    cid);
        }
    }

    if (trace && success) {
        fprintf(stderr, "VMVGA-D3D9-DRAW complete cid=%u ranges=%u\n",
                cid, range_count);
    }

    return success ? VMSVGA3D_D3D9_ACCEL_COMPLETE
                   : VMSVGA3D_D3D9_ACCEL_FAILED;
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_surface_copy(
    struct vmsvga_state_s *s, const SVGA3dCmdSurfaceCopy *command,
    const SVGA3dCopyBox *boxes, uint32_t box_count,
    const VMSVGA3DD3D9SurfaceCopyPlan *plan)
{
    struct vmsvga3d_state_s *state;
    VMSVGA3DSurface *source;
    VMSVGA3DSurface *destination;
    VMSVGA3DSurfaceImage *source_image;
    VMSVGA3DSurfaceImage *destination_image;
    VMSVGA3DD3D9TransferSurface source_info;
    VMSVGA3DD3D9TransferSurface destination_info;
    uint32_t source_level;
    uint32_t destination_level;
    uint32_t i;

    if (s == NULL || command == NULL || plan == NULL ||
        (box_count != 0 && boxes == NULL) ||
        plan->execution != VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED ||
        !vmsvga3d_dxvk_ready(s->dxvk)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    state = s->svga3d;
    if (state == NULL || command->src.sid >= SVGA3D_MAX_SURFACE_IDS ||
        command->dest.sid >= SVGA3D_MAX_SURFACE_IDS) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    source = state->surfaces[command->src.sid];
    destination = state->surfaces[command->dest.sid];

    if (!vmsvga3d_dxvk_surface_level_index(source, &command->src,
                                           &source_image, &source_level) ||
        !vmsvga3d_dxvk_surface_level_index(destination, &command->dest,
                                           &destination_image,
                                           &destination_level) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, source, &source_info) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, destination,
                                             &destination_info)) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    if (source == destination) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (plan->create_destination_texture && !destination_info.resident &&
        !vmsvga3d_dxvk_materialize_texture(s, destination)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (!vmsvga3d_d3d9_transfer_surface_info(s, source, &source_info) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, destination,
                                             &destination_info) ||
        !source_info.resident || !destination_info.resident) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    for (i = 0; i < box_count; i++) {
        size_t scratch_needed = 0;

        if (!vmsvga3d_surface_copy_box(source, source_image, destination,
                                       destination_image, &boxes[i], NULL, 0,
                                       false, &scratch_needed) ||
            scratch_needed != 0) {
            return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }
    }

    for (i = 0; i < box_count; i++) {
        SVGA3dCopyBox clipped;
        VMSVGA3DD3D9Rect source_rect;
        VMSVGA3DD3D9Rect destination_rect;

        vmsvga3d_clip_surface_copy_box(&boxes[i], &source_image->size,
                                       &destination_image->size, &clipped);
        if (clipped.w == 0 || clipped.h == 0 || clipped.d == 0) {
            continue;
        }

        if (clipped.srcz != 0 || clipped.z != 0 || clipped.d != 1 ||
            source_image->size.depth != 1 || destination_image->size.depth != 1) {
            return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }

        if (!vmsvga3d_dxvk_box_rect(clipped.srcx, clipped.srcy, clipped.w,
                                     clipped.h, &source_rect) ||
            !vmsvga3d_dxvk_box_rect(clipped.x, clipped.y, clipped.w, clipped.h,
                                     &destination_rect)) {
            return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }

        if (!vmsvga3d_dxvk_surface_stretch_rect(
                s->dxvk, source->dxvk_surface, source_level, &source_rect,
                destination->dxvk_surface, destination_level, &destination_rect,
                plan->stretch_filter)) {
            return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }
    }

    if ((destination_info.usage & D3D9_USAGE_RENDERTARGET) != 0 &&
        destination_image->data == NULL) {
        return VMSVGA3D_D3D9_ACCEL_COMPLETE;
    }

    for (i = 0; i < box_count; i++) {
        if (!vmsvga3d_surface_copy_box(source, source_image, destination,
                                       destination_image, &boxes[i], NULL, 0,
                                       true, NULL)) {
            if (!vmsvga3d_dxvk_readback_image(
                    s->dxvk, destination->dxvk_surface, destination_level,
                    destination_image)) {
                return VMSVGA3D_D3D9_ACCEL_FAILED;
            }
            break;
        }
    }

    return VMSVGA3D_D3D9_ACCEL_COMPLETE;
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_resolve_copy(
    struct vmsvga_state_s *s, uint32_t destination_sid,
    uint32_t destination_subresource, uint32_t source_sid,
    uint32_t source_subresource, SVGA3dSurfaceFormat copy_format)
{
    struct vmsvga3d_state_s *state;
    VMSVGA3DSurface *source;
    VMSVGA3DSurface *destination;
    VMSVGA3DSurfaceImage *source_image;
    VMSVGA3DSurfaceImage *destination_image;
    VMSVGA3DD3D9TransferSurface source_info;
    VMSVGA3DD3D9TransferSurface destination_info;
    uint32_t source_format;
    uint32_t destination_format;
    uint32_t native_copy_format;

    if (s == NULL || !vmsvga3d_dxvk_ready(s->dxvk)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    state = s->svga3d;
    if (state == NULL || source_sid >= SVGA3D_MAX_SURFACE_IDS ||
        destination_sid >= SVGA3D_MAX_SURFACE_IDS) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    source = state->surfaces[source_sid];
    destination = state->surfaces[destination_sid];
    if (source == NULL || destination == NULL || source == destination ||
        source->array_elements != 1 || destination->array_elements != 1 ||
        source_subresource >= source->mip_count ||
        destination_subresource >= destination->mip_count ||
        source_subresource != 0 || source->multisample_count <= 1 ||
        destination->multisample_count > 1) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    source_image = &source->mips[source_subresource];
    destination_image = &destination->mips[destination_subresource];
    if (source_image->size.depth != 1 || destination_image->size.depth != 1 ||
        source_image->size.width != destination_image->size.width ||
        source_image->size.height != destination_image->size.height) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    source_format = vmsvga3d_d3d9_surface_format(source->format);
    destination_format = vmsvga3d_d3d9_surface_format(destination->format);
    native_copy_format = vmsvga3d_d3d9_surface_format(copy_format);
    if (source_format == D3D9_FMT_UNKNOWN ||
        destination_format != source_format ||
        native_copy_format != source_format) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    /* A multisampled D3D9 target has no lossless CPU-shadow upload path.  It
     * must already contain native GPU contents (normally from CLEAR/DRAW).
     * materialize_surface(upload_cpu=true) therefore succeeds only when the
     * existing residency is compatible and fails safely otherwise. */
    if (!vmsvga3d_dxvk_materialize_surface(
            s, source, VMSVGA3D_D3D9_RESOURCE_USE_COLOR_TARGET, true) ||
        !vmsvga3d_dxvk_materialize_surface(
            s, destination, VMSVGA3D_D3D9_RESOURCE_USE_COLOR_TARGET, false) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, source, &source_info) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, destination,
                                             &destination_info) ||
        !source_info.resident || !destination_info.resident ||
        source_info.resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE ||
        (source_info.usage & D3D9_USAGE_RENDERTARGET) == 0 ||
        (destination_info.usage & D3D9_USAGE_RENDERTARGET) == 0) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (!vmsvga3d_dxvk_surface_stretch_rect(
            s->dxvk, source->dxvk_surface, source_subresource, NULL,
            destination->dxvk_surface, destination_subresource, NULL,
            0 /* D3DTEXF_NONE */)) {
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "RESOLVE src=%u:%u samples=%u dst=%u:%u samples=%u format=%u "
            "backend=d3d9 result=FAIL",
            source_sid, source_subresource, source->multisample_count,
            destination_sid, destination_subresource,
            destination->multisample_count, copy_format);
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "RESOLVE src=%u:%u samples=%u dst=%u:%u samples=%u format=%u "
        "backend=d3d9 result=OK",
        source_sid, source_subresource, source->multisample_count,
        destination_sid, destination_subresource,
        destination->multisample_count, copy_format);
    return VMSVGA3D_D3D9_ACCEL_COMPLETE;
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_stretch_blt(
    struct vmsvga_state_s *s, const SVGA3dCmdSurfaceStretchBlt *command,
    const VMSVGA3DD3D9StretchBltPlan *plan)
{
    struct vmsvga3d_state_s *state;
    VMSVGA3DSurface *source;
    VMSVGA3DSurface *destination;
    VMSVGA3DSurfaceImage *source_image;
    VMSVGA3DSurfaceImage *destination_image;
    VMSVGA3DD3D9TransferSurface source_info;
    VMSVGA3DD3D9TransferSurface destination_info;
    SVGA3dBox source_box;
    SVGA3dBox destination_box;
    VMSVGA3DD3D9Rect source_rect;
    VMSVGA3DD3D9Rect destination_rect;
    uint32_t source_level;
    uint32_t destination_level;
    uint32_t cid;
    bool have_context = false;

    if (s == NULL || command == NULL || plan == NULL ||
        plan->execution != VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED ||
        !vmsvga3d_dxvk_ready(s->dxvk)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    state = s->svga3d;
    if (state == NULL || command->src.sid >= SVGA3D_MAX_SURFACE_IDS ||
        command->dest.sid >= SVGA3D_MAX_SURFACE_IDS) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    if (plan->require_existing_context) {
        for (cid = 0; cid < SVGA3D_MAX_CONTEXT_IDS; cid++) {
            if (state->contexts[cid] != NULL) {
                have_context = true;
                break;
            }
        }
        if (!have_context) {
            return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }
    }

    source = state->surfaces[command->src.sid];
    destination = state->surfaces[command->dest.sid];

    if (!vmsvga3d_dxvk_surface_level_index(source, &command->src,
                                           &source_image, &source_level) ||
        !vmsvga3d_dxvk_surface_level_index(destination, &command->dest,
                                           &destination_image,
                                           &destination_level) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, source, &source_info) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, destination,
                                             &destination_info)) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    if (plan->create_source_texture && !source_info.resident &&
        !vmsvga3d_dxvk_materialize_texture(s, source)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (plan->create_destination_texture && !destination_info.resident &&
        !vmsvga3d_dxvk_materialize_texture(s, destination)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (!vmsvga3d_d3d9_transfer_surface_info(s, source, &source_info) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, destination,
                                             &destination_info) ||
        !source_info.resident || !destination_info.resident) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    vmsvga3d_clip_surface_box(&command->boxSrc, &source_image->size,
                              &source_box);
    vmsvga3d_clip_surface_box(&command->boxDest, &destination_image->size,
                              &destination_box);

    if (source_box.w == 0 || source_box.h == 0 || source_box.d == 0 ||
        destination_box.w == 0 || destination_box.h == 0 ||
        destination_box.d == 0) {
        return VMSVGA3D_D3D9_ACCEL_COMPLETE;
    }

    if (source_box.z != 0 || destination_box.z != 0 || source_box.d != 1 ||
        destination_box.d != 1 || source_image->size.depth != 1 ||
        destination_image->size.depth != 1) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (source == destination && source_level == destination_level &&
        source_box.x == destination_box.x && source_box.y == destination_box.y &&
        source_box.w == destination_box.w && source_box.h == destination_box.h) {
        return VMSVGA3D_D3D9_ACCEL_COMPLETE;
    }

    if (!vmsvga3d_dxvk_box_rect(source_box.x, source_box.y, source_box.w,
                                 source_box.h, &source_rect) ||
        !vmsvga3d_dxvk_box_rect(destination_box.x, destination_box.y,
                                 destination_box.w, destination_box.h,
                                 &destination_rect)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (!vmsvga3d_dxvk_surface_stretch_rect(
            s->dxvk, source->dxvk_surface, source_level, &source_rect,
            destination->dxvk_surface, destination_level, &destination_rect,
            plan->filter)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (!vmsvga3d_dxvk_readback_image(s->dxvk, destination->dxvk_surface,
                                       destination_level, destination_image)) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    return VMSVGA3D_D3D9_ACCEL_COMPLETE;
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_generate_mipmaps(
    struct vmsvga_state_s *s, struct vmsvga3d_surface_s *surface,
    SVGA3dTextureFilter filter)
{
    if (s == NULL || surface == NULL ||
        filter < SVGA3D_TEX_FILTER_MIN || filter >= SVGA3D_TEX_FILTER_MAX ||
        !vmsvga3d_dxvk_ready(s->dxvk)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (vmsvga3d_dxvk_d3d11_surface_resident(surface->dxvk_surface) &&
        !vmsvga3d_dxvk_d3d9_surface_resident(surface->dxvk_surface)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (!vmsvga3d_dxvk_materialize_texture(s, surface)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    return vmsvga3d_dxvk_surface_generate_mipmaps(
               s->dxvk, surface->dxvk_surface, (uint32_t)filter)
               ? VMSVGA3D_D3D9_ACCEL_COMPLETE
               : VMSVGA3D_D3D9_ACCEL_FAILED;
}

static bool vmsvga3d_d3d9_clear_shadow_target(
    struct vmsvga_state_s *s, VMSVGA3DContext *context,
    SVGA3dRenderTargetType type, uint32_t color, float depth,
    uint32_t stencil, const SVGA3dRect *rects, uint32_t rect_count,
    bool execute, bool *skipped_multisample)
{
    SVGA3dSurfaceImageId *target;
    VMSVGA3DSurface *surface;

    if (s == NULL || s->svga3d == NULL || context == NULL ||
        skipped_multisample == NULL || type >= SVGA3D_RT_MAX) {
        return false;
    }

    target = &context->render_targets[type];
    if (target->sid == SVGA3D_INVALID_ID) {
        return true;
    }
    if (target->sid >= SVGA3D_MAX_SURFACE_IDS) {
        return false;
    }

    surface = s->svga3d->surfaces[target->sid];
    if (surface == NULL) {
        return false;
    }

    /* A single CPU shadow cannot represent per-sample MSAA contents.  The
     * native D3D9 target is authoritative for these clears and explicit
     * resolves move the result back to a single-sample surface. */
    if (surface->multisample_count > 1) {
        *skipped_multisample = true;
        return true;
    }

    return vmsvga3d_clear_target(s, context, type, color, depth, stencil,
                                 rects, rect_count, execute);
}

static bool vmsvga3d_d3d9_clear_shadow_non_msaa(
    struct vmsvga_state_s *s, uint32_t cid, SVGA3dClearFlag clear_flags,
    uint32_t color, float depth, uint32_t stencil, uint32_t rect_count,
    const SVGA3dRect *rects, bool *skipped_multisample)
{
    VMSVGA3DContext *context;
    uint32_t type;
    bool valid = true;

    if (skipped_multisample == NULL ||
        (rect_count != 0 && rects == NULL)) {
        return false;
    }

    *skipped_multisample = false;
    context = vmsvga3d_context(s, cid);
    if (context == NULL) {
        return false;
    }

    if (clear_flags & SVGA3D_CLEAR_COLOR) {
        for (type = SVGA3D_RT_COLOR0;
             type <= SVGA3D_RT_COLOR7 && valid; type++) {
            valid = vmsvga3d_d3d9_clear_shadow_target(
                s, context, type, color, depth, stencil, rects, rect_count,
                false, skipped_multisample);
        }
    }
    if (valid && (clear_flags & SVGA3D_CLEAR_DEPTH)) {
        valid = vmsvga3d_d3d9_clear_shadow_target(
            s, context, SVGA3D_RT_DEPTH, color, depth, stencil, rects,
            rect_count, false, skipped_multisample);
    }
    if (valid && (clear_flags & SVGA3D_CLEAR_STENCIL)) {
        valid = vmsvga3d_d3d9_clear_shadow_target(
            s, context, SVGA3D_RT_STENCIL, color, depth, stencil, rects,
            rect_count, false, skipped_multisample);
    }
    if (!valid) {
        return false;
    }

    if (clear_flags & SVGA3D_CLEAR_COLOR) {
        for (type = SVGA3D_RT_COLOR0;
             type <= SVGA3D_RT_COLOR7 && valid; type++) {
            valid = vmsvga3d_d3d9_clear_shadow_target(
                s, context, type, color, depth, stencil, rects, rect_count,
                true, skipped_multisample);
        }
    }
    if (valid && (clear_flags & SVGA3D_CLEAR_DEPTH)) {
        valid = vmsvga3d_d3d9_clear_shadow_target(
            s, context, SVGA3D_RT_DEPTH, color, depth, stencil, rects,
            rect_count, true, skipped_multisample);
    }
    if (valid && (clear_flags & SVGA3D_CLEAR_STENCIL)) {
        valid = vmsvga3d_d3d9_clear_shadow_target(
            s, context, SVGA3D_RT_STENCIL, color, depth, stencil, rects,
            rect_count, true, skipped_multisample);
    }

    return valid;
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_clear(
    struct vmsvga_state_s *s, const SVGA3dCmdClear *command,
    const SVGA3dRect *rects, uint32_t rect_count,
    const VMSVGA3DD3D9ClearPlan *plan)
{
    struct vmsvga3d_state_s *state;
    VMSVGA3DContext *context;
    VMSVGA3DDxvkSurface *color_targets[8] = { 0 };
    uint32_t color_levels[8] = { 0 };
    VMSVGA3DDxvkSurface *depth_stencil = NULL;
    uint32_t depth_stencil_level = 0;
    VMSVGA3DD3D9Rect *d3d_rects = NULL;
    SVGA3dSurfaceImageId *depth_id = NULL;
    SVGA3dSurfaceImageId *stencil_id = NULL;
    VMSVGA3DSurface *surface;
    VMSVGA3DSurfaceImage *image;
    VMSVGA3DD3D9TransferSurface info;
    const struct svga3d_surface_desc *desc;
    SVGA3dClearFlag effective_clear_flags = command != NULL
                                                ? command->clearFlag
                                                : 0;
    uint32_t d3d_flags;
    uint32_t i;
    bool full_replace;
    bool skipped_multisample_shadow;

    if (s == NULL || command == NULL || plan == NULL ||
        (rect_count != 0 && rects == NULL) ||
        plan->execution != VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED ||
        !vmsvga3d_dxvk_ready(s->dxvk)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    state = s->svga3d;
    context = vmsvga3d_context(s, command->cid);

    if (state == NULL || context == NULL) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    for (i = 0; i < 8; i++) {
        SVGA3dSurfaceImageId *target =
            &context->render_targets[SVGA3D_RT_COLOR0 + i];
        bool upload_cpu;

        if (target->sid == SVGA3D_INVALID_ID) {
            continue;
        }

        if (target->sid >= SVGA3D_MAX_SURFACE_IDS) {
            return VMSVGA3D_D3D9_ACCEL_FAILED;
        }

        surface = state->surfaces[target->sid];

        if (!vmsvga3d_dxvk_surface_level_index(surface, target, &image,
                                               &color_levels[i])) {
            return VMSVGA3D_D3D9_ACCEL_FAILED;
        }

        upload_cpu = (command->clearFlag & SVGA3D_CLEAR_COLOR) == 0 ||
                     rect_count != 0;

        if (!vmsvga3d_dxvk_materialize_surface(
                s, surface, VMSVGA3D_D3D9_RESOURCE_USE_COLOR_TARGET,
                upload_cpu)) {
            return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }

        color_targets[i] = surface->dxvk_surface;
    }

    if (color_targets[0] == NULL) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (command->clearFlag & SVGA3D_CLEAR_DEPTH) {
        depth_id = &context->render_targets[SVGA3D_RT_DEPTH];
    }

    if (command->clearFlag & SVGA3D_CLEAR_STENCIL) {
        stencil_id = &context->render_targets[SVGA3D_RT_STENCIL];
    }

    if (depth_id != NULL && stencil_id != NULL &&
        depth_id->sid != SVGA3D_INVALID_ID &&
        stencil_id->sid != SVGA3D_INVALID_ID &&
        (depth_id->sid != stencil_id->sid || depth_id->face != stencil_id->face ||
         depth_id->mipmap != stencil_id->mipmap)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (depth_id != NULL && depth_id->sid == SVGA3D_INVALID_ID) {
        effective_clear_flags &= ~SVGA3D_CLEAR_DEPTH;
        depth_id = NULL;
    }

    if (stencil_id != NULL && stencil_id->sid == SVGA3D_INVALID_ID) {
        effective_clear_flags &= ~SVGA3D_CLEAR_STENCIL;
        stencil_id = NULL;
    }

    if (depth_id != NULL || stencil_id != NULL) {
        SVGA3dSurfaceImageId *target = depth_id != NULL ? depth_id : stencil_id;
        bool clear_depth = depth_id != NULL;
        bool clear_stencil = stencil_id != NULL;

        if (target->sid >= SVGA3D_MAX_SURFACE_IDS) {
            return VMSVGA3D_D3D9_ACCEL_FAILED;
        }

        surface = state->surfaces[target->sid];

        if (!vmsvga3d_dxvk_surface_level_index(surface, target, &image,
                                               &depth_stencil_level) ||
            !vmsvga3d_d3d9_transfer_surface_info(s, surface, &info)) {
            return VMSVGA3D_D3D9_ACCEL_FAILED;
        }

        desc = svga3dsurface_get_desc(surface->format);

        if (desc->format != surface->format) {
            return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }

        full_replace = rect_count == 0 &&
                       (!(desc->block_desc & SVGA3DBLOCKDESC_DEPTH) ||
                        clear_depth) &&
                       (!(desc->block_desc & SVGA3DBLOCKDESC_STENCIL) ||
                        clear_stencil);

        if ((!info.resident ||
             (info.usage & D3D9_USAGE_DEPTHSTENCIL) == 0) &&
            !full_replace) {
            return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }

        if (!vmsvga3d_dxvk_materialize_surface(
                s, surface, VMSVGA3D_D3D9_RESOURCE_USE_DEPTH_TARGET, false)) {
            return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }

        depth_stencil = surface->dxvk_surface;
    }

    if (rect_count != 0) {
        d3d_rects = g_try_new(VMSVGA3DD3D9Rect, rect_count);
        if (d3d_rects == NULL) {
            return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }

        for (i = 0; i < rect_count; i++) {
            uint64_t right = (uint64_t)rects[i].x + rects[i].w;
            uint64_t bottom = (uint64_t)rects[i].y + rects[i].h;

            if (rects[i].x > INT32_MAX || rects[i].y > INT32_MAX ||
                right > INT32_MAX || bottom > INT32_MAX) {
                g_free(d3d_rects);
                return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
            }
            vmsvga3d_d3d9_rect(&rects[i], &d3d_rects[i]);
        }
    }

    if (!vmsvga3d_d3d9_clear_shadow_non_msaa(
            s, command->cid, command->clearFlag, command->color,
            command->depth, command->stencil, rect_count, rects,
            &skipped_multisample_shadow)) {
        g_free(d3d_rects);
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    d3d_flags = vmsvga3d_d3d9_clear_flags(effective_clear_flags);
    if (d3d_flags == 0 ||
        !vmsvga3d_dxvk_clear(
            s->dxvk, color_targets, color_levels, depth_stencil,
            depth_stencil_level, d3d_rects, rect_count, &plan->clear_scissor,
            d3d_flags, plan->color, plan->depth, plan->stencil)) {
        if (skipped_multisample_shadow) {
            g_free(d3d_rects);
            return VMSVGA3D_D3D9_ACCEL_FAILED;
        }
        /* The DXVK clear failed: the CPU shadow (already cleared above) is
         * about to be uploaded over the whole target.  The shadow is not in
         * sync with GPU rendering, so everything outside the clear rects
         * would revert to stale pixels.  VMVGA_CLEAR_PRESERVE=1 reads the
         * targets back first and re-applies the clear to the fresh copy. */
        static int clear_preserve = -1;
        static unsigned long fallbacks;

        if (clear_preserve < 0) {
            const char *value = getenv("VMVGA_CLEAR_PRESERVE");

            clear_preserve = value == NULL || g_strcmp0(value, "0") != 0;
        }
        fallbacks++;
        if (fallbacks <= 100 || fallbacks % 500 == 0) {
            fprintf(stderr, "VMVGA-CLEAR-FALLBACK n=%lu cid=%u flags=0x%x "
                    "rects=%u preserve=%d\n", fallbacks, command->cid,
                    command->clearFlag, rect_count, clear_preserve);
        }
        if (clear_preserve) {
            VMSVGA3DContext *context = vmsvga3d_context(s, command->cid);
            uint32_t type;
            bool preserved = true;

            for (type = SVGA3D_RT_COLOR0;
                 context != NULL && type <= SVGA3D_RT_COLOR7; type++) {
                uint32_t sid = context->render_targets[type].sid;
                VMSVGA3DSurface *rt;
                uint32_t level;

                if (sid == SVGA3D_INVALID_ID || sid >= SVGA3D_MAX_SURFACE_IDS ||
                    s->svga3d == NULL ||
                    (rt = s->svga3d->surfaces[sid]) == NULL ||
                    rt->dxvk_surface == NULL) {
                    continue;
                }
                for (level = 0; level < rt->mip_count; level++) {
                    vmsvga3d_transition_capture_get()->preserve_attempts++;
                    if (!vmsvga3d_dxvk_readback_image(
                            s->dxvk, rt->dxvk_surface, level,
                            &rt->mips[level])) {
                        preserved = false;
                        vmsvga3d_transition_capture_get()->preserve_failures++;
                        break;
                    }
                    vmsvga3d_content_set(rt, level,
                                         VMSVGA3D_CONTENT_SYNCHRONIZED,
                                         "clear-fallback-readback");
                }
            }
            if (!preserved) {
                g_free(d3d_rects);
                return VMSVGA3D_D3D9_ACCEL_FAILED;
            }
            vmsvga3d_d3d9_clear_shadow_non_msaa(
                s, command->cid, command->clearFlag, command->color,
                command->depth, command->stencil, rect_count, rects,
                &skipped_multisample_shadow);
        }
        vmsvga3d_dxvk_sync_clear_targets_from_cpu(s, command->cid,
                                                  command->clearFlag);
        g_free(d3d_rects);
        return VMSVGA3D_D3D9_ACCEL_COMPLETE;
    }

    {
        VMSVGA3DContext *context = vmsvga3d_context(s, command->cid);
        uint32_t type;

        for (type = SVGA3D_RT_COLOR0;
             context != NULL && type <= SVGA3D_RT_COLOR7; type++) {
            uint32_t sid = context->render_targets[type].sid;
            VMSVGA3DSurface *rt;
            uint32_t level = context->render_targets[type].mipmap;

            if (sid != SVGA3D_INVALID_ID && sid < SVGA3D_MAX_SURFACE_IDS &&
                s->svga3d != NULL &&
                (rt = s->svga3d->surfaces[sid]) != NULL &&
                level < rt->mip_count) {
                vmsvga3d_content_set(rt, level, VMSVGA3D_CONTENT_D3D9,
                                     "accelerated-clear");
            }
        }
    }
    g_free(d3d_rects);
    return VMSVGA3D_D3D9_ACCEL_COMPLETE;
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_present(
    struct vmsvga_state_s *s, const SVGA3dCmdPresent *command,
    const SVGA3dCopyRect *rects, uint32_t rect_count,
    const VMSVGA3DD3D9PresentPlan *plan)
{
    struct vmsvga3d_state_s *state;
    VMSVGA3DSurface *surface;
    VMSVGA3DSurfaceImage *image;
    VMSVGA3DD3D9TransferSurface info;
    const struct svga3d_surface_desc *desc = NULL;
    const SVGA3dCopyRect *present_rects = rects;
    uint32_t present_rect_count = rect_count;
    uint32_t i;

    if (s == NULL || command == NULL || plan == NULL ||
        plan->execution != VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED ||
        !vmsvga3d_dxvk_ready(s->dxvk) || !s->active_valid) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    state = s->svga3d;
    if (state == NULL || command->sid >= SVGA3D_MAX_SURFACE_IDS) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    surface = state->surfaces[command->sid];
    image = surface != NULL && surface->mip_count != 0 ? &surface->mips[0] : NULL;
    if (surface == NULL || image == NULL ||
        !vmsvga3d_d3d9_transfer_surface_info(s, surface, &info)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (!vmsvga3d_present_format(surface, &desc)) {
        return info.resident ? VMSVGA3D_D3D9_ACCEL_FAILED
                             : VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (plan->destination_screen != 0 || plan->source_face != 0 ||
        plan->source_mipmap != 0 || !plan->use_surface_dma_readback ||
        !plan->update_screen_after_each_rect) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    if (present_rect_count == 0) {
        if (!plan->synthesize_full_screen_rect ||
            plan->effective_rect_count != 1) {
            return VMSVGA3D_D3D9_ACCEL_FAILED;
        }
        present_rects = &plan->full_screen_rect;
        present_rect_count = 1;
    } else if (present_rects == NULL ||
               plan->effective_rect_count != present_rect_count) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    if (!info.resident) {
        /* A CPU-only surface is already coherent and the existing PRESENT path is
         * cheaper than manufacturing a GPU resource solely to read it back. */
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    if (!vmsvga3d_dxvk_readback_image(s->dxvk, surface->dxvk_surface, 0, image)) {
        /* Once a surface is GPU-resident its CPU shadow may be stale.  Never fall
         * through and display stale pixels after a failed GPU synchronization. */
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    for (i = 0; i < present_rect_count; i++) {
        if (!vmsvga3d_present_rect(s, surface, image, desc, &present_rects[i],
                                   false) ||
            !vmsvga3d_present_rect(s, surface, image, desc, &present_rects[i],
                                   true)) {
            return VMSVGA3D_D3D9_ACCEL_FAILED;
        }
    }

    return VMSVGA3D_D3D9_ACCEL_COMPLETE;
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_present_readback(
    struct vmsvga_state_s *s,
    const VMSVGA3DD3D9PresentReadbackPlan *plan)
{
    if (s == NULL || plan == NULL ||
        plan->execution != VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED ||
        !vmsvga3d_dxvk_ready(s->dxvk)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    /* Our DXVK path never owns the visible scanout.  PRESENT synchronizes the
     * rendered surface into the CPU framebuffer before it reports completion,
     * so legacy PRESENT_READBACK has no additional GPU work to perform. */
    return VMSVGA3D_D3D9_ACCEL_COMPLETE;
}

/* VMVGA_DMA_PARTIAL_UPLOAD=1: a WRITE DMA into a GPU-resident surface used
 * to re-upload the whole mip level from the CPU shadow.  The shadow is not
 * kept in sync with GPU rendering, so everything outside the DMA boxes -
 * typically a D3D app's presented frame that DWM composes into the same
 * window surface GDI is painting - reverted to stale pixels: garbled Media
 * Center / Photo Viewer / browser windows.  Upload only the boxes. */
static bool vmsvga3d_dma_partial_upload(struct vmsvga_state_s *s,
                                        VMSVGA3DSurface *surface,
                                        VMSVGA3DSurfaceImage *image,
                                        uint32_t level,
                                        const SVGA3dCopyBox *boxes,
                                        uint32_t box_count)
{
    static int enabled = -1;
    VMSVGA3DD3D9Rect stack_rects[16];
    VMSVGA3DD3D9Rect *rects;
    uint32_t rows;
    uint32_t i;
    bool ok;

    if (enabled < 0) {
        enabled = g_strcmp0(getenv("VMVGA_DMA_PARTIAL_UPLOAD"), "1") == 0;
        if (enabled) {
            fprintf(stderr, "VMVGA-DMA-PARTIAL-UPLOAD enabled\n");
        }
    }
    if (!enabled || box_count == 0 || image == NULL || image->data == NULL ||
        image->pitch == 0 || image->plane_size == 0 ||
        image->plane_size % image->pitch != 0 ||
        image->data_size != image->plane_size) {
        return false;
    }
    rows = image->plane_size / image->pitch;

    rects = box_count <= G_N_ELEMENTS(stack_rects)
                ? stack_rects : g_new(VMSVGA3DD3D9Rect, box_count);
    ok = true;
    for (i = 0; i < box_count && ok; i++) {
        const SVGA3dCopyBox *b = &boxes[i];
        uint64_t right = (uint64_t)b->x + b->w;
        uint64_t bottom = (uint64_t)b->y + b->h;

        if (b->z != 0 || b->d > 1 || b->w == 0 || b->h == 0 ||
            right > image->size.width || bottom > image->size.height) {
            ok = false;
            break;
        }
        rects[i].left = (int32_t)b->x;
        rects[i].top = (int32_t)b->y;
        rects[i].right = (int32_t)right;
        rects[i].bottom = (int32_t)bottom;
    }
    if (ok) {
        ok = vmsvga3d_dxvk_surface_upload_rects(
            s->dxvk, surface->dxvk_surface, level, image->data, image->pitch,
            rows, rects, box_count);
    }
    if (rects != stack_rects) {
        g_free(rects);
    }
    return ok;
}

VMSVGA3DD3D9AccelResult vmsvga3d_d3d9_runtime_surface_dma(
    struct vmsvga_state_s *s, const SVGA3dCmdSurfaceDMA *command,
    const SVGA3dCopyBox *boxes, uint32_t box_count, uint32_t maximum_offset,
    const VMSVGA3DD3D9DmaPlan *plan)
{
    struct vmsvga3d_state_s *state;
    VMSVGA3DSurface *surface;
    VMSVGA3DSurfaceImage *image;
    VMSVGA3DD3D9TransferSurface info;
    uint32_t level;
    uint32_t i;

    if (s == NULL || command == NULL || plan == NULL ||
        plan->execution != VMSVGA3D_D3D9_EXECUTION_GPU_PREFERRED ||
        plan->path != VMSVGA3D_D3D9_DMA_PATH_GPU_SURFACE ||
        !vmsvga3d_dxvk_ready(s->dxvk)) {
        return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
    }

    state = s->svga3d;
    if (state == NULL || command->host.sid >= SVGA3D_MAX_SURFACE_IDS) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    surface = state->surfaces[command->host.sid];
    if (!vmsvga3d_surface_image(surface, &command->host, &image) ||
        !vmsvga3d_d3d9_transfer_surface_info(s, surface, &info) ||
        image < surface->mips || image >= surface->mips + surface->mip_count) {
        return VMSVGA3D_D3D9_ACCEL_FAILED;
    }

    level = (uint32_t)(image - surface->mips);

    if (command->transfer == SVGA3D_WRITE_HOST_VRAM) {
        for (i = 0; i < box_count; i++) {
            if (!vmsvga3d_surface_dma_box(s, surface, image, &command->guest,
                                           command->transfer, &boxes[i],
                                           maximum_offset, true)) {
                return VMSVGA3D_D3D9_ACCEL_FAILED;
            }
        }
        if (info.resident && vmsvga3d_dma_partial_upload(
                                 s, surface, image, level, boxes, box_count)) {
            return VMSVGA3D_D3D9_ACCEL_COMPLETE;
        }
        if (!info.resident) {
            if (!vmsvga3d_dxvk_materialize_texture(s, surface)) {
                return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
            }
        } else if (!vmsvga3d_dxvk_upload_image(
                       s->dxvk, surface->dxvk_surface, level, image)) {
            /* The CPU shadow already contains the guest write, so dropping a
             * failed GPU copy preserves a correct fallback path. */
            vmsvga3d_legacy_surface_evict(s, surface);
            return VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }
        return VMSVGA3D_D3D9_ACCEL_COMPLETE;
    }

    if (command->transfer == SVGA3D_READ_HOST_VRAM) {
        if (!info.resident ||
            !vmsvga3d_dxvk_readback_image(s->dxvk, surface->dxvk_surface, level,
                                           image)) {
            return info.resident ? VMSVGA3D_D3D9_ACCEL_FAILED
                                 : VMSVGA3D_D3D9_ACCEL_UNAVAILABLE;
        }
        for (i = 0; i < box_count; i++) {
            if (!vmsvga3d_surface_dma_box(s, surface, image, &command->guest,
                                           command->transfer, &boxes[i],
                                           maximum_offset, true)) {
                return VMSVGA3D_D3D9_ACCEL_FAILED;
            }
        }
        return VMSVGA3D_D3D9_ACCEL_COMPLETE;
    }

    return VMSVGA3D_D3D9_ACCEL_FAILED;
}


void vmsvga3d_d3d9_runtime_sync_surface_from_cpu(
    struct vmsvga_state_s *s, struct vmsvga3d_surface_s *surface)
{
    vmsvga3d_dxvk_sync_surface_from_cpu(s, surface);
}

void vmsvga3d_d3d9_runtime_sync_clear_targets_from_cpu(
    struct vmsvga_state_s *s, uint32_t cid, SVGA3dClearFlag clear_flags)
{
    static unsigned long events;

    if (++events <= 100 || events % 500 == 0) {
        fprintf(stderr, "VMVGA-CLEAR-CPU-SYNC n=%lu cid=%u flags=0x%x\n",
                events, cid, clear_flags);
    }
    vmsvga3d_dxvk_sync_clear_targets_from_cpu(s, cid, clear_flags);
}

#endif /* VMSVGA3D_D3D9_RUNTIME_INTEGRATION */
