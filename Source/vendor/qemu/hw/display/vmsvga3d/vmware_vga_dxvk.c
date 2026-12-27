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

#include "qemu/osdep.h"
#include "qapi/error.h"

/*
 * NOTE (macOS port): the guards below originally read
 *     #if defined(CONFIG_LINUX) && defined(__ELF__)
 * That condition gates on whether a WSI *delivery mechanism* exists, not on any
 * Linux dependency - an audit of the 10,817 guarded lines found zero uses of
 * memfd, ELF structures, linux/ headers, eventfd or dma-buf. macOS now has a
 * delivery mechanism (libvmsvga3d_wsi.dylib), so the condition is widened.
 */
#include "include/vmware_vga_vgpu9.h"
#include "include/vmware_vga_vgpu10.h"
#include "include/vmware_vga_vgpu11.h"
#include "include/vmware_vga_dxvk.h"
#include "include/vmware_vga_dxvk_wsi.h"
#ifdef __APPLE__
#include "vmware_vga_metal.h"
#endif

typedef struct vmsvga3d_dxvk_d3d9_query_s VMSVGA3DDxvkD3D9Query;
typedef struct vmsvga3d_dxvk_d3d9_gb_query_s VMSVGA3DDxvkD3D9GBQuery;
typedef struct vmsvga3d_dxvk_query_s VMSVGA3DDxvkQuery;
typedef struct vmsvga3d_dxvk_state_s VMSVGA3DDxvkState;
typedef struct vmsvga3d_dxvk_shader_s VMSVGA3DDxvkShader;
typedef struct vmsvga3d_dxvk_shader_variant_s VMSVGA3DDxvkShaderVariant;
typedef struct vmsvga3d_dxvk_stream_output_s VMSVGA3DDxvkStreamOutput;
typedef struct vmsvga3d_dxvk_input_layout_s VMSVGA3DDxvkInputLayout;
typedef struct vmsvga3d_dxvk_constant_buffer_s VMSVGA3DDxvkConstantBuffer;
typedef struct vmsvga3d_dxvk_view_s VMSVGA3DDxvkView;

struct vmsvga3d_dxvk_perf_s {
    uint64_t shader_invalidations;
    uint64_t shader_active_hits;
    uint64_t shader_variant_hits;
    uint64_t shader_variant_misses;
    uint64_t shader_variant_evictions;
    uint64_t dxbc_builds;
    uint64_t dxbc_build_us;
    uint64_t native_shader_creates;
    uint64_t native_shader_create_failures;
    uint64_t native_shader_create_us;
};

#define VMSVGA3D_DXVK_D3D9_VERTEX_DECL_CACHE_LIMIT 256u
#define VMSVGA3D_DXVK_SHADER_VARIANT_LIMIT 256u
#define VMSVGA3D_DXVK_SHADER_VARIANT_KEY_LIMIT 4096u
#define VMSVGA3D_DXVK_SHADER_VARIANT_KEY_EMPTY UINT32_MAX
#define VMSVGA3D_DXVK_SHADER_VARIANT_KEY_TOMBSTONE (UINT32_MAX - 1u)
#define VMSVGA3D_DXVK_SHADER_MAP_TOMBSTONE \
    ((VMSVGA3DDxvkShader *)(uintptr_t)1)
#define VMSVGA3D_DXVK_SCREEN_READBACK_RECTS 32u

typedef struct vmsvga3d_dxvk_shader_bucket_s {
    uint32_t cid;
    uint32_t shader_id;
    VMSVGA3DDxvkShader *shader;
} VMSVGA3DDxvkShaderBucket;

typedef struct vmsvga3d_dxvk_d3d9_vertex_declaration_key_s {
    uint32_t element_count;
    VMSVGA3DD3D9VertexElement elements[SVGA3D_MAX_VERTEX_ARRAYS + 1];
} VMSVGA3DDxvkD3D9VertexDeclarationKey;

struct vmsvga3d_dxvk_s {
    VMSVGA3DDxvkWsi *wsi;
    void *d3d9_library;
    void *d3d11_library;
    void *d3d9;
    void *d3d9_device;
    void *d3d9_pristine_state;
    VMSVGA3DDxvkD3D9Query *d3d9_queries;
    VMSVGA3DDxvkD3D9GBQuery *d3d9_gb_queries;
    GHashTable *d3d9_vertex_declarations;
    void *d3d9_legacy_present_render_target;
    void *d3d9_legacy_present_staging;
    uint32_t d3d9_legacy_present_width;
    uint32_t d3d9_legacy_present_height;
    uint32_t d3d9_legacy_present_format;
    uint64_t d3d9_gb_query_next_token;
    void *d3d9_bound_stream_sources[SVGA3D_MAX_VERTEX_ARRAYS];
    uint32_t d3d9_bound_stream_offsets[SVGA3D_MAX_VERTEX_ARRAYS];
    uint32_t d3d9_bound_stream_strides[SVGA3D_MAX_VERTEX_ARRAYS];
    bool d3d9_bound_stream_source_valid[SVGA3D_MAX_VERTEX_ARRAYS];
    uint32_t d3d9_bound_stream_frequencies[SVGA3D_MAX_VERTEX_ARRAYS];
    bool d3d9_bound_stream_frequency_valid[SVGA3D_MAX_VERTEX_ARRAYS];
    void *d3d9_bound_index_buffer;
    bool d3d9_bound_index_buffer_valid;
    void *d3d9_bound_vertex_declaration;
    bool d3d9_bound_vertex_declaration_valid;
    VMSVGA3DDxvkSurface *d3d9_bound_render_targets[SVGA3D_MAX_RENDER_TARGETS];
    uint32_t d3d9_bound_render_target_levels[SVGA3D_MAX_RENDER_TARGETS];
    bool d3d9_bound_render_target_valid[SVGA3D_MAX_RENDER_TARGETS];
    VMSVGA3DDxvkSurface *d3d9_bound_depth_stencil;
    uint32_t d3d9_bound_depth_stencil_level;
    bool d3d9_bound_depth_stencil_valid;
    /* Native D3D9 shadow state cache (P1.5 #6.2) to deduplicate redundant
     * SETRENDERSTATE / SETTEXTURESTATE / SET_SHADER_CONST / shader / viewport
     * COM calls into DXVK (especially under VMVGA_ARTIFACT_FULL_REPLAY=1). */
    uint32_t d3d9_render_states[256];
    bool d3d9_render_state_valid[256];
    void *d3d9_bound_textures[24];
    VMSVGA3DDxvkSurface *d3d9_bound_texture_surfaces[24];
    bool d3d9_bound_texture_valid[24];
    uint32_t d3d9_tss_values[8][34];
    bool d3d9_tss_valid[8][34];
    uint32_t d3d9_sampler_states[24][16];
    bool d3d9_sampler_state_valid[24][16];
    void *d3d9_bound_shaders[2];
    bool d3d9_bound_shader_valid[2];
    VMSVGA3DD3D9Viewport d3d9_cached_viewport;
    bool d3d9_cached_viewport_valid;
    VMSVGA3DD3D9Rect d3d9_cached_scissor;
    bool d3d9_cached_scissor_valid;
    uint32_t d3d9_const_f[2][256][4];
    bool d3d9_const_f_valid[2][256];
    uint32_t d3d9_const_i[2][16][4];
    bool d3d9_const_i_valid[2][16];
    int32_t d3d9_const_b[2][16];
    bool d3d9_const_b_valid[2][16];
    /* Cached Vulkan interop handles for macOS Metal zero-copy / tile-diff. */
    void *d3d9_vk_interop_dev;
    void *d3d9_vk_queue;
    void *d3d11_vk_interop_dev;
    void *d3d11_vk_queue;
    /* Cross-API co-residency tracking (D3D9 <-> D3D11 shared surfaces). */
    uint32_t co_resident_count;
    VMSVGA3DDxvkSurface *d3d11_bound_rtv_surfaces[SVGA3D_MAX_RENDER_TARGETS];
    VMSVGA3DDxvkSurface *d3d11_bound_dsv_surface;
    VMSVGA3DDxvkSurface *d3d11_bound_om_uav_surfaces[SVGA3D_DX11_1_MAX_UAVIEWS];
    VMSVGA3DDxvkSurface *d3d11_bound_cs_uav_surfaces[SVGA3D_DX11_1_MAX_UAVIEWS];
    VMSVGA3DDxvkSurface *d3d11_bound_so_surfaces[SVGA3D_DX_MAX_SOTARGETS];
    VMSVGA3DDxvkSurface *d3d11_bound_srv_surfaces[SVGA3D_NUM_SHADERTYPE]
                                                 [SVGA3D_DX_MAX_SRVIEWS];
    uint32_t d3d11_bound_srv_high_water[SVGA3D_NUM_SHADERTYPE];
    /* Native D3D11 state shadow cache. */
    void *d3d11_bound_blend_state;
    float d3d11_bound_blend_factor[4];
    uint32_t d3d11_bound_sample_mask;
    bool d3d11_bound_blend_valid;
    void *d3d11_bound_ds_state;
    uint32_t d3d11_bound_stencil_ref;
    bool d3d11_bound_ds_valid;
    void *d3d11_bound_rs_state;
    bool d3d11_bound_rs_valid;
    void *d3d11_bound_shaders[SVGA3D_NUM_SHADERTYPE];
    bool d3d11_bound_shader_valid[SVGA3D_NUM_SHADERTYPE];
    void *d3d11_bound_input_layout;
    bool d3d11_bound_input_layout_valid;
    uint32_t d3d11_bound_topology;
    bool d3d11_bound_topology_valid;
    void *d3d11_bound_samplers[SVGA3D_NUM_SHADERTYPE][SVGA3D_DX_MAX_SAMPLERS];
    bool d3d11_bound_sampler_valid[SVGA3D_NUM_SHADERTYPE][SVGA3D_DX_MAX_SAMPLERS];
    SVGA3dViewport d3d11_bound_viewports[SVGA3D_DX_MAX_VIEWPORTS];
    uint32_t d3d11_bound_viewport_count;
    bool d3d11_bound_viewports_valid;
    SVGASignedRect d3d11_bound_scissor_rects[SVGA3D_DX_MAX_SCISSORRECTS];
    uint32_t d3d11_bound_scissor_rect_count;
    bool d3d11_bound_scissor_rects_valid;
    VMSVGA3DDxvkStateCacheStats state_cache_stats;
    void *d3d11_device;
    void *d3d11_device1;
    void *d3d11_context;
    void *d3d11_context1;
    void *d3d11_video_device;
    void *d3d11_video_context;
    bool d3d11_video_probed;
    VMSVGA3DDxvkQuery *d3d11_queries;
    uint32_t d3d11_pending_query_count;
    VMSVGA3DDxvkState *d3d11_states;
    VMSVGA3DDxvkShader *d3d11_shaders;
    VMSVGA3DDxvkShaderBucket *d3d11_shader_map;
    uint32_t d3d11_shader_map_cap;
    uint32_t d3d11_shader_map_count;
    uint32_t d3d11_shader_map_tombstones;
    uint64_t d3d11_shader_definition_serial;
    VMSVGA3DDxvkStreamOutput *d3d11_stream_outputs;
    VMSVGA3DDxvkInputLayout *d3d11_input_layouts;
    VMSVGA3DDxvkConstantBuffer *d3d11_constant_buffers;
    VMSVGA3DDxvkView *d3d11_views;
    void *d3d11_bound_constant_buffers[SVGA3D_NUM_SHADERTYPE]
                                        [SVGA3D_DX_MAX_CONSTBUFFERS];
    bool d3d11_bound_constant_buffer_valid[SVGA3D_NUM_SHADERTYPE]
                                             [SVGA3D_DX_MAX_CONSTBUFFERS];
    uint32_t d3d11_bound_constant_buffer_first_constant[SVGA3D_NUM_SHADERTYPE]
                                                       [SVGA3D_DX_MAX_CONSTBUFFERS];
    uint32_t d3d11_bound_constant_buffer_num_constants[SVGA3D_NUM_SHADERTYPE]
                                                     [SVGA3D_DX_MAX_CONSTBUFFERS];
    uint32_t d3d11_constant_buffer_start_slot[SVGA3D_NUM_SHADERTYPE];
    uint32_t d3d11_constant_buffer_num_buffers[SVGA3D_NUM_SHADERTYPE];
    void *d3d11_bound_vertex_buffers[SVGA3D_DX_MAX_VERTEXBUFFERS];
    uint32_t d3d11_bound_vertex_strides[SVGA3D_DX_MAX_VERTEXBUFFERS];
    uint32_t d3d11_bound_vertex_offsets[SVGA3D_DX_MAX_VERTEXBUFFERS];
    bool d3d11_bound_vertex_buffer_valid[SVGA3D_DX_MAX_VERTEXBUFFERS];
    void *d3d11_bound_index_buffer;
    uint32_t d3d11_bound_index_format;
    uint32_t d3d11_bound_index_offset;
    bool d3d11_bound_index_buffer_valid;
    void *d3d11_blit_constant_buffer;
    void *d3d11_blit_vertex_shader;
    void *d3d11_blit_pixel_shader;
    void *d3d11_blit_pixel_shader_srgb;
    void *d3d11_blit_sampler_state;
    void *d3d11_blit_rasterizer_state;
    void *d3d11_blit_blend_state;
    bool d3d11_blitter_initialized;
    struct vmsvga3d_dxvk_perf_s perf;
    struct vmsvga3d_dxvk_perf_s perf_last;
    bool ready;
    bool d3d11_ready;
};

struct vmsvga3d_dxvk_d3d9_query_s {
    uint32_t cid;
    void *query;
    VMSVGA3DDxvkD3D9Query *next;
};

struct vmsvga3d_dxvk_d3d9_gb_query_s {
    uint32_t cid;
    uint32_t query_type;
    uint64_t token;
    bool ended;
    void *query;
    VMSVGA3DDxvkD3D9GBQuery *next;
};

struct vmsvga3d_dxvk_view_s {
    uint32_t cid;
    uint32_t view_id;
    VMSVGA3DDxvkViewKind kind;
    VMSVGA3DDxvkSurface *surface;
    void *view;
    VMSVGA3DDxvkView *next;
};

struct vmsvga3d_dxvk_query_s {
    uint32_t cid;
    uint32_t query_id;
    uint32_t d3d_query;
    uint32_t misc_flags;
    bool pending;
    bool completion_valid;
    bool completion_failed;
    uint32_t completion_size;
    uint8_t *completion_data;
    bool synthetic_zero;
    void *query;
    VMSVGA3DDxvkQuery *next;
};

static void vmsvga3d_dxvk_d3d11_query_completion_reset(
    VMSVGA3DDxvkQuery *query);

typedef enum vmsvga3d_dxvk_state_kind_e {
    VMSVGA3D_DXVK_STATE_BLEND = 0,
    VMSVGA3D_DXVK_STATE_DEPTH_STENCIL,
    VMSVGA3D_DXVK_STATE_RASTERIZER,
    VMSVGA3D_DXVK_STATE_SAMPLER,
} VMSVGA3DDxvkStateKind;

struct vmsvga3d_dxvk_state_s {
    uint32_t cid;
    uint32_t state_id;
    VMSVGA3DDxvkStateKind kind;
    void *state;
    VMSVGA3DDxvkState *next;
};

typedef struct vmsvga3d_dxvk_shader_linkage_state_s {
    bool semantics_complete;
    bool match_masks_covered;
    bool input_signature_synthesized;
    bool output_signature_synthesized;
    uint32_t pipeline_linked_input_semantic_mask;
    uint32_t pipeline_linked_input_component_mask;
    uint32_t pipeline_linked_output_component_mask;
    uint32_t pipeline_linked_patch_component_mask;
    uint32_t input_signature_count;
    uint32_t output_signature_count;
    uint32_t patch_signature_count;
    SVGA3dDXShaderSignatureEntry
        input_signature[VMSVGA3D_D3D10_MAX_SHADER_SIGNATURES];
    SVGA3dDXShaderSignatureEntry
        output_signature[VMSVGA3D_D3D10_MAX_SHADER_SIGNATURES];
    SVGA3dDXShaderSignatureEntry
        patch_signature[VMSVGA3D_D3D10_MAX_SHADER_SIGNATURES];
    VMSVGA3DD3D10ShaderSemantic
        input_semantic[VMSVGA3D_D3D10_MAX_SHADER_SIGNATURES];
    VMSVGA3DD3D10ShaderSemantic
        output_semantic[VMSVGA3D_D3D10_MAX_SHADER_SIGNATURES];
    VMSVGA3DD3D10ShaderSemantic
        patch_semantic[VMSVGA3D_D3D10_MAX_SHADER_SIGNATURES];
} VMSVGA3DDxvkShaderLinkageState;

typedef struct vmsvga3d_dxvk_shader_linkage_entry_s {
    uint64_t hash;
    VMSVGA3DDxvkShaderLinkageState state;
} VMSVGA3DDxvkShaderLinkageEntry;

typedef struct vmsvga3d_dxvk_shader_variant_key_s {
    uint64_t key_hash;
    uint32_t stream_output_id;
    uint32_t linkage_index;
    VMSVGA3DDxvkShaderVariant *variant;
    VMSVGA3DD3D10PipelineVariantKey key;
} VMSVGA3DDxvkShaderVariantKey;

/* Native shader variants are keyed by the exact generated DXBC plus the
 * geometry-shader stream-output object used at Create*Shader time.  Linkage
 * inference may generate different DXBC for the same guest shader id, so keep
 * compiled variants cached instead of destroying the previous one whenever the
 * selected pipeline changes.
 */
struct vmsvga3d_dxvk_shader_variant_s {
    void *shader;
    uint8_t *bytecode;
    uint32_t bytecode_size;
    uint64_t bytecode_hash;
    uint32_t stream_output_id;
    uint64_t last_used;
    VMSVGA3DDxvkShaderVariant *next;
};

/* Mirror VirtualBox DXSHADER lifetime: Define creates the backend record,
 * Bind stores parsed shader information, and pipeline setup later resolves a
 * native variant for the current linkage environment.  shader/bytecode are
 * non-owning aliases for active_variant so existing binding/layout helpers can
 * continue to use the current resolved DXBC.
 */
struct vmsvga3d_dxvk_shader_s {
    uint32_t cid;
    uint32_t shader_id;
    uint32_t shader_type;
    VMSVGA3DD3D10ShaderInfo info;
    bool info_valid;
    void *shader;
    void *stream_output_proxy;
    uint8_t *bytecode;
    uint32_t bytecode_size;
    uint32_t stream_output_id;
    uint32_t stream_output_proxy_id;
    VMSVGA3DDxvkShaderVariant *variants;
    VMSVGA3DDxvkShaderVariant *active_variant;
    VMSVGA3DDxvkShaderLinkageEntry *linkage_pool;
    uint32_t linkage_pool_count;
    uint32_t linkage_pool_capacity;
    VMSVGA3DDxvkShaderVariantKey *pipeline_keys;
    uint32_t pipeline_key_capacity;
    uint32_t pipeline_key_count;
    uint32_t pipeline_key_next;
    uint32_t *pipeline_key_buckets;
    uint32_t pipeline_key_bucket_cap;
    uint32_t pipeline_key_tombstones;
    uint32_t active_linkage_index;
    bool active_linkage_valid;
    uint64_t definition_serial;
    uint64_t variant_serial;
    uint32_t variant_count;
    VMSVGA3DDxvkShader *prev;
    VMSVGA3DDxvkShader *next;
};

static void vmsvga3d_dxvk_d3d11_shader_free(VMSVGA3DDxvk *dxvk,
                                            VMSVGA3DDxvkShader *shader);

/* Stream-output declarations use D3D11 semantic names/indices even though
 * the guest object names output registers.  Cache the resolved declaration
 * together with the shader output signature it was resolved against; the same
 * SO id may legally be paired with another compatible shader later.
 */
struct vmsvga3d_dxvk_stream_output_s {
    uint32_t cid;
    uint32_t stream_output_id;
    uint32_t output_count;
    VMSVGA3DD3D10ShaderOutputSemantic
        outputs[VMSVGA3D_D3D10_MAX_SHADER_SIGNATURES];
    VMSVGA3DD3D10StreamOutputPlan plan;
    VMSVGA3DDxvkStreamOutput *next;
};

struct vmsvga3d_dxvk_input_layout_s {
    uint32_t cid;
    uint32_t layout_id;
    void *layout;
    VMSVGA3DDxvkInputLayout *next;
};

struct vmsvga3d_dxvk_constant_buffer_s {
    uint32_t cid;
    uint32_t stage_index;
    uint32_t slot;
    void *buffer;
    VMSVGA3DDxvkConstantBuffer *next;
};

typedef struct vmsvga3d_dxvk_screen_readback_slot_s {
    void *render_target;
    void *staging;
    void *query;
    uint32_t width;
    uint32_t height;
    uint32_t format;
    uint32_t subresource;
    uint32_t source_width;
    uint32_t source_height;
    uint32_t bytes_per_pixel;
    uint32_t rect_count;
    uint64_t sequence;
    bool pending;
    VMSVGA3DD3D9Rect rects[VMSVGA3D_DXVK_SCREEN_READBACK_RECTS];
} VMSVGA3DDxvkScreenReadbackSlot;

typedef enum vmsvga3d_dxvk_gpu_auth_e {
    VMSVGA3D_DXVK_AUTH_NONE = 0,
    VMSVGA3D_DXVK_AUTH_D3D9,
    VMSVGA3D_DXVK_AUTH_D3D11,
    VMSVGA3D_DXVK_AUTH_BOTH,
} VMSVGA3DDxvkGpuAuth;

/*
 * Renderer-side lifetime object for one guest SVGA3D surface. D3D9 and D3D11
 * resources may be co-resident on cross-API shared surfaces; gpu_auth tracks
 * which resident GPU resource(s) hold authoritative pixels.
 */
struct vmsvga3d_dxvk_surface_s {
    uint32_t sid;
    VMSVGA3DDxvk *owner;

    VMSVGA3DD3D9HostResourceType d3d9_resource_type;
    uint32_t d3d9_usage;
    uint32_t d3d9_format;
    uint32_t d3d9_length;
    uint32_t d3d9_levels;
    void *d3d9_resource;
    void *d3d9_bounce;
    void *d3d9_readback_render_target;
    void *d3d9_readback_staging;
    uint32_t d3d9_readback_width;
    uint32_t d3d9_readback_height;
    VMSVGA3DDxvkScreenReadbackSlot
        d3d9_screen_readback[VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS];
    uint64_t d3d9_screen_readback_sequence;
    bool d3d9_resident;
    bool d3d9_has_bounce;

    VMSVGA3DD3D10CreateDesc d3d11_desc;
    void *d3d11_resource;
    void *d3d11_readback_staging_2d;
    uint32_t d3d11_readback_staging_width;
    uint32_t d3d11_readback_staging_height;
    uint32_t d3d11_readback_staging_format;
    VMSVGA3DDxvkScreenReadbackSlot
        d3d11_screen_readback[VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS];
    uint64_t d3d11_screen_readback_sequence;
    void *d3d11_present_srv;
    uint32_t d3d11_present_srv_subresource;
    uint32_t d3d11_present_srv_format;
    void *d3d11_present_copy;
    void *d3d11_present_copy_srv;
    uint32_t d3d11_present_copy_width;
    uint32_t d3d11_present_copy_height;
    uint32_t d3d11_present_copy_resource_format;
    uint32_t d3d11_present_copy_view_format;
    void *d3d11_present_rtv;
    uint32_t d3d11_present_rtv_subresource;
    uint32_t d3d11_present_rtv_format;
    bool d3d11_resident;
    bool d3d11_gpu_dirty;
    uint64_t d3d11_gpu_dirty_mask;
    bool d3d11_gpu_dirty_overflow;
    VMSVGA3DDxvkGpuAuth gpu_auth;
    bool co_resident_counted;
};

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)

#include <dlfcn.h>

#if defined(__APPLE__)
/* macOS: dxvk-native builds produce .dylib, versioned before the extension.
 * See the wsishim/ sources and the dxvk-native build. */
/* Same DYLD_LIBRARY_PATH-stripping problem as the Vulkan loader: use an
 * absolute path so the staged dxvk-native build is actually found.
 * VMSVGA3D_DXVK_LIBDIR can be overridden at build time. */
/* Resolved at run time by vmsvga3d_macos_lib() (vmware_vga_dxvk_wsi.c):
 * $VMVGA_LIBDIR, <exe>/../lib, <exe dir>, build-time fallback. */
#define VMSVGA3D_DXVK_D3D9_SONAME  vmsvga3d_macos_lib("libdxvk_d3d9.0.dylib")
#define VMSVGA3D_DXVK_D3D11_SONAME vmsvga3d_macos_lib("libdxvk_d3d11.0.dylib")
#else
#define VMSVGA3D_DXVK_D3D9_SONAME "libdxvk_d3d9.so.0"
#define VMSVGA3D_DXVK_D3D11_SONAME "libdxvk_d3d11.so.0"
#endif
#define VMSVGA3D_DXVK_WSI_ENV "DXVK_WSI_DRIVER"
#define VMSVGA3D_DXVK_WSI_VALUE "SDL2"
#define VMSVGA3D_DXVK_CONFIG_FILE_ENV "DXVK_CONFIG_FILE"
#define VMSVGA3D_DXVK_CONFIG_FILE_VALUE "/dev/null"
#define VMSVGA3D_DXVK_LOG_LEVEL_ENV "DXVK_LOG_LEVEL"
#define VMSVGA3D_DXVK_LOG_LEVEL_QUIET "none"

#if defined(__APPLE__)
/*
 * macOS: dylib naming, and note that a bare leaf name is NOT enough here.
 * QEMU's macOS build is code-signed (entitlements for hvf), so SIP strips
 * DYLD_LIBRARY_PATH from the process - dlopen() then only searches
 * /usr/local/lib and /usr/lib, neither of which has the Homebrew loader.
 * Try the leaf first (respects a system install), then the usual Homebrew
 * prefixes by absolute path.
 */
#define VMSVGA3D_DXVK_VULKAN_SONAME "libvulkan.1.dylib"
#define VMSVGA3D_DXVK_VULKAN_SONAME_ALT1 "/opt/homebrew/lib/libvulkan.1.dylib"
#define VMSVGA3D_DXVK_VULKAN_SONAME_ALT2 "/usr/local/lib/libvulkan.1.dylib"
#else
#define VMSVGA3D_DXVK_VULKAN_SONAME "libvulkan.so.1"
#endif
#define VMSVGA3D_DXVK_VULKAN_API_1_3 ((1u << 22) | (3u << 12))
#define VMSVGA3D_DXVK_VK_SUCCESS 0
#define VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_APPLICATION_INFO 0u
#define VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO 1u
#define VMSVGA3D_DXVK_VK_KHR_SURFACE "VK_KHR_surface"
#define VMSVGA3D_DXVK_VK_EXT_HEADLESS_SURFACE "VK_EXT_headless_surface"
#define VMSVGA3D_DXVK_VK_KHR_MAINTENANCE5 "VK_KHR_maintenance5"
#define VMSVGA3D_DXVK_VK_EXT_ROBUSTNESS2 "VK_EXT_robustness2"
#if defined(__APPLE__)
/*
 * MoltenVK is a Vulkan *portability* implementation, not a conformant driver.
 * Since Vulkan 1.3 the loader hides such drivers unless the application opts
 * in, so vkCreateInstance returns VK_ERROR_INCOMPATIBLE_DRIVER (-9) without
 * both of these. See VK_KHR_portability_enumeration.
 */
#define VMSVGA3D_DXVK_VK_KHR_PORTABILITY_ENUMERATION \
    "VK_KHR_portability_enumeration"
#define VMSVGA3D_DXVK_VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT 0x00000001u
#endif
#define VMSVGA3D_DXVK_VK_MAX_EXTENSION_NAME_SIZE 256u
#define VMSVGA3D_DXVK_VK_PROPERTIES_BUFFER_SIZE 4096u

#define VMSVGA3D_DXVK_D3D_SDK_VERSION 32u
#define VMSVGA3D_DXVK_D3DADAPTER_DEFAULT 0u
#define VMSVGA3D_DXVK_D3DDEVTYPE_HAL 1u
#define VMSVGA3D_DXVK_D3DFMT_X8R8G8B8 22u
#define VMSVGA3D_DXVK_D3DMULTISAMPLE_NONE 0u
#define VMSVGA3D_DXVK_D3DSWAPEFFECT_DISCARD 1u
#define VMSVGA3D_DXVK_D3DCREATE_MULTITHREADED 0x00000004u
#define VMSVGA3D_DXVK_D3DCREATE_SOFTWARE_VERTEXPROCESSING 0x00000020u
#define VMSVGA3D_DXVK_D3DCREATE_HARDWARE_VERTEXPROCESSING 0x00000040u
#define VMSVGA3D_DXVK_D3DPRESENT_INTERVAL_IMMEDIATE 0x80000000u
#define VMSVGA3D_DXVK_DEVICE_DEFAULT_WIDTH 640u
#define VMSVGA3D_DXVK_DEVICE_DEFAULT_HEIGHT 480u
#define VMSVGA3D_DXVK_IUNKNOWN_QUERY_INTERFACE 0u
#define VMSVGA3D_DXVK_IUNKNOWN_ADDREF 1u
#define VMSVGA3D_DXVK_IDIRECT3D9_RELEASE 2u
#define VMSVGA3D_DXVK_IDIRECT3D9_CHECK_DEVICE_FORMAT 10u
#define VMSVGA3D_DXVK_IDIRECT3D9_CHECK_DEPTH_STENCIL_MATCH 12u
#define VMSVGA3D_DXVK_IDIRECT3D9_CREATE_DEVICE 16u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE 2u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_TEXTURE 23u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_VOLUME_TEXTURE 24u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_CUBE_TEXTURE 25u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_VERTEX_BUFFER 26u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_INDEX_BUFFER 27u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_RENDER_TARGET 28u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_DEPTH_STENCIL_SURFACE 29u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_UPDATE_SURFACE 30u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_UPDATE_TEXTURE 31u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_RENDER_TARGET_DATA 32u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_STRETCH_RECT 34u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_OFFSCREEN_PLAIN_SURFACE 36u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_RENDER_TARGET 37u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_RENDER_TARGET 38u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_DEPTH_STENCIL_SURFACE 39u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_DEPTH_STENCIL_SURFACE 40u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_BEGIN_SCENE 41u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_END_SCENE 42u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CLEAR 43u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_TRANSFORM 44u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VIEWPORT 47u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_VIEWPORT 48u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_MATERIAL 49u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_LIGHT 51u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_LIGHT_ENABLE 53u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_CLIP_PLANE 55u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_RENDER_STATE 57u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_STATE_BLOCK 59u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_TEXTURE 65u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_TEXTURE_STAGE_STATE 67u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_SAMPLER_STATE 69u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_SCISSOR_RECT 75u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_SCISSOR_RECT 76u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_DRAW_PRIMITIVE 81u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_DRAW_INDEXED_PRIMITIVE 82u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_VERTEX_DECLARATION 86u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VERTEX_DECLARATION 87u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_VERTEX_SHADER 91u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VERTEX_SHADER 92u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VERTEX_SHADER_CONSTANT_F 94u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VERTEX_SHADER_CONSTANT_I 96u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VERTEX_SHADER_CONSTANT_B 98u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_STREAM_SOURCE 100u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_STREAM_SOURCE_FREQ 102u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_INDICES 104u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_PIXEL_SHADER 106u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_PIXEL_SHADER 107u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_PIXEL_SHADER_CONSTANT_F 109u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_PIXEL_SHADER_CONSTANT_I 111u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_PIXEL_SHADER_CONSTANT_B 113u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_QUERY 118u
#define VMSVGA3D_DXVK_IDIRECT3DQUERY9_RELEASE 2u
#define VMSVGA3D_DXVK_IDIRECT3DQUERY9_ISSUE 6u
#define VMSVGA3D_DXVK_IDIRECT3DQUERY9_GET_DATA 7u
#define VMSVGA3D_DXVK_D3D_S_FALSE 1
#define VMSVGA3D_DXVK_IDIRECT3DBASETEXTURE9_SET_AUTOGEN_FILTER_TYPE 14u
#define VMSVGA3D_DXVK_IDIRECT3DBASETEXTURE9_GENERATE_MIP_SUB_LEVELS 16u
#define VMSVGA3D_DXVK_IDIRECT3DTEXTURE9_GET_SURFACE_LEVEL 18u
#define VMSVGA3D_DXVK_IDIRECT3DTEXTURE9_LOCK_RECT 19u
#define VMSVGA3D_DXVK_IDIRECT3DTEXTURE9_UNLOCK_RECT 20u
#define VMSVGA3D_DXVK_IDIRECT3DCUBETEXTURE9_LOCK_RECT 19u
#define VMSVGA3D_DXVK_IDIRECT3DCUBETEXTURE9_UNLOCK_RECT 20u
#define VMSVGA3D_DXVK_IDIRECT3DVOLUMETEXTURE9_LOCK_BOX 19u
#define VMSVGA3D_DXVK_IDIRECT3DVOLUMETEXTURE9_UNLOCK_BOX 20u
#define VMSVGA3D_DXVK_IDIRECT3DSURFACE9_LOCK_RECT 13u
#define VMSVGA3D_DXVK_IDIRECT3DSURFACE9_UNLOCK_RECT 14u
#define VMSVGA3D_DXVK_IDIRECT3DBUFFER9_LOCK 11u
#define VMSVGA3D_DXVK_IDIRECT3DBUFFER9_UNLOCK 12u
#define VMSVGA3D_DXVK_IDIRECT3DSTATEBLOCK9_RELEASE 2u
#define VMSVGA3D_DXVK_IDIRECT3DSTATEBLOCK9_APPLY 5u
#define VMSVGA3D_DXVK_D3D9_RTYPE_SURFACE 1u
#define VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE 3u
#define VMSVGA3D_DXVK_D3D9_RTYPE_VOLUMETEXTURE 4u
#define VMSVGA3D_DXVK_D3D9_RTYPE_CUBETEXTURE 5u
#define VMSVGA3D_DXVK_D3D9_RTYPE_VERTEX_BUFFER 6u
#define VMSVGA3D_DXVK_D3D9_RTYPE_INDEX_BUFFER 7u
#define VMSVGA3D_DXVK_D3DUSAGE_RENDERTARGET 0x00000001u
#define VMSVGA3D_DXVK_D3DUSAGE_DEPTHSTENCIL 0x00000002u
#define VMSVGA3D_DXVK_D3DUSAGE_AUTOGENMIPMAP 0x00000400u
#define VMSVGA3D_DXVK_D3DUSAGE_DMAP 0x00004000u
#define VMSVGA3D_DXVK_D3DUSAGE_QUERY_LEGACYBUMPMAP 0x00008000u
#define VMSVGA3D_DXVK_D3DUSAGE_QUERY_SRGBREAD 0x00010000u
#define VMSVGA3D_DXVK_D3DUSAGE_QUERY_FILTER 0x00020000u
#define VMSVGA3D_DXVK_D3DUSAGE_QUERY_SRGBWRITE 0x00040000u
#define VMSVGA3D_DXVK_D3DUSAGE_QUERY_POSTPIXELSHADER_BLENDING 0x00080000u
#define VMSVGA3D_DXVK_D3DUSAGE_QUERY_VERTEXTEXTURE 0x00100000u
#define VMSVGA3D_DXVK_D3DUSAGE_QUERY_WRAPANDMIP 0x00200000u
#define VMSVGA3D_DXVK_D3DPOOL_DEFAULT 0u
#define VMSVGA3D_DXVK_D3DPOOL_SYSTEMMEM 2u
#define VMSVGA3D_DXVK_D3DTEXF_NONE 0u
#define VMSVGA3D_DXVK_D3DLOCK_READONLY 0x00000010u
#define VMSVGA3D_DXVK_D3DLOCK_DISCARD 0x00002000u
#define VMSVGA3D_DXVK_D3DQUERYTYPE_EVENT 8u
#define VMSVGA3D_DXVK_D3DISSUE_END 1u
#define VMSVGA3D_DXVK_D3DGETDATA_NOFLUSH 0u
#define VMSVGA3D_DXVK_D3DGETDATA_FLUSH 0x1u
#define VMSVGA3D_DXVK_D3DSBT_ALL 1u

#define VMSVGA3D_DXVK_D3D11_SDK_VERSION 7u
#define VMSVGA3D_DXVK_D3D_DRIVER_TYPE_HARDWARE 1u
#define VMSVGA3D_DXVK_D3D_FEATURE_LEVEL_11_0 0xb000u
#define VMSVGA3D_DXVK_IUNKNOWN_RELEASE 2u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_BUFFER 3u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_TEXTURE1D 4u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_TEXTURE2D 5u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_TEXTURE3D 6u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_SHADER_RESOURCE_VIEW 7u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_UNORDERED_ACCESS_VIEW 8u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_RENDERTARGET_VIEW 9u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_DEPTH_STENCIL_VIEW 10u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_INPUT_LAYOUT 11u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_VERTEX_SHADER 12u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_GEOMETRY_SHADER 13u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_GEOMETRY_SHADER_WITH_SO 14u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_PIXEL_SHADER 15u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_HULL_SHADER 16u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_DOMAIN_SHADER 17u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_COMPUTE_SHADER 18u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_BLEND_STATE 20u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_DEPTH_STENCIL_STATE 21u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_RASTERIZER_STATE 22u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_SAMPLER_STATE 23u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_QUERY 24u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_PREDICATE 25u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CHECK_FORMAT_SUPPORT 29u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CHECK_MULTISAMPLE_QUALITY_LEVELS 30u
#define VMSVGA3D_DXVK_ID3D11DEVICE_CHECK_FEATURE_SUPPORT 33u

#define VMSVGA3D_DXVK_D3D11_FEATURE_D3D11_OPTIONS 5u
#define VMSVGA3D_DXVK_ID3D11DEVICE1_CREATE_BLEND_STATE1 45u
#define VMSVGA3D_DXVK_ID3D11DEVICE1_CREATE_RASTERIZER_STATE1 46u
#define VMSVGA3D_DXVK_DXGI_FORMAT_R8G8B8A8_UNORM 28u
#define VMSVGA3D_DXVK_DXGI_FORMAT_D24_UNORM_S8_UINT 45u
#define VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_BUFFER 0x00000001u
#define VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_IA_VERTEX_BUFFER 0x00000002u
#define VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_TEXTURE2D 0x00000020u
#define VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_TEXTURE3D 0x00000040u
#define VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_SHADER_SAMPLE 0x00000200u
#define VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_MIP 0x00001000u
#define VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_RENDER_TARGET 0x00004000u
#define VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_BLENDABLE 0x00008000u
#define VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_DEPTH_STENCIL 0x00010000u
#define VMSVGA3D_DXVK_SVGA3D_DXFMT_SUPPORTED 0x00000001u
#define VMSVGA3D_DXVK_SVGA3D_DXFMT_SHADER_SAMPLE 0x00000002u
#define VMSVGA3D_DXVK_SVGA3D_DXFMT_COLOR_RENDERTARGET 0x00000004u
#define VMSVGA3D_DXVK_SVGA3D_DXFMT_DEPTH_RENDERTARGET 0x00000008u
#define VMSVGA3D_DXVK_SVGA3D_DXFMT_BLENDABLE 0x00000010u
#define VMSVGA3D_DXVK_SVGA3D_DXFMT_MIPS 0x00000020u
#define VMSVGA3D_DXVK_SVGA3D_DXFMT_ARRAY 0x00000040u
#define VMSVGA3D_DXVK_SVGA3D_DXFMT_VOLUME 0x00000080u
#define VMSVGA3D_DXVK_SVGA3D_DXFMT_DX_VERTEX_BUFFER 0x00000100u
#define VMSVGA3D_DXVK_SVGA3D_DXFMT_MULTISAMPLE 0x00000200u
#define VMSVGA3D_DXVK_ID3D11BUFFER_GET_DESC 10u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_SET_CONSTANT_BUFFERS 7u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_SET_SHADER_RESOURCES 8u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_SET_SHADER 9u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_SET_SAMPLERS 10u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_SET_SHADER 11u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_INDEXED 12u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW 13u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_MAP 14u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_UNMAP 15u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_SET_CONSTANT_BUFFERS 16u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_SET_INPUT_LAYOUT 17u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_SET_VERTEX_BUFFERS 18u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_SET_INDEX_BUFFER 19u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_INDEXED_INSTANCED 20u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_INSTANCED 21u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GS_SET_CONSTANT_BUFFERS 22u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GS_SET_SHADER 23u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_SET_PRIMITIVE_TOPOLOGY 24u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_SET_SHADER_RESOURCES 25u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_SET_SAMPLERS 26u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_BEGIN 27u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_END 28u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GET_DATA 29u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_SET_PREDICATION 30u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GS_SET_SHADER_RESOURCES 31u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GS_SET_SAMPLERS 32u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_SET_RENDER_TARGETS 33u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_SET_RENDER_TARGETS_AND_UAVS 34u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_SET_BLEND_STATE 35u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_SET_DEPTH_STENCIL_STATE 36u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_SO_SET_TARGETS 37u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_AUTO 38u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_INDEXED_INSTANCED_INDIRECT 39u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_INSTANCED_INDIRECT 40u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DISPATCH 41u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DISPATCH_INDIRECT 42u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_SET_STATE 43u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_SET_VIEWPORTS 44u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_SET_SCISSOR_RECTS 45u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_COPY_SUBRESOURCE_REGION 46u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_COPY_RESOURCE 47u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_UPDATE_SUBRESOURCE 48u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_COPY_STRUCTURE_COUNT 49u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CLEAR_RENDERTARGET_VIEW 50u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CLEAR_UAV_UINT 51u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CLEAR_UAV_FLOAT 52u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CLEAR_DEPTH_STENCIL_VIEW 53u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GENERATE_MIPS 54u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_SET_RESOURCE_MIN_LOD 55u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RESOLVE_SUBRESOURCE 57u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_HS_SET_SHADER_RESOURCES 59u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_HS_SET_SHADER 60u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_HS_SET_SAMPLERS 61u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DS_SET_SHADER_RESOURCES 63u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DS_SET_SHADER 64u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DS_SET_SAMPLERS 65u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CS_SET_SHADER_RESOURCES 67u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CS_SET_UNORDERED_ACCESS_VIEWS 68u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CS_SET_SHADER 69u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CS_SET_SAMPLERS 70u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_GET_CONSTANT_BUFFERS 72u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_GET_SHADER_RESOURCES 73u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_GET_SHADER 74u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_GET_SAMPLERS 75u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_GET_SHADER 76u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_GET_PRIMITIVE_TOPOLOGY 83u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_GET_INPUT_LAYOUT 78u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_GET_VERTEX_BUFFERS 79u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_GET_INDEX_BUFFER 80u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GS_GET_SHADER 82u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_HS_GET_SHADER 98u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DS_GET_SHADER 102u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_GET_RENDER_TARGETS 89u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_GET_BLEND_STATE 91u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_GET_STATE 94u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_GET_VIEWPORTS 95u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CLEAR_STATE 110u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_FLUSH 111u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_VS_SET_CONSTANT_BUFFERS1 119u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_HS_SET_CONSTANT_BUFFERS1 120u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_DS_SET_CONSTANT_BUFFERS1 121u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_GS_SET_CONSTANT_BUFFERS1 122u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_PS_SET_CONSTANT_BUFFERS1 123u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_CS_SET_CONSTANT_BUFFERS1 124u
#define VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_CLEAR_VIEW 132u
#define VMSVGA3D_DXVK_ID3D11VIDEODEVICE_CREATE_VIDEO_PROCESSOR 4u
#define VMSVGA3D_DXVK_ID3D11VIDEODEVICE_CREATE_VP_INPUT_VIEW 8u
#define VMSVGA3D_DXVK_ID3D11VIDEODEVICE_CREATE_VP_OUTPUT_VIEW 9u
#define VMSVGA3D_DXVK_ID3D11VIDEODEVICE_CREATE_VP_ENUMERATOR 10u
#define VMSVGA3D_DXVK_ID3D11VIDEOCONTEXT_VP_SET_OUTPUT_COLOR_SPACE 15u
#define VMSVGA3D_DXVK_ID3D11VIDEOCONTEXT_VP_SET_STREAM_COLOR_SPACE 28u
#define VMSVGA3D_DXVK_ID3D11VIDEOCONTEXT_VP_SET_STREAM_SOURCE_RECT 30u
#define VMSVGA3D_DXVK_ID3D11VIDEOCONTEXT_VP_SET_STREAM_DEST_RECT 31u
#define VMSVGA3D_DXVK_ID3D11VIDEOCONTEXT_VP_BLT 53u
#define VMSVGA3D_DXVK_D3D11_USAGE_DEFAULT 0u
#define VMSVGA3D_DXVK_D3D11_USAGE_IMMUTABLE 1u
#define VMSVGA3D_DXVK_D3D11_USAGE_DYNAMIC 2u
#define VMSVGA3D_DXVK_D3D11_USAGE_STAGING 3u
#define VMSVGA3D_DXVK_D3D11_BIND_VERTEX_BUFFER 0x01u
#define VMSVGA3D_DXVK_D3D11_BIND_INDEX_BUFFER 0x02u
#define VMSVGA3D_DXVK_D3D11_BIND_CONSTANT_BUFFER 0x04u
#define VMSVGA3D_DXVK_D3D11_BIND_STREAM_OUTPUT 0x10u
#define VMSVGA3D_DXVK_D3D11_BIND_SHADER_RESOURCE 0x08u
#define VMSVGA3D_DXVK_D3D11_BIND_RENDER_TARGET 0x20u
#define VMSVGA3D_DXVK_D3D11_CPU_ACCESS_WRITE 0x00010000u
#define VMSVGA3D_DXVK_D3D11_CPU_ACCESS_READ 0x00020000u
#define VMSVGA3D_DXVK_D3D11_MAP_READ 1u
#define VMSVGA3D_DXVK_D3D11_QUERY_EVENT 0u
#define VMSVGA3D_DXVK_D3D11_QUERY_PIPELINE_STATISTICS 4u
#define VMSVGA3D_DXVK_D3D11_ASYNC_GETDATA_DONOTFLUSH 0x1u
#define VMSVGA3D_DXVK_D3D11_MAP_WRITE_DISCARD 4u
#define VMSVGA3D_DXVK_D3D11_FILTER_ANISOTROPIC 0x55u
#define VMSVGA3D_DXVK_D3D11_TEXTURE_ADDRESS_WRAP 1u
#define VMSVGA3D_DXVK_D3D11_COMPARISON_ALWAYS 8u
#define VMSVGA3D_DXVK_D3D11_FILL_SOLID 3u
#define VMSVGA3D_DXVK_D3D11_CULL_NONE 1u
#define VMSVGA3D_DXVK_D3D11_BLEND_ZERO 1u
#define VMSVGA3D_DXVK_D3D11_BLEND_SRC_COLOR 3u
#define VMSVGA3D_DXVK_D3D11_BLEND_SRC_ALPHA 5u
#define VMSVGA3D_DXVK_D3D11_BLEND_OP_ADD 1u
#define VMSVGA3D_DXVK_D3D11_COLOR_WRITE_ENABLE_ALL 0x0fu
#define VMSVGA3D_DXVK_D3D11_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP 5u
#define VMSVGA3D_DXVK_D3D11_MAX_RENDER_TARGETS 8u
#define VMSVGA3D_DXVK_D3D11_MAX_VIEWPORTS 16u
#define VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_BUFFER 1u
#define VMSVGA3D_DXVK_DXGI_R32_UINT 42u
#define VMSVGA3D_DXVK_DXGI_R16_UINT 57u
#define VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE1D 2u
#define VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE2D 3u
#define VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE3D 4u
#define VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_BUFFER 1u
#define VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE1D 2u
#define VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE1DARRAY 3u
#define VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE2D 4u
#define VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE2DARRAY 5u
#define VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE2DMS 6u
#define VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE2DMSARRAY 7u
#define VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE3D 8u
#define VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURECUBE 9u
#define VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURECUBEARRAY 10u
#define VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_BUFFEREX 11u
#define VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_BUFFER 1u
#define VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE1D 2u
#define VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE1DARRAY 3u
#define VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE2D 4u
#define VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE2DARRAY 5u
#define VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE2DMS 6u
#define VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE2DMSARRAY 7u
#define VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE3D 8u
#define VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE1D 1u
#define VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE1DARRAY 2u
#define VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE2D 3u
#define VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE2DARRAY 4u
#define VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE2DMS 5u
#define VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE2DMSARRAY 6u

static GMutex vmsvga3d_dxvk_init_lock;

/*
 * DXVK Native exposes the D3D9 COM ABI with the host C calling convention.
 * Its current C convenience declarations omit the implicit interface pointer,
 * so use the stable vtable layout directly rather than including d3d9.h.
 */
typedef struct vmsvga3d_dxvk_guid_s {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t data4[8];
} VMSVGA3DDxvkGuid;

typedef void (*VMSVGA3DDxvkComFunction)(void);
typedef int32_t (*VMSVGA3DDxvkQueryInterface)(
    void *object, const VMSVGA3DDxvkGuid *iid, void **interface);
typedef void *(*VMSVGA3DDxvkDirect3DCreate9)(uint32_t sdk_version);
typedef uint32_t (*VMSVGA3DDxvkAddRef)(void *object);
typedef uint32_t (*VMSVGA3DDxvkRelease)(void *object);
typedef int32_t (*VMSVGA3DDxvkCreateDevice)(
    void *d3d9, uint32_t adapter, uint32_t device_type, void *focus_window,
    uint32_t behavior_flags, void *present_parameters, void **device);
typedef int32_t (*VMSVGA3DDxvkCheckDeviceFormat)(
    void *d3d9, uint32_t adapter, uint32_t device_type, uint32_t adapter_format,
    uint32_t usage, uint32_t resource_type, uint32_t check_format);
typedef int32_t (*VMSVGA3DDxvkCheckDepthStencilMatch)(
    void *d3d9, uint32_t adapter, uint32_t device_type, uint32_t adapter_format,
    uint32_t render_target_format, uint32_t depth_stencil_format);
typedef int32_t (*VMSVGA3DDxvkCreateTexture)(
    void *device, uint32_t width, uint32_t height, uint32_t levels,
    uint32_t usage, uint32_t format, uint32_t pool, void **texture,
    void **shared_handle);
typedef int32_t (*VMSVGA3DDxvkCreateVolumeTexture)(
    void *device, uint32_t width, uint32_t height, uint32_t depth,
    uint32_t levels, uint32_t usage, uint32_t format, uint32_t pool,
    void **texture, void **shared_handle);
typedef int32_t (*VMSVGA3DDxvkCreateCubeTexture)(
    void *device, uint32_t edge_length, uint32_t levels, uint32_t usage,
    uint32_t format, uint32_t pool, void **texture, void **shared_handle);
typedef int32_t (*VMSVGA3DDxvkCreateVertexBuffer)(
    void *device, uint32_t length, uint32_t usage, uint32_t fvf,
    uint32_t pool, void **buffer, void **shared_handle);
typedef int32_t (*VMSVGA3DDxvkCreateIndexBuffer)(
    void *device, uint32_t length, uint32_t usage, uint32_t format,
    uint32_t pool, void **buffer, void **shared_handle);
typedef int32_t (*VMSVGA3DDxvkCreateRenderTarget)(
    void *device, uint32_t width, uint32_t height, uint32_t format,
    uint32_t multisample_type, uint32_t multisample_quality, int lockable,
    void **surface, void **shared_handle);
typedef int32_t (*VMSVGA3DDxvkCreateDepthStencilSurface)(
    void *device, uint32_t width, uint32_t height, uint32_t format,
    uint32_t multisample_type, uint32_t multisample_quality, int discard,
    void **surface, void **shared_handle);
typedef int32_t (*VMSVGA3DDxvkCreateOffscreenPlainSurface)(
    void *device, uint32_t width, uint32_t height, uint32_t format,
    uint32_t pool, void **surface, void **shared_handle);
typedef int32_t (*VMSVGA3DDxvkUpdateSurface)(
    void *device, void *source, const void *source_rect, void *destination,
    const void *destination_point);
typedef int32_t (*VMSVGA3DDxvkUpdateTexture)(void *device, void *source,
                                             void *destination);
typedef int32_t (*VMSVGA3DDxvkGetRenderTargetData)(void *device,
                                                    void *source,
                                                    void *destination);
typedef int32_t (*VMSVGA3DDxvkStretchRect)(
    void *device, void *source, const void *source_rect, void *destination,
    const void *destination_rect, uint32_t filter);
typedef int32_t (*VMSVGA3DDxvkSetRenderTarget)(void *device, uint32_t index,
                                               void *surface);
typedef int32_t (*VMSVGA3DDxvkGetRenderTarget)(void *device, uint32_t index,
                                               void **surface);
typedef int32_t (*VMSVGA3DDxvkSetDepthStencilSurface)(void *device,
                                                      void *surface);
typedef int32_t (*VMSVGA3DDxvkGetDepthStencilSurface)(void *device,
                                                      void **surface);
typedef int32_t (*VMSVGA3DDxvkClear)(void *device, uint32_t rect_count,
                                     const void *rects, uint32_t flags,
                                     uint32_t color, float depth,
                                     uint32_t stencil);
typedef int32_t (*VMSVGA3DDxvkSetScissorRect)(void *device,
                                              const void *rect);
typedef int32_t (*VMSVGA3DDxvkGetScissorRect)(void *device, void *rect);
typedef int32_t (*VMSVGA3DDxvkBeginScene)(void *device);
typedef int32_t (*VMSVGA3DDxvkEndScene)(void *device);
typedef int32_t (*VMSVGA3DDxvkSetTransform)(void *device, uint32_t type,
                                            const void *matrix);
typedef int32_t (*VMSVGA3DDxvkSetViewport)(void *device,
                                           const void *viewport);
typedef int32_t (*VMSVGA3DDxvkGetViewport)(void *device, void *viewport);
typedef int32_t (*VMSVGA3DDxvkSetMaterial)(void *device,
                                           const void *material);
typedef int32_t (*VMSVGA3DDxvkSetLight)(void *device, uint32_t index,
                                        const void *light);
typedef int32_t (*VMSVGA3DDxvkLightEnable)(void *device, uint32_t index,
                                           int enabled);
typedef int32_t (*VMSVGA3DDxvkSetClipPlane)(void *device, uint32_t index,
                                            const float *plane);
typedef int32_t (*VMSVGA3DDxvkSetRenderState)(void *device, uint32_t state,
                                              uint32_t value);
typedef int32_t (*VMSVGA3DDxvkCreateStateBlock)(void *device, uint32_t type,
                                                void **state_block);
typedef int32_t (*VMSVGA3DDxvkStateBlockApply)(void *state_block);
typedef int32_t (*VMSVGA3DDxvkSetTexture)(void *device, uint32_t stage,
                                          void *texture);
typedef int32_t (*VMSVGA3DDxvkSetTextureStageState)(
    void *device, uint32_t stage, uint32_t state, uint32_t value);
typedef int32_t (*VMSVGA3DDxvkSetSamplerState)(
    void *device, uint32_t sampler, uint32_t state, uint32_t value);
typedef int32_t (*VMSVGA3DDxvkDrawPrimitive)(
    void *device, uint32_t primitive_type, uint32_t start_vertex,
    uint32_t primitive_count);
typedef int32_t (*VMSVGA3DDxvkDrawIndexedPrimitive)(
    void *device, uint32_t primitive_type, int32_t base_vertex_index,
    uint32_t min_vertex_index, uint32_t num_vertices, uint32_t start_index,
    uint32_t primitive_count);
typedef int32_t (*VMSVGA3DDxvkCreateVertexDeclaration)(
    void *device, const void *elements, void **declaration);
typedef int32_t (*VMSVGA3DDxvkSetVertexDeclaration)(void *device,
                                                    void *declaration);
typedef int32_t (*VMSVGA3DDxvkCreateShader)(void *device,
                                            const uint32_t *bytecode,
                                            void **shader);
typedef int32_t (*VMSVGA3DDxvkSetShader)(void *device, void *shader);
typedef int32_t (*VMSVGA3DDxvkSetShaderConstantF)(
    void *device, uint32_t reg, const float *values, uint32_t count);
typedef int32_t (*VMSVGA3DDxvkSetShaderConstantI)(
    void *device, uint32_t reg, const int32_t *values, uint32_t count);
typedef int32_t (*VMSVGA3DDxvkSetShaderConstantB)(
    void *device, uint32_t reg, const int32_t *values, uint32_t count);
typedef int32_t (*VMSVGA3DDxvkSetStreamSource)(
    void *device, uint32_t stream, void *buffer, uint32_t offset,
    uint32_t stride);
typedef int32_t (*VMSVGA3DDxvkSetStreamSourceFreq)(void *device,
                                                   uint32_t stream,
                                                   uint32_t frequency);
typedef int32_t (*VMSVGA3DDxvkSetIndices)(void *device, void *buffer);
typedef int32_t (*VMSVGA3DDxvkCreateQuery)(void *device, uint32_t type,
                                           void **query);
typedef int32_t (*VMSVGA3DDxvkQueryIssue)(void *query, uint32_t flags);
typedef int32_t (*VMSVGA3DDxvkQueryGetData)(void *query, void *data,
                                             uint32_t size, uint32_t flags);
typedef int32_t (*VMSVGA3DDxvkBufferLock)(void *buffer, uint32_t offset,
                                          uint32_t size, void **data,
                                          uint32_t flags);
typedef int32_t (*VMSVGA3DDxvkBufferUnlock)(void *buffer);
typedef int32_t (*VMSVGA3DDxvkBaseTextureSetAutoGenFilterType)(
    void *texture, uint32_t filter);
typedef void (*VMSVGA3DDxvkBaseTextureGenerateMipSubLevels)(
    void *texture);
typedef int32_t (*VMSVGA3DDxvkTextureGetSurfaceLevel)(void *texture,
                                                       uint32_t level,
                                                       void **surface);
typedef int32_t (*VMSVGA3DDxvkTextureLockRect)(void *texture, uint32_t level,
                                               void *locked_rect,
                                               const void *rect,
                                               uint32_t flags);
typedef int32_t (*VMSVGA3DDxvkTextureUnlockRect)(void *texture,
                                                 uint32_t level);
typedef int32_t (*VMSVGA3DDxvkCubeTextureLockRect)(
    void *texture, uint32_t face, uint32_t level, void *locked_rect,
    const void *rect, uint32_t flags);
typedef int32_t (*VMSVGA3DDxvkCubeTextureUnlockRect)(
    void *texture, uint32_t face, uint32_t level);
typedef int32_t (*VMSVGA3DDxvkVolumeTextureLockBox)(
    void *texture, uint32_t level, void *locked_box, const void *box,
    uint32_t flags);
typedef int32_t (*VMSVGA3DDxvkVolumeTextureUnlockBox)(void *texture,
                                                      uint32_t level);
typedef int32_t (*VMSVGA3DDxvkSurfaceLockRect)(void *surface,
                                               void *locked_rect,
                                               const void *rect,
                                               uint32_t flags);
typedef int32_t (*VMSVGA3DDxvkSurfaceUnlockRect)(void *surface);

typedef struct vmsvga3d_dxvk_d3d11_buffer_desc_s {
    uint32_t byte_width;
    uint32_t usage;
    uint32_t bind_flags;
    uint32_t cpu_access_flags;
    uint32_t misc_flags;
    uint32_t structure_byte_stride;
} VMSVGA3DDxvkD3D11BufferDesc;

typedef struct vmsvga3d_dxvk_d3d11_texture1d_desc_s {
    uint32_t width;
    uint32_t mip_levels;
    uint32_t array_size;
    uint32_t format;
    uint32_t usage;
    uint32_t bind_flags;
    uint32_t cpu_access_flags;
    uint32_t misc_flags;
} VMSVGA3DDxvkD3D11Texture1DDesc;

typedef struct vmsvga3d_dxvk_d3d11_texture2d_desc_s {
    uint32_t width;
    uint32_t height;
    uint32_t mip_levels;
    uint32_t array_size;
    uint32_t format;
    struct {
        uint32_t count;
        uint32_t quality;
    } sample_desc;
    uint32_t usage;
    uint32_t bind_flags;
    uint32_t cpu_access_flags;
    uint32_t misc_flags;
} VMSVGA3DDxvkD3D11Texture2DDesc;

typedef struct vmsvga3d_dxvk_d3d11_texture3d_desc_s {
    uint32_t width;
    uint32_t height;
    uint32_t depth;
    uint32_t mip_levels;
    uint32_t format;
    uint32_t usage;
    uint32_t bind_flags;
    uint32_t cpu_access_flags;
    uint32_t misc_flags;
} VMSVGA3DDxvkD3D11Texture3DDesc;

typedef struct vmsvga3d_dxvk_d3d11_feature_data_options_s {
    uint32_t output_merger_logic_op;
    uint32_t uav_only_rendering_forced_sample_count;
    uint32_t discard_apis_seen_by_driver;
    uint32_t flags_for_update_and_copy_seen_by_driver;
    uint32_t clear_view;
    uint32_t copy_with_overlap;
    uint32_t constant_buffer_partial_update;
    uint32_t constant_buffer_offsetting;
    uint32_t map_no_overwrite_on_dynamic_constant_buffer;
    uint32_t map_no_overwrite_on_dynamic_buffer_srv;
    uint32_t multisample_rtv_with_forced_sample_count_one;
    uint32_t sad4_shader_instructions;
    uint32_t extended_doubles_shader_instructions;
    uint32_t extended_resource_sharing;
} VMSVGA3DDxvkD3D11FeatureDataOptions;

typedef struct vmsvga3d_dxvk_d3d11_srv_desc_s {
    uint32_t format;
    uint32_t view_dimension;
    uint32_t data[4];
} VMSVGA3DDxvkD3D11SRVDesc;

typedef struct vmsvga3d_dxvk_d3d11_rtv_desc_s {
    uint32_t format;
    uint32_t view_dimension;
    uint32_t data[3];
} VMSVGA3DDxvkD3D11RTVDesc;

typedef struct vmsvga3d_dxvk_d3d11_dsv_desc_s {
    uint32_t format;
    uint32_t view_dimension;
    uint32_t flags;
    uint32_t data[3];
} VMSVGA3DDxvkD3D11DSVDesc;

typedef struct vmsvga3d_dxvk_d3d11_uav_desc_s {
    uint32_t format;
    uint32_t view_dimension;
    uint32_t data[3];
} VMSVGA3DDxvkD3D11UAVDesc;

typedef struct vmsvga3d_dxvk_d3d11_query_desc_s {
    uint32_t query;
    uint32_t misc_flags;
} VMSVGA3DDxvkD3D11QueryDesc;

typedef struct vmsvga3d_dxvk_d3d11_input_element_desc_s {
    const char *semantic_name;
    uint32_t semantic_index;
    uint32_t format;
    uint32_t input_slot;
    uint32_t aligned_byte_offset;
    uint32_t input_slot_class;
    uint32_t instance_data_step_rate;
} VMSVGA3DDxvkD3D11InputElementDesc;

typedef int32_t (*VMSVGA3DDxvkD3D11CreateDevice)(
    void *adapter, uint32_t driver_type, void *software, uint32_t flags,
    const uint32_t *feature_levels, uint32_t feature_level_count,
    uint32_t sdk_version, void **device, uint32_t *feature_level,
    void **immediate_context);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateBuffer)(
    void *device, const VMSVGA3DDxvkD3D11BufferDesc *desc,
    const VMSVGA3DDxvkSubresourceData *initial_data, void **buffer);
typedef void (*VMSVGA3DDxvkD3D11BufferGetDesc)(
    void *buffer, VMSVGA3DDxvkD3D11BufferDesc *desc);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateTexture1D)(
    void *device, const VMSVGA3DDxvkD3D11Texture1DDesc *desc,
    const VMSVGA3DDxvkSubresourceData *initial_data, void **texture);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateTexture2D)(
    void *device, const VMSVGA3DDxvkD3D11Texture2DDesc *desc,
    const VMSVGA3DDxvkSubresourceData *initial_data, void **texture);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateTexture3D)(
    void *device, const VMSVGA3DDxvkD3D11Texture3DDesc *desc,
    const VMSVGA3DDxvkSubresourceData *initial_data, void **texture);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateShaderResourceView)(
    void *device, void *resource, const VMSVGA3DDxvkD3D11SRVDesc *desc,
    void **view);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateUnorderedAccessView)(
    void *device, void *resource, const VMSVGA3DDxvkD3D11UAVDesc *desc,
    void **view);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateRenderTargetView)(
    void *device, void *resource, const VMSVGA3DDxvkD3D11RTVDesc *desc,
    void **view);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateDepthStencilView)(
    void *device, void *resource, const VMSVGA3DDxvkD3D11DSVDesc *desc,
    void **view);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateInputLayout)(
    void *device, const VMSVGA3DDxvkD3D11InputElementDesc *elements,
    uint32_t element_count, const void *shader_bytecode,
    size_t shader_bytecode_size, void **input_layout);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateShader)(
    void *device, const void *bytecode, size_t bytecode_size,
    void *class_linkage, void **shader);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateGeometryShaderWithSO)(
    void *device, const void *bytecode, size_t bytecode_size,
    const VMSVGA3DD3D10StreamOutputDecl *declarations,
    uint32_t declaration_count, const uint32_t *strides,
    uint32_t stride_count, uint32_t rasterized_stream,
    void *class_linkage, void **shader);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateBlendState)(
    void *device, const VMSVGA3DD3D10BlendDesc *desc, void **state);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateBlendState1)(
    void *device, const VMSVGA3DD3D11BlendDesc *desc, void **state);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateDepthStencilState)(
    void *device, const VMSVGA3DD3D10DepthStencilDesc *desc, void **state);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateRasterizerState)(
    void *device, const VMSVGA3DD3D10RasterizerDesc *desc, void **state);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateRasterizerState1)(
    void *device, const VMSVGA3DD3D11RasterizerDesc *desc, void **state);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateSamplerState)(
    void *device, const VMSVGA3DD3D10SamplerDesc *desc, void **state);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateQuery)(
    void *device, const VMSVGA3DDxvkD3D11QueryDesc *desc, void **query);
typedef int32_t (*VMSVGA3DDxvkD3D11CreatePredicate)(
    void *device, const VMSVGA3DDxvkD3D11QueryDesc *desc, void **predicate);
typedef int32_t (*VMSVGA3DDxvkD3D11CheckFormatSupport)(
    void *device, uint32_t format, uint32_t *support);
typedef int32_t (*VMSVGA3DDxvkD3D11CheckMultisampleQualityLevels)(
    void *device, uint32_t format, uint32_t sample_count,
    uint32_t *quality_levels);
typedef int32_t (*VMSVGA3DDxvkD3D11CheckFeatureSupport)(
    void *device, uint32_t feature, void *feature_support_data,
    uint32_t feature_support_data_size);
typedef void (*VMSVGA3DDxvkD3D11ClearRenderTargetView)(
    void *context, void *view, const float color[4]);
typedef void (*VMSVGA3DDxvkD3D11ClearView)(
    void *context1, void *view, const float color[4],
    const VMSVGA3DD3D9Rect *rects, uint32_t rect_count);

typedef struct vmsvga3d_dxvk_d3d11_vp_content_desc_s {
    uint32_t input_frame_format;
    uint32_t input_frame_rate_num;
    uint32_t input_frame_rate_den;
    uint32_t input_width;
    uint32_t input_height;
    uint32_t output_frame_rate_num;
    uint32_t output_frame_rate_den;
    uint32_t output_width;
    uint32_t output_height;
    uint32_t usage;
} VMSVGA3DDxvkD3D11VPContentDesc;

typedef struct vmsvga3d_dxvk_d3d11_vp_input_view_desc_s {
    uint32_t fourcc;
    uint32_t view_dimension;
    uint32_t mip_slice;
    uint32_t array_slice;
} VMSVGA3DDxvkD3D11VPInputViewDesc;

typedef struct vmsvga3d_dxvk_d3d11_vp_output_view_desc_s {
    uint32_t view_dimension;
    uint32_t mip_slice;
    uint32_t first_array_slice;
    uint32_t array_size;
} VMSVGA3DDxvkD3D11VPOutputViewDesc;

typedef struct vmsvga3d_dxvk_d3d11_vp_stream_s {
    int32_t enable;
    uint32_t output_index;
    uint32_t input_frame_or_field;
    uint32_t past_frames;
    uint32_t future_frames;
    uint32_t pad0;
    void **past_surfaces;
    void *input_surface;
    void **future_surfaces;
    void **past_surfaces_right;
    void *input_surface_right;
    void **future_surfaces_right;
} VMSVGA3DDxvkD3D11VPStream;

typedef int32_t (*VMSVGA3DDxvkD3D11CreateVPEnumerator)(
    void *video_device, const VMSVGA3DDxvkD3D11VPContentDesc *desc,
    void **enumerator);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateVP)(
    void *video_device, void *enumerator, uint32_t rate_index, void **vp);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateVPInputView)(
    void *video_device, void *resource, void *enumerator,
    const VMSVGA3DDxvkD3D11VPInputViewDesc *desc, void **view);
typedef int32_t (*VMSVGA3DDxvkD3D11CreateVPOutputView)(
    void *video_device, void *resource, void *enumerator,
    const VMSVGA3DDxvkD3D11VPOutputViewDesc *desc, void **view);
typedef void (*VMSVGA3DDxvkD3D11VPSetOutputColorSpace)(
    void *video_context, void *vp, const uint32_t *color_space);
typedef void (*VMSVGA3DDxvkD3D11VPSetStreamColorSpace)(
    void *video_context, void *vp, uint32_t stream_index,
    const uint32_t *color_space);
typedef void (*VMSVGA3DDxvkD3D11VPSetStreamRect)(
    void *video_context, void *vp, uint32_t stream_index, int32_t enable,
    const VMSVGA3DD3D9Rect *rect);
typedef int32_t (*VMSVGA3DDxvkD3D11VPBlt)(
    void *video_context, void *vp, void *output_view, uint32_t output_frame,
    uint32_t stream_count, const VMSVGA3DDxvkD3D11VPStream *streams);
typedef void (*VMSVGA3DDxvkD3D11ClearUnorderedAccessViewUint)(
    void *context, void *view, const uint32_t values[4]);
typedef void (*VMSVGA3DDxvkD3D11ClearUnorderedAccessViewFloat)(
    void *context, void *view, const float values[4]);
typedef void (*VMSVGA3DDxvkD3D11CopyStructureCount)(
    void *context, void *destination_buffer, uint32_t destination_byte_offset,
    void *source_view);
typedef void (*VMSVGA3DDxvkD3D11SetResourceMinLOD)(
    void *context, void *resource, float min_lod);
typedef void (*VMSVGA3DDxvkD3D11ClearDepthStencilView)(
    void *context, void *view, uint32_t clear_flags, float depth,
    uint8_t stencil);
typedef void (*VMSVGA3DDxvkD3D11GenerateMips)(void *context, void *view);
typedef void (*VMSVGA3DDxvkD3D11CSSetUnorderedAccessViews)(
    void *context, uint32_t start_slot, uint32_t view_count, void **views,
    const uint32_t *initial_counts);
typedef void (*VMSVGA3DDxvkD3D11OMSetRenderTargetsAndUAVs)(
    void *context, uint32_t render_target_count,
    void *const *render_target_views, void *depth_stencil_view,
    uint32_t uav_start_slot, uint32_t uav_count,
    void *const *unordered_access_views, const uint32_t *initial_counts);
typedef void (*VMSVGA3DDxvkD3D11Begin)(void *context, void *query);
typedef void (*VMSVGA3DDxvkD3D11End)(void *context, void *query);
typedef void (*VMSVGA3DDxvkD3D11SetPredication)(
    void *context, void *predicate, int32_t predicate_value);
typedef void (*VMSVGA3DDxvkD3D11SetShaderResources)(
    void *context, uint32_t start_slot, uint32_t view_count,
    void *const *shader_resource_views);
typedef void (*VMSVGA3DDxvkD3D11SetSamplers)(
    void *context, uint32_t start_slot, uint32_t sampler_count,
    void *const *samplers);
typedef void (*VMSVGA3DDxvkD3D11SetConstantBuffers)(
    void *context, uint32_t start_slot, uint32_t buffer_count,
    void *const *buffers);
typedef void (*VMSVGA3DDxvkD3D11SetConstantBuffers1)(
    void *context, uint32_t start_slot, uint32_t buffer_count,
    void *const *buffers, const uint32_t *first_constants,
    const uint32_t *constant_counts);
typedef void (*VMSVGA3DDxvkD3D11SetShader)(
    void *context, void *shader, void *const *class_instances,
    uint32_t class_instance_count);
typedef void (*VMSVGA3DDxvkD3D11GetShader)(
    void *context, void **shader, void **class_instances,
    uint32_t *class_instance_count);
typedef void (*VMSVGA3DDxvkD3D11GetShaderResources)(
    void *context, uint32_t start_slot, uint32_t view_count, void **views);
typedef void (*VMSVGA3DDxvkD3D11GetSamplers)(
    void *context, uint32_t start_slot, uint32_t sampler_count, void **samplers);
typedef void (*VMSVGA3DDxvkD3D11GetConstantBuffers)(
    void *context, uint32_t start_slot, uint32_t buffer_count, void **buffers);
typedef void (*VMSVGA3DDxvkD3D11IAGetInputLayout)(void *context, void **layout);
typedef void (*VMSVGA3DDxvkD3D11IAGetVertexBuffers)(
    void *context, uint32_t start_slot, uint32_t buffer_count,
    void **buffers, uint32_t *strides, uint32_t *offsets);
typedef void (*VMSVGA3DDxvkD3D11IAGetPrimitiveTopology)(
    void *context, uint32_t *topology);
typedef void (*VMSVGA3DDxvkD3D11OMSetRenderTargets)(
    void *context, uint32_t count, void *const *views, void *depth_stencil);
typedef void (*VMSVGA3DDxvkD3D11OMGetRenderTargets)(
    void *context, uint32_t count, void **views, void **depth_stencil);
typedef void (*VMSVGA3DDxvkD3D11OMGetBlendState)(
    void *context, void **state, float blend_factor[4], uint32_t *sample_mask);
typedef void (*VMSVGA3DDxvkD3D11RSGetState)(void *context, void **state);
typedef void (*VMSVGA3DDxvkD3D11RSGetViewports)(
    void *context, uint32_t *count, SVGA3dViewport *viewports);
typedef void (*VMSVGA3DDxvkD3D11IASetInputLayout)(
    void *context, void *input_layout);
typedef void (*VMSVGA3DDxvkD3D11IASetVertexBuffers)(
    void *context, uint32_t start_slot, uint32_t buffer_count,
    void *const *buffers, const uint32_t *strides, const uint32_t *offsets);
typedef void (*VMSVGA3DDxvkD3D11IASetIndexBuffer)(
    void *context, void *buffer, uint32_t format, uint32_t offset);
typedef void (*VMSVGA3DDxvkD3D11IAGetIndexBuffer)(
    void *context, void **buffer, uint32_t *format, uint32_t *offset);
typedef void (*VMSVGA3DDxvkD3D11SOSetTargets)(
    void *context, uint32_t buffer_count, void *const *buffers,
    const uint32_t *offsets);
typedef void (*VMSVGA3DDxvkD3D11DrawIndexed)(
    void *context, uint32_t index_count, uint32_t start_index_location,
    int32_t base_vertex_location);
typedef void (*VMSVGA3DDxvkD3D11Draw)(
    void *context, uint32_t vertex_count, uint32_t start_vertex_location);
typedef void (*VMSVGA3DDxvkD3D11DrawIndexedInstanced)(
    void *context, uint32_t index_count_per_instance, uint32_t instance_count,
    uint32_t start_index_location, int32_t base_vertex_location,
    uint32_t start_instance_location);
typedef void (*VMSVGA3DDxvkD3D11DrawInstanced)(
    void *context, uint32_t vertex_count_per_instance, uint32_t instance_count,
    uint32_t start_vertex_location, uint32_t start_instance_location);
typedef void (*VMSVGA3DDxvkD3D11DrawAuto)(void *context);
typedef void (*VMSVGA3DDxvkD3D11DrawIndexedInstancedIndirect)(
    void *context, void *buffer, uint32_t aligned_byte_offset);
typedef void (*VMSVGA3DDxvkD3D11DrawInstancedIndirect)(
    void *context, void *buffer, uint32_t aligned_byte_offset);
typedef void (*VMSVGA3DDxvkD3D11Dispatch)(
    void *context, uint32_t thread_group_count_x,
    uint32_t thread_group_count_y, uint32_t thread_group_count_z);
typedef void (*VMSVGA3DDxvkD3D11DispatchIndirect)(
    void *context, void *buffer, uint32_t aligned_byte_offset);
typedef void (*VMSVGA3DDxvkD3D11ClearState)(void *context);
typedef void (*VMSVGA3DDxvkD3D11Flush)(void *context);
typedef struct vmsvga3d_dxvk_d3d11_mapped_subresource_s {
    void *data;
    uint32_t row_pitch;
    uint32_t depth_pitch;
} VMSVGA3DDxvkD3D11MappedSubresource;
typedef int32_t (*VMSVGA3DDxvkD3D11Map)(
    void *context, void *resource, uint32_t subresource, uint32_t map_type,
    uint32_t map_flags, VMSVGA3DDxvkD3D11MappedSubresource *mapped);
typedef void (*VMSVGA3DDxvkD3D11Unmap)(
    void *context, void *resource, uint32_t subresource);
typedef void (*VMSVGA3DDxvkD3D11IASetPrimitiveTopology)(
    void *context, uint32_t topology);
typedef void (*VMSVGA3DDxvkD3D11OMSetBlendState)(
    void *context, void *blend_state, const float blend_factor[4],
    uint32_t sample_mask);
typedef void (*VMSVGA3DDxvkD3D11OMSetDepthStencilState)(
    void *context, void *depth_stencil_state, uint32_t stencil_ref);
typedef void (*VMSVGA3DDxvkD3D11RSSetState)(void *context, void *state);
typedef void (*VMSVGA3DDxvkD3D11RSSetViewports)(
    void *context, uint32_t viewport_count, const SVGA3dViewport *viewports);
typedef void (*VMSVGA3DDxvkD3D11RSSetScissorRects)(
    void *context, uint32_t rect_count, const SVGASignedRect *rects);
typedef struct vmsvga3d_dxvk_d3d11_box_s {
    uint32_t left;
    uint32_t top;
    uint32_t front;
    uint32_t right;
    uint32_t bottom;
    uint32_t back;
} VMSVGA3DDxvkD3D11Box;

typedef void (*VMSVGA3DDxvkD3D11CopySubresourceRegion)(
    void *context, void *destination, uint32_t destination_subresource,
    uint32_t destination_x, uint32_t destination_y, uint32_t destination_z,
    void *source, uint32_t source_subresource,
    const VMSVGA3DDxvkD3D11Box *source_box);
typedef void (*VMSVGA3DDxvkD3D11CopyResource)(
    void *context, void *destination, void *source);
typedef void (*VMSVGA3DDxvkD3D11ResolveSubresource)(
    void *context, void *destination, uint32_t destination_subresource,
    void *source, uint32_t source_subresource, uint32_t format);
typedef void (*VMSVGA3DDxvkD3D11UpdateSubresource)(
    void *context, void *destination, uint32_t destination_subresource,
    const VMSVGA3DDxvkD3D11Box *destination_box, const void *source_data,
    uint32_t source_row_pitch, uint32_t source_depth_pitch);
typedef int32_t (*VMSVGA3DDxvkD3D11GetData)(
    void *context, void *query, void *data, uint32_t data_size, uint32_t flags);

_Static_assert(offsetof(VMSVGA3DDxvkSubresourceData, row_pitch) ==
                   sizeof(void *),
               "D3D11_SUBRESOURCE_DATA row pitch ABI mismatch");
_Static_assert(offsetof(VMSVGA3DDxvkSubresourceData, slice_pitch) ==
                   sizeof(void *) + sizeof(uint32_t),
               "D3D11_SUBRESOURCE_DATA slice pitch ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkSubresourceData) ==
                   sizeof(void *) + 2 * sizeof(uint32_t),
               "D3D11_SUBRESOURCE_DATA ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11BufferDesc) == 24,
               "D3D11_BUFFER_DESC ABI mismatch");
_Static_assert(offsetof(VMSVGA3DDxvkD3D11MappedSubresource, row_pitch) ==
                   sizeof(void *),
               "D3D11_MAPPED_SUBRESOURCE row pitch ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11MappedSubresource) ==
                   sizeof(void *) + 2 * sizeof(uint32_t),
               "D3D11_MAPPED_SUBRESOURCE ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11Texture1DDesc) == 32,
               "D3D11_TEXTURE1D_DESC ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11Texture2DDesc) == 44,
               "D3D11_TEXTURE2D_DESC ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11Texture3DDesc) == 36,
               "D3D11_TEXTURE3D_DESC ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11SRVDesc) == 24,
               "D3D11_SHADER_RESOURCE_VIEW_DESC ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11RTVDesc) == 20,
               "D3D11_RENDER_TARGET_VIEW_DESC ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11DSVDesc) == 24,
               "D3D11_DEPTH_STENCIL_VIEW_DESC ABI mismatch");
_Static_assert(offsetof(VMSVGA3DDxvkD3D11InputElementDesc, semantic_index) ==
                   sizeof(void *),
               "D3D11_INPUT_ELEMENT_DESC semantic index ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11InputElementDesc) ==
                   sizeof(void *) + 6 * sizeof(uint32_t),
               "D3D11_INPUT_ELEMENT_DESC ABI mismatch");
_Static_assert(sizeof(VMSVGA3DD3D10BlendDesc) == 264,
               "D3D11_BLEND_DESC ABI mismatch");
_Static_assert(sizeof(VMSVGA3DD3D11BlendDesc) == 328,
               "D3D11_BLEND_DESC1 ABI mismatch");
_Static_assert(sizeof(VMSVGA3DD3D10DepthStencilDesc) == 52,
               "D3D11_DEPTH_STENCIL_DESC ABI mismatch");
_Static_assert(sizeof(VMSVGA3DD3D10RasterizerDesc) == 40,
               "D3D11_RASTERIZER_DESC ABI mismatch");
_Static_assert(sizeof(VMSVGA3DD3D11RasterizerDesc) == 44,
               "D3D11_RASTERIZER_DESC1 ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11FeatureDataOptions) == 56,
               "D3D11_FEATURE_DATA_D3D11_OPTIONS ABI mismatch");
_Static_assert(sizeof(VMSVGA3DD3D10SamplerDesc) == 52,
               "D3D11_SAMPLER_DESC ABI mismatch");
_Static_assert(sizeof(SVGA3dViewport) == 6 * sizeof(float) &&
                   offsetof(SVGA3dViewport, x) == 0 &&
                   offsetof(SVGA3dViewport, y) == 4 &&
                   offsetof(SVGA3dViewport, width) == 8 &&
                   offsetof(SVGA3dViewport, height) == 12 &&
                   offsetof(SVGA3dViewport, minDepth) == 16 &&
                   offsetof(SVGA3dViewport, maxDepth) == 20,
               "D3D11_VIEWPORT ABI mismatch");
_Static_assert(sizeof(SVGASignedRect) == 4 * sizeof(int32_t) &&
                   offsetof(SVGASignedRect, left) == 0 &&
                   offsetof(SVGASignedRect, top) == 4 &&
                   offsetof(SVGASignedRect, right) == 8 &&
                   offsetof(SVGASignedRect, bottom) == 12,
               "D3D11_RECT ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11Box) == 24,
               "D3D11_BOX ABI mismatch");
_Static_assert(sizeof(VMSVGA3DDxvkD3D11QueryDesc) == 8,
               "D3D11_QUERY_DESC ABI mismatch");
_Static_assert(SVGA3D_NUM_SHADERTYPE_DX10 == 3,
               "vGPU10 shader stage count mismatch");
_Static_assert(SVGA3D_DX_MAX_CONSTBUFFERS == 16,
               "vGPU10 constant buffer slot count mismatch");

typedef int32_t VMSVGA3DDxvkVkResult;
typedef void *VMSVGA3DDxvkVkInstance;
typedef void *VMSVGA3DDxvkVkPhysicalDevice;

#define VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_APPLICATION_INFO 0u
#define VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO 1u
#define VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO 2u
#define VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO 3u
#define VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO 11u
#define VMSVGA3D_DXVK_VK_QUERY_TYPE_PIPELINE_STATISTICS 1u
#define VMSVGA3D_DXVK_VK_QUERY_PIPELINE_STATISTIC_ALL_BITS 0x7ffu

typedef void *VMSVGA3DDxvkVkDevice;
typedef void *VMSVGA3DDxvkVkQueryPool;

typedef struct vmsvga3d_dxvk_vk_device_queue_create_info_s {
    uint32_t s_type;
    const void *next;
    uint32_t flags;
    uint32_t queue_family_index;
    uint32_t queue_count;
    const float *queue_priorities;
} VMSVGA3DDxvkVkDeviceQueueCreateInfo;

typedef struct vmsvga3d_dxvk_vk_device_create_info_s {
    uint32_t s_type;
    const void *next;
    uint32_t flags;
    uint32_t queue_create_info_count;
    const VMSVGA3DDxvkVkDeviceQueueCreateInfo *queue_create_infos;
    uint32_t enabled_layer_count;
    const char *const *enabled_layer_names;
    uint32_t enabled_extension_count;
    const char *const *enabled_extension_names;
    const void *enabled_features;
} VMSVGA3DDxvkVkDeviceCreateInfo;

typedef struct vmsvga3d_dxvk_vk_query_pool_create_info_s {
    uint32_t s_type;
    const void *next;
    uint32_t flags;
    uint32_t query_type;
    uint32_t query_count;
    uint32_t pipeline_statistics;
} VMSVGA3DDxvkVkQueryPoolCreateInfo;

typedef void (*VMSVGA3DDxvkVkGetPhysicalDeviceFeatures)(
    VMSVGA3DDxvkVkPhysicalDevice physical_device, uint32_t *features);
typedef VMSVGA3DDxvkVkResult (*VMSVGA3DDxvkVkCreateDevice)(
    VMSVGA3DDxvkVkPhysicalDevice physical_device,
    const VMSVGA3DDxvkVkDeviceCreateInfo *create_info,
    const void *allocator, VMSVGA3DDxvkVkDevice *device);
typedef void (*VMSVGA3DDxvkVkDestroyDevice)(
    VMSVGA3DDxvkVkDevice device, const void *allocator);
typedef VMSVGA3DDxvkVkResult (*VMSVGA3DDxvkVkCreateQueryPool)(
    VMSVGA3DDxvkVkDevice device,
    const VMSVGA3DDxvkVkQueryPoolCreateInfo *create_info,
    const void *allocator, VMSVGA3DDxvkVkQueryPool *query_pool);
typedef void (*VMSVGA3DDxvkVkDestroyQueryPool)(
    VMSVGA3DDxvkVkDevice device, VMSVGA3DDxvkVkQueryPool query_pool,
    const void *allocator);

static bool g_vmsvga3d_vk_pipeline_stats_supported = true;

typedef struct vmsvga3d_dxvk_vk_application_info_s {
    uint32_t s_type;
    const void *next;
    const char *application_name;
    uint32_t application_version;
    const char *engine_name;
    uint32_t engine_version;
    uint32_t api_version;
} VMSVGA3DDxvkVkApplicationInfo;

typedef struct vmsvga3d_dxvk_vk_instance_create_info_s {
    uint32_t s_type;
    const void *next;
    uint32_t flags;
    const VMSVGA3DDxvkVkApplicationInfo *application_info;
    uint32_t enabled_layer_count;
    const char *const *enabled_layer_names;
    uint32_t enabled_extension_count;
    const char *const *enabled_extension_names;
} VMSVGA3DDxvkVkInstanceCreateInfo;

typedef struct vmsvga3d_dxvk_vk_extension_properties_s {
    char extension_name[VMSVGA3D_DXVK_VK_MAX_EXTENSION_NAME_SIZE];
    uint32_t spec_version;
} VMSVGA3DDxvkVkExtensionProperties;

typedef union vmsvga3d_dxvk_vk_properties_buffer_u {
    max_align_t alignment;
    uint8_t bytes[VMSVGA3D_DXVK_VK_PROPERTIES_BUFFER_SIZE];
} VMSVGA3DDxvkVkPropertiesBuffer;

typedef VMSVGA3DDxvkVkResult (*VMSVGA3DDxvkVkEnumerateInstanceVersion)(
    uint32_t *api_version);
typedef VMSVGA3DDxvkVkResult
    (*VMSVGA3DDxvkVkEnumerateInstanceExtensionProperties)(
        const char *layer_name, uint32_t *property_count,
        VMSVGA3DDxvkVkExtensionProperties *properties);
typedef VMSVGA3DDxvkVkResult (*VMSVGA3DDxvkVkCreateInstance)(
    const VMSVGA3DDxvkVkInstanceCreateInfo *create_info,
    const void *allocator, VMSVGA3DDxvkVkInstance *instance);
typedef void (*VMSVGA3DDxvkVkDestroyInstance)(
    VMSVGA3DDxvkVkInstance instance, const void *allocator);
typedef VMSVGA3DDxvkVkResult (*VMSVGA3DDxvkVkEnumeratePhysicalDevices)(
    VMSVGA3DDxvkVkInstance instance, uint32_t *physical_device_count,
    VMSVGA3DDxvkVkPhysicalDevice *physical_devices);
typedef void (*VMSVGA3DDxvkVkGetPhysicalDeviceProperties)(
    VMSVGA3DDxvkVkPhysicalDevice physical_device, void *properties);
typedef VMSVGA3DDxvkVkResult
    (*VMSVGA3DDxvkVkEnumerateDeviceExtensionProperties)(
        VMSVGA3DDxvkVkPhysicalDevice physical_device, const char *layer_name,
        uint32_t *property_count,
        VMSVGA3DDxvkVkExtensionProperties *properties);

typedef struct vmsvga3d_dxvk_present_parameters_s {
    uint32_t back_buffer_width;
    uint32_t back_buffer_height;
    uint32_t back_buffer_format;
    uint32_t back_buffer_count;
    uint32_t multisample_type;
    uint32_t multisample_quality;
    uint32_t swap_effect;
    void *device_window;
    int32_t windowed;
    int32_t enable_auto_depth_stencil;
    uint32_t auto_depth_stencil_format;
    uint32_t flags;
    uint32_t fullscreen_refresh_rate;
    uint32_t presentation_interval;
} VMSVGA3DDxvkPresentParameters;

typedef struct vmsvga3d_dxvk_locked_rect_s {
    int32_t pitch;
    void *bits;
} VMSVGA3DDxvkLockedRect;

typedef struct vmsvga3d_dxvk_locked_box_s {
    int32_t row_pitch;
    int32_t slice_pitch;
    void *bits;
} VMSVGA3DDxvkLockedBox;

static VMSVGA3DDxvkComFunction *vmsvga3d_dxvk_vtable(void *object)
{
    VMSVGA3DDxvkComFunction *vtable = NULL;

    if (object != NULL) {
        memcpy(&vtable, object, sizeof(vtable));
    }

    return vtable;
}

static VMSVGA3DDxvkComFunction vmsvga3d_dxvk_vtable_entry(
    void *object, uint32_t index)
{
    VMSVGA3DDxvkComFunction *vtable = vmsvga3d_dxvk_vtable(object);

    return vtable != NULL ? vtable[index] : NULL;
}

static void vmsvga3d_dxvk_release(void *object, uint32_t index)
{
    VMSVGA3DDxvkComFunction entry;
    VMSVGA3DDxvkRelease release = NULL;

    if (object == NULL) {
        return;
    }

    entry = vmsvga3d_dxvk_vtable_entry(object, index);
    memcpy(&release, &entry, sizeof(release));

    if (release != NULL) {
        release(object);
    }
}

static bool vmsvga3d_dxvk_addref(void *object, uint32_t index)
{
    VMSVGA3DDxvkComFunction entry;
    VMSVGA3DDxvkAddRef addref = NULL;

    if (object == NULL) {
        return false;
    }

    entry = vmsvga3d_dxvk_vtable_entry(object, index);
    if (entry == NULL) {
        return false;
    }

    memcpy(&addref, &entry, sizeof(addref));
    addref(object);

    return true;
}

static bool vmsvga3d_dxvk_succeeded(int32_t result)
{
    return result >= 0;
}

static bool vmsvga3d_dxvk_get_method(void *object, uint32_t index,
                                      void *method, size_t method_size)
{
    VMSVGA3DDxvkComFunction entry;

    if (object == NULL || method == NULL || method_size != sizeof(entry)) {
        return false;
    }

    entry = vmsvga3d_dxvk_vtable_entry(object, index);
    memcpy(method, &entry, method_size);

    return entry != NULL;
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_d3d9_set_autogen_filter(void *texture,
                                                    uint32_t filter)
{
    VMSVGA3DDxvkBaseTextureSetAutoGenFilterType set_filter = NULL;

    if (!vmsvga3d_dxvk_get_method(
            texture,
            VMSVGA3D_DXVK_IDIRECT3DBASETEXTURE9_SET_AUTOGEN_FILTER_TYPE,
            &set_filter, sizeof(set_filter))) {
        return false;
    }

    /* VirtualBox only asserts the HRESULT and continues in release builds. */
    (void)set_filter(texture, filter);

    return true;
}

static bool vmsvga3d_dxvk_d3d9_generate_mip_sublevels(void *texture,
                                                        uint32_t filter)
{
    VMSVGA3DDxvkBaseTextureGenerateMipSubLevels generate_mips = NULL;

    if (!vmsvga3d_dxvk_d3d9_set_autogen_filter(texture, filter) ||
        !vmsvga3d_dxvk_get_method(
            texture,
            VMSVGA3D_DXVK_IDIRECT3DBASETEXTURE9_GENERATE_MIP_SUB_LEVELS,
            &generate_mips, sizeof(generate_mips))) {
        return false;
    }

    generate_mips(texture);
    return true;
}

static bool vmsvga3d_dxvk_capture_pristine_state(VMSVGA3DDxvk *dxvk)
{
    VMSVGA3DDxvkCreateStateBlock create_state_block = NULL;
    int32_t result;

    if (dxvk == NULL || dxvk->d3d9_device == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_STATE_BLOCK,
            &create_state_block, sizeof(create_state_block))) {
        return false;
    }

    result = create_state_block(dxvk->d3d9_device, VMSVGA3D_DXVK_D3DSBT_ALL,
                                &dxvk->d3d9_pristine_state);

    return vmsvga3d_dxvk_succeeded(result) && dxvk->d3d9_pristine_state != NULL;
}

static bool vmsvga3d_dxvk_d3d11_device1_acquire(VMSVGA3DDxvk *dxvk)
{
    static const VMSVGA3DDxvkGuid iid_d3d11_device1 = {
        0xa04bfb29, 0x08ef, 0x43d6,
        { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 },
    };
    VMSVGA3DDxvkQueryInterface query_interface = NULL;
    int32_t result;

    if (dxvk == NULL || dxvk->d3d11_device == NULL) {
        return false;
    }

    if (dxvk->d3d11_device1 != NULL) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device, VMSVGA3D_DXVK_IUNKNOWN_QUERY_INTERFACE,
            &query_interface, sizeof(query_interface))) {
        return false;
    }

    result = query_interface(dxvk->d3d11_device, &iid_d3d11_device1,
                             &dxvk->d3d11_device1);
    if (!vmsvga3d_dxvk_succeeded(result) || dxvk->d3d11_device1 == NULL) {
        dxvk->d3d11_device1 = NULL;
        return false;
    }

    return true;
}

bool vmsvga3d_dxvk_d3d11_context1_acquire(VMSVGA3DDxvk *dxvk)
{
    static const VMSVGA3DDxvkGuid iid_d3d11_device_context1 = {
        0xbb2c6faa, 0xb5fb, 0x4082,
        { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 },
    };
    VMSVGA3DDxvkQueryInterface query_interface = NULL;
    int32_t result;

    if (dxvk == NULL || dxvk->d3d11_context == NULL) {
        return false;
    }

    if (dxvk->d3d11_context1 != NULL) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_IUNKNOWN_QUERY_INTERFACE,
            &query_interface, sizeof(query_interface))) {
        return false;
    }

    result = query_interface(dxvk->d3d11_context, &iid_d3d11_device_context1,
                             &dxvk->d3d11_context1);
    if (!vmsvga3d_dxvk_succeeded(result) || dxvk->d3d11_context1 == NULL) {
        dxvk->d3d11_context1 = NULL;
        return false;
    }

    return true;
}

static bool vmsvga3d_dxvk_create_d3d11(VMSVGA3DDxvk *dxvk, Error **errp)
{
    VMSVGA3DDxvkD3D11CreateDevice create_device = NULL;
    const uint32_t feature_levels[] = { VMSVGA3D_DXVK_D3D_FEATURE_LEVEL_11_0 };
    void *entry;
    uint32_t feature_level = 0;
    int32_t result;

    if (dxvk == NULL || !dxvk->ready) {
        return false;
    }

    dxvk->d3d11_library =
        dlopen(VMSVGA3D_DXVK_D3D11_SONAME, RTLD_NOW | RTLD_LOCAL);

    if (dxvk->d3d11_library == NULL) {
        error_setg(errp, "failed to load %s: %s", VMSVGA3D_DXVK_D3D11_SONAME,
                   dlerror());
        return false;
    }

    entry = dlsym(dxvk->d3d11_library, "D3D11CreateDevice");
    memcpy(&create_device, &entry, sizeof(create_device));

    if (create_device == NULL) {
        error_setg(errp, "%s has no D3D11CreateDevice entry point",
                   VMSVGA3D_DXVK_D3D11_SONAME);
        goto fail;
    }

    /*
     * Treat feature level 11.0 as one all-or-nothing vGPU10 host bundle.
     * We deliberately do not expose individual DX features: either DXVK can
     * provide the complete level we target, or the renderer remains D3D9-only.
     */
    result = create_device(
        NULL, VMSVGA3D_DXVK_D3D_DRIVER_TYPE_HARDWARE, NULL, 0, feature_levels,
        G_N_ELEMENTS(feature_levels), VMSVGA3D_DXVK_D3D11_SDK_VERSION,
        &dxvk->d3d11_device, &feature_level, &dxvk->d3d11_context);

    if (!vmsvga3d_dxvk_succeeded(result) || dxvk->d3d11_device == NULL ||
        dxvk->d3d11_context == NULL ||
        feature_level != VMSVGA3D_DXVK_D3D_FEATURE_LEVEL_11_0) {
        error_setg(errp, "DXVK D3D11 device creation failed (HRESULT 0x%08x)",
                   (uint32_t)result);
        goto fail;
    }

    if (!vmsvga3d_dxvk_d3d11_context1_acquire(dxvk)) {
        error_setg(errp, "DXVK D3D11 device context1 is not available");
        goto fail;
    }

    return true;

fail:
    if (dxvk->d3d11_video_context != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_video_context,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_video_context = NULL;
    }

    if (dxvk->d3d11_video_device != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_video_device,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_video_device = NULL;
    }
    dxvk->d3d11_video_probed = false;

    if (dxvk->d3d11_context1 != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_context1,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_context1 = NULL;
    }

    if (dxvk->d3d11_context != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_context,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_context = NULL;
    }

    if (dxvk->d3d11_vk_interop_dev != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_vk_interop_dev,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_vk_interop_dev = NULL;
        dxvk->d3d11_vk_queue = NULL;
    }

    if (dxvk->d3d11_device1 != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_device1,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_device1 = NULL;
    }

    if (dxvk->d3d11_device != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_device,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_device = NULL;
    }

    if (dxvk->d3d11_library != NULL) {
        dlclose(dxvk->d3d11_library);
        dxvk->d3d11_library = NULL;
    }

    return false;
}
#endif

static bool vmsvga3d_dxvk_load_symbol(void *library, const char *name,
                                       void *function, size_t function_size,
                                       Error **errp)
{
    void *entry;

    entry = dlsym(library, name);
    if (entry == NULL) {
        error_setg(errp, "%s has no %s entry point", VMSVGA3D_DXVK_VULKAN_SONAME,
                   name);
        return false;
    }

    memcpy(function, &entry, function_size);

    return true;
}

static bool vmsvga3d_dxvk_has_extension(
    const VMSVGA3DDxvkVkExtensionProperties *properties, uint32_t count,
    const char *name)
{
    uint32_t i;

    for (i = 0; i < count; i++) {
        if (strcmp(properties[i].extension_name, name) == 0) {
            return true;
        }
    }

    return false;
}

static bool vmsvga3d_dxvk_enumerate_extensions(
    VMSVGA3DDxvkVkEnumerateInstanceExtensionProperties enumerate,
    VMSVGA3DDxvkVkExtensionProperties **properties, uint32_t *count,
    Error **errp)
{
    VMSVGA3DDxvkVkResult result;

    *properties = NULL;
    *count = 0;
    result = enumerate(NULL, count, NULL);

    if (result != VMSVGA3D_DXVK_VK_SUCCESS) {
        error_setg(errp, "failed to enumerate Vulkan instance extensions (%d)",
                   result);
        return false;
    }

    if (*count == 0) {
        return true;
    }

    *properties = g_try_new0(VMSVGA3DDxvkVkExtensionProperties, *count);
    if (*properties == NULL) {
        error_setg(errp, "failed to allocate Vulkan instance extension list");
        return false;
    }

    result = enumerate(NULL, count, *properties);
    if (result != VMSVGA3D_DXVK_VK_SUCCESS) {
        error_setg(errp, "failed to read Vulkan instance extensions (%d)", result);
        g_free(*properties);
        *properties = NULL;
        *count = 0;
        return false;
    }

    return true;
}

static bool vmsvga3d_dxvk_device_has_required_extensions(
    VMSVGA3DDxvkVkEnumerateDeviceExtensionProperties enumerate,
    VMSVGA3DDxvkVkPhysicalDevice physical_device, Error **errp)
{
    VMSVGA3DDxvkVkExtensionProperties *properties = NULL;
    uint32_t count = 0;
    VMSVGA3DDxvkVkResult result;
    bool compatible = false;

    result = enumerate(physical_device, NULL, &count, NULL);
    if (result != VMSVGA3D_DXVK_VK_SUCCESS) {
        return false;
    }

    if (count != 0) {
        properties = g_try_new0(VMSVGA3DDxvkVkExtensionProperties, count);
        if (properties == NULL) {
            error_setg(errp, "failed to allocate Vulkan device extension list");
            return false;
        }
        result = enumerate(physical_device, NULL, &count, properties);
        if (result == VMSVGA3D_DXVK_VK_SUCCESS) {
            compatible = vmsvga3d_dxvk_has_extension(
                             properties, count,
                             VMSVGA3D_DXVK_VK_KHR_MAINTENANCE5) &&
                         vmsvga3d_dxvk_has_extension(
                             properties, count, VMSVGA3D_DXVK_VK_EXT_ROBUSTNESS2);
        }
    }

    g_free(properties);
    return compatible;
}

static bool vmsvga3d_dxvk_vulkan_probe(Error **errp)
{
    static const char *const required_instance_extensions[] = {
        VMSVGA3D_DXVK_VK_KHR_SURFACE,
#if defined(__APPLE__)
        VMSVGA3D_DXVK_VK_EXT_METAL_SURFACE,
        VMSVGA3D_DXVK_VK_KHR_PORTABILITY_ENUMERATION,
#else
        VMSVGA3D_DXVK_VK_EXT_HEADLESS_SURFACE,
#endif
    };
    VMSVGA3DDxvkVkEnumerateInstanceVersion enumerate_instance_version = NULL;
    VMSVGA3DDxvkVkEnumerateInstanceExtensionProperties
        enumerate_instance_extensions = NULL;
    VMSVGA3DDxvkVkCreateInstance create_instance = NULL;
    VMSVGA3DDxvkVkDestroyInstance destroy_instance = NULL;
    VMSVGA3DDxvkVkEnumeratePhysicalDevices enumerate_physical_devices = NULL;
    VMSVGA3DDxvkVkGetPhysicalDeviceProperties get_physical_device_properties =
        NULL;
    VMSVGA3DDxvkVkEnumerateDeviceExtensionProperties
        enumerate_device_extensions = NULL;
    VMSVGA3DDxvkVkExtensionProperties *instance_extensions = NULL;
    VMSVGA3DDxvkVkPhysicalDevice *physical_devices = NULL;
    VMSVGA3DDxvkVkInstance instance = NULL;
    VMSVGA3DDxvkVkApplicationInfo application_info = {
        .s_type = VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_APPLICATION_INFO,
        .application_name = "qemu-vmvga",
        .engine_name = "qemu-vmvga",
        .api_version = VMSVGA3D_DXVK_VULKAN_API_1_3,
    };
    VMSVGA3DDxvkVkInstanceCreateInfo create_info = {
        .s_type = VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
#if defined(__APPLE__)
        .flags = VMSVGA3D_DXVK_VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT,
#endif
        .application_info = &application_info,
        .enabled_extension_count = G_N_ELEMENTS(required_instance_extensions),
        .enabled_extension_names = required_instance_extensions,
    };
    void *vulkan;
    uint32_t api_version = 0;
    uint32_t instance_extension_count = 0;
    uint32_t physical_device_count = 0;
    uint32_t i;
    bool compatible_device = false;
    bool success = false;
    VMSVGA3DDxvkVkResult result;

#if defined(__APPLE__)
    vmsvga3d_macos_ensure_vk_icd();
    {
        g_autofree char *loader_path = vmsvga3d_macos_vulkan_loader_path();
        vulkan = dlopen(loader_path, RTLD_NOW | RTLD_LOCAL);
    }
    if (vulkan == NULL) {
        vulkan = dlopen(VMSVGA3D_DXVK_VULKAN_SONAME, RTLD_NOW | RTLD_LOCAL);
    }
    if (vulkan == NULL) {
        vulkan = dlopen(VMSVGA3D_DXVK_VULKAN_SONAME_ALT1, RTLD_NOW | RTLD_LOCAL);
    }
    if (vulkan == NULL) {
        vulkan = dlopen(VMSVGA3D_DXVK_VULKAN_SONAME_ALT2, RTLD_NOW | RTLD_LOCAL);
    }
#else
    vulkan = dlopen(VMSVGA3D_DXVK_VULKAN_SONAME, RTLD_NOW | RTLD_LOCAL);
#endif

    if (vulkan == NULL) {
        error_setg(errp, "failed to load %s: %s", VMSVGA3D_DXVK_VULKAN_SONAME,
                   dlerror());
        return false;
    }

#define VMSVGA3D_DXVK_LOAD_VULKAN(name, variable)                         \
  do {                                                                    \
      if (!vmsvga3d_dxvk_load_symbol(vulkan, name, &(variable),             \
                                      sizeof(variable), errp)) {             \
          goto out;                                                           \
      }                                                                     \
  } while (0)

    VMSVGA3D_DXVK_LOAD_VULKAN("vkEnumerateInstanceVersion",
                              enumerate_instance_version);
    VMSVGA3D_DXVK_LOAD_VULKAN("vkEnumerateInstanceExtensionProperties",
                              enumerate_instance_extensions);
    VMSVGA3D_DXVK_LOAD_VULKAN("vkCreateInstance", create_instance);
    VMSVGA3D_DXVK_LOAD_VULKAN("vkDestroyInstance", destroy_instance);
    VMSVGA3D_DXVK_LOAD_VULKAN("vkEnumeratePhysicalDevices",
                              enumerate_physical_devices);
    VMSVGA3D_DXVK_LOAD_VULKAN("vkGetPhysicalDeviceProperties",
                              get_physical_device_properties);
    VMSVGA3D_DXVK_LOAD_VULKAN("vkEnumerateDeviceExtensionProperties",
                              enumerate_device_extensions);

#undef VMSVGA3D_DXVK_LOAD_VULKAN

    result = enumerate_instance_version(&api_version);
    if (result != VMSVGA3D_DXVK_VK_SUCCESS ||
        api_version < VMSVGA3D_DXVK_VULKAN_API_1_3) {
        error_setg(errp, "DXVK requires a Vulkan 1.3 capable loader");
        goto out;
    }

    if (!vmsvga3d_dxvk_enumerate_extensions(
            enumerate_instance_extensions, &instance_extensions,
            &instance_extension_count, errp)) {
        goto out;
    }

    for (i = 0; i < G_N_ELEMENTS(required_instance_extensions); i++) {
        if (!vmsvga3d_dxvk_has_extension(instance_extensions,
                                         instance_extension_count,
                                         required_instance_extensions[i])) {
            error_setg(errp, "Vulkan instance extension %s is unavailable",
                       required_instance_extensions[i]);
            goto out;
        }
    }

    result = create_instance(&create_info, NULL, &instance);
    if (result != VMSVGA3D_DXVK_VK_SUCCESS || instance == NULL) {
        error_setg(errp, "failed to create Vulkan 1.3 instance (%d)", result);
        goto out;
    }

    result = enumerate_physical_devices(instance, &physical_device_count, NULL);
    if (result != VMSVGA3D_DXVK_VK_SUCCESS || physical_device_count == 0) {
        error_setg(errp, "no Vulkan physical device is available");
        goto out;
    }

    physical_devices = g_try_new0(VMSVGA3DDxvkVkPhysicalDevice,
                                  physical_device_count);
    if (physical_devices == NULL) {
        error_setg(errp, "failed to allocate Vulkan physical device list");
        goto out;
    }

    result = enumerate_physical_devices(instance, &physical_device_count,
                                        physical_devices);
    if (result != VMSVGA3D_DXVK_VK_SUCCESS) {
        error_setg(errp, "failed to enumerate Vulkan physical devices (%d)",
                   result);
        goto out;
    }

    for (i = 0; i < physical_device_count; i++) {
        VMSVGA3DDxvkVkPropertiesBuffer properties = { 0 };
        uint32_t device_api_version = 0;

        get_physical_device_properties(physical_devices[i], properties.bytes);
        memcpy(&device_api_version, properties.bytes, sizeof(device_api_version));
        if (device_api_version < VMSVGA3D_DXVK_VULKAN_API_1_3) {
            continue;
        }
        if (vmsvga3d_dxvk_device_has_required_extensions(
                enumerate_device_extensions, physical_devices[i], errp)) {
            compatible_device = true;
            break;
        }
        if (errp != NULL && *errp != NULL) {
            goto out;
        }
    }

    if (!compatible_device) {
        error_setg(errp,
                   "no Vulkan device satisfies DXVK D3D9 requirements "
                   "(Vulkan 1.3, VK_KHR_maintenance5, VK_EXT_robustness2)");
        goto out;
    }

    /* MoltenVK 1.4.2 advertises pipelineStatisticsQuery=1 in physical device
     * features while vkCreateQueryPool(VK_QUERY_TYPE_PIPELINE_STATISTICS)
     * unconditionally returns VK_ERROR_FEATURE_NOT_PRESENT (-8), which causes
     * DXVK's DxvkGpuQueryPool::allocQuery() to dereference a NULL pool head.
     * Probe actual query-pool creation once here so D3D11 pipeline-statistics
     * queries fall back to synthetic zero results when unsupported (while
     * staying native on KosmicKrisp / Linux Vulkan / fixed MoltenVK). */
    {
        VMSVGA3DDxvkVkGetPhysicalDeviceFeatures get_device_features = NULL;
        VMSVGA3DDxvkVkCreateDevice create_device = NULL;
        VMSVGA3DDxvkVkDestroyDevice destroy_device = NULL;
        VMSVGA3DDxvkVkCreateQueryPool create_query_pool = NULL;
        VMSVGA3DDxvkVkDestroyQueryPool destroy_query_pool = NULL;
        bool pstats_ok = false;

        if (vmsvga3d_dxvk_load_symbol(vulkan, "vkGetPhysicalDeviceFeatures",
                                      &get_device_features,
                                      sizeof(get_device_features), NULL) &&
            vmsvga3d_dxvk_load_symbol(vulkan, "vkCreateDevice", &create_device,
                                      sizeof(create_device), NULL) &&
            vmsvga3d_dxvk_load_symbol(vulkan, "vkDestroyDevice", &destroy_device,
                                      sizeof(destroy_device), NULL) &&
            vmsvga3d_dxvk_load_symbol(vulkan, "vkCreateQueryPool",
                                      &create_query_pool,
                                      sizeof(create_query_pool), NULL) &&
            vmsvga3d_dxvk_load_symbol(vulkan, "vkDestroyQueryPool",
                                      &destroy_query_pool,
                                      sizeof(destroy_query_pool), NULL)) {
            /* VkPhysicalDeviceFeatures is 55 VkBool32 fields; index 18 is
             * pipelineStatisticsQuery. Enable it only if advertised so strict
             * Vulkan drivers/validation layers accept the probe device. */
            uint32_t advertised_features[55] = { 0 };
            uint32_t enabled_features[55] = { 0 };

            get_device_features(physical_devices[i], advertised_features);
            if (advertised_features[18] != 0) {
                float queue_prio = 1.0f;
                VMSVGA3DDxvkVkDeviceQueueCreateInfo queue_ci = {
                    .s_type =
                        VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
                    .queue_family_index = 0,
                    .queue_count = 1,
                    .queue_priorities = &queue_prio,
                };
                VMSVGA3DDxvkVkDeviceCreateInfo dev_ci = {
                    .s_type = VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
                    .queue_create_info_count = 1,
                    .queue_create_infos = &queue_ci,
                    .enabled_features = enabled_features,
                };
                VMSVGA3DDxvkVkDevice probe_dev = NULL;

                enabled_features[18] = 1u;
                if (create_device(physical_devices[i], &dev_ci, NULL,
                                  &probe_dev) == VMSVGA3D_DXVK_VK_SUCCESS &&
                    probe_dev != NULL) {
                    VMSVGA3DDxvkVkQueryPoolCreateInfo qp_ci = {
                        .s_type =
                            VMSVGA3D_DXVK_VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
                        .query_type =
                            VMSVGA3D_DXVK_VK_QUERY_TYPE_PIPELINE_STATISTICS,
                        .query_count = 1,
                        .pipeline_statistics =
                            VMSVGA3D_DXVK_VK_QUERY_PIPELINE_STATISTIC_ALL_BITS,
                    };
                    VMSVGA3DDxvkVkQueryPool qp = NULL;

                    if (create_query_pool(probe_dev, &qp_ci, NULL, &qp) ==
                            VMSVGA3D_DXVK_VK_SUCCESS &&
                        qp != NULL) {
                        destroy_query_pool(probe_dev, qp, NULL);
                        pstats_ok = true;
                    }
                    destroy_device(probe_dev, NULL);
                }
            }
        }
        g_vmsvga3d_vk_pipeline_stats_supported = pstats_ok;
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DXVK-VK-PROBE pipeline_statistics_query_pool=%u",
            pstats_ok ? 1u : 0u);
    }

    success = true;

out:
    g_free(physical_devices);
    g_free(instance_extensions);

    if (instance != NULL && destroy_instance != NULL) {
        destroy_instance(instance, NULL);
    }

    dlclose(vulkan);
    return success;
}

static bool vmsvga3d_dxvk_validate_environment(Error **errp)
{
    const char *name_filter = g_getenv("DXVK_FILTER_DEVICE_NAME");
    const char *uuid_filter = g_getenv("DXVK_FILTER_DEVICE_UUID");
    const char *config = g_getenv("DXVK_CONFIG");

    if ((name_filter != NULL && name_filter[0] != '\0') ||
        (uuid_filter != NULL && uuid_filter[0] != '\0')) {
        error_setg(errp,
                   "DXVK device filter environment variables are not supported "
                   "by the VMVGA safe runtime probe");
        return false;
    }

    if (config != NULL && strstr(config, "dxvk.deviceFilter") != NULL) {
        error_setg(errp,
                   "DXVK_CONFIG device filtering is not supported by the VMVGA "
                   "safe runtime probe");
        return false;
    }

    return true;
}

/*
 * DXVK reads dxvk.conf from the current directory by default.  A device
 * filter there can leave it with no adapters and make Direct3DCreate9 throw
 * across the C ABI.  Keep the QEMU renderer isolated from ambient config
 * files while its persistent device is created.
 */
static bool vmsvga3d_dxvk_set_config_environment(char **saved,
                                                  Error **errp)
{
    const char *config_file = g_getenv(VMSVGA3D_DXVK_CONFIG_FILE_ENV);

    *saved = NULL;
    if (config_file != NULL) {
        size_t length = strlen(config_file) + 1;

        *saved = g_try_malloc0(length);
        if (*saved == NULL) {
            error_setg(errp, "failed to save %s", VMSVGA3D_DXVK_CONFIG_FILE_ENV);
            return false;
        }
        memcpy(*saved, config_file, length);
    }

    if (!g_setenv(VMSVGA3D_DXVK_CONFIG_FILE_ENV,
                  VMSVGA3D_DXVK_CONFIG_FILE_VALUE, true)) {
        error_setg(errp, "failed to set %s=%s", VMSVGA3D_DXVK_CONFIG_FILE_ENV,
                   VMSVGA3D_DXVK_CONFIG_FILE_VALUE);
        g_free(*saved);
        *saved = NULL;
        return false;
    }

    return true;
}

static void vmsvga3d_dxvk_restore_config_environment(char *saved)
{
    if (saved != NULL) {
        bool restored = g_setenv(VMSVGA3D_DXVK_CONFIG_FILE_ENV, saved, true);

        (void)restored;
    } else {
        g_unsetenv(VMSVGA3D_DXVK_CONFIG_FILE_ENV);
    }

    g_free(saved);
}

/*
 * DXVK 2.7.1 captures DXVK_LOG_LEVEL when its Logger singleton is created.
 * Silence the native DXVK startup dump unless VMVGA debugging is enabled.
 */
static bool vmsvga3d_dxvk_set_log_environment(bool debug, char **saved,
                                               bool *restore, Error **errp)
{
    const char *log_level;

    *saved = NULL;
    *restore = false;

    if (debug) {
        return true;
    }

    log_level = g_getenv(VMSVGA3D_DXVK_LOG_LEVEL_ENV);
    /* Preserve an explicit host choice, especially for first-load diagnostics. */
    if (log_level != NULL) {
        return true;
    }

    if (!g_setenv(VMSVGA3D_DXVK_LOG_LEVEL_ENV,
                  VMSVGA3D_DXVK_LOG_LEVEL_QUIET, true)) {
        error_setg(errp, "failed to set %s=%s", VMSVGA3D_DXVK_LOG_LEVEL_ENV,
                   VMSVGA3D_DXVK_LOG_LEVEL_QUIET);
        g_free(*saved);
        *saved = NULL;
        return false;
    }

    *restore = true;
    return true;
}

static void vmsvga3d_dxvk_restore_log_environment(char *saved, bool restore)
{
    if (!restore) {
        g_free(saved);
        return;
    }

    if (saved != NULL) {
        bool restored = g_setenv(VMSVGA3D_DXVK_LOG_LEVEL_ENV, saved, true);

        (void)restored;
    } else {
        g_unsetenv(VMSVGA3D_DXVK_LOG_LEVEL_ENV);
    }

    g_free(saved);
}

static bool vmsvga3d_dxvk_set_wsi_environment(bool *restore,
                                               Error **errp)
{
    const char *driver = g_getenv(VMSVGA3D_DXVK_WSI_ENV);

    *restore = false;
    if (driver != NULL && strcmp(driver, VMSVGA3D_DXVK_WSI_VALUE) != 0) {
        error_setg(errp, "DXVK headless WSI requires %s=%s, but it is already %s",
                   VMSVGA3D_DXVK_WSI_ENV, VMSVGA3D_DXVK_WSI_VALUE, driver);
        return false;
    }

    if (driver == NULL) {
        if (!g_setenv(VMSVGA3D_DXVK_WSI_ENV, VMSVGA3D_DXVK_WSI_VALUE, true)) {
            error_setg(errp, "failed to set %s=%s", VMSVGA3D_DXVK_WSI_ENV,
                       VMSVGA3D_DXVK_WSI_VALUE);
            return false;
        }
        *restore = true;
    }

    return true;
}

static void vmsvga3d_dxvk_restore_wsi_environment(bool restore)
{
    if (restore) {
        g_unsetenv(VMSVGA3D_DXVK_WSI_ENV);
    }
}

static bool vmsvga3d_dxvk_create_device(VMSVGA3DDxvk *dxvk,
                                         uint32_t width, uint32_t height,
                                         Error **errp)
{
    VMSVGA3DDxvkComFunction create_entry;
    VMSVGA3DDxvkCreateDevice create_device = NULL;
    VMSVGA3DDxvkPresentParameters present = {
        .back_buffer_width = width,
        .back_buffer_height = height,
        .back_buffer_format = VMSVGA3D_DXVK_D3DFMT_X8R8G8B8,
        .back_buffer_count = 1,
        .multisample_type = VMSVGA3D_DXVK_D3DMULTISAMPLE_NONE,
        .multisample_quality = 0,
        .swap_effect = VMSVGA3D_DXVK_D3DSWAPEFFECT_DISCARD,
        .device_window = vmsvga3d_dxvk_wsi_window(dxvk->wsi),
        .windowed = 1,
        .enable_auto_depth_stencil = 0,
        .auto_depth_stencil_format = 0,
        .flags = 0,
        .fullscreen_refresh_rate = 0,
        .presentation_interval = VMSVGA3D_DXVK_D3DPRESENT_INTERVAL_IMMEDIATE,
    };
    uint32_t behavior_flags;
    int32_t result;

    QEMU_BUILD_BUG_ON(sizeof(void *) != 4 && sizeof(void *) != 8);
    QEMU_BUILD_BUG_ON(sizeof(VMSVGA3DDxvkPresentParameters) !=
                      (sizeof(void *) == 8 ? 64 : 56));
    QEMU_BUILD_BUG_ON(offsetof(VMSVGA3DDxvkPresentParameters, device_window) !=
                      (sizeof(void *) == 8 ? 32 : 28));
    QEMU_BUILD_BUG_ON(
        offsetof(VMSVGA3DDxvkPresentParameters, presentation_interval) !=
        (sizeof(void *) == 8 ? 60 : 52));

    create_entry = vmsvga3d_dxvk_vtable_entry(
        dxvk->d3d9, VMSVGA3D_DXVK_IDIRECT3D9_CREATE_DEVICE);
    memcpy(&create_device, &create_entry, sizeof(create_device));

    if (create_device == NULL) {
        error_setg(errp, "DXVK D3D9 interface has no CreateDevice entry point");
        return false;
    }

    behavior_flags = VMSVGA3D_DXVK_D3DCREATE_MULTITHREADED |
                     VMSVGA3D_DXVK_D3DCREATE_HARDWARE_VERTEXPROCESSING;

    result = create_device(dxvk->d3d9, VMSVGA3D_DXVK_D3DADAPTER_DEFAULT,
                           VMSVGA3D_DXVK_D3DDEVTYPE_HAL,
                           present.device_window, behavior_flags, &present,
                           &dxvk->d3d9_device);

    if (result < 0 || dxvk->d3d9_device == NULL) {
        if (dxvk->d3d9_device != NULL) {
            vmsvga3d_dxvk_release(dxvk->d3d9_device,
                                  VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
            dxvk->d3d9_device = NULL;
        }
        error_setg(errp, "DXVK D3D9 device creation failed (HRESULT 0x%08x)",
                   (uint32_t)result);
        return false;
    }

    return true;
}

#endif

VMSVGA3DDxvk *vmsvga3d_dxvk_create(uint32_t width, uint32_t height,
                                    bool debug, Error **errp)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkDirect3DCreate9 direct3d_create9 = NULL;
    VMSVGA3DDxvk *dxvk;
    void *create9_entry;
    char *saved_config_file = NULL;
    char *saved_log_level = NULL;
    bool config_environment_set = false;
    bool restore_log_environment = false;
    bool restore_wsi_environment = false;

    width = width != 0 ? width : VMSVGA3D_DXVK_DEVICE_DEFAULT_WIDTH;
    height = height != 0 ? height : VMSVGA3D_DXVK_DEVICE_DEFAULT_HEIGHT;

    dxvk = g_try_new0(VMSVGA3DDxvk, 1);

    if (dxvk == NULL) {
        error_setg(errp, "failed to allocate DXVK renderer state");
        return NULL;
    }

    if (!vmsvga3d_dxvk_validate_environment(errp)) {
        goto fail_unlocked;
    }

    if (!vmsvga3d_dxvk_vulkan_probe(errp)) {
        goto fail_unlocked;
    }

    /* DXVK initialization reads process-global environment variables. */
    g_mutex_lock(&vmsvga3d_dxvk_init_lock);
    if (!vmsvga3d_dxvk_set_log_environment(debug, &saved_log_level,
                                            &restore_log_environment, errp)) {
        goto fail;
    }

    if (!vmsvga3d_dxvk_set_config_environment(&saved_config_file, errp)) {
        goto fail;
    }

    config_environment_set = true;
    if (!vmsvga3d_dxvk_set_wsi_environment(&restore_wsi_environment, errp)) {
        goto fail;
    }

    dxvk->wsi = vmsvga3d_dxvk_wsi_create(width, height, errp);
    if (dxvk->wsi == NULL) {
        goto fail;
    }

    dxvk->d3d9_library = dlopen(VMSVGA3D_DXVK_D3D9_SONAME, RTLD_NOW | RTLD_LOCAL);
#if defined(__APPLE__)
    if (dxvk->d3d9_library == NULL) {
        g_autofree char *alt_d3d9 = vmsvga3d_macos_lib("libdxvk_d3d9.dylib");
        dxvk->d3d9_library = dlopen(alt_d3d9, RTLD_NOW | RTLD_LOCAL);
    }
#endif
    if (dxvk->d3d9_library == NULL) {
        error_setg(errp, "failed to load %s: %s", VMSVGA3D_DXVK_D3D9_SONAME,
                   dlerror());
        goto fail;
    }

    create9_entry = dlsym(dxvk->d3d9_library, "Direct3DCreate9");
    memcpy(&direct3d_create9, &create9_entry, sizeof(direct3d_create9));
    if (direct3d_create9 == NULL) {
        error_setg(errp, "%s has no Direct3DCreate9 entry point",
                   VMSVGA3D_DXVK_D3D9_SONAME);
        goto fail;
    }

    dxvk->d3d9 = direct3d_create9(VMSVGA3D_DXVK_D3D_SDK_VERSION);
    if (dxvk->d3d9 == NULL) {
        error_setg(errp, "DXVK Direct3DCreate9 failed");
        goto fail;
    }

    if (!vmsvga3d_dxvk_create_device(dxvk, width, height, errp)) {
        goto fail;
    }

    if (!vmsvga3d_dxvk_capture_pristine_state(dxvk)) {
        error_setg(errp, "DXVK D3D9 default state-block creation failed");
        goto fail;
    }

    /* D3D9 is the required base renderer. D3D11 is only an optional upgrade. */
    dxvk->ready = true;
    {
        Error *d3d11_err = NULL;

        if (vmsvga3d_dxvk_create_d3d11(dxvk, &d3d11_err)) {
            dxvk->d3d11_ready = true;
        }
        error_free(d3d11_err);
    }

    vmsvga3d_dxvk_restore_wsi_environment(restore_wsi_environment);

    if (config_environment_set) {
        vmsvga3d_dxvk_restore_config_environment(saved_config_file);
    }

    vmsvga3d_dxvk_restore_log_environment(saved_log_level,
                                           restore_log_environment);
    g_mutex_unlock(&vmsvga3d_dxvk_init_lock);
    return dxvk;

fail:
    vmsvga3d_dxvk_restore_wsi_environment(restore_wsi_environment);

    if (config_environment_set) {
        vmsvga3d_dxvk_restore_config_environment(saved_config_file);
    }

    vmsvga3d_dxvk_restore_log_environment(saved_log_level,
                                           restore_log_environment);

    g_mutex_unlock(&vmsvga3d_dxvk_init_lock);
fail_unlocked:
    vmsvga3d_dxvk_destroy(dxvk);
    return NULL;
#else
    (void)width;
    (void)height;
    error_setg(errp, "DXVK D3D9/D3D11 runtime is only available on Linux ELF hosts");
    return NULL;
#endif
}

static void vmsvga3d_dxvk_d3d9_binding_cache_reset(
    VMSVGA3DDxvk *dxvk)
{
    if (dxvk == NULL) {
        return;
    }

    memset(dxvk->d3d9_bound_stream_sources, 0,
           sizeof(dxvk->d3d9_bound_stream_sources));
    memset(dxvk->d3d9_bound_stream_offsets, 0,
           sizeof(dxvk->d3d9_bound_stream_offsets));
    memset(dxvk->d3d9_bound_stream_strides, 0,
           sizeof(dxvk->d3d9_bound_stream_strides));
    memset(dxvk->d3d9_bound_stream_source_valid, 0,
           sizeof(dxvk->d3d9_bound_stream_source_valid));
    memset(dxvk->d3d9_bound_stream_frequencies, 0,
           sizeof(dxvk->d3d9_bound_stream_frequencies));
    memset(dxvk->d3d9_bound_stream_frequency_valid, 0,
           sizeof(dxvk->d3d9_bound_stream_frequency_valid));
    dxvk->d3d9_bound_index_buffer = NULL;
    dxvk->d3d9_bound_index_buffer_valid = false;
    dxvk->d3d9_bound_vertex_declaration = NULL;
    dxvk->d3d9_bound_vertex_declaration_valid = false;
    memset(dxvk->d3d9_render_state_valid, 0,
           sizeof(dxvk->d3d9_render_state_valid));
    memset(dxvk->d3d9_bound_textures, 0, sizeof(dxvk->d3d9_bound_textures));
    memset(dxvk->d3d9_bound_texture_surfaces, 0,
           sizeof(dxvk->d3d9_bound_texture_surfaces));
    memset(dxvk->d3d9_bound_texture_valid, 0,
           sizeof(dxvk->d3d9_bound_texture_valid));
    memset(dxvk->d3d9_tss_valid, 0, sizeof(dxvk->d3d9_tss_valid));
    memset(dxvk->d3d9_sampler_state_valid, 0,
           sizeof(dxvk->d3d9_sampler_state_valid));
    memset(dxvk->d3d9_bound_shaders, 0, sizeof(dxvk->d3d9_bound_shaders));
    memset(dxvk->d3d9_bound_shader_valid, 0,
           sizeof(dxvk->d3d9_bound_shader_valid));
    dxvk->d3d9_cached_viewport_valid = false;
    dxvk->d3d9_cached_scissor_valid = false;
    memset(dxvk->d3d9_const_f_valid, 0, sizeof(dxvk->d3d9_const_f_valid));
    memset(dxvk->d3d9_const_i_valid, 0, sizeof(dxvk->d3d9_const_i_valid));
    memset(dxvk->d3d9_const_b_valid, 0, sizeof(dxvk->d3d9_const_b_valid));
}

static bool vmsvga3d_dxvk_state_cache_enabled(void)
{
    static int enabled = -1;
    if (enabled < 0) {
        const char *env = getenv("VMVGA_STATE_CACHE");
        enabled = (env == NULL || strcmp(env, "0") != 0) ? 1 : 0;
    }
    return enabled != 0;
}

static int vmsvga3d_dxvk_d3d9_sampler_slot(uint32_t sampler)
{
    if (sampler < 16u) {
        return (int)sampler;
    }
    if (sampler >= 256u && sampler < 264u) {
        return (int)(16u + (sampler - 256u));
    }
    return -1;
}

void vmsvga3d_dxvk_get_state_cache_stats(const VMSVGA3DDxvk *dxvk,
                                         VMSVGA3DDxvkStateCacheStats *out)
{
    if (out == NULL) {
        return;
    }
    if (dxvk == NULL) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = dxvk->state_cache_stats;
}

void vmsvga3d_dxvk_shader_cache_invalidate_ptr(VMSVGA3DDxvk *dxvk,
                                               void *shader)
{
    if (dxvk == NULL || shader == NULL) {
        return;
    }
    for (uint32_t i = 0; i < 2u; i++) {
        if (dxvk->d3d9_bound_shaders[i] == shader) {
            dxvk->d3d9_bound_shaders[i] = NULL;
            dxvk->d3d9_bound_shader_valid[i] = false;
        }
    }
}

static void vmsvga3d_dxvk_d3d11_binding_cache_reset(
    VMSVGA3DDxvk *dxvk)
{
    if (dxvk == NULL) {
        return;
    }
    dxvk->d3d11_bound_blend_state = NULL;
    dxvk->d3d11_bound_blend_valid = false;
    dxvk->d3d11_bound_ds_state = NULL;
    dxvk->d3d11_bound_ds_valid = false;
    dxvk->d3d11_bound_rs_state = NULL;
    dxvk->d3d11_bound_rs_valid = false;
    memset(dxvk->d3d11_bound_shaders, 0, sizeof(dxvk->d3d11_bound_shaders));
    memset(dxvk->d3d11_bound_shader_valid, 0,
           sizeof(dxvk->d3d11_bound_shader_valid));
    dxvk->d3d11_bound_input_layout = NULL;
    dxvk->d3d11_bound_input_layout_valid = false;
    dxvk->d3d11_bound_topology_valid = false;
    memset(dxvk->d3d11_bound_samplers, 0, sizeof(dxvk->d3d11_bound_samplers));
    memset(dxvk->d3d11_bound_sampler_valid, 0,
           sizeof(dxvk->d3d11_bound_sampler_valid));
    memset(dxvk->d3d11_bound_viewports, 0, sizeof(dxvk->d3d11_bound_viewports));
    dxvk->d3d11_bound_viewport_count = 0;
    dxvk->d3d11_bound_viewports_valid = false;
    memset(dxvk->d3d11_bound_scissor_rects, 0,
           sizeof(dxvk->d3d11_bound_scissor_rects));
    dxvk->d3d11_bound_scissor_rect_count = 0;
    dxvk->d3d11_bound_scissor_rects_valid = false;

    memset(dxvk->d3d11_bound_constant_buffers, 0,
           sizeof(dxvk->d3d11_bound_constant_buffers));
    memset(dxvk->d3d11_bound_constant_buffer_valid, 0,
           sizeof(dxvk->d3d11_bound_constant_buffer_valid));
    memset(dxvk->d3d11_bound_constant_buffer_first_constant, 0,
           sizeof(dxvk->d3d11_bound_constant_buffer_first_constant));
    memset(dxvk->d3d11_bound_constant_buffer_num_constants, 0,
           sizeof(dxvk->d3d11_bound_constant_buffer_num_constants));
    memset(dxvk->d3d11_constant_buffer_start_slot, 0,
           sizeof(dxvk->d3d11_constant_buffer_start_slot));
    memset(dxvk->d3d11_constant_buffer_num_buffers, 0,
           sizeof(dxvk->d3d11_constant_buffer_num_buffers));
    memset(dxvk->d3d11_bound_vertex_buffers, 0,
           sizeof(dxvk->d3d11_bound_vertex_buffers));
    memset(dxvk->d3d11_bound_vertex_strides, 0,
           sizeof(dxvk->d3d11_bound_vertex_strides));
    memset(dxvk->d3d11_bound_vertex_offsets, 0,
           sizeof(dxvk->d3d11_bound_vertex_offsets));
    memset(dxvk->d3d11_bound_vertex_buffer_valid, 0,
           sizeof(dxvk->d3d11_bound_vertex_buffer_valid));
    dxvk->d3d11_bound_index_buffer = NULL;
    dxvk->d3d11_bound_index_format = 0;
    dxvk->d3d11_bound_index_offset = 0;
    dxvk->d3d11_bound_index_buffer_valid = false;
    memset(dxvk->d3d11_bound_rtv_surfaces, 0,
           sizeof(dxvk->d3d11_bound_rtv_surfaces));
    dxvk->d3d11_bound_dsv_surface = NULL;
    memset(dxvk->d3d11_bound_om_uav_surfaces, 0,
           sizeof(dxvk->d3d11_bound_om_uav_surfaces));
    memset(dxvk->d3d11_bound_cs_uav_surfaces, 0,
           sizeof(dxvk->d3d11_bound_cs_uav_surfaces));
    memset(dxvk->d3d11_bound_so_surfaces, 0,
           sizeof(dxvk->d3d11_bound_so_surfaces));
    memset(dxvk->d3d11_bound_srv_surfaces, 0,
           sizeof(dxvk->d3d11_bound_srv_surfaces));
    memset(dxvk->d3d11_bound_srv_high_water, 0,
           sizeof(dxvk->d3d11_bound_srv_high_water));
}

static void vmsvga3d_dxvk_d3d9_legacy_present_reset(
    VMSVGA3DDxvk *dxvk)
{
    if (dxvk == NULL) {
        return;
    }

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (dxvk->d3d9_legacy_present_staging != NULL) {
        vmsvga3d_dxvk_release(
            dxvk->d3d9_legacy_present_staging,
            VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d9_legacy_present_staging = NULL;
    }
    if (dxvk->d3d9_legacy_present_render_target != NULL) {
        vmsvga3d_dxvk_release(
            dxvk->d3d9_legacy_present_render_target,
            VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d9_legacy_present_render_target = NULL;
    }
#endif

    dxvk->d3d9_legacy_present_width = 0;
    dxvk->d3d9_legacy_present_height = 0;
    dxvk->d3d9_legacy_present_format = 0;
}

static void vmsvga3d_dxvk_guest_objects_purge(VMSVGA3DDxvk *dxvk)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    while (dxvk->d3d11_queries != NULL) {
        VMSVGA3DDxvkQuery *query = dxvk->d3d11_queries;

        dxvk->d3d11_queries = query->next;
        if (query->query != NULL) {
            vmsvga3d_dxvk_release(query->query, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        vmsvga3d_dxvk_d3d11_query_completion_reset(query);
        g_free(query);
    }
    dxvk->d3d11_pending_query_count = 0;

    while (dxvk->d3d11_states != NULL) {
        VMSVGA3DDxvkState *state = dxvk->d3d11_states;

        dxvk->d3d11_states = state->next;
        if (state->state != NULL) {
            vmsvga3d_dxvk_release(state->state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        g_free(state);
    }

    while (dxvk->d3d11_constant_buffers != NULL) {
        VMSVGA3DDxvkConstantBuffer *buffer = dxvk->d3d11_constant_buffers;

        dxvk->d3d11_constant_buffers = buffer->next;
        if (buffer->buffer != NULL) {
            vmsvga3d_dxvk_release(buffer->buffer,
                                  VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        g_free(buffer);
    }

    while (dxvk->d3d11_views != NULL) {
        VMSVGA3DDxvkView *view = dxvk->d3d11_views;

        dxvk->d3d11_views = view->next;
        if (view->view != NULL) {
            vmsvga3d_dxvk_release(view->view, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        g_free(view);
    }

    while (dxvk->d3d11_stream_outputs != NULL) {
        VMSVGA3DDxvkStreamOutput *stream_output = dxvk->d3d11_stream_outputs;

        dxvk->d3d11_stream_outputs = stream_output->next;
        g_free(stream_output);
    }

    while (dxvk->d3d11_input_layouts != NULL) {
        VMSVGA3DDxvkInputLayout *layout = dxvk->d3d11_input_layouts;

        dxvk->d3d11_input_layouts = layout->next;
        if (layout->layout != NULL) {
            vmsvga3d_dxvk_release(layout->layout, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        g_free(layout);
    }

    while (dxvk->d3d11_shaders != NULL) {
        VMSVGA3DDxvkShader *shader = dxvk->d3d11_shaders;

        dxvk->d3d11_shaders = shader->next;
        vmsvga3d_dxvk_d3d11_shader_free(dxvk, shader);
    }
    g_free(dxvk->d3d11_shader_map);
    dxvk->d3d11_shader_map = NULL;
    dxvk->d3d11_shader_map_cap = 0;
    dxvk->d3d11_shader_map_count = 0;
    dxvk->d3d11_shader_map_tombstones = 0;

    if (dxvk->d3d9_vertex_declarations != NULL) {
        g_hash_table_destroy(dxvk->d3d9_vertex_declarations);
        dxvk->d3d9_vertex_declarations = NULL;
    }

    vmsvga3d_dxvk_d3d9_legacy_present_reset(dxvk);

    while (dxvk->d3d9_queries != NULL) {
        VMSVGA3DDxvkD3D9Query *query = dxvk->d3d9_queries;

        dxvk->d3d9_queries = query->next;
        if (query->query != NULL) {
            vmsvga3d_dxvk_release(query->query,
                                  VMSVGA3D_DXVK_IDIRECT3DQUERY9_RELEASE);
        }
        g_free(query);
    }

    while (dxvk->d3d9_gb_queries != NULL) {
        VMSVGA3DDxvkD3D9GBQuery *query = dxvk->d3d9_gb_queries;

        dxvk->d3d9_gb_queries = query->next;
        if (query->query != NULL) {
            vmsvga3d_dxvk_release(query->query,
                                  VMSVGA3D_DXVK_IDIRECT3DQUERY9_RELEASE);
        }
        g_free(query);
    }
#endif

    vmsvga3d_dxvk_d3d9_binding_cache_reset(dxvk);
    vmsvga3d_dxvk_d3d11_binding_cache_reset(dxvk);
}

bool vmsvga3d_dxvk_d3d11_clear_state(VMSVGA3DDxvk *dxvk)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11ClearState clear_state = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CLEAR_STATE,
            &clear_state, sizeof(clear_state))) {
        return false;
    }

    clear_state(dxvk->d3d11_context);
    vmsvga3d_dxvk_d3d11_binding_cache_reset(dxvk);
    return true;
#else
    (void)dxvk;
    return false;
#endif
}

void vmsvga3d_dxvk_reset_guest_objects(VMSVGA3DDxvk *dxvk,
                                        bool reset_d3d11_state)
{
    if (dxvk == NULL) {
        return;
    }

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11Flush flush = NULL;
    uint32_t stage;
    uint32_t slot;

    reset_d3d11_state = reset_d3d11_state ||
                        dxvk->d3d11_queries != NULL ||
                        dxvk->d3d11_states != NULL ||
                        dxvk->d3d11_constant_buffers != NULL ||
                        dxvk->d3d11_views != NULL ||
                        dxvk->d3d11_stream_outputs != NULL ||
                        dxvk->d3d11_input_layouts != NULL ||
                        dxvk->d3d11_shaders != NULL ||
                        dxvk->d3d11_bound_index_buffer_valid;

    for (stage = 0;
         !reset_d3d11_state && stage < SVGA3D_NUM_SHADERTYPE; stage++) {
        for (slot = 0; slot < SVGA3D_DX_MAX_CONSTBUFFERS; slot++) {
            if (dxvk->d3d11_bound_constant_buffer_valid[stage][slot]) {
                reset_d3d11_state = true;
                break;
            }
        }
    }
    for (slot = 0;
         !reset_d3d11_state && slot < SVGA3D_DX_MAX_VERTEXBUFFERS; slot++) {
        if (dxvk->d3d11_bound_vertex_buffer_valid[slot]) {
            reset_d3d11_state = true;
        }
    }

    if (reset_d3d11_state && dxvk->d3d11_context != NULL) {
        VMSVGA3DDxvkD3D11ClearState clear_state = NULL;

        if (vmsvga3d_dxvk_get_method(
                dxvk->d3d11_context,
                VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CLEAR_STATE,
                &clear_state, sizeof(clear_state))) {
            clear_state(dxvk->d3d11_context);
        }
        (void)vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_FLUSH,
            &flush, sizeof(flush));
    }
#else
    (void)reset_d3d11_state;
#endif

    vmsvga3d_dxvk_guest_objects_purge(dxvk);

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (flush != NULL) {
        flush(dxvk->d3d11_context);
    }
#endif
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static void vmsvga3d_shader_cache_flush(void);
#else
static inline void vmsvga3d_shader_cache_flush(void) {}
#endif

void vmsvga3d_dxvk_destroy(VMSVGA3DDxvk *dxvk)
{
    if (dxvk == NULL) {
        return;
    }
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    dxvk->d3d11_ready = false;
    dxvk->ready = false;

    vmsvga3d_dxvk_guest_objects_purge(dxvk);
    {
        void **objects[] = {
            &dxvk->d3d11_blit_constant_buffer,
            &dxvk->d3d11_blit_vertex_shader,
            &dxvk->d3d11_blit_pixel_shader,
            &dxvk->d3d11_blit_pixel_shader_srgb,
            &dxvk->d3d11_blit_sampler_state,
            &dxvk->d3d11_blit_rasterizer_state,
            &dxvk->d3d11_blit_blend_state,
        };
        uint32_t i;

        for (i = 0; i < G_N_ELEMENTS(objects); i++) {
            if (*objects[i] != NULL) {
                vmsvga3d_dxvk_release(*objects[i], VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
                *objects[i] = NULL;
            }
        }
    }

    if (dxvk->d3d11_video_context != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_video_context,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_video_context = NULL;
    }

    if (dxvk->d3d11_video_device != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_video_device,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_video_device = NULL;
    }
    dxvk->d3d11_video_probed = false;

    if (dxvk->d3d11_context1 != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_context1,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_context1 = NULL;
    }

    if (dxvk->d3d11_context != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_context,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_context = NULL;
    }

    if (dxvk->d3d11_vk_interop_dev != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_vk_interop_dev,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_vk_interop_dev = NULL;
        dxvk->d3d11_vk_queue = NULL;
    }

    if (dxvk->d3d11_device1 != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_device1,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_device1 = NULL;
    }

    if (dxvk->d3d11_device != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d11_device,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d11_device = NULL;
    }

    if (dxvk->d3d11_library != NULL) {
        dlclose(dxvk->d3d11_library);
        dxvk->d3d11_library = NULL;
    }

    if (dxvk->d3d9_pristine_state != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d9_pristine_state,
                              VMSVGA3D_DXVK_IDIRECT3DSTATEBLOCK9_RELEASE);
        dxvk->d3d9_pristine_state = NULL;
    }

    /* Cached shaders belong to this device: drop them before it goes. */
    vmsvga3d_shader_cache_flush();

    if (dxvk->d3d9_vk_interop_dev != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d9_vk_interop_dev,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        dxvk->d3d9_vk_interop_dev = NULL;
        dxvk->d3d9_vk_queue = NULL;
    }

    if (dxvk->d3d9_device != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d9_device,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        dxvk->d3d9_device = NULL;
    }

    if (dxvk->d3d9 != NULL) {
        vmsvga3d_dxvk_release(dxvk->d3d9,
                              VMSVGA3D_DXVK_IDIRECT3D9_RELEASE);
        dxvk->d3d9 = NULL;
    }

    if (dxvk->d3d9_library != NULL) {
        dlclose(dxvk->d3d9_library);
        dxvk->d3d9_library = NULL;
    }
#endif
    vmsvga3d_dxvk_wsi_destroy(dxvk->wsi);
    dxvk->wsi = NULL;

    g_free(dxvk);
}

static bool vmsvga3d_dxvk_d3d9_check_format(
    const VMSVGA3DDxvk *dxvk, uint32_t format, uint32_t usage,
    uint32_t resource_type)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkComFunction entry;
    VMSVGA3DDxvkCheckDeviceFormat check_format = NULL;

    if (dxvk == NULL || !dxvk->ready || dxvk->d3d9 == NULL || format == 0) {
        return false;
    }

    entry = vmsvga3d_dxvk_vtable_entry(
        dxvk->d3d9, VMSVGA3D_DXVK_IDIRECT3D9_CHECK_DEVICE_FORMAT);
    memcpy(&check_format, &entry, sizeof(check_format));

    return check_format != NULL &&
           check_format(dxvk->d3d9, VMSVGA3D_DXVK_D3DADAPTER_DEFAULT,
                        VMSVGA3D_DXVK_D3DDEVTYPE_HAL,
                        VMSVGA3D_DXVK_D3DFMT_X8R8G8B8, usage, resource_type,
                        format) >= 0;
#else
    (void)dxvk;
    (void)format;
    (void)usage;
    (void)resource_type;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d9_supports_intz(const VMSVGA3DDxvk *dxvk)
{
    const uint32_t intz = VMSVGA3D_D3D9_MAKE_FOURCC('I', 'N', 'T', 'Z');

    return vmsvga3d_dxvk_d3d9_check_format(
        dxvk, intz, VMSVGA3D_DXVK_D3DUSAGE_DEPTHSTENCIL,
        VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE);
}

/* UYVY, YUY2 and A8B8G8R8 follow the supports_intz template above, but as
 * plain sampled textures (usage 0).  The answer is DXVK's own
 * CheckDeviceFormat result, so a capability is only ever reported when the
 * host really supports it.  Each is probed once and cached: -1 unknown,
 * 0 unsupported, 1 supported.  The DXVK device is fixed for the process
 * lifetime, so the cached answer cannot go stale. */
static bool vmsvga3d_dxvk_d3d9_cached_texture_format(
    const VMSVGA3DDxvk *dxvk, int *cache, uint32_t format)
{
    if (*cache < 0) {
        if (dxvk == NULL || !dxvk->ready) {
            return false;
        }
        *cache = vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, 0, VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE) ? 1 : 0;
        fprintf(stderr, "VMVGA-D3D9-CAPS format=0x%08x supported=%d\n",
                format, *cache);
    }
    return *cache == 1;
}

bool vmsvga3d_dxvk_d3d9_supports_uyvy(const VMSVGA3DDxvk *dxvk)
{
    static int cache = -1;

    return vmsvga3d_dxvk_d3d9_cached_texture_format(
        dxvk, &cache, VMSVGA3D_D3D9_MAKE_FOURCC('U', 'Y', 'V', 'Y'));
}

bool vmsvga3d_dxvk_d3d9_supports_yuy2(const VMSVGA3DDxvk *dxvk)
{
    static int cache = -1;

    return vmsvga3d_dxvk_d3d9_cached_texture_format(
        dxvk, &cache, VMSVGA3D_D3D9_MAKE_FOURCC('Y', 'U', 'Y', '2'));
}

bool vmsvga3d_dxvk_d3d9_supports_a8b8g8r8(const VMSVGA3DDxvk *dxvk)
{
    static int cache = -1;
    /* D3DFMT_A8B8G8R8 */
    return vmsvga3d_dxvk_d3d9_cached_texture_format(dxvk, &cache, 32u);
}

static bool vmsvga3d_dxvk_d3d9_check_depth_match(
    const VMSVGA3DDxvk *dxvk, uint32_t format)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkComFunction entry;
    VMSVGA3DDxvkCheckDepthStencilMatch check_match = NULL;

    if (dxvk == NULL || !dxvk->ready || dxvk->d3d9 == NULL || format == 0) {
        return false;
    }

    entry = vmsvga3d_dxvk_vtable_entry(
        dxvk->d3d9, VMSVGA3D_DXVK_IDIRECT3D9_CHECK_DEPTH_STENCIL_MATCH);
    memcpy(&check_match, &entry, sizeof(check_match));

    return check_match != NULL &&
           check_match(dxvk->d3d9, VMSVGA3D_DXVK_D3DADAPTER_DEFAULT,
                       VMSVGA3D_DXVK_D3DDEVTYPE_HAL,
                       VMSVGA3D_DXVK_D3DFMT_X8R8G8B8,
                       VMSVGA3D_DXVK_D3DFMT_X8R8G8B8, format) >= 0;
#else
    (void)dxvk;
    (void)format;
    return false;
#endif
}

static bool vmsvga3d_dxvk_d3d11_multisample_format_supported(
    const VMSVGA3DDxvk *dxvk, uint32_t format, uint32_t sample_count)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkComFunction entry;
    VMSVGA3DDxvkD3D11CheckMultisampleQualityLevels check_msaa = NULL;
    uint32_t quality_levels = 0;

    if (dxvk == NULL || !dxvk->d3d11_ready || dxvk->d3d11_device == NULL ||
        format == 0 || sample_count <= 1) {
        return false;
    }

    entry = vmsvga3d_dxvk_vtable_entry(
        dxvk->d3d11_device,
        VMSVGA3D_DXVK_ID3D11DEVICE_CHECK_MULTISAMPLE_QUALITY_LEVELS);
    memcpy(&check_msaa, &entry, sizeof(check_msaa));

    return check_msaa != NULL &&
           check_msaa(dxvk->d3d11_device, format, sample_count,
                      &quality_levels) >= 0 &&
           quality_levels != 0;
#else
    (void)dxvk;
    (void)format;
    (void)sample_count;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_supports_multisample(
    const VMSVGA3DDxvk *dxvk, uint32_t sample_count)
{
    static const uint32_t formats[] = {
          VMSVGA3D_DXVK_DXGI_FORMAT_R8G8B8A8_UNORM,
          VMSVGA3D_DXVK_DXGI_FORMAT_D24_UNORM_S8_UINT,
    };
    uint32_t i;

    for (i = 0; i < ARRAY_SIZE(formats); i++) {
        if (!vmsvga3d_dxvk_d3d11_multisample_format_supported(
                dxvk, formats[i], sample_count)) {
            return false;
        }
    }

    return true;
}

uint32_t vmsvga3d_dxvk_d3d11_max_forced_sample_count(
    VMSVGA3DDxvk *dxvk)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkComFunction entry;
    VMSVGA3DDxvkD3D11CheckFeatureSupport check_feature_support = NULL;
    VMSVGA3DDxvkD3D11FeatureDataOptions options = {0};
    int32_t result;

    if (dxvk == NULL || !dxvk->d3d11_ready ||
        dxvk->d3d11_device == NULL ||
        !vmsvga3d_dxvk_d3d11_device1_acquire(dxvk)) {
        return 0;
    }

    entry = vmsvga3d_dxvk_vtable_entry(
        dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CHECK_FEATURE_SUPPORT);
    memcpy(&check_feature_support, &entry, sizeof(check_feature_support));
    if (check_feature_support == NULL) {
        return 0;
    }

    result = check_feature_support(
        dxvk->d3d11_device, VMSVGA3D_DXVK_D3D11_FEATURE_D3D11_OPTIONS,
        &options, sizeof(options));
    if (!vmsvga3d_dxvk_succeeded(result)) {
        return 0;
    }

    /* This backend deliberately creates an FL11.0 device.  D3D11.1 allows
     * ForcedSampleCount 1 unconditionally for UAV-only rendering; when
     * UAVOnlyRenderingForcedSampleCount is present FL11.0 extends that to
     * 4 and 8.  A count of 16 is an FL11.1 guarantee, so do not advertise
     * VMware's native value of 16 on our FL11.0 device. */
    return options.uav_only_rendering_forced_sample_count ? 8u : 1u;
#else
    (void)dxvk;
    return 0;
#endif
}

static bool vmsvga3d_dxvk_d3d11_format_supports_advertised_multisample(
    const VMSVGA3DDxvk *dxvk, uint32_t format, bool include_8x)
{
    static const uint32_t sample_counts[] = {2u, 4u, 8u};
    uint32_t sample_count_limit = include_8x ? ARRAY_SIZE(sample_counts) : 2u;
    bool any_global_msaa = false;
    uint32_t i;

    for (i = 0; i < sample_count_limit; i++) {
        if (vmsvga3d_dxvk_d3d11_supports_multisample(
                dxvk, sample_counts[i])) {
            any_global_msaa = true;
            if (!vmsvga3d_dxvk_d3d11_multisample_format_supported(
                    dxvk, format, sample_counts[i])) {
                return false;
            }
        }
    }

    return any_global_msaa;
}

uint32_t vmsvga3d_dxvk_d3d11_qualify_format_caps(
    const VMSVGA3DDxvk *dxvk, uint32_t format, bool include_8x, uint32_t caps)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkComFunction entry;
    VMSVGA3DDxvkD3D11CheckFormatSupport check_format_support = NULL;
    uint32_t support = 0;

    if (caps == 0 || dxvk == NULL || !dxvk->d3d11_ready ||
        dxvk->d3d11_device == NULL || format == 0) {
        return 0;
    }

    entry = vmsvga3d_dxvk_vtable_entry(
        dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CHECK_FORMAT_SUPPORT);
    memcpy(&check_format_support, &entry, sizeof(check_format_support));
    if (check_format_support == NULL ||
        check_format_support(dxvk->d3d11_device, format, &support) < 0) {
        return 0;
    }

    /*
     * DXFMT devcap values are VMware's own compact capability masks, not
     * D3D11_FORMAT_SUPPORT bitfields.  Both DX generations start with the
     * canonical VMware mask, then remove only operations that the live D3D11
     * backend cannot perform.  Do not require TEXTURE2D for the entire format:
     * some valid VMware formats can be useful for another resource role even
     * when they are not usable as a 2D texture.
     */
    if ((caps & VMSVGA3D_DXVK_SVGA3D_DXFMT_SHADER_SAMPLE) != 0 &&
        (support & VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_SHADER_SAMPLE) == 0) {
        caps &= ~VMSVGA3D_DXVK_SVGA3D_DXFMT_SHADER_SAMPLE;
    }
    if ((caps & VMSVGA3D_DXVK_SVGA3D_DXFMT_COLOR_RENDERTARGET) != 0 &&
        (support & VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_RENDER_TARGET) == 0) {
        caps &= ~VMSVGA3D_DXVK_SVGA3D_DXFMT_COLOR_RENDERTARGET;
    }
    if ((caps & VMSVGA3D_DXVK_SVGA3D_DXFMT_DEPTH_RENDERTARGET) != 0 &&
        (support & VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_DEPTH_STENCIL) == 0) {
        caps &= ~VMSVGA3D_DXVK_SVGA3D_DXFMT_DEPTH_RENDERTARGET;
    }
    if ((caps & VMSVGA3D_DXVK_SVGA3D_DXFMT_BLENDABLE) != 0 &&
        (support & VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_BLENDABLE) == 0) {
        caps &= ~VMSVGA3D_DXVK_SVGA3D_DXFMT_BLENDABLE;
    }
    if ((caps & VMSVGA3D_DXVK_SVGA3D_DXFMT_MIPS) != 0 &&
        (support & VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_MIP) == 0) {
        caps &= ~VMSVGA3D_DXVK_SVGA3D_DXFMT_MIPS;
    }
    /* D3D11 texture arrays are Texture2D resources with ArraySize > 1;
     * CheckFormatSupport has no separate array bit.  TEXTURECUBE is a
     * different resource property and would incorrectly reject valid arrays. */
    if ((caps & VMSVGA3D_DXVK_SVGA3D_DXFMT_ARRAY) != 0 &&
        (support & VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_TEXTURE2D) == 0) {
        caps &= ~VMSVGA3D_DXVK_SVGA3D_DXFMT_ARRAY;
    }
    if ((caps & VMSVGA3D_DXVK_SVGA3D_DXFMT_VOLUME) != 0 &&
        (support & VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_TEXTURE3D) == 0) {
        caps &= ~VMSVGA3D_DXVK_SVGA3D_DXFMT_VOLUME;
    }
    if ((caps & VMSVGA3D_DXVK_SVGA3D_DXFMT_DX_VERTEX_BUFFER) != 0 &&
        (support & VMSVGA3D_DXVK_D3D11_FORMAT_SUPPORT_IA_VERTEX_BUFFER) == 0) {
        caps &= ~VMSVGA3D_DXVK_SVGA3D_DXFMT_DX_VERTEX_BUFFER;
    }

    if ((caps & VMSVGA3D_DXVK_SVGA3D_DXFMT_MULTISAMPLE) != 0 &&
        !vmsvga3d_dxvk_d3d11_format_supports_advertised_multisample(
            dxvk, format, include_8x)) {
        caps &= ~VMSVGA3D_DXVK_SVGA3D_DXFMT_MULTISAMPLE;
    }

    return caps;
#else
    (void)dxvk;
    (void)format;
    (void)include_8x;
    (void)caps;
    return 0;
#endif
}

uint32_t vmsvga3d_dxvk_d3d9_qualify_format_caps(
    const VMSVGA3DDxvk *dxvk, uint32_t format, uint32_t caps)
{
    const uint32_t resource_ops =
        SVGA3DFORMAT_OP_TEXTURE | SVGA3DFORMAT_OP_VOLUMETEXTURE |
        SVGA3DFORMAT_OP_CUBETEXTURE | SVGA3DFORMAT_OP_OFFSCREEN_RENDERTARGET |
        SVGA3DFORMAT_OP_SAME_FORMAT_RENDERTARGET |
        SVGA3DFORMAT_OP_SAME_FORMAT_UP_TO_ALPHA_RENDERTARGET |
        SVGA3DFORMAT_OP_ZSTENCIL |
        SVGA3DFORMAT_OP_ZSTENCIL_WITH_ARBITRARY_COLOR_DEPTH |
        SVGA3DFORMAT_OP_OFFSCREENPLAIN;
    const uint32_t rt_ops =
        SVGA3DFORMAT_OP_OFFSCREEN_RENDERTARGET |
        SVGA3DFORMAT_OP_SAME_FORMAT_RENDERTARGET |
        SVGA3DFORMAT_OP_SAME_FORMAT_UP_TO_ALPHA_RENDERTARGET;
    uint32_t result = caps;

    if (caps == 0 || format == 0 || dxvk == NULL || !dxvk->ready) {
        return 0;
    }

    if ((result & SVGA3DFORMAT_OP_TEXTURE) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, 0, VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE)) {
        result &= ~SVGA3DFORMAT_OP_TEXTURE;
    }

    if ((result & SVGA3DFORMAT_OP_VOLUMETEXTURE) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, 0, VMSVGA3D_DXVK_D3D9_RTYPE_VOLUMETEXTURE)) {
        result &= ~SVGA3DFORMAT_OP_VOLUMETEXTURE;
    }

    if ((result & SVGA3DFORMAT_OP_CUBETEXTURE) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, 0, VMSVGA3D_DXVK_D3D9_RTYPE_CUBETEXTURE)) {
        result &= ~SVGA3DFORMAT_OP_CUBETEXTURE;
    }

    if ((result & SVGA3DFORMAT_OP_OFFSCREENPLAIN) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, 0, VMSVGA3D_DXVK_D3D9_RTYPE_SURFACE)) {
        result &= ~SVGA3DFORMAT_OP_OFFSCREENPLAIN;
    }

    if ((result & rt_ops) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, VMSVGA3D_DXVK_D3DUSAGE_RENDERTARGET,
            VMSVGA3D_DXVK_D3D9_RTYPE_SURFACE)) {
        result &= ~rt_ops;
    }

    if ((result & SVGA3DFORMAT_OP_ZSTENCIL) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, VMSVGA3D_DXVK_D3DUSAGE_DEPTHSTENCIL,
            VMSVGA3D_DXVK_D3D9_RTYPE_SURFACE)) {
        result &= ~(SVGA3DFORMAT_OP_ZSTENCIL |
                    SVGA3DFORMAT_OP_ZSTENCIL_WITH_ARBITRARY_COLOR_DEPTH);
    } else if ((result & SVGA3DFORMAT_OP_ZSTENCIL_WITH_ARBITRARY_COLOR_DEPTH) != 0 &&
               !vmsvga3d_dxvk_d3d9_check_depth_match(dxvk, format)) {
        result &= ~SVGA3DFORMAT_OP_ZSTENCIL_WITH_ARBITRARY_COLOR_DEPTH;
    }

    if ((result & SVGA3DFORMAT_OP_SRGBREAD) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, VMSVGA3D_DXVK_D3DUSAGE_QUERY_SRGBREAD,
            VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE)) {
        result &= ~SVGA3DFORMAT_OP_SRGBREAD;
    }

    if ((result & SVGA3DFORMAT_OP_SRGBWRITE) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, VMSVGA3D_DXVK_D3DUSAGE_QUERY_SRGBWRITE,
            VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE)) {
        result &= ~SVGA3DFORMAT_OP_SRGBWRITE;
    }

    if ((result & SVGA3DFORMAT_OP_AUTOGENMIPMAP) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, VMSVGA3D_DXVK_D3DUSAGE_AUTOGENMIPMAP,
            VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE)) {
        result &= ~SVGA3DFORMAT_OP_AUTOGENMIPMAP;
    }

    if ((result & SVGA3DFORMAT_OP_VERTEXTEXTURE) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, VMSVGA3D_DXVK_D3DUSAGE_QUERY_VERTEXTEXTURE,
            VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE)) {
        result &= ~SVGA3DFORMAT_OP_VERTEXTEXTURE;
    }

    if ((result & SVGA3DFORMAT_OP_DMAP) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, VMSVGA3D_DXVK_D3DUSAGE_DMAP,
            VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE)) {
        result &= ~SVGA3DFORMAT_OP_DMAP;
    }

    if ((result & SVGA3DFORMAT_OP_BUMPMAP) != 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, VMSVGA3D_DXVK_D3DUSAGE_QUERY_LEGACYBUMPMAP,
            VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE)) {
        result &= ~SVGA3DFORMAT_OP_BUMPMAP;
    }

    if ((result & SVGA3DFORMAT_OP_TEXTURE) != 0 &&
        (result & SVGA3DFORMAT_OP_NOFILTER) == 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, VMSVGA3D_DXVK_D3DUSAGE_QUERY_FILTER,
            VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE)) {
        result |= SVGA3DFORMAT_OP_NOFILTER;
    }

    if ((result & rt_ops) != 0 && (result & SVGA3DFORMAT_OP_NOALPHABLEND) == 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, VMSVGA3D_DXVK_D3DUSAGE_QUERY_POSTPIXELSHADER_BLENDING,
            VMSVGA3D_DXVK_D3D9_RTYPE_SURFACE)) {
        result |= SVGA3DFORMAT_OP_NOALPHABLEND;
    }

    if ((result & SVGA3DFORMAT_OP_TEXTURE) != 0 &&
        (result & SVGA3DFORMAT_OP_NOTEXCOORDWRAPNORMIP) == 0 &&
        !vmsvga3d_dxvk_d3d9_check_format(
            dxvk, format, VMSVGA3D_DXVK_D3DUSAGE_QUERY_WRAPANDMIP,
            VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE)) {
        result |= SVGA3DFORMAT_OP_NOTEXCOORDWRAPNORMIP;
    }

    return (result & resource_ops) != 0 ? result : 0;
}

bool vmsvga3d_dxvk_ready(const VMSVGA3DDxvk *dxvk)
{
    return dxvk != NULL && dxvk->ready;
}

bool vmsvga3d_dxvk_d3d11_ready(const VMSVGA3DDxvk *dxvk)
{
    return dxvk != NULL && dxvk->ready && dxvk->d3d11_ready;
}

static VMSVGA3DDxvkView *vmsvga3d_dxvk_d3d11_view_find(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkViewKind kind, uint32_t cid,
    uint32_t view_id, VMSVGA3DDxvkView ***link_out)
{
    VMSVGA3DDxvkView **link;

    if (dxvk == NULL) {
        return NULL;
    }

    for (link = &dxvk->d3d11_views; *link != NULL; link = &(*link)->next) {
        VMSVGA3DDxvkView *view = *link;

        if (view->kind == kind && view->cid == cid && view->view_id == view_id) {
            if (link_out != NULL) {
                *link_out = link;
            }
            return view;
        }
    }

    return NULL;
}

static void vmsvga3d_dxvk_d3d11_view_free(VMSVGA3DDxvkView *view)
{
    if (view == NULL) {
        return;
    }
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (view->view != NULL) {
        vmsvga3d_dxvk_release(view->view, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
#endif
    g_free(view);
}

static bool vmsvga3d_dxvk_d3d11_view_destroy(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkViewKind kind, uint32_t cid,
    uint32_t view_id)
{
    VMSVGA3DDxvkView **link = NULL;
    VMSVGA3DDxvkView *view;

    if (dxvk == NULL) {
        return false;
    }

    view = vmsvga3d_dxvk_d3d11_view_find(
        dxvk, kind, cid, view_id, &link);

    if (view == NULL) {
        return true;
    }

    *link = view->next;
    vmsvga3d_dxvk_d3d11_view_free(view);

    return true;
}

static bool vmsvga3d_dxvk_d3d11_view_store(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkViewKind kind, uint32_t cid,
    uint32_t view_id, VMSVGA3DDxvkSurface *surface, void *native_view)
{
    VMSVGA3DDxvkView *view;

    if (dxvk == NULL || surface == NULL || native_view == NULL ||
        vmsvga3d_dxvk_d3d11_view_find(dxvk, kind, cid, view_id, NULL) != NULL) {
        return false;
    }

    view = g_try_new0(VMSVGA3DDxvkView, 1);
    if (view == NULL) {
        return false;
    }

    view->cid = cid;
    view->view_id = view_id;
    view->kind = kind;
    view->surface = surface;
    view->view = native_view;
    view->next = dxvk->d3d11_views;
    dxvk->d3d11_views = view;

    return true;
}

static void *vmsvga3d_dxvk_d3d11_view_object(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkViewKind kind, uint32_t cid,
    uint32_t view_id)
{
    VMSVGA3DDxvkView *view;

    if (view_id == SVGA3D_INVALID_ID) {
        return NULL;
    }

    view = vmsvga3d_dxvk_d3d11_view_find(
        dxvk, kind, cid, view_id, NULL);

    return view != NULL ? view->view : NULL;
}

void vmsvga3d_dxvk_d3d11_view_context_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid)
{
    VMSVGA3DDxvkView **link;

    if (dxvk == NULL) {
        return;
    }

    link = &dxvk->d3d11_views;

    while (*link != NULL) {
        VMSVGA3DDxvkView *view = *link;

        if (view->cid != cid) {
            link = &view->next;
            continue;
        }
        *link = view->next;
        vmsvga3d_dxvk_d3d11_view_free(view);
    }
}

static void vmsvga3d_dxvk_d3d11_present_views_destroy(
    VMSVGA3DDxvkSurface *surface)
{
    if (surface == NULL) {
        return;
    }

    if (surface->d3d11_present_srv != NULL) {
        vmsvga3d_dxvk_release(surface->d3d11_present_srv,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        surface->d3d11_present_srv = NULL;
    }
    if (surface->d3d11_present_copy_srv != NULL) {
        vmsvga3d_dxvk_release(surface->d3d11_present_copy_srv,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        surface->d3d11_present_copy_srv = NULL;
    }
    if (surface->d3d11_present_copy != NULL) {
        vmsvga3d_dxvk_release(surface->d3d11_present_copy,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        surface->d3d11_present_copy = NULL;
    }
    if (surface->d3d11_present_rtv != NULL) {
        vmsvga3d_dxvk_release(surface->d3d11_present_rtv,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        surface->d3d11_present_rtv = NULL;
    }
    surface->d3d11_present_srv_subresource = 0;
    surface->d3d11_present_srv_format = 0;
    surface->d3d11_present_copy_width = 0;
    surface->d3d11_present_copy_height = 0;
    surface->d3d11_present_copy_resource_format = 0;
    surface->d3d11_present_copy_view_format = 0;
    surface->d3d11_present_rtv_subresource = 0;
    surface->d3d11_present_rtv_format = 0;
}

static void vmsvga3d_dxvk_d3d11_view_surface_destroy(
    VMSVGA3DDxvkSurface *surface)
{
    VMSVGA3DDxvkView **link;
    VMSVGA3DDxvk *dxvk;

    if (surface == NULL || surface->owner == NULL) {
        return;
    }

    dxvk = surface->owner;
    link = &dxvk->d3d11_views;

    while (*link != NULL) {
        VMSVGA3DDxvkView *view = *link;

        if (view->surface != surface) {
            link = &view->next;
            continue;
        }
        *link = view->next;
        vmsvga3d_dxvk_d3d11_view_free(view);
    }
}

void vmsvga3d_dxvk_d3d11_surface_invalidate_views(
    VMSVGA3DDxvkSurface *surface)
{
    vmsvga3d_dxvk_d3d11_view_surface_destroy(surface);
    vmsvga3d_dxvk_d3d11_present_views_destroy(surface);
}

void vmsvga3d_dxvk_d3d11_surface_visit_views(
    VMSVGA3DDxvkSurface *surface, VMSVGA3DDxvkSurfaceViewVisitor visitor,
    void *opaque)
{
    VMSVGA3DDxvkView *view;

    if (surface == NULL || surface->owner == NULL || visitor == NULL) {
        return;
    }

    for (view = surface->owner->d3d11_views; view != NULL; view = view->next) {
        if (view->surface == surface) {
            visitor(opaque, view->kind, view->cid, view->view_id);
        }
    }
}

bool vmsvga3d_dxvk_d3d11_surface_resident(
    const VMSVGA3DDxvkSurface *surface)
{
    return surface != NULL && surface->d3d11_resident;
}

bool vmsvga3d_dxvk_d3d11_surface_gpu_dirty(
    const VMSVGA3DDxvkSurface *surface)
{
    return surface != NULL && surface->d3d11_resident &&
           surface->d3d11_gpu_dirty;
}

void vmsvga3d_dxvk_d3d11_surface_set_gpu_dirty(
    VMSVGA3DDxvkSurface *surface, bool dirty)
{
    if (surface != NULL && surface->d3d11_resident) {
        surface->d3d11_gpu_dirty = dirty;
        surface->d3d11_gpu_dirty_mask = dirty ? UINT64_MAX : 0u;
        surface->d3d11_gpu_dirty_overflow = dirty;
    }
}

bool vmsvga3d_dxvk_d3d11_surface_subresource_gpu_dirty(
    const VMSVGA3DDxvkSurface *surface, uint32_t subresource)
{
    if (surface == NULL || !surface->d3d11_resident ||
        !surface->d3d11_gpu_dirty) {
        return false;
    }
    if (subresource < 64u) {
        return (surface->d3d11_gpu_dirty_mask &
                (UINT64_C(1) << subresource)) != 0;
    }
    return surface->d3d11_gpu_dirty_overflow;
}

void vmsvga3d_dxvk_d3d11_surface_set_subresource_gpu_dirty(
    VMSVGA3DDxvkSurface *surface, uint32_t subresource,
    uint32_t total_subresources, bool dirty)
{
    if (surface == NULL || !surface->d3d11_resident) {
        return;
    }
    if (dirty) {
        surface->d3d11_gpu_dirty = true;
        if (subresource < 64u) {
            surface->d3d11_gpu_dirty_mask |= (UINT64_C(1) << subresource);
        } else {
            surface->d3d11_gpu_dirty_overflow = true;
        }
        return;
    }
    if (subresource < 64u) {
        surface->d3d11_gpu_dirty_mask &= ~(UINT64_C(1) << subresource);
    } else if (total_subresources <= 65u) {
        surface->d3d11_gpu_dirty_overflow = false;
    }
    if (total_subresources == 0u) {
        total_subresources = 1u;
    }
    if (total_subresources <= 64u) {
        uint64_t valid_mask = total_subresources == 64u
                                  ? UINT64_MAX
                                  : ((UINT64_C(1) << total_subresources) - 1u);
        surface->d3d11_gpu_dirty_mask &= valid_mask;
        surface->d3d11_gpu_dirty_overflow = false;
        surface->d3d11_gpu_dirty = (surface->d3d11_gpu_dirty_mask != 0);
    } else {
        surface->d3d11_gpu_dirty =
            (surface->d3d11_gpu_dirty_mask != 0) ||
            surface->d3d11_gpu_dirty_overflow;
    }
}

bool vmsvga3d_dxvk_d3d9_surface_resident(
    const VMSVGA3DDxvkSurface *surface)
{
    return surface != NULL && surface->d3d9_resident;
}

bool vmsvga3d_dxvk_cross_api_gpu_sync_enabled(void)
{
#if defined(__APPLE__)
    return vmsvga_metal_cross_api_sync_enabled();
#else
    return false;
#endif
}

VMSVGA3DDxvkActiveBackend vmsvga3d_dxvk_surface_authoritative_backend(
    const VMSVGA3DDxvkSurface *surface, bool prefer_d3d11)
{
    if (surface == NULL) {
        return VMSVGA3D_DXVK_BACKEND_NONE;
    }
    if (surface->d3d9_resident && surface->d3d11_resident) {
        switch (surface->gpu_auth) {
        case VMSVGA3D_DXVK_AUTH_D3D9:
            return VMSVGA3D_DXVK_BACKEND_D3D9;
        case VMSVGA3D_DXVK_AUTH_D3D11:
            return VMSVGA3D_DXVK_BACKEND_D3D11;
        case VMSVGA3D_DXVK_AUTH_BOTH:
        default:
            return prefer_d3d11 ? VMSVGA3D_DXVK_BACKEND_D3D11
                                : VMSVGA3D_DXVK_BACKEND_D3D9;
        }
    }
    if (surface->d3d11_resident) {
        return VMSVGA3D_DXVK_BACKEND_D3D11;
    }
    if (surface->d3d9_resident) {
        return VMSVGA3D_DXVK_BACKEND_D3D9;
    }
    return VMSVGA3D_DXVK_BACKEND_NONE;
}

bool vmsvga3d_dxvk_surface_needs_d3d11_to_d3d9_sync(
    const VMSVGA3DDxvkSurface *surface)
{
    if (surface == NULL || !surface->d3d11_resident) {
        return false;
    }
    if (!surface->d3d9_resident) {
        return true;
    }
    return surface->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D11;
}

bool vmsvga3d_dxvk_surface_needs_d3d9_to_d3d11_sync(
    const VMSVGA3DDxvkSurface *surface)
{
    if (surface == NULL || !surface->d3d9_resident) {
        return false;
    }
    if (!surface->d3d11_resident) {
        return true;
    }
    return surface->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9;
}

static void vmsvga3d_dxvk_surface_update_co_residency(
    VMSVGA3DDxvkSurface *surface)
{
    bool both;

    if (surface == NULL) {
        return;
    }
    both = surface->d3d9_resident && surface->d3d11_resident;
    if (both && !surface->co_resident_counted) {
        surface->co_resident_counted = true;
        if (surface->owner != NULL) {
            surface->owner->co_resident_count++;
        }
    } else if (!both && surface->co_resident_counted) {
        surface->co_resident_counted = false;
        if (surface->owner != NULL && surface->owner->co_resident_count > 0) {
            surface->owner->co_resident_count--;
        }
    }
}

static inline void vmsvga3d_dxvk_mark_d3d9_write(VMSVGA3DDxvkSurface *surface)
{
    if (surface != NULL && surface->d3d9_resident) {
        surface->gpu_auth = VMSVGA3D_DXVK_AUTH_D3D9;
    }
}

static inline void vmsvga3d_dxvk_mark_d3d11_write(VMSVGA3DDxvkSurface *surface)
{
    if (surface != NULL && surface->d3d11_resident) {
        surface->gpu_auth = VMSVGA3D_DXVK_AUTH_D3D11;
        surface->d3d11_gpu_dirty = true;
        surface->d3d11_gpu_dirty_mask = UINT64_MAX;
        surface->d3d11_gpu_dirty_overflow = true;
    }
}

static inline void vmsvga3d_dxvk_mark_d3d11_subresource_write(
    VMSVGA3DDxvkSurface *surface, uint32_t subresource)
{
    if (surface != NULL && surface->d3d11_resident) {
        surface->gpu_auth = VMSVGA3D_DXVK_AUTH_D3D11;
        surface->d3d11_gpu_dirty = true;
        if (subresource < 64u) {
            surface->d3d11_gpu_dirty_mask |= (UINT64_C(1) << subresource);
        } else {
            surface->d3d11_gpu_dirty_overflow = true;
        }
    }
}

static void vmsvga3d_dxvk_d3d9_sync_bound_before_draw(VMSVGA3DDxvk *dxvk)
{
    uint32_t i;

    if (dxvk == NULL || dxvk->co_resident_count == 0) {
        return;
    }
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d9_bound_texture_surfaces); i++) {
        VMSVGA3DDxvkSurface *surf = dxvk->d3d9_bound_texture_surfaces[i];

        if (surf != NULL && surf->d3d9_resident && surf->d3d11_resident &&
            surf->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D11) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d11_to_d3d9(dxvk, surf);
        }
    }
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d9_bound_render_targets); i++) {
        VMSVGA3DDxvkSurface *surf = dxvk->d3d9_bound_render_targets[i];

        if (surf != NULL && surf->d3d9_resident && surf->d3d11_resident &&
            surf->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D11) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d11_to_d3d9(dxvk, surf);
        }
    }
    if (dxvk->d3d9_bound_depth_stencil != NULL &&
        dxvk->d3d9_bound_depth_stencil->d3d9_resident &&
        dxvk->d3d9_bound_depth_stencil->d3d11_resident &&
        dxvk->d3d9_bound_depth_stencil->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D11) {
        (void)vmsvga3d_dxvk_cross_api_sync_d3d11_to_d3d9(
            dxvk, dxvk->d3d9_bound_depth_stencil);
    }
}

static void vmsvga3d_dxvk_d3d9_mark_bound_targets_dirty(VMSVGA3DDxvk *dxvk)
{
    uint32_t i;

    if (dxvk == NULL) {
        return;
    }
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d9_bound_render_targets); i++) {
        vmsvga3d_dxvk_mark_d3d9_write(dxvk->d3d9_bound_render_targets[i]);
    }
    vmsvga3d_dxvk_mark_d3d9_write(dxvk->d3d9_bound_depth_stencil);
}

static void vmsvga3d_dxvk_d3d11_sync_bound_before_draw(VMSVGA3DDxvk *dxvk,
                                                       bool compute)
{
    uint32_t i;
    uint32_t stage;

    if (dxvk == NULL || dxvk->co_resident_count == 0) {
        return;
    }
    if (compute) {
        for (i = 0; i < G_N_ELEMENTS(dxvk->d3d11_bound_cs_uav_surfaces); i++) {
            VMSVGA3DDxvkSurface *surf = dxvk->d3d11_bound_cs_uav_surfaces[i];

            if (surf != NULL && surf->d3d9_resident && surf->d3d11_resident &&
                surf->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
                (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, surf);
            }
        }
        for (i = 0; i < dxvk->d3d11_bound_srv_high_water[5]; i++) {
            VMSVGA3DDxvkSurface *surf = dxvk->d3d11_bound_srv_surfaces[5][i];

            if (surf != NULL && surf->d3d9_resident && surf->d3d11_resident &&
                surf->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
                (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, surf);
            }
        }
        return;
    }
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d11_bound_rtv_surfaces); i++) {
        VMSVGA3DDxvkSurface *surf = dxvk->d3d11_bound_rtv_surfaces[i];

        if (surf != NULL && surf->d3d9_resident && surf->d3d11_resident &&
            surf->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, surf);
        }
    }
    if (dxvk->d3d11_bound_dsv_surface != NULL &&
        dxvk->d3d11_bound_dsv_surface->d3d9_resident &&
        dxvk->d3d11_bound_dsv_surface->d3d11_resident &&
        dxvk->d3d11_bound_dsv_surface->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
        (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(
            dxvk, dxvk->d3d11_bound_dsv_surface);
    }
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d11_bound_om_uav_surfaces); i++) {
        VMSVGA3DDxvkSurface *surf = dxvk->d3d11_bound_om_uav_surfaces[i];

        if (surf != NULL && surf->d3d9_resident && surf->d3d11_resident &&
            surf->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, surf);
        }
    }
    for (stage = 0; stage < 5u; stage++) {
        uint32_t limit = dxvk->d3d11_bound_srv_high_water[stage];

        for (i = 0; i < limit; i++) {
            VMSVGA3DDxvkSurface *surf = dxvk->d3d11_bound_srv_surfaces[stage][i];

            if (surf != NULL && surf->d3d9_resident && surf->d3d11_resident &&
                surf->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
                (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, surf);
            }
        }
    }
}

static void vmsvga3d_dxvk_d3d11_mark_bound_targets_dirty(VMSVGA3DDxvk *dxvk,
                                                         bool compute)
{
    uint32_t i;

    if (dxvk == NULL) {
        return;
    }
    if (compute) {
        for (i = 0; i < G_N_ELEMENTS(dxvk->d3d11_bound_cs_uav_surfaces); i++) {
            vmsvga3d_dxvk_mark_d3d11_write(dxvk->d3d11_bound_cs_uav_surfaces[i]);
        }
        return;
    }
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d11_bound_rtv_surfaces); i++) {
        vmsvga3d_dxvk_mark_d3d11_write(dxvk->d3d11_bound_rtv_surfaces[i]);
    }
    vmsvga3d_dxvk_mark_d3d11_write(dxvk->d3d11_bound_dsv_surface);
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d11_bound_om_uav_surfaces); i++) {
        vmsvga3d_dxvk_mark_d3d11_write(dxvk->d3d11_bound_om_uav_surfaces[i]);
    }
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d11_bound_so_surfaces); i++) {
        vmsvga3d_dxvk_mark_d3d11_write(dxvk->d3d11_bound_so_surfaces[i]);
    }
}

uint32_t vmsvga3d_dxvk_d3d11_surface_native_format(
    const VMSVGA3DDxvkSurface *surface)
{
    if (surface == NULL || !surface->d3d11_resident) {
        return 0;
    }

    return surface->d3d11_desc.format;
}

VMSVGA3DDxvkSurface *vmsvga3d_dxvk_surface_create(VMSVGA3DDxvk *dxvk,
                                                    uint32_t sid)
{
    VMSVGA3DDxvkSurface *surface;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return NULL;
    }

    surface = g_try_new0(VMSVGA3DDxvkSurface, 1);
    if (surface == NULL) {
        return NULL;
    }

    surface->sid = sid;
    surface->owner = dxvk;
    surface->d3d9_resource_type = VMSVGA3D_D3D9_HOST_RESOURCE_NONE;

    return surface;
}

static void vmsvga3d_dxvk_d3d9_binding_cache_invalidate_surface(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface)
{
    void *resource;
    uint32_t i;

    if (dxvk == NULL || surface == NULL || surface->d3d9_resource == NULL) {
        return;
    }

    resource = surface->d3d9_resource;
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d9_bound_stream_sources); i++) {
        if (dxvk->d3d9_bound_stream_source_valid[i] &&
            dxvk->d3d9_bound_stream_sources[i] == resource) {
            dxvk->d3d9_bound_stream_sources[i] = NULL;
            dxvk->d3d9_bound_stream_offsets[i] = 0;
            dxvk->d3d9_bound_stream_strides[i] = 0;
            dxvk->d3d9_bound_stream_source_valid[i] = false;
        }
    }

    if (dxvk->d3d9_bound_index_buffer_valid &&
        dxvk->d3d9_bound_index_buffer == resource) {
        dxvk->d3d9_bound_index_buffer = NULL;
        dxvk->d3d9_bound_index_buffer_valid = false;
    }
}

static void vmsvga3d_dxvk_d3d9_target_cache_invalidate(
    VMSVGA3DDxvk *dxvk)
{
    if (dxvk == NULL) {
        return;
    }

    memset(dxvk->d3d9_bound_render_targets, 0,
           sizeof(dxvk->d3d9_bound_render_targets));
    memset(dxvk->d3d9_bound_render_target_levels, 0,
           sizeof(dxvk->d3d9_bound_render_target_levels));
    memset(dxvk->d3d9_bound_render_target_valid, 0,
           sizeof(dxvk->d3d9_bound_render_target_valid));
    dxvk->d3d9_bound_depth_stencil = NULL;
    dxvk->d3d9_bound_depth_stencil_level = 0;
    dxvk->d3d9_bound_depth_stencil_valid = false;
}

static void vmsvga3d_dxvk_d3d9_target_cache_invalidate_surface(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface)
{
    uint32_t i;

    if (dxvk == NULL || surface == NULL) {
        return;
    }

    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d9_bound_render_targets); i++) {
        if (dxvk->d3d9_bound_render_targets[i] == surface) {
            dxvk->d3d9_bound_render_targets[i] = NULL;
            dxvk->d3d9_bound_render_target_levels[i] = 0;
            dxvk->d3d9_bound_render_target_valid[i] = false;
        }
    }

    if (dxvk->d3d9_bound_depth_stencil == surface) {
        dxvk->d3d9_bound_depth_stencil = NULL;
        dxvk->d3d9_bound_depth_stencil_level = 0;
        dxvk->d3d9_bound_depth_stencil_valid = false;
    }

    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d9_bound_textures); i++) {
        if (dxvk->d3d9_bound_texture_surfaces[i] == surface ||
            (surface->d3d9_resource != NULL &&
             dxvk->d3d9_bound_texture_valid[i] &&
             dxvk->d3d9_bound_textures[i] == surface->d3d9_resource)) {
            dxvk->d3d9_bound_textures[i] = NULL;
            dxvk->d3d9_bound_texture_surfaces[i] = NULL;
            dxvk->d3d9_bound_texture_valid[i] = false;
        }
    }
}

static void vmsvga3d_dxvk_d3d11_binding_cache_invalidate_surface(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface)
{
    uint32_t i;
    uint32_t stage;

    if (dxvk == NULL || surface == NULL) {
        return;
    }

    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d11_bound_rtv_surfaces); i++) {
        if (dxvk->d3d11_bound_rtv_surfaces[i] == surface) {
            dxvk->d3d11_bound_rtv_surfaces[i] = NULL;
        }
    }
    if (dxvk->d3d11_bound_dsv_surface == surface) {
        dxvk->d3d11_bound_dsv_surface = NULL;
    }
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d11_bound_om_uav_surfaces); i++) {
        if (dxvk->d3d11_bound_om_uav_surfaces[i] == surface) {
            dxvk->d3d11_bound_om_uav_surfaces[i] = NULL;
        }
    }
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d11_bound_cs_uav_surfaces); i++) {
        if (dxvk->d3d11_bound_cs_uav_surfaces[i] == surface) {
            dxvk->d3d11_bound_cs_uav_surfaces[i] = NULL;
        }
    }
    for (i = 0; i < G_N_ELEMENTS(dxvk->d3d11_bound_so_surfaces); i++) {
        if (dxvk->d3d11_bound_so_surfaces[i] == surface) {
            dxvk->d3d11_bound_so_surfaces[i] = NULL;
        }
    }
    for (stage = 0; stage < SVGA3D_NUM_SHADERTYPE; stage++) {
        uint32_t limit = dxvk->d3d11_bound_srv_high_water[stage];

        for (i = 0; i < limit; i++) {
            if (dxvk->d3d11_bound_srv_surfaces[stage][i] == surface) {
                dxvk->d3d11_bound_srv_surfaces[stage][i] = NULL;
            }
        }
    }
}

static void vmsvga3d_dxvk_screen_readback_slot_release_d3d9(
    VMSVGA3DDxvkScreenReadbackSlot *slot)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (slot == NULL) {
        return;
    }
    if (slot->query != NULL) {
        vmsvga3d_dxvk_release(slot->query,
                              VMSVGA3D_DXVK_IDIRECT3DQUERY9_RELEASE);
    }
    if (slot->staging != NULL) {
        vmsvga3d_dxvk_release(slot->staging,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }
    if (slot->render_target != NULL) {
        vmsvga3d_dxvk_release(slot->render_target,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }
    memset(slot, 0, sizeof(*slot));
#else
    (void)slot;
#endif
}

static void vmsvga3d_dxvk_screen_readback_slot_release_d3d11(
    VMSVGA3DDxvkScreenReadbackSlot *slot)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (slot == NULL) {
        return;
    }
    if (slot->query != NULL) {
        vmsvga3d_dxvk_release(slot->query, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (slot->staging != NULL) {
        vmsvga3d_dxvk_release(slot->staging, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    memset(slot, 0, sizeof(*slot));
#else
    (void)slot;
#endif
}

void vmsvga3d_dxvk_screen_readback_discard(VMSVGA3DDxvkSurface *surface)
{
    uint32_t i;

    if (surface == NULL) {
        return;
    }
    for (i = 0; i < VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS; i++) {
        vmsvga3d_dxvk_screen_readback_slot_release_d3d9(
            &surface->d3d9_screen_readback[i]);
        vmsvga3d_dxvk_screen_readback_slot_release_d3d11(
            &surface->d3d11_screen_readback[i]);
    }
    surface->d3d9_screen_readback_sequence = 0;
    surface->d3d11_screen_readback_sequence = 0;
}

static void vmsvga3d_dxvk_surface_evict_d3d9(
    VMSVGA3DDxvkSurface *surface)
{
    if (surface == NULL) {
        return;
    }

    vmsvga3d_dxvk_d3d9_binding_cache_invalidate_surface(
        surface->owner, surface);
    vmsvga3d_dxvk_d3d9_target_cache_invalidate_surface(
        surface->owner, surface);

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    {
        uint32_t i;
        for (i = 0; i < VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS; i++) {
            vmsvga3d_dxvk_screen_readback_slot_release_d3d9(
                &surface->d3d9_screen_readback[i]);
        }
        surface->d3d9_screen_readback_sequence = 0;
    }
    if (surface->d3d9_readback_staging != NULL) {
        vmsvga3d_dxvk_release(surface->d3d9_readback_staging,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        surface->d3d9_readback_staging = NULL;
    }

    if (surface->d3d9_readback_render_target != NULL) {
        vmsvga3d_dxvk_release(surface->d3d9_readback_render_target,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        surface->d3d9_readback_render_target = NULL;
    }

    if (surface->d3d9_bounce != NULL) {
        vmsvga3d_dxvk_release(surface->d3d9_bounce,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        surface->d3d9_bounce = NULL;
    }

    if (surface->d3d9_resource != NULL) {
        vmsvga3d_dxvk_release(surface->d3d9_resource,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        surface->d3d9_resource = NULL;
    }
#endif
    surface->d3d9_resource_type = VMSVGA3D_D3D9_HOST_RESOURCE_NONE;
    surface->d3d9_usage = 0;
    surface->d3d9_format = 0;
    surface->d3d9_length = 0;
    surface->d3d9_levels = 0;
    surface->d3d9_readback_width = 0;
    surface->d3d9_readback_height = 0;
    surface->d3d9_resident = false;
    surface->d3d9_has_bounce = false;
    surface->gpu_auth = surface->d3d11_resident ? VMSVGA3D_DXVK_AUTH_D3D11
                                                : VMSVGA3D_DXVK_AUTH_NONE;
    vmsvga3d_dxvk_surface_update_co_residency(surface);
}

static void vmsvga3d_dxvk_surface_evict_d3d11(
    VMSVGA3DDxvkSurface *surface)
{
    if (surface == NULL) {
        return;
    }

    vmsvga3d_dxvk_d3d11_binding_cache_invalidate_surface(
        surface->owner, surface);
    vmsvga3d_dxvk_d3d11_view_surface_destroy(surface);
    vmsvga3d_dxvk_d3d11_present_views_destroy(surface);
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    {
        uint32_t i;
        for (i = 0; i < VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS; i++) {
            vmsvga3d_dxvk_screen_readback_slot_release_d3d11(
                &surface->d3d11_screen_readback[i]);
        }
        surface->d3d11_screen_readback_sequence = 0;
    }
    if (surface->d3d11_readback_staging_2d != NULL) {
        vmsvga3d_dxvk_release(surface->d3d11_readback_staging_2d,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        surface->d3d11_readback_staging_2d = NULL;
    }
    if (surface->d3d11_resource != NULL) {
        vmsvga3d_dxvk_release(surface->d3d11_resource,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        surface->d3d11_resource = NULL;
    }
#endif
    surface->d3d11_readback_staging_width = 0;
    surface->d3d11_readback_staging_height = 0;
    surface->d3d11_readback_staging_format = 0;
    memset(&surface->d3d11_desc, 0, sizeof(surface->d3d11_desc));
    surface->d3d11_resident = false;
    surface->d3d11_gpu_dirty = false;
    surface->d3d11_gpu_dirty_mask = 0;
    surface->d3d11_gpu_dirty_overflow = false;
    surface->gpu_auth = surface->d3d9_resident ? VMSVGA3D_DXVK_AUTH_D3D9
                                               : VMSVGA3D_DXVK_AUTH_NONE;
    vmsvga3d_dxvk_surface_update_co_residency(surface);
}

void vmsvga3d_dxvk_surface_evict_d3d9_only(VMSVGA3DDxvkSurface *surface)
{
    vmsvga3d_dxvk_surface_evict_d3d9(surface);
}

void vmsvga3d_dxvk_surface_evict(VMSVGA3DDxvkSurface *surface)
{
    vmsvga3d_dxvk_surface_evict_d3d9(surface);
    vmsvga3d_dxvk_surface_evict_d3d11(surface);
}

void vmsvga3d_dxvk_surface_set_renderer(VMSVGA3DDxvkSurface *surface,
                                        VMSVGA3DDxvk *dxvk)
{
    if (surface == NULL) {
        return;
    }
    if (surface->co_resident_counted && surface->owner != dxvk) {
        if (surface->owner != NULL && surface->owner->co_resident_count > 0) {
            surface->owner->co_resident_count--;
        }
        if (dxvk != NULL) {
            dxvk->co_resident_count++;
        }
    }
    surface->owner = dxvk;
}

void vmsvga3d_dxvk_surface_destroy(VMSVGA3DDxvkSurface *surface)
{
    vmsvga3d_dxvk_surface_evict(surface);
    g_free(surface);
}

bool vmsvga3d_dxvk_surface_info(
    const VMSVGA3DDxvkSurface *surface,
    struct vmsvga3d_d3d9_transfer_surface_s *info)
{
    if (surface == NULL || info == NULL) {
        return false;
    }

    info->resource_type = surface->d3d9_resource_type;
    info->usage = surface->d3d9_usage;
    info->format = surface->d3d9_format;
    info->resident = surface->d3d9_resident;
    info->has_bounce = surface->d3d9_has_bounce;

    return true;
}

bool vmsvga3d_dxvk_d3d9_buffer_compatible(
    const VMSVGA3DDxvkSurface *surface, bool index_buffer,
    uint32_t length, uint32_t format)
{
    if (surface == NULL || !surface->d3d9_resident ||
        surface->d3d9_resource == NULL ||
        vmsvga3d_dxvk_surface_needs_d3d11_to_d3d9_sync(surface) ||
        surface->d3d9_length != length) {
        return false;
    }

    if (index_buffer) {
        return surface->d3d9_resource_type ==
                   VMSVGA3D_D3D9_HOST_RESOURCE_INDEX_BUFFER &&
               surface->d3d9_format == format;
    }

    return surface->d3d9_resource_type ==
           VMSVGA3D_D3D9_HOST_RESOURCE_VERTEX_BUFFER;
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_surface_plan_compatible(
    const VMSVGA3DDxvkSurface *surface,
    const VMSVGA3DD3D9ResourcePlan *plan)
{
    if (surface == NULL || plan == NULL || !surface->d3d9_resident ||
        surface->d3d9_resource == NULL) {
        return false;
    }

    switch (plan->use) {
    case VMSVGA3D_D3D9_RESOURCE_USE_TEXTURE:
        switch (plan->primary.resource_type) {
        case VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE:
            return surface->d3d9_resource_type ==
                   VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE;
        case VMSVGA3D_DXVK_D3D9_RTYPE_CUBETEXTURE:
            return surface->d3d9_resource_type ==
                   VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE;
        case VMSVGA3D_DXVK_D3D9_RTYPE_VOLUMETEXTURE:
            return surface->d3d9_resource_type ==
                   VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE;
        default:
            return false;
        }
    case VMSVGA3D_D3D9_RESOURCE_USE_COLOR_TARGET:
        return (surface->d3d9_resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE ||
                surface->d3d9_resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE) &&
               (surface->d3d9_usage & VMSVGA3D_DXVK_D3DUSAGE_RENDERTARGET) != 0;
    case VMSVGA3D_D3D9_RESOURCE_USE_DEPTH_TARGET:
        if (plan->primary.resource_type == VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE) {
            if (surface->d3d9_resource_type ==
                    VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE &&
                surface->d3d9_format == plan->primary.format &&
                (surface->d3d9_usage &
                 VMSVGA3D_DXVK_D3DUSAGE_DEPTHSTENCIL) != 0) {
                return true;
            }
            return plan->has_surface_fallback &&
                   plan->surface_fallback.valid &&
                   surface->d3d9_resource_type ==
                       VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE &&
                   surface->d3d9_format == plan->surface_fallback.format &&
                   (surface->d3d9_usage &
                    VMSVGA3D_DXVK_D3DUSAGE_DEPTHSTENCIL) != 0;
        }
        if (plan->primary.resource_type == VMSVGA3D_DXVK_D3D9_RTYPE_SURFACE) {
            return surface->d3d9_resource_type ==
                       VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE &&
                   surface->d3d9_format == plan->primary.format &&
                   (surface->d3d9_usage &
                    VMSVGA3D_DXVK_D3DUSAGE_DEPTHSTENCIL) != 0;
        }
        return false;
    case VMSVGA3D_D3D9_RESOURCE_USE_VERTEX_BUFFER:
        return surface->d3d9_resource_type ==
                   VMSVGA3D_D3D9_HOST_RESOURCE_VERTEX_BUFFER &&
               surface->d3d9_length == plan->primary.length;
    case VMSVGA3D_D3D9_RESOURCE_USE_INDEX_BUFFER:
        return surface->d3d9_resource_type ==
                   VMSVGA3D_D3D9_HOST_RESOURCE_INDEX_BUFFER &&
               surface->d3d9_length == plan->primary.length &&
               surface->d3d9_format == plan->primary.format;
    default:
        return false;
    }
}

static void vmsvga3d_dxvk_trace_d3d9_create_failure(
    const char *operation, const VMSVGA3DDxvkSurface *surface,
    const VMSVGA3DD3D9CreateDesc *desc, int32_t result)
{
    if (operation == NULL || surface == NULL || desc == NULL) {
        return;
    }

    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "D3D9-DXVK result=FAIL operation=%s sid=%u resource=%u "
        "size=%ux%ux%u levels=%u length=%u format=%u usage=0x%08x pool=%u "
        "samples=%u quality=%u hr=0x%08x",
        operation, surface->sid, desc->resource_type, desc->width, desc->height,
        desc->depth, desc->levels, desc->length, desc->format, desc->usage,
        desc->pool, desc->multisample_type, desc->multisample_quality,
        (uint32_t)result);
}
#endif

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_is_depth_texture_format(uint32_t fmt)
{
    return fmt == VMSVGA3D_D3D9_MAKE_FOURCC('I', 'N', 'T', 'Z') ||
           fmt == 71u /* D3DFMT_D32 */ ||
           fmt == 75u /* D3DFMT_D24S8 */ ||
           fmt == 77u /* D3DFMT_D24X8 */ ||
           fmt == 80u /* D3DFMT_D16 */;
}

static bool vmsvga3d_dxvk_create_depth_surface(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface,
    const VMSVGA3DD3D9CreateDesc *desc, void **depth_surface)
{
    VMSVGA3DDxvkCreateDepthStencilSurface create_depth_stencil = NULL;
    int32_t result;

    if (dxvk == NULL || surface == NULL || desc == NULL || depth_surface == NULL ||
        !desc->valid ||
        desc->resource_type != VMSVGA3D_DXVK_D3D9_RTYPE_SURFACE ||
        (desc->usage & VMSVGA3D_DXVK_D3DUSAGE_DEPTHSTENCIL) == 0 ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_DEPTH_STENCIL_SURFACE,
            &create_depth_stencil, sizeof(create_depth_stencil))) {
        return false;
    }

    *depth_surface = NULL;
    result = create_depth_stencil(
        dxvk->d3d9_device, desc->width, desc->height, desc->format,
        desc->multisample_type, desc->multisample_quality, desc->discard,
        depth_surface, NULL);
    if (!vmsvga3d_dxvk_succeeded(result) || *depth_surface == NULL) {
        vmsvga3d_dxvk_trace_d3d9_create_failure(
            "CreateDepthStencilSurface", surface, desc, result);
        *depth_surface = NULL;
        return false;
    }

    return true;
}
#endif

bool vmsvga3d_dxvk_surface_materialize(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface,
    const struct vmsvga3d_d3d9_resource_plan_s *plan)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkCreateTexture create_texture = NULL;
    VMSVGA3DDxvkCreateVolumeTexture create_volume_texture = NULL;
    VMSVGA3DDxvkCreateCubeTexture create_cube_texture = NULL;
    VMSVGA3DDxvkCreateVertexBuffer create_vertex_buffer = NULL;
    VMSVGA3DDxvkCreateIndexBuffer create_index_buffer = NULL;
    VMSVGA3DDxvkCreateRenderTarget create_render_target = NULL;
    VMSVGA3DDxvkCreateOffscreenPlainSurface create_offscreen = NULL;
    const VMSVGA3DD3D9ResourcePlan *resource_plan = plan;
    const VMSVGA3DD3D9CreateDesc *primary_desc;
    void *primary = NULL;
    void *bounce = NULL;
    bool used_surface_fallback = false;
    int32_t result = -1;

    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL || resource_plan == NULL ||
        !resource_plan->primary.valid) {
        return false;
    }

    if ((resource_plan->primary.resource_type ==
             VMSVGA3D_DXVK_D3D9_RTYPE_VERTEX_BUFFER ||
         resource_plan->primary.resource_type ==
             VMSVGA3D_DXVK_D3D9_RTYPE_INDEX_BUFFER) &&
        resource_plan->primary.length == 0) {
        return false;
    }

    if (resource_plan->primary.resource_type !=
            VMSVGA3D_DXVK_D3D9_RTYPE_VERTEX_BUFFER &&
        resource_plan->primary.resource_type !=
            VMSVGA3D_DXVK_D3D9_RTYPE_INDEX_BUFFER &&
        (resource_plan->primary.width == 0 ||
         resource_plan->primary.height == 0)) {
        return false;
    }

    if (vmsvga3d_dxvk_surface_plan_compatible(surface, resource_plan)) {
        return true;
    }

    if (surface->d3d9_resident) {
        vmsvga3d_dxvk_surface_evict_d3d9(surface);
    }

    primary_desc = &resource_plan->primary;
    if (primary_desc->resource_type == VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE) {
        bool direct_lock_texture =
            resource_plan->stencil_as_texture && !resource_plan->has_bounce &&
            vmsvga3d_dxvk_is_depth_texture_format(primary_desc->format) &&
            (primary_desc->usage & VMSVGA3D_DXVK_D3DUSAGE_DEPTHSTENCIL) != 0;
        bool bounce_valid =
            resource_plan->has_bounce && resource_plan->bounce.valid &&
            resource_plan->bounce.resource_type ==
                VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE &&
            resource_plan->bounce.levels == primary_desc->levels &&
            resource_plan->bounce.width == primary_desc->width &&
            resource_plan->bounce.height == primary_desc->height &&
            resource_plan->bounce.format == primary_desc->format;
        bool texture_valid =
            primary_desc->levels != 0 &&
            (direct_lock_texture || bounce_valid) &&
            vmsvga3d_dxvk_get_method(
                dxvk->d3d9_device,
                VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_TEXTURE,
                &create_texture, sizeof(create_texture));

        if (texture_valid) {
            result = create_texture(
                dxvk->d3d9_device, primary_desc->width, primary_desc->height,
                primary_desc->levels, primary_desc->usage, primary_desc->format,
                primary_desc->pool, &primary, NULL);
            if (!vmsvga3d_dxvk_succeeded(result) || primary == NULL) {
                vmsvga3d_dxvk_trace_d3d9_create_failure(
                    "CreateTexturePrimary", surface, primary_desc, result);
            }
            if ((!vmsvga3d_dxvk_succeeded(result) || primary == NULL) &&
                resource_plan->has_fallback && resource_plan->fallback.valid &&
                resource_plan->fallback.resource_type ==
                    VMSVGA3D_DXVK_D3D9_RTYPE_TEXTURE &&
                resource_plan->fallback.width == resource_plan->primary.width &&
                resource_plan->fallback.height == resource_plan->primary.height &&
                resource_plan->fallback.levels == resource_plan->primary.levels &&
                (resource_plan->fallback.format == resource_plan->primary.format ||
                 (resource_plan->stencil_as_texture &&
                  vmsvga3d_dxvk_is_depth_texture_format(resource_plan->fallback.format)))) {
                primary = NULL;
                primary_desc = &resource_plan->fallback;
                result = create_texture(
                    dxvk->d3d9_device, primary_desc->width, primary_desc->height,
                    primary_desc->levels, primary_desc->usage,
                    primary_desc->format, primary_desc->pool, &primary, NULL);
                if (!vmsvga3d_dxvk_succeeded(result) || primary == NULL) {
                    vmsvga3d_dxvk_trace_d3d9_create_failure(
                        "CreateTextureFallback", surface, primary_desc, result);
                }
            }
        }

        if (primary != NULL && resource_plan->has_bounce) {
            result = create_texture(
                dxvk->d3d9_device, resource_plan->bounce.width,
                resource_plan->bounce.height, resource_plan->bounce.levels,
                resource_plan->bounce.usage, resource_plan->bounce.format,
                resource_plan->bounce.pool, &bounce, NULL);
            if (!vmsvga3d_dxvk_succeeded(result) || bounce == NULL) {
                vmsvga3d_dxvk_trace_d3d9_create_failure(
                    "CreateTextureBounce", surface, &resource_plan->bounce,
                    result);
                if (bounce != NULL) {
                    vmsvga3d_dxvk_release(
                        bounce, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
                    bounce = NULL;
                }
                vmsvga3d_dxvk_release(
                    primary, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
                primary = NULL;
            }
        }

        if (primary == NULL && resource_plan->has_surface_fallback &&
            resource_plan->surface_fallback.valid &&
            resource_plan->surface_fallback.width == resource_plan->primary.width &&
            resource_plan->surface_fallback.height == resource_plan->primary.height &&
            vmsvga3d_dxvk_create_depth_surface(
                dxvk, surface, &resource_plan->surface_fallback, &primary)) {
            primary_desc = &resource_plan->surface_fallback;
            used_surface_fallback = true;
        }

        if (primary == NULL) {
            return false;
        }

        if (used_surface_fallback) {
            surface->d3d9_resource_type = VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE;
            surface->d3d9_has_bounce = false;
        } else {
            surface->d3d9_resource_type = VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE;
            surface->d3d9_has_bounce = bounce != NULL;
        }
    } else if (primary_desc->resource_type ==
               VMSVGA3D_DXVK_D3D9_RTYPE_CUBETEXTURE) {
        bool cube_valid = primary_desc->levels != 0 &&
                          primary_desc->width != 0 &&
                          resource_plan->has_bounce &&
                          resource_plan->bounce.valid &&
                          resource_plan->bounce.resource_type ==
                              VMSVGA3D_DXVK_D3D9_RTYPE_CUBETEXTURE &&
                          resource_plan->bounce.levels == primary_desc->levels &&
                          resource_plan->bounce.width == primary_desc->width &&
                          resource_plan->bounce.format == primary_desc->format &&
                          vmsvga3d_dxvk_get_method(
                              dxvk->d3d9_device,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_CUBE_TEXTURE,
                              &create_cube_texture, sizeof(create_cube_texture));

        if (cube_valid) {
            result = create_cube_texture(
                dxvk->d3d9_device, primary_desc->width, primary_desc->levels,
                primary_desc->usage, primary_desc->format, primary_desc->pool,
                &primary, NULL);
            if (!vmsvga3d_dxvk_succeeded(result) || primary == NULL) {
                vmsvga3d_dxvk_trace_d3d9_create_failure(
                    "CreateCubeTexturePrimary", surface, primary_desc, result);
            }
            if ((!vmsvga3d_dxvk_succeeded(result) || primary == NULL) &&
                resource_plan->has_fallback && resource_plan->fallback.valid &&
                resource_plan->fallback.resource_type ==
                    VMSVGA3D_DXVK_D3D9_RTYPE_CUBETEXTURE &&
                resource_plan->fallback.width == resource_plan->primary.width &&
                resource_plan->fallback.levels == resource_plan->primary.levels &&
                (resource_plan->fallback.format == resource_plan->primary.format ||
                 (resource_plan->stencil_as_texture &&
                  vmsvga3d_dxvk_is_depth_texture_format(resource_plan->fallback.format)))) {
                primary = NULL;
                primary_desc = &resource_plan->fallback;
                result = create_cube_texture(
                    dxvk->d3d9_device, primary_desc->width,
                    primary_desc->levels, primary_desc->usage,
                    primary_desc->format, primary_desc->pool, &primary, NULL);
                if (!vmsvga3d_dxvk_succeeded(result) || primary == NULL) {
                    vmsvga3d_dxvk_trace_d3d9_create_failure(
                        "CreateCubeTextureFallback", surface, primary_desc,
                        result);
                }
            }
        }

        if (primary == NULL) {
            return false;
        }

        result = create_cube_texture(
            dxvk->d3d9_device, resource_plan->bounce.width,
            resource_plan->bounce.levels, resource_plan->bounce.usage,
            resource_plan->bounce.format, resource_plan->bounce.pool,
            &bounce, NULL);
        if (!vmsvga3d_dxvk_succeeded(result) || bounce == NULL) {
            vmsvga3d_dxvk_trace_d3d9_create_failure(
                "CreateCubeTextureBounce", surface, &resource_plan->bounce,
                result);
            if (bounce != NULL) {
                vmsvga3d_dxvk_release(
                    bounce, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
            }
            vmsvga3d_dxvk_release(
                primary, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
            return false;
        }
        surface->d3d9_resource_type =
            VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE;
        surface->d3d9_has_bounce = true;
    } else if (primary_desc->resource_type ==
               VMSVGA3D_DXVK_D3D9_RTYPE_VOLUMETEXTURE) {
        bool volume_valid = primary_desc->levels != 0 &&
                            primary_desc->width != 0 &&
                            primary_desc->height != 0 &&
                            primary_desc->depth != 0 &&
                            resource_plan->has_bounce &&
                            resource_plan->bounce.valid &&
                            resource_plan->bounce.resource_type ==
                                VMSVGA3D_DXVK_D3D9_RTYPE_VOLUMETEXTURE &&
                            resource_plan->bounce.levels == primary_desc->levels &&
                            resource_plan->bounce.width == primary_desc->width &&
                            resource_plan->bounce.height == primary_desc->height &&
                            resource_plan->bounce.depth == primary_desc->depth &&
                            resource_plan->bounce.format == primary_desc->format &&
                            vmsvga3d_dxvk_get_method(
                                dxvk->d3d9_device,
                                VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_VOLUME_TEXTURE,
                                &create_volume_texture,
                                sizeof(create_volume_texture));

        if (volume_valid) {
            result = create_volume_texture(
                dxvk->d3d9_device, primary_desc->width, primary_desc->height,
                primary_desc->depth, primary_desc->levels,
                primary_desc->usage, primary_desc->format, primary_desc->pool,
                &primary, NULL);
            if (!vmsvga3d_dxvk_succeeded(result) || primary == NULL) {
                vmsvga3d_dxvk_trace_d3d9_create_failure(
                    "CreateVolumeTexturePrimary", surface, primary_desc,
                    result);
            }
            if ((!vmsvga3d_dxvk_succeeded(result) || primary == NULL) &&
                resource_plan->has_fallback && resource_plan->fallback.valid &&
                resource_plan->fallback.resource_type ==
                    VMSVGA3D_DXVK_D3D9_RTYPE_VOLUMETEXTURE &&
                resource_plan->fallback.width == resource_plan->primary.width &&
                resource_plan->fallback.height == resource_plan->primary.height &&
                resource_plan->fallback.depth == resource_plan->primary.depth &&
                resource_plan->fallback.levels == resource_plan->primary.levels &&
                (resource_plan->fallback.format == resource_plan->primary.format ||
                 (resource_plan->stencil_as_texture &&
                  vmsvga3d_dxvk_is_depth_texture_format(resource_plan->fallback.format)))) {
                primary = NULL;
                primary_desc = &resource_plan->fallback;
                result = create_volume_texture(
                    dxvk->d3d9_device, primary_desc->width,
                    primary_desc->height, primary_desc->depth,
                    primary_desc->levels, primary_desc->usage,
                    primary_desc->format, primary_desc->pool, &primary, NULL);
                if (!vmsvga3d_dxvk_succeeded(result) || primary == NULL) {
                    vmsvga3d_dxvk_trace_d3d9_create_failure(
                        "CreateVolumeTextureFallback", surface, primary_desc,
                        result);
                }
            }
        }

        if (primary == NULL) {
            return false;
        }

        result = create_volume_texture(
            dxvk->d3d9_device, resource_plan->bounce.width,
            resource_plan->bounce.height, resource_plan->bounce.depth,
            resource_plan->bounce.levels, resource_plan->bounce.usage,
            resource_plan->bounce.format, resource_plan->bounce.pool,
            &bounce, NULL);
        if (!vmsvga3d_dxvk_succeeded(result) || bounce == NULL) {
            vmsvga3d_dxvk_trace_d3d9_create_failure(
                "CreateVolumeTextureBounce", surface, &resource_plan->bounce,
                result);
            if (bounce != NULL) {
                vmsvga3d_dxvk_release(
                    bounce, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
            }
            vmsvga3d_dxvk_release(
                primary, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
            return false;
        }
        surface->d3d9_resource_type =
            VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE;
        surface->d3d9_has_bounce = true;
    } else if (primary_desc->resource_type ==
               VMSVGA3D_DXVK_D3D9_RTYPE_SURFACE) {
        if ((primary_desc->usage & VMSVGA3D_DXVK_D3DUSAGE_DEPTHSTENCIL) != 0) {
            if (!vmsvga3d_dxvk_create_depth_surface(
                    dxvk, surface, primary_desc, &primary)) {
                return false;
            }
        } else if ((primary_desc->usage &
                    VMSVGA3D_DXVK_D3DUSAGE_RENDERTARGET) != 0) {
            if (!vmsvga3d_dxvk_get_method(
                    dxvk->d3d9_device,
                    VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_RENDER_TARGET,
                    &create_render_target, sizeof(create_render_target))) {
                return false;
            }
            result = create_render_target(
                dxvk->d3d9_device, primary_desc->width, primary_desc->height,
                primary_desc->format, primary_desc->multisample_type,
                primary_desc->multisample_quality, primary_desc->lockable,
                &primary, NULL);
            if (!vmsvga3d_dxvk_succeeded(result) || primary == NULL) {
                vmsvga3d_dxvk_trace_d3d9_create_failure(
                    "CreateRenderTarget", surface, primary_desc, result);
                return false;
            }
            if (primary_desc->multisample_type ==
                VMSVGA3D_DXVK_D3DMULTISAMPLE_NONE) {
                if (!vmsvga3d_dxvk_get_method(
                        dxvk->d3d9_device,
                        VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_OFFSCREEN_PLAIN_SURFACE,
                        &create_offscreen, sizeof(create_offscreen))) {
                    vmsvga3d_dxvk_release(
                        primary, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
                    return false;
                }
                result = create_offscreen(
                    dxvk->d3d9_device, primary_desc->width, primary_desc->height,
                    primary_desc->format, VMSVGA3D_DXVK_D3DPOOL_SYSTEMMEM,
                    &bounce, NULL);
                if (!vmsvga3d_dxvk_succeeded(result) || bounce == NULL) {
                    vmsvga3d_dxvk_trace_d3d9_create_failure(
                        "CreateOffscreenPlainSurface", surface, primary_desc,
                        result);
                    vmsvga3d_dxvk_release(
                        primary, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
                    return false;
                }
                surface->d3d9_has_bounce = true;
            } else {
                /* D3D9 cannot upload/read back arbitrary per-sample data via
                 * the ordinary SYSTEMMEM bounce path.  Keep MSAA targets
                 * native-only and use an explicit ResolveCopy to cross back
                 * into a single-sample resource. */
                surface->d3d9_has_bounce = false;
            }
        } else {
            return false;
        }
        surface->d3d9_resource_type = VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE;
    } else if (primary_desc->resource_type ==
               VMSVGA3D_DXVK_D3D9_RTYPE_VERTEX_BUFFER) {
        if (!vmsvga3d_dxvk_get_method(
                dxvk->d3d9_device,
                VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_VERTEX_BUFFER,
                &create_vertex_buffer, sizeof(create_vertex_buffer))) {
            return false;
        }
        result = create_vertex_buffer(
            dxvk->d3d9_device, primary_desc->length, primary_desc->usage, 0,
            primary_desc->pool, &primary, NULL);
        if (!vmsvga3d_dxvk_succeeded(result) || primary == NULL) {
            vmsvga3d_dxvk_trace_d3d9_create_failure(
                "CreateVertexBuffer", surface, primary_desc, result);
            return false;
        }
        surface->d3d9_resource_type = VMSVGA3D_D3D9_HOST_RESOURCE_VERTEX_BUFFER;
    } else if (primary_desc->resource_type ==
               VMSVGA3D_DXVK_D3D9_RTYPE_INDEX_BUFFER) {
        if (!vmsvga3d_dxvk_get_method(
                dxvk->d3d9_device,
                VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_INDEX_BUFFER,
                &create_index_buffer, sizeof(create_index_buffer))) {
            return false;
        }
        result = create_index_buffer(
            dxvk->d3d9_device, primary_desc->length, primary_desc->usage,
            primary_desc->format, primary_desc->pool, &primary, NULL);
        if (!vmsvga3d_dxvk_succeeded(result) || primary == NULL) {
            vmsvga3d_dxvk_trace_d3d9_create_failure(
                "CreateIndexBuffer", surface, primary_desc, result);
            return false;
        }
        surface->d3d9_resource_type = VMSVGA3D_D3D9_HOST_RESOURCE_INDEX_BUFFER;
    } else {
        return false;
    }

    if ((resource_plan->use == VMSVGA3D_D3D9_RESOURCE_USE_COLOR_TARGET &&
         (primary_desc->usage & VMSVGA3D_DXVK_D3DUSAGE_RENDERTARGET) == 0) ||
        (resource_plan->use == VMSVGA3D_D3D9_RESOURCE_USE_DEPTH_TARGET &&
         (primary_desc->usage & VMSVGA3D_DXVK_D3DUSAGE_DEPTHSTENCIL) == 0)) {
        if (bounce != NULL) {
            vmsvga3d_dxvk_release(bounce,
                                  VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        }
        vmsvga3d_dxvk_release(primary,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        return false;
    }

    surface->d3d9_resource = primary;
    surface->d3d9_bounce = bounce;
    surface->d3d9_usage = primary_desc->usage;
    surface->d3d9_format = primary_desc->format;
    surface->d3d9_length = primary_desc->length;
    surface->d3d9_levels = primary_desc->levels;
    surface->d3d9_resident = true;
    if (!surface->d3d11_resident) {
        surface->gpu_auth = VMSVGA3D_DXVK_AUTH_D3D9;
    }
    vmsvga3d_dxvk_surface_update_co_residency(surface);

    if (resource_plan->use == VMSVGA3D_D3D9_RESOURCE_USE_COLOR_TARGET &&
        primary_desc->multisample_type !=
            VMSVGA3D_DXVK_D3DMULTISAMPLE_NONE) {
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "D3D9-MSAA sid=%u samples=%u quality=%u bounce=%u",
            surface->sid, primary_desc->multisample_type,
            primary_desc->multisample_quality,
            surface->d3d9_has_bounce ? 1u : 0u);
    }

    if (resource_plan->use == VMSVGA3D_D3D9_RESOURCE_USE_DEPTH_TARGET) {
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "D3D9-DEPTH sid=%u format=%u plan=%s fallback=%u bounce=%u",
            surface->sid, resource_plan->requested_format,
            surface->d3d9_resource_type ==
                        VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE &&
                    resource_plan->stencil_as_texture
                ? "intz"
                : "surface",
            used_surface_fallback ? 1u : 0u,
            surface->d3d9_has_bounce ? 1u : 0u);
    }

    if (resource_plan->set_autogen_filter &&
        surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE &&
        surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE &&
        surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE) {
        vmsvga3d_dxvk_surface_evict_d3d9(surface);
        return false;
    }

    if (resource_plan->set_autogen_filter &&
        !vmsvga3d_dxvk_d3d9_set_autogen_filter(
            surface->d3d9_resource, resource_plan->autogen_filter)) {
        vmsvga3d_dxvk_surface_evict_d3d9(surface);
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)surface;
    (void)plan;
    return false;
#endif
}

bool vmsvga3d_dxvk_surface_generate_mipmaps(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t filter)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL ||
        surface->owner != dxvk ||
        !surface->d3d9_resident || surface->d3d9_resource == NULL ||
        (surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE &&
         surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE &&
         surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE)) {
        return false;
    }

    if (surface->d3d11_resident &&
        surface->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D11) {
        (void)vmsvga3d_dxvk_cross_api_sync_d3d11_to_d3d9(dxvk, surface);
    }

    if (!vmsvga3d_dxvk_d3d9_generate_mip_sublevels(
            surface->d3d9_resource, filter)) {
        return false;
    }
    vmsvga3d_dxvk_mark_d3d9_write(surface);
    return true;
#else
    (void)dxvk;
    (void)surface;
    (void)filter;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_surface_materialize(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface,
    const struct vmsvga3d_d3d10_create_desc_s *desc,
    const VMSVGA3DDxvkSubresourceData *initial_data,
    uint32_t initial_data_count)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateBuffer create_buffer = NULL;
    VMSVGA3DDxvkD3D11CreateTexture1D create_texture1d = NULL;
    VMSVGA3DDxvkD3D11CreateTexture2D create_texture2d = NULL;
    VMSVGA3DDxvkD3D11CreateTexture3D create_texture3d = NULL;
    const VMSVGA3DD3D10CreateDesc *resource_desc = desc;
    const VMSVGA3DDxvkSubresourceData *create_data = initial_data_count != 0
                                                         ? initial_data
                                                         : NULL;
    void *resource = NULL;
    int32_t result;
    uint32_t i;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        surface == NULL) {
        return false;
    }

    /* VirtualBox dxEnsureResource returns an already-created backend resource
     * verbatim.  In particular, it does not revalidate that resource against
     * whatever usage policy caused a later caller to ask for it again.
     * Validate creation descriptors and initial data only when a resource
     * actually has to be created. */
    if (surface->d3d11_resident) {
        return surface->d3d11_resource != NULL;
    }

    if (resource_desc == NULL || !resource_desc->valid ||
        initial_data_count != resource_desc->initial_subresource_count ||
        (initial_data_count != 0 && initial_data == NULL)) {
        return false;
    }

    for (i = 0; i < initial_data_count; i++) {
        if (initial_data[i].data == NULL) {
            return false;
        }
    }

    switch (resource_desc->resource_dimension) {
    case VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_BUFFER: {
          VMSVGA3DDxvkD3D11BufferDesc native = {
              .byte_width = resource_desc->byte_width,
              .usage = resource_desc->usage,
              .bind_flags = resource_desc->bind_flags,
              .cpu_access_flags = resource_desc->cpu_access_flags,
              .misc_flags = resource_desc->misc_flags,
              .structure_byte_stride = resource_desc->structure_byte_stride,
          };

          if (native.byte_width == 0 ||
              !vmsvga3d_dxvk_get_method(
                  dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_BUFFER,
                  &create_buffer, sizeof(create_buffer))) {
              return false;
          }
          result = create_buffer(dxvk->d3d11_device, &native, create_data,
                                 &resource);
          break;
      }
    case VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE1D: {
          VMSVGA3DDxvkD3D11Texture1DDesc native = {
              .width = resource_desc->width,
              .mip_levels = resource_desc->mip_levels,
              .array_size = resource_desc->array_size,
              .format = resource_desc->format,
              .usage = resource_desc->usage,
              .bind_flags = resource_desc->bind_flags,
              .cpu_access_flags = resource_desc->cpu_access_flags,
              .misc_flags = resource_desc->misc_flags,
          };

          if (native.width == 0 || native.mip_levels == 0 ||
              native.array_size == 0 ||
              !vmsvga3d_dxvk_get_method(
                  dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_TEXTURE1D,
                  &create_texture1d, sizeof(create_texture1d))) {
              return false;
          }
          result = create_texture1d(dxvk->d3d11_device, &native, create_data,
                                    &resource);
          break;
      }
    case VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE2D: {
          VMSVGA3DDxvkD3D11Texture2DDesc native = {
              .width = resource_desc->width,
              .height = resource_desc->height,
              .mip_levels = resource_desc->mip_levels,
              .array_size = resource_desc->array_size,
              .format = resource_desc->format,
              .sample_desc = {
                  .count = resource_desc->sample_count,
                  .quality = resource_desc->sample_quality,
              },
              .usage = resource_desc->usage,
              .bind_flags = resource_desc->bind_flags,
              .cpu_access_flags = resource_desc->cpu_access_flags,
              .misc_flags = resource_desc->misc_flags,
          };

          if (native.width == 0 || native.height == 0 || native.mip_levels == 0 ||
              native.array_size == 0 || native.sample_desc.count == 0 ||
              (native.sample_desc.count > 1 &&
               !vmsvga3d_dxvk_d3d11_multisample_format_supported(
                   dxvk, native.format, native.sample_desc.count)) ||
              !vmsvga3d_dxvk_get_method(
                  dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_TEXTURE2D,
                  &create_texture2d, sizeof(create_texture2d))) {
              return false;
          }
          result = create_texture2d(dxvk->d3d11_device, &native, create_data,
                                    &resource);
          break;
      }
    case VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE3D: {
          VMSVGA3DDxvkD3D11Texture3DDesc native = {
              .width = resource_desc->width,
              .height = resource_desc->height,
              .depth = resource_desc->depth,
              .mip_levels = resource_desc->mip_levels,
              .format = resource_desc->format,
              .usage = resource_desc->usage,
              .bind_flags = resource_desc->bind_flags,
              .cpu_access_flags = resource_desc->cpu_access_flags,
              .misc_flags = resource_desc->misc_flags,
          };

          if (native.width == 0 || native.height == 0 || native.depth == 0 ||
              native.mip_levels == 0 ||
              !vmsvga3d_dxvk_get_method(
                  dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_TEXTURE3D,
                  &create_texture3d, sizeof(create_texture3d))) {
              return false;
          }
          result = create_texture3d(dxvk->d3d11_device, &native, create_data,
                                    &resource);
          break;
      }
    default:
        return false;
    }

    if (!vmsvga3d_dxvk_succeeded(result) || resource == NULL) {
        return false;
    }

    surface->d3d11_resource = resource;
    surface->d3d11_desc = *resource_desc;
    surface->d3d11_resident = true;
    surface->d3d11_gpu_dirty = false;
    surface->d3d11_gpu_dirty_mask = 0;
    surface->d3d11_gpu_dirty_overflow = false;
    if (!surface->d3d9_resident) {
        surface->gpu_auth = VMSVGA3D_DXVK_AUTH_D3D11;
    }
    vmsvga3d_dxvk_surface_update_co_residency(surface);

    return true;
#else
    (void)dxvk;
    (void)surface;
    (void)desc;
    (void)initial_data;
    (void)initial_data_count;
    return false;
#endif
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_d3d11_srv_desc(
    const VMSVGA3DD3D11SRVDesc *src, VMSVGA3DDxvkD3D11SRVDesc *dst)
{
    if (src == NULL || dst == NULL) {
        return false;
    }

    memset(dst, 0, sizeof(*dst));
    dst->format = src->format;
    dst->view_dimension = src->view_dimension;

    switch (src->view_dimension) {
    case VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_BUFFER:
        dst->data[0] = src->first_element;
        dst->data[1] = src->num_elements;
        break;
    case VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_BUFFEREX:
        dst->data[0] = src->first_element;
        dst->data[1] = src->num_elements;
        dst->data[2] = src->flags;
        break;
    case VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE1D:
    case VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE2D:
    case VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE3D:
    case VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURECUBE:
        dst->data[0] = src->most_detailed_mip;
        dst->data[1] = src->mip_levels;
        break;
    case VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE1DARRAY:
    case VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE2DARRAY:
        dst->data[0] = src->most_detailed_mip;
        dst->data[1] = src->mip_levels;
        dst->data[2] = src->first_array_slice;
        dst->data[3] = src->array_size;
        break;
    case VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE2DMS:
        break;
    case VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE2DMSARRAY:
        dst->data[0] = src->first_array_slice;
        dst->data[1] = src->array_size;
        break;
    case VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURECUBEARRAY:
        dst->data[0] = src->most_detailed_mip;
        dst->data[1] = src->mip_levels;
        dst->data[2] = src->first_array_slice;
        dst->data[3] = src->array_size;
        break;
    default:
        return false;
    }
    return true;
}
#endif

bool vmsvga3d_dxvk_d3d11_shader_resource_view_ensure(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id,
    VMSVGA3DDxvkSurface *surface,
    const struct vmsvga3d_d3d11_srv_desc_s *desc)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateShaderResourceView create_view = NULL;
    VMSVGA3DDxvkD3D11SRVDesc native;
    const VMSVGA3DD3D11SRVDesc *view_desc = desc;
    void *view = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        view_id == SVGA3D_INVALID_ID || surface == NULL ||
        !surface->d3d11_resident || surface->d3d11_resource == NULL) {
        return false;
    }

    if (vmsvga3d_dxvk_d3d11_view_find(
            dxvk, VMSVGA3D_DXVK_VIEW_SHADER_RESOURCE, cid, view_id, NULL) !=
        NULL) {
        return true;
    }

    if (view_desc == NULL ||
        !vmsvga3d_dxvk_d3d11_srv_desc(view_desc, &native) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_SHADER_RESOURCE_VIEW,
            &create_view, sizeof(create_view))) {
        return false;
    }

    result = create_view(dxvk->d3d11_device, surface->d3d11_resource, &native,
                         &view);

    if (!vmsvga3d_dxvk_succeeded(result) || view == NULL) {
        return false;
    }

    if (!vmsvga3d_dxvk_d3d11_view_store(
            dxvk, VMSVGA3D_DXVK_VIEW_SHADER_RESOURCE, cid, view_id,
            surface, view)) {
        vmsvga3d_dxvk_release(view, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)view_id;
    (void)surface;
    (void)desc;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_shader_resource_view_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id)
{
    return vmsvga3d_dxvk_d3d11_view_destroy(
        dxvk, VMSVGA3D_DXVK_VIEW_SHADER_RESOURCE, cid, view_id);
}

bool vmsvga3d_dxvk_d3d11_generate_mips(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11GenerateMips generate_mips = NULL;
    VMSVGA3DDxvkView *view_entry;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        return false;
    }

    view_entry = vmsvga3d_dxvk_d3d11_view_find(
        dxvk, VMSVGA3D_DXVK_VIEW_SHADER_RESOURCE, cid, view_id, NULL);

    if (view_entry == NULL || view_entry->view == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GENERATE_MIPS,
            &generate_mips, sizeof(generate_mips))) {
        return false;
    }

    if (dxvk->co_resident_count != 0 && view_entry->surface != NULL &&
        view_entry->surface->d3d9_resident &&
        view_entry->surface->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
        (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(
            dxvk, view_entry->surface);
    }

    generate_mips(dxvk->d3d11_context, view_entry->view);
    vmsvga3d_dxvk_mark_d3d11_write(view_entry->surface);
    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)view_id;
    return false;
#endif
}

static VMSVGA3DDxvkConstantBuffer *
vmsvga3d_dxvk_d3d11_constant_buffer_find(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stage_index,
    uint32_t slot, VMSVGA3DDxvkConstantBuffer ***link_out)
{
    VMSVGA3DDxvkConstantBuffer **link;

    if (dxvk == NULL) {
        return NULL;
    }

    for (link = &dxvk->d3d11_constant_buffers; *link != NULL;
         link = &(*link)->next) {
        VMSVGA3DDxvkConstantBuffer *buffer = *link;

        if (buffer->cid == cid && buffer->stage_index == stage_index &&
            buffer->slot == slot) {
            if (link_out != NULL) {
                *link_out = link;
            }
            return buffer;
        }
    }

    if (link_out != NULL) {
        *link_out = link;
    }

    return NULL;
}

bool vmsvga3d_dxvk_d3d11_constant_buffer_define(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stage_index,
    uint32_t slot, const void *data, uint32_t size)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateBuffer create_buffer = NULL;
    VMSVGA3DDxvkD3D11BufferDesc desc = {
        .byte_width = size,
        .usage = VMSVGA3D_DXVK_D3D11_USAGE_DEFAULT,
        .bind_flags = VMSVGA3D_DXVK_D3D11_BIND_CONSTANT_BUFFER,
        .cpu_access_flags = 0,
        .misc_flags = 0,
        .structure_byte_stride = 0,
    };
    VMSVGA3DDxvkSubresourceData initial_data = {
        .data = data,
        .row_pitch = size,
        .slice_pitch = size,
    };
    VMSVGA3DDxvkConstantBuffer **link = NULL;
    VMSVGA3DDxvkConstantBuffer *old_buffer;
    VMSVGA3DDxvkConstantBuffer *new_buffer;
    void *buffer = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        stage_index >= SVGA3D_NUM_SHADERTYPE ||
        slot >= SVGA3D_DX_MAX_CONSTBUFFERS || size == 0 ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_BUFFER,
            &create_buffer, sizeof(create_buffer))) {
        return false;
    }

    result = create_buffer(dxvk->d3d11_device, &desc,
                           data != NULL ? &initial_data : NULL, &buffer);

    if (!vmsvga3d_dxvk_succeeded(result) || buffer == NULL) {
        return false;
    }

    new_buffer = g_try_new0(VMSVGA3DDxvkConstantBuffer, 1);
    if (new_buffer == NULL) {
        vmsvga3d_dxvk_release(buffer, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    new_buffer->cid = cid;
    new_buffer->stage_index = stage_index;
    new_buffer->slot = slot;
    new_buffer->buffer = buffer;

    old_buffer = vmsvga3d_dxvk_d3d11_constant_buffer_find(
        dxvk, cid, stage_index, slot, &link);

    if (old_buffer != NULL) {
        new_buffer->next = old_buffer->next;
        *link = new_buffer;
        if (old_buffer->buffer != NULL) {
            vmsvga3d_dxvk_release(old_buffer->buffer,
                                  VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        g_free(old_buffer);
    } else {
        new_buffer->next = dxvk->d3d11_constant_buffers;
        dxvk->d3d11_constant_buffers = new_buffer;
    }

    return vmsvga3d_dxvk_d3d11_constant_buffer_range_set(
        dxvk, stage_index, slot, 0, size / 16u);
#else
    (void)dxvk;
    (void)cid;
    (void)stage_index;
    (void)slot;
    (void)data;
    (void)size;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_constant_buffer_snapshot(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stage_index,
    uint32_t slot, const void *data, uint32_t copy_size, uint32_t size)
{
    uint8_t *upload;
    bool success;

    if (dxvk == NULL || stage_index >= SVGA3D_NUM_SHADERTYPE ||
        slot >= SVGA3D_DX_MAX_CONSTBUFFERS || size == 0 ||
        copy_size > size || (copy_size != 0 && data == NULL)) {
        return false;
    }

    upload = g_try_malloc0(size);
    if (upload == NULL) {
        return false;
    }

    if (copy_size != 0) {
        memcpy(upload, data, copy_size);
    }

    success = vmsvga3d_dxvk_d3d11_constant_buffer_define(
        dxvk, cid, stage_index, slot, upload, size);
    g_free(upload);

    return success;
}

bool vmsvga3d_dxvk_d3d11_constant_buffer_update(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stage_index,
    uint32_t slot, const void *data, uint32_t copy_size, uint32_t size)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11UpdateSubresource update = NULL;
    VMSVGA3DDxvkConstantBuffer *buffer;
    uint8_t *upload;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        stage_index >= SVGA3D_NUM_SHADERTYPE ||
        slot >= SVGA3D_DX_MAX_CONSTBUFFERS || size == 0 ||
        copy_size > size || (copy_size != 0 && data == NULL)) {
        return false;
    }

    buffer = vmsvga3d_dxvk_d3d11_constant_buffer_find(
        dxvk, cid, stage_index, slot, NULL);
    if (buffer == NULL || buffer->buffer == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_UPDATE_SUBRESOURCE,
            &update, sizeof(update))) {
        return false;
    }

    upload = g_try_malloc0(size);
    if (upload == NULL) {
        return false;
    }

    if (copy_size != 0) {
        memcpy(upload, data, copy_size);
    }

    update(dxvk->d3d11_context, buffer->buffer, 0, NULL, upload, size, size);
    g_free(upload);

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)stage_index;
    (void)slot;
    (void)data;
    (void)copy_size;
    (void)size;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_constant_buffer_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stage_index,
    uint32_t slot)
{
    VMSVGA3DDxvkConstantBuffer **link = NULL;
    VMSVGA3DDxvkConstantBuffer *buffer;

    if (dxvk == NULL || stage_index >= SVGA3D_NUM_SHADERTYPE ||
        slot >= SVGA3D_DX_MAX_CONSTBUFFERS) {
        return false;
    }

    buffer = vmsvga3d_dxvk_d3d11_constant_buffer_find(
        dxvk, cid, stage_index, slot, &link);
    if (buffer == NULL) {
        return true;
    }

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (buffer->buffer != NULL) {
        vmsvga3d_dxvk_release(buffer->buffer,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
#endif
    *link = buffer->next;
    g_free(buffer);

    return vmsvga3d_dxvk_d3d11_constant_buffer_range_set(
        dxvk, stage_index, slot, 0, 0);
}

bool vmsvga3d_dxvk_d3d11_set_shader_resources(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stage_index,
    uint32_t start_slot, uint32_t view_count, const uint32_t *view_ids)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11SetShaderResources set_views = NULL;
    void *views[SVGA3D_DX_MAX_SRVIEWS] = { NULL };
    VMSVGA3DDxvkSurface *surfaces[SVGA3D_DX_MAX_SRVIEWS] = { NULL };
    uint32_t method;
    uint32_t i;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        stage_index >= SVGA3D_NUM_SHADERTYPE ||
        start_slot > SVGA3D_DX_MAX_SRVIEWS ||
        view_count > SVGA3D_DX_MAX_SRVIEWS - start_slot ||
        (view_count != 0 && view_ids == NULL)) {
        return false;
    }

    switch (stage_index) {
    case 0:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_SET_SHADER_RESOURCES;
        break;
    case 1:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_SET_SHADER_RESOURCES;
        break;
    case 2:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GS_SET_SHADER_RESOURCES;
        break;
    case 3:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_HS_SET_SHADER_RESOURCES;
        break;
    case 4:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DS_SET_SHADER_RESOURCES;
        break;
    case 5:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CS_SET_SHADER_RESOURCES;
        break;
    default:
        return false;
    }

    for (i = 0; i < view_count; i++) {
        if (view_ids[i] != SVGA3D_INVALID_ID) {
            VMSVGA3DDxvkView *v = vmsvga3d_dxvk_d3d11_view_find(
                dxvk, VMSVGA3D_DXVK_VIEW_SHADER_RESOURCE, cid, view_ids[i],
                NULL);
            views[i] = v != NULL ? v->view : NULL;
            surfaces[i] = v != NULL ? v->surface : NULL;
            if (views[i] == NULL) {
                /* The guest still names this SRV, but native realization may
                 * have failed after a cached view was retired.  Submit a NULL
                 * for this slot so D3D11 cannot retain the stale COM binding.
                 * This mirrors the input-layout path: failed lazy realization
                 * produces an explicit NULL native bind rather than preserving
                 * an obsolete object.
                 */
                VMVGA_TRACE_LOCAL(
                    VMVGA_TRACE_3D,
                    "DX-SRV-BIND cid=%u stage=%u slot=%u srvid=%u "
                    "native=0 result=NULL",
                    cid, stage_index, start_slot + i, view_ids[i]);
            }
        }
    }

    if (view_count == 0) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, method, &set_views, sizeof(set_views))) {
        return false;
    }

    set_views(dxvk->d3d11_context, start_slot, view_count, views);
    for (i = 0; i < view_count; i++) {
        dxvk->d3d11_bound_srv_surfaces[stage_index][start_slot + i] =
            surfaces[i];
    }
    if (start_slot + view_count > dxvk->d3d11_bound_srv_high_water[stage_index]) {
        dxvk->d3d11_bound_srv_high_water[stage_index] = start_slot + view_count;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)stage_index;
    (void)start_slot;
    (void)view_count;
    (void)view_ids;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_constant_buffers(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stage_index,
    uint32_t start_slot, uint32_t buffer_count)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11SetConstantBuffers set_buffers = NULL;
    void *buffers[SVGA3D_DX_MAX_CONSTBUFFERS] = { NULL };
    uint32_t method;
    uint32_t i;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        stage_index >= SVGA3D_NUM_SHADERTYPE_DX10 ||
        start_slot > SVGA3D_DX_MAX_CONSTBUFFERS ||
        buffer_count > SVGA3D_DX_MAX_CONSTBUFFERS - start_slot) {
        return false;
    }

    switch (stage_index) {
    case 0:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_SET_CONSTANT_BUFFERS;
        break;
    case 1:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_SET_CONSTANT_BUFFERS;
        break;
    case 2:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GS_SET_CONSTANT_BUFFERS;
        break;
    default:
        return false;
    }

    for (i = 0; i < buffer_count; i++) {
        VMSVGA3DDxvkConstantBuffer *buffer =
            vmsvga3d_dxvk_d3d11_constant_buffer_find(
                dxvk, cid, stage_index, start_slot + i, NULL);

        if (buffer != NULL) {
            if (buffer->buffer == NULL) {
                return false;
            }
            buffers[i] = buffer->buffer;
        }
    }

    if (buffer_count != 0) {
        if (!vmsvga3d_dxvk_get_method(
                dxvk->d3d11_context, method,
                &set_buffers, sizeof(set_buffers))) {
            return false;
        }
        set_buffers(dxvk->d3d11_context, start_slot, buffer_count, buffers);
    }

    for (i = 0; i < buffer_count; i++) {
        dxvk->d3d11_bound_constant_buffers[stage_index][start_slot + i] =
            buffers[i];
        dxvk->d3d11_bound_constant_buffer_valid[stage_index][start_slot + i] =
            true;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)stage_index;
    (void)start_slot;
    (void)buffer_count;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_constant_buffer_mark_pending(
    VMSVGA3DDxvk *dxvk, uint32_t stage_index, uint32_t slot)
{
    if (dxvk == NULL || stage_index >= SVGA3D_NUM_SHADERTYPE ||
        slot >= SVGA3D_DX_MAX_CONSTBUFFERS) {
        return false;
    }

    if (dxvk->d3d11_constant_buffer_num_buffers[stage_index] == 0) {
        dxvk->d3d11_constant_buffer_start_slot[stage_index] = slot;
        dxvk->d3d11_constant_buffer_num_buffers[stage_index] = 1;
    } else {
        uint32_t start_slot =
            dxvk->d3d11_constant_buffer_start_slot[stage_index];
        uint32_t end_slot =
            start_slot + dxvk->d3d11_constant_buffer_num_buffers[stage_index];

        if (slot < start_slot) {
            start_slot = slot;
        }
        if (slot + 1u > end_slot) {
            end_slot = slot + 1u;
        }

        dxvk->d3d11_constant_buffer_start_slot[stage_index] = start_slot;
        dxvk->d3d11_constant_buffer_num_buffers[stage_index] =
            end_slot - start_slot;
    }

    return true;
}

bool vmsvga3d_dxvk_d3d11_constant_buffer_range_set(
    VMSVGA3DDxvk *dxvk, uint32_t stage_index, uint32_t slot,
    uint32_t first_constant, uint32_t num_constants)
{
    if (dxvk == NULL || stage_index >= SVGA3D_NUM_SHADERTYPE ||
        slot >= SVGA3D_DX_MAX_CONSTBUFFERS) {
        return false;
    }

    dxvk->d3d11_bound_constant_buffer_first_constant[stage_index][slot] =
        first_constant;
    dxvk->d3d11_bound_constant_buffer_num_constants[stage_index][slot] =
        num_constants;

    return vmsvga3d_dxvk_d3d11_constant_buffer_mark_pending(
        dxvk, stage_index, slot);
}

bool vmsvga3d_dxvk_d3d11_constant_buffers1_flush(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stage_index)
{
    uint32_t start_slot;
    uint32_t buffer_count;

    if (dxvk == NULL || stage_index >= SVGA3D_NUM_SHADERTYPE) {
        return false;
    }

    start_slot = dxvk->d3d11_constant_buffer_start_slot[stage_index];
    buffer_count = dxvk->d3d11_constant_buffer_num_buffers[stage_index];
    if (buffer_count == 0) {
        return true;
    }

    if (start_slot >= SVGA3D_DX_MAX_CONSTBUFFERS ||
        buffer_count > SVGA3D_DX_MAX_CONSTBUFFERS - start_slot) {
        return false;
    }

    /* SVGA shadows 16 slots; D3D11 exposes only 14.  Keep slots 14-15 in
     * metadata, but never pass them to SetConstantBuffers1.
     */
    if (start_slot >= 14u) {
        buffer_count = 0;
    } else if (buffer_count > 14u - start_slot) {
        buffer_count = 14u - start_slot;
    }

    if (buffer_count != 0 &&
        !vmsvga3d_dxvk_d3d11_set_constant_buffers1(
            dxvk, cid, stage_index, start_slot, buffer_count,
            &dxvk->d3d11_bound_constant_buffer_first_constant[stage_index]
                                                              [start_slot],
            &dxvk->d3d11_bound_constant_buffer_num_constants[stage_index]
                                                             [start_slot])) {
        return false;
    }

    dxvk->d3d11_constant_buffer_start_slot[stage_index] = 0;
    dxvk->d3d11_constant_buffer_num_buffers[stage_index] = 0;
    return true;
}

bool vmsvga3d_dxvk_d3d11_constant_buffers1_flush_all(
    VMSVGA3DDxvk *dxvk, uint32_t cid)
{
    uint32_t stage_index;

    if (dxvk == NULL) {
        return false;
    }

    for (stage_index = 0; stage_index < SVGA3D_NUM_SHADERTYPE;
         stage_index++) {
        if (!vmsvga3d_dxvk_d3d11_constant_buffers1_flush(
                dxvk, cid, stage_index)) {
            return false;
        }
    }

    return true;
}

bool vmsvga3d_dxvk_d3d11_set_constant_buffers1(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stage_index,
    uint32_t start_slot, uint32_t buffer_count,
    const uint32_t *first_constants, const uint32_t *constant_counts)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11SetConstantBuffers1 set_buffers = NULL;
    void *buffers[SVGA3D_DX_MAX_CONSTBUFFERS] = { NULL };
    uint32_t method;
    uint32_t i;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context1 == NULL ||
        stage_index >= SVGA3D_NUM_SHADERTYPE ||
        start_slot > SVGA3D_DX_MAX_CONSTBUFFERS ||
        buffer_count > SVGA3D_DX_MAX_CONSTBUFFERS - start_slot ||
        (buffer_count != 0 &&
         (first_constants == NULL || constant_counts == NULL))) {
        return false;
    }

    switch (stage_index) {
    case 0:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_VS_SET_CONSTANT_BUFFERS1;
        break;
    case 1:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_PS_SET_CONSTANT_BUFFERS1;
        break;
    case 2:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_GS_SET_CONSTANT_BUFFERS1;
        break;
    case 3:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_HS_SET_CONSTANT_BUFFERS1;
        break;
    case 4:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_DS_SET_CONSTANT_BUFFERS1;
        break;
    case 5:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_CS_SET_CONSTANT_BUFFERS1;
        break;
    default:
        return false;
    }

    for (i = 0; i < buffer_count; i++) {
        VMSVGA3DDxvkConstantBuffer *buffer =
            vmsvga3d_dxvk_d3d11_constant_buffer_find(
                dxvk, cid, stage_index, start_slot + i, NULL);

        if (buffer != NULL) {
            if (buffer->buffer == NULL) {
                return false;
            }
            buffers[i] = buffer->buffer;
        }
    }

    if (buffer_count == 0) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context1, method,
            &set_buffers, sizeof(set_buffers))) {
        return false;
    }

    set_buffers(dxvk->d3d11_context1, start_slot, buffer_count, buffers,
                first_constants, constant_counts);

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)stage_index;
    (void)start_slot;
    (void)buffer_count;
    (void)first_constants;
    (void)constant_counts;
    return false;
#endif
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_d3d11_buffer_binding(
    const VMSVGA3DDxvkSurface *surface, uint32_t bind_flag,
    void **buffer)
{
    if (surface == NULL || buffer == NULL || !surface->d3d11_resident ||
        surface->d3d11_resource == NULL ||
        !surface->d3d11_desc.valid ||
        surface->d3d11_desc.resource_dimension !=
            VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_BUFFER ||
        (surface->d3d11_desc.bind_flags & bind_flag) == 0) {
        return false;
    }

    *buffer = surface->d3d11_resource;
    return true;
}
#endif

bool vmsvga3d_dxvk_d3d11_set_vertex_buffers(
    VMSVGA3DDxvk *dxvk, uint32_t start_slot, uint32_t buffer_count,
    VMSVGA3DDxvkSurface *const *surfaces, const uint32_t *strides,
    const uint32_t *offsets)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11IASetVertexBuffers set_buffers = NULL;
    void *buffers[SVGA3D_DX_MAX_VERTEXBUFFERS] = { NULL };
    uint32_t i;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        start_slot > SVGA3D_DX_MAX_VERTEXBUFFERS ||
        buffer_count > SVGA3D_DX_MAX_VERTEXBUFFERS - start_slot ||
        (buffer_count != 0 &&
         (surfaces == NULL || strides == NULL || offsets == NULL))) {
        return false;
    }

    for (i = 0; i < buffer_count; i++) {
        if (surfaces[i] != NULL &&
            !vmsvga3d_dxvk_d3d11_buffer_binding(
                surfaces[i], VMSVGA3D_DXVK_D3D11_BIND_VERTEX_BUFFER,
                &buffers[i])) {
            return false;
        }
    }

    if (buffer_count != 0) {
        if (!vmsvga3d_dxvk_get_method(
                dxvk->d3d11_context,
                VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_SET_VERTEX_BUFFERS,
                &set_buffers, sizeof(set_buffers))) {
            return false;
        }
        set_buffers(dxvk->d3d11_context, start_slot, buffer_count, buffers,
                    strides, offsets);
    }

    for (i = 0; i < buffer_count; i++) {
        dxvk->d3d11_bound_vertex_buffers[start_slot + i] = buffers[i];
        dxvk->d3d11_bound_vertex_strides[start_slot + i] = strides[i];
        dxvk->d3d11_bound_vertex_offsets[start_slot + i] = offsets[i];
        dxvk->d3d11_bound_vertex_buffer_valid[start_slot + i] = true;
    }

    return true;
#else
    (void)dxvk;
    (void)start_slot;
    (void)buffer_count;
    (void)surfaces;
    (void)strides;
    (void)offsets;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_stream_output_targets(
    VMSVGA3DDxvk *dxvk,
    VMSVGA3DDxvkSurface *const surfaces[SVGA3D_DX_MAX_SOTARGETS],
    const uint32_t offsets[SVGA3D_DX_MAX_SOTARGETS])
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11SOSetTargets set_targets = NULL;
    void *buffers[SVGA3D_DX_MAX_SOTARGETS] = { NULL };
    uint32_t i;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        surfaces == NULL || offsets == NULL) {
        return false;
    }

    for (i = 0; i < SVGA3D_DX_MAX_SOTARGETS; i++) {
        if (surfaces[i] != NULL &&
            !vmsvga3d_dxvk_d3d11_buffer_binding(
                surfaces[i], VMSVGA3D_DXVK_D3D11_BIND_STREAM_OUTPUT,
                &buffers[i])) {
            return false;
        }
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_SO_SET_TARGETS,
            &set_targets, sizeof(set_targets))) {
        return false;
    }

    /* VirtualBox always rebinds the complete four-target SO table. */
    set_targets(dxvk->d3d11_context, SVGA3D_DX_MAX_SOTARGETS,
                buffers, offsets);
    for (i = 0; i < SVGA3D_DX_MAX_SOTARGETS; i++) {
        dxvk->d3d11_bound_so_surfaces[i] = surfaces[i];
    }

    return true;
#else
    (void)dxvk;
    (void)surfaces;
    (void)offsets;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_index_buffer(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface,
    uint32_t format, uint32_t offset)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11IASetIndexBuffer set_buffer = NULL;
    void *buffer = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        return false;
    }

    if (surface != NULL) {
        if ((format != VMSVGA3D_DXVK_DXGI_R16_UINT &&
             format != VMSVGA3D_DXVK_DXGI_R32_UINT) ||
            !vmsvga3d_dxvk_d3d11_buffer_binding(
                surface, VMSVGA3D_DXVK_D3D11_BIND_INDEX_BUFFER, &buffer)) {
            return false;
        }
    } else {
        format = 0;
        offset = 0;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_SET_INDEX_BUFFER,
            &set_buffer, sizeof(set_buffer))) {
        return false;
    }

    set_buffer(dxvk->d3d11_context, buffer, format, offset);

    dxvk->d3d11_bound_index_buffer = buffer;
    dxvk->d3d11_bound_index_format = format;
    dxvk->d3d11_bound_index_offset = offset;
    dxvk->d3d11_bound_index_buffer_valid = true;

    return true;
#else
    (void)dxvk;
    (void)surface;
    (void)format;
    (void)offset;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_create_immutable_index_buffer(
    VMSVGA3DDxvk *dxvk, const void *indices, uint32_t size,
    void **buffer)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateBuffer create_buffer = NULL;
    VMSVGA3DDxvkD3D11BufferDesc desc = {
        .byte_width = size,
        .usage = VMSVGA3D_DXVK_D3D11_USAGE_IMMUTABLE,
        .bind_flags = VMSVGA3D_DXVK_D3D11_BIND_INDEX_BUFFER,
    };
    VMSVGA3DDxvkSubresourceData initial_data = {
        .data = indices,
        .row_pitch = size,
        .slice_pitch = size,
    };
    int32_t result;

    if (buffer == NULL) {
        return false;
    }

    *buffer = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        indices == NULL || size == 0 ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_BUFFER,
            &create_buffer, sizeof(create_buffer))) {
        return false;
    }

    result = create_buffer(dxvk->d3d11_device, &desc, &initial_data, buffer);

    if (!vmsvga3d_dxvk_succeeded(result) || *buffer == NULL) {
        if (*buffer != NULL) {
            vmsvga3d_dxvk_release(*buffer, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
            *buffer = NULL;
        }
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)indices;
    (void)size;
    (void)buffer;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_get_index_buffer(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkD3D11IndexBinding *binding)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11IAGetIndexBuffer get_buffer = NULL;

    if (binding == NULL) {
        return false;
    }

    memset(binding, 0, sizeof(*binding));

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_GET_INDEX_BUFFER,
            &get_buffer, sizeof(get_buffer))) {
        return false;
    }

    get_buffer(dxvk->d3d11_context, &binding->buffer, &binding->format,
               &binding->offset);

    return true;
#else
    (void)dxvk;
    (void)binding;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_read_index_buffer(
    VMSVGA3DDxvk *dxvk, void *buffer, uint32_t offset, uint32_t bytes,
    void **data, uint32_t *data_bytes)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11BufferGetDesc get_desc = NULL;
    VMSVGA3DDxvkD3D11CreateBuffer create_buffer = NULL;
    VMSVGA3DDxvkD3D11CopySubresourceRegion copy_region = NULL;
    VMSVGA3DDxvkD3D11Map map = NULL;
    VMSVGA3DDxvkD3D11Unmap unmap = NULL;
    VMSVGA3DDxvkD3D11BufferDesc source_desc = {0};
    VMSVGA3DDxvkD3D11BufferDesc staging_desc = {0};
    VMSVGA3DDxvkD3D11Box source_box;
    VMSVGA3DDxvkD3D11MappedSubresource mapped = {0};
    void *staging_buffer = NULL;
    void *copy = NULL;
    int32_t result;

    if (data == NULL || data_bytes == NULL) {
        return false;
    }

    *data = NULL;
    *data_bytes = 0;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        dxvk->d3d11_context == NULL || buffer == NULL || bytes == 0 ||
        !vmsvga3d_dxvk_get_method(
            buffer, VMSVGA3D_DXVK_ID3D11BUFFER_GET_DESC,
            &get_desc, sizeof(get_desc)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_BUFFER,
            &create_buffer, sizeof(create_buffer)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_COPY_SUBRESOURCE_REGION,
            &copy_region, sizeof(copy_region)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_MAP,
            &map, sizeof(map)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_UNMAP,
            &unmap, sizeof(unmap))) {
        return false;
    }

    get_desc(buffer, &source_desc);

    if (offset >= source_desc.byte_width ||
        bytes > source_desc.byte_width - offset) {
        return false;
    }

    copy = malloc(bytes);
    if (copy == NULL) {
        return false;
    }

    staging_desc.byte_width = bytes;
    staging_desc.usage = VMSVGA3D_DXVK_D3D11_USAGE_STAGING;
    staging_desc.cpu_access_flags =
        VMSVGA3D_DXVK_D3D11_CPU_ACCESS_WRITE |
        VMSVGA3D_DXVK_D3D11_CPU_ACCESS_READ;

    result = create_buffer(dxvk->d3d11_device, &staging_desc, NULL,
                           &staging_buffer);

    if (!vmsvga3d_dxvk_succeeded(result) || staging_buffer == NULL) {
        free(copy);
        return false;
    }

    source_box.left = offset;
    source_box.top = 0;
    source_box.front = 0;
    source_box.right = offset + bytes;
    source_box.bottom = 1;
    source_box.back = 1;

    copy_region(dxvk->d3d11_context, staging_buffer, 0, 0, 0, 0,
                buffer, 0, &source_box);

    result = map(dxvk->d3d11_context, staging_buffer, 0,
                 VMSVGA3D_DXVK_D3D11_MAP_READ, 0, &mapped);

    if (!vmsvga3d_dxvk_succeeded(result) || mapped.data == NULL) {
        vmsvga3d_dxvk_release(staging_buffer, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        free(copy);
        return false;
    }

    memcpy(copy, mapped.data, bytes);
    unmap(dxvk->d3d11_context, staging_buffer, 0);

    vmsvga3d_dxvk_release(staging_buffer, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);

    *data = copy;
    *data_bytes = bytes;

    return true;
#else
    (void)dxvk;
    (void)buffer;
    (void)offset;
    (void)bytes;
    (void)data;
    (void)data_bytes;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_native_index_buffer(
    VMSVGA3DDxvk *dxvk, void *buffer, uint32_t format, uint32_t offset)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11IASetIndexBuffer set_buffer = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_SET_INDEX_BUFFER,
            &set_buffer, sizeof(set_buffer))) {
        return false;
    }

    /* Temporary emulation binding: do not alter the cached guest IA state. */
    set_buffer(dxvk->d3d11_context, buffer, format, offset);

    return true;
#else
    (void)dxvk;
    (void)buffer;
    (void)format;
    (void)offset;
    return false;
#endif
}

void vmsvga3d_dxvk_d3d11_release_index_buffer(void *buffer)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    vmsvga3d_dxvk_release(buffer, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
#else
    (void)buffer;
#endif
}

static void vmsvga3d_dxvk_d3d11_trace_draw_state(VMSVGA3DDxvk *dxvk,
                                                   uint32_t cid)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    /* The native Get* probes AddRef objects and are intentionally diagnostic
     * only.  Do not pay that cost on every Draw when VMVGA tracing is off.
     */
    if (!VMVGA_TRACE_LOCAL_ENABLED(VMVGA_TRACE_3D)) {
        return;
    }
    VMSVGA3DDxvkD3D11GetShader get_vs = NULL;
    VMSVGA3DDxvkD3D11GetShader get_ps = NULL;
    VMSVGA3DDxvkD3D11IAGetInputLayout get_layout = NULL;
    VMSVGA3DDxvkD3D11IAGetVertexBuffers get_vbs = NULL;
    VMSVGA3DDxvkD3D11GetConstantBuffers get_cbs = NULL;
    VMSVGA3DDxvkD3D11IAGetPrimitiveTopology get_topology = NULL;
    VMSVGA3DDxvkD3D11OMGetRenderTargets get_rts = NULL;
    VMSVGA3DDxvkD3D11OMGetBlendState get_blend = NULL;
    VMSVGA3DDxvkD3D11RSGetState get_raster = NULL;
    VMSVGA3DDxvkD3D11RSGetViewports get_viewports = NULL;
    void *vs = NULL, *ps = NULL, *layout = NULL, *vb0 = NULL, *cb0 = NULL;
    void *rtv0 = NULL, *blend = NULL, *raster = NULL;
    float blend_factor[4] = { 0, 0, 0, 0 };
    SVGA3dViewport viewport = { 0 };
    uint32_t sample_mask = 0;
    uint32_t topology = 0;
    uint32_t viewport_count = 1;
    uint32_t stride = 0;
    uint32_t offset = 0;
    uint32_t get_mask = 0;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        VMVGA_TRACE_LOCAL(VMVGA_TRACE_3D,
                          "DX-DRAW-NATIVE cid=%u result=UNAVAILABLE", cid);
        return;
    }

#define GET_DRAW_METHOD(bit, slot, fn)                                         \
    do {                                                                        \
        if (vmsvga3d_dxvk_get_method(dxvk->d3d11_context, (slot), &(fn),       \
                                      sizeof(fn))) {                             \
            get_mask |= (bit);                                                  \
        }                                                                       \
    } while (0)
    GET_DRAW_METHOD(0x001u, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_GET_SHADER,
                    get_vs);
    GET_DRAW_METHOD(0x002u, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_GET_SHADER,
                    get_ps);
    GET_DRAW_METHOD(0x004u, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_GET_INPUT_LAYOUT,
                    get_layout);
    GET_DRAW_METHOD(0x008u, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_GET_VERTEX_BUFFERS,
                    get_vbs);
    GET_DRAW_METHOD(0x010u, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_GET_CONSTANT_BUFFERS,
                    get_cbs);
    GET_DRAW_METHOD(0x020u, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_GET_PRIMITIVE_TOPOLOGY,
                    get_topology);
    GET_DRAW_METHOD(0x040u, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_GET_RENDER_TARGETS,
                    get_rts);
    GET_DRAW_METHOD(0x080u, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_GET_BLEND_STATE,
                    get_blend);
    GET_DRAW_METHOD(0x100u, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_GET_STATE,
                    get_raster);
    GET_DRAW_METHOD(0x200u, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_GET_VIEWPORTS,
                    get_viewports);
#undef GET_DRAW_METHOD

    if (get_vs != NULL) {
        get_vs(dxvk->d3d11_context, &vs, NULL, NULL);
    }
    if (get_ps != NULL) {
        get_ps(dxvk->d3d11_context, &ps, NULL, NULL);
    }
    if (get_layout != NULL) {
        get_layout(dxvk->d3d11_context, &layout);
    }
    if (get_vbs != NULL) {
        get_vbs(dxvk->d3d11_context, 0, 1, &vb0, &stride, &offset);
    }
    if (get_cbs != NULL) {
        get_cbs(dxvk->d3d11_context, 0, 1, &cb0);
    }
    if (get_topology != NULL) {
        get_topology(dxvk->d3d11_context, &topology);
    }
    if (get_rts != NULL) {
        get_rts(dxvk->d3d11_context, 1, &rtv0, NULL);
    }
    if (get_blend != NULL) {
        get_blend(dxvk->d3d11_context, &blend, blend_factor, &sample_mask);
    }
    if (get_raster != NULL) {
        get_raster(dxvk->d3d11_context, &raster);
    }
    if (get_viewports != NULL) {
        get_viewports(dxvk->d3d11_context, &viewport_count, &viewport);
    } else {
        viewport_count = 0;
    }

    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-DRAW-NATIVE cid=%u get=0x%03x vs=%u ps=%u layout=%u "
        "vb0=%u stride=%u offset=%u cb0=%u rtv0=%u blend=%u "
        "sampleMask=0x%08x raster=%u topology=%u viewports=%u "
        "vp0=%g,%g/%gx%g/%g..%g",
        cid, get_mask, vs != NULL ? 1u : 0u, ps != NULL ? 1u : 0u,
        layout != NULL ? 1u : 0u, vb0 != NULL ? 1u : 0u, stride, offset,
        cb0 != NULL ? 1u : 0u, rtv0 != NULL ? 1u : 0u,
        blend != NULL ? 1u : 0u, sample_mask, raster != NULL ? 1u : 0u,
        topology, viewport_count, (double)viewport.x, (double)viewport.y,
        (double)viewport.width, (double)viewport.height,
        (double)viewport.minDepth, (double)viewport.maxDepth);

    if (vs != NULL) {
        vmsvga3d_dxvk_release(vs, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (ps != NULL) {
        vmsvga3d_dxvk_release(ps, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (layout != NULL) {
        vmsvga3d_dxvk_release(layout, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (vb0 != NULL) {
        vmsvga3d_dxvk_release(vb0, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (cb0 != NULL) {
        vmsvga3d_dxvk_release(cb0, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (rtv0 != NULL) {
        vmsvga3d_dxvk_release(rtv0, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (blend != NULL) {
        vmsvga3d_dxvk_release(blend, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (raster != NULL) {
        vmsvga3d_dxvk_release(raster, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
#else
    (void)dxvk;
    (void)cid;
#endif
}

bool vmsvga3d_dxvk_d3d11_draw(
    VMSVGA3DDxvk *dxvk, uint32_t vertex_count,
    uint32_t start_vertex_location)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11Draw draw = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW,
            &draw, sizeof(draw))) {
        return false;
    }

    vmsvga3d_dxvk_d3d11_sync_bound_before_draw(dxvk, false);
    draw(dxvk->d3d11_context, vertex_count, start_vertex_location);
    vmsvga3d_dxvk_d3d11_mark_bound_targets_dirty(dxvk, false);
    return true;
#else
    (void)dxvk;
    (void)vertex_count;
    (void)start_vertex_location;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_draw_indexed(
    VMSVGA3DDxvk *dxvk, uint32_t index_count,
    uint32_t start_index_location, int32_t base_vertex_location)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11DrawIndexed draw_indexed = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_INDEXED,
            &draw_indexed, sizeof(draw_indexed))) {
        return false;
    }

    vmsvga3d_dxvk_d3d11_sync_bound_before_draw(dxvk, false);
    draw_indexed(dxvk->d3d11_context, index_count, start_index_location,
                 base_vertex_location);
    vmsvga3d_dxvk_d3d11_mark_bound_targets_dirty(dxvk, false);

    return true;
#else
    (void)dxvk;
    (void)index_count;
    (void)start_index_location;
    (void)base_vertex_location;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_draw_instanced(
    VMSVGA3DDxvk *dxvk, uint32_t vertex_count_per_instance,
    uint32_t instance_count, uint32_t start_vertex_location,
    uint32_t start_instance_location)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11DrawInstanced draw_instanced = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_INSTANCED,
            &draw_instanced, sizeof(draw_instanced))) {
        return false;
    }

    vmsvga3d_dxvk_d3d11_sync_bound_before_draw(dxvk, false);
    draw_instanced(dxvk->d3d11_context, vertex_count_per_instance,
                   instance_count, start_vertex_location,
                   start_instance_location);
    vmsvga3d_dxvk_d3d11_mark_bound_targets_dirty(dxvk, false);

    return true;
#else
    (void)dxvk;
    (void)vertex_count_per_instance;
    (void)instance_count;
    (void)start_vertex_location;
    (void)start_instance_location;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_draw_indexed_instanced(
    VMSVGA3DDxvk *dxvk, uint32_t index_count_per_instance,
    uint32_t instance_count, uint32_t start_index_location,
    int32_t base_vertex_location, uint32_t start_instance_location)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11DrawIndexedInstanced draw_indexed_instanced = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_INDEXED_INSTANCED,
            &draw_indexed_instanced, sizeof(draw_indexed_instanced))) {
        return false;
    }

    vmsvga3d_dxvk_d3d11_sync_bound_before_draw(dxvk, false);
    draw_indexed_instanced(dxvk->d3d11_context, index_count_per_instance,
                           instance_count, start_index_location,
                           base_vertex_location, start_instance_location);
    vmsvga3d_dxvk_d3d11_mark_bound_targets_dirty(dxvk, false);

    return true;
#else
    (void)dxvk;
    (void)index_count_per_instance;
    (void)instance_count;
    (void)start_index_location;
    (void)base_vertex_location;
    (void)start_instance_location;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_draw_indexed_instanced_indirect(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *args_buffer,
    uint32_t aligned_byte_offset)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11DrawIndexedInstancedIndirect draw_indirect = NULL;
    void *buffer = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        return false;
    }

    if (args_buffer != NULL) {
        if (!args_buffer->d3d11_resident ||
            args_buffer->d3d11_resource == NULL ||
            !args_buffer->d3d11_desc.valid ||
            args_buffer->d3d11_desc.resource_dimension !=
                VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_BUFFER) {
            return false;
        }
        buffer = args_buffer->d3d11_resource;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_INDEXED_INSTANCED_INDIRECT,
            &draw_indirect, sizeof(draw_indirect))) {
        return false;
    }

    vmsvga3d_dxvk_d3d11_sync_bound_before_draw(dxvk, false);
    draw_indirect(dxvk->d3d11_context, buffer, aligned_byte_offset);
    vmsvga3d_dxvk_d3d11_mark_bound_targets_dirty(dxvk, false);

    return true;
#else
    (void)dxvk;
    (void)args_buffer;
    (void)aligned_byte_offset;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_draw_instanced_indirect(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *args_buffer,
    uint32_t aligned_byte_offset)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11DrawInstancedIndirect draw_indirect = NULL;
    void *buffer = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        return false;
    }

    if (args_buffer != NULL) {
        if (!args_buffer->d3d11_resident ||
            args_buffer->d3d11_resource == NULL ||
            !args_buffer->d3d11_desc.valid ||
            args_buffer->d3d11_desc.resource_dimension !=
                VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_BUFFER) {
            return false;
        }
        buffer = args_buffer->d3d11_resource;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_INSTANCED_INDIRECT,
            &draw_indirect, sizeof(draw_indirect))) {
        return false;
    }

    vmsvga3d_dxvk_d3d11_sync_bound_before_draw(dxvk, false);
    draw_indirect(dxvk->d3d11_context, buffer, aligned_byte_offset);
    vmsvga3d_dxvk_d3d11_mark_bound_targets_dirty(dxvk, false);

    return true;
#else
    (void)dxvk;
    (void)args_buffer;
    (void)aligned_byte_offset;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_draw_auto(VMSVGA3DDxvk *dxvk)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11DrawAuto draw_auto = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW_AUTO,
            &draw_auto, sizeof(draw_auto))) {
        return false;
    }

    vmsvga3d_dxvk_d3d11_sync_bound_before_draw(dxvk, false);
    draw_auto(dxvk->d3d11_context);
    vmsvga3d_dxvk_d3d11_mark_bound_targets_dirty(dxvk, false);

    return true;
#else
    (void)dxvk;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_dispatch(
    VMSVGA3DDxvk *dxvk, uint32_t thread_group_count_x,
    uint32_t thread_group_count_y, uint32_t thread_group_count_z)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11Dispatch dispatch = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DISPATCH,
            &dispatch, sizeof(dispatch))) {
        return false;
    }

    vmsvga3d_dxvk_d3d11_sync_bound_before_draw(dxvk, true);
    dispatch(dxvk->d3d11_context, thread_group_count_x, thread_group_count_y,
             thread_group_count_z);
    vmsvga3d_dxvk_d3d11_mark_bound_targets_dirty(dxvk, true);

    return true;
#else
    (void)dxvk;
    (void)thread_group_count_x;
    (void)thread_group_count_y;
    (void)thread_group_count_z;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_dispatch_indirect(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *args_buffer,
    uint32_t aligned_byte_offset)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11DispatchIndirect dispatch_indirect = NULL;
    void *buffer = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        return false;
    }

    if (args_buffer != NULL) {
        if (!args_buffer->d3d11_resident ||
            args_buffer->d3d11_resource == NULL ||
            !args_buffer->d3d11_desc.valid ||
            args_buffer->d3d11_desc.resource_dimension !=
                VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_BUFFER) {
            return false;
        }
        buffer = args_buffer->d3d11_resource;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DISPATCH_INDIRECT,
            &dispatch_indirect, sizeof(dispatch_indirect))) {
        return false;
    }

    vmsvga3d_dxvk_d3d11_sync_bound_before_draw(dxvk, true);
    dispatch_indirect(dxvk->d3d11_context, buffer, aligned_byte_offset);
    vmsvga3d_dxvk_d3d11_mark_bound_targets_dirty(dxvk, true);
    return true;
#else
    (void)dxvk;
    (void)args_buffer;
    (void)aligned_byte_offset;
    return false;
#endif
}

void vmsvga3d_dxvk_d3d11_constant_buffer_context_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid)
{
    VMSVGA3DDxvkConstantBuffer **link;

    if (dxvk == NULL) {
        return;
    }

    link = &dxvk->d3d11_constant_buffers;

    while (*link != NULL) {
        VMSVGA3DDxvkConstantBuffer *buffer = *link;

        if (buffer->cid != cid) {
            link = &buffer->next;
            continue;
        }

        if (buffer->stage_index < SVGA3D_NUM_SHADERTYPE &&
            buffer->slot < SVGA3D_DX_MAX_CONSTBUFFERS &&
            dxvk->d3d11_bound_constant_buffer_valid[buffer->stage_index]
                                                       [buffer->slot] &&
            dxvk->d3d11_bound_constant_buffers[buffer->stage_index]
                                                  [buffer->slot] ==
                buffer->buffer) {
            dxvk->d3d11_bound_constant_buffers[buffer->stage_index]
                                                  [buffer->slot] = NULL;
            dxvk->d3d11_bound_constant_buffer_valid[buffer->stage_index]
                                                       [buffer->slot] = false;
        }

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
        if (buffer->buffer != NULL) {
            vmsvga3d_dxvk_release(buffer->buffer,
                                  VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
#endif
        *link = buffer->next;
        g_free(buffer);
    }
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static inline void vmsvga3d_dxvk_d3d11_bound_state_invalidate(
    VMSVGA3DDxvk *dxvk, const void *native_state)
{
    uint32_t stage;
    uint32_t slot;

    if (dxvk == NULL || native_state == NULL) {
        return;
    }
    if (dxvk->d3d11_bound_blend_state == native_state) {
        dxvk->d3d11_bound_blend_state = NULL;
        dxvk->d3d11_bound_blend_valid = false;
    }
    if (dxvk->d3d11_bound_ds_state == native_state) {
        dxvk->d3d11_bound_ds_state = NULL;
        dxvk->d3d11_bound_ds_valid = false;
    }
    if (dxvk->d3d11_bound_rs_state == native_state) {
        dxvk->d3d11_bound_rs_state = NULL;
        dxvk->d3d11_bound_rs_valid = false;
    }
    for (stage = 0; stage < SVGA3D_NUM_SHADERTYPE; stage++) {
        for (slot = 0; slot < SVGA3D_DX_MAX_SAMPLERS; slot++) {
            if (dxvk->d3d11_bound_samplers[stage][slot] == native_state) {
                dxvk->d3d11_bound_samplers[stage][slot] = NULL;
                dxvk->d3d11_bound_sampler_valid[stage][slot] = false;
            }
        }
    }
}
#endif

static VMSVGA3DDxvkState *vmsvga3d_dxvk_d3d11_state_find(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkStateKind kind, uint32_t cid,
    uint32_t state_id, VMSVGA3DDxvkState ***link_out)
{
    VMSVGA3DDxvkState **link;

    if (dxvk == NULL) {
        return NULL;
    }

    for (link = &dxvk->d3d11_states; *link != NULL; link = &(*link)->next) {
        VMSVGA3DDxvkState *state = *link;

        if (state->kind == kind && state->cid == cid &&
            state->state_id == state_id) {
            if (link_out != NULL) {
                *link_out = link;
            }
            return state;
        }
    }

    return NULL;
}

static bool vmsvga3d_dxvk_d3d11_state_store(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkStateKind kind, uint32_t cid,
    uint32_t state_id, void *native_state)
{
    VMSVGA3DDxvkState *state;

    if (dxvk == NULL || native_state == NULL) {
        return false;
    }

    state = vmsvga3d_dxvk_d3d11_state_find(
        dxvk, kind, cid, state_id, NULL);

    if (state != NULL) {
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
        if (state->state != NULL) {
            vmsvga3d_dxvk_d3d11_bound_state_invalidate(dxvk, state->state);
            vmsvga3d_dxvk_release(state->state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
#endif
        state->state = native_state;
        return true;
    }

    state = g_try_new0(VMSVGA3DDxvkState, 1);
    if (state == NULL) {
        return false;
    }

    state->cid = cid;
    state->state_id = state_id;
    state->kind = kind;
    state->state = native_state;
    state->next = dxvk->d3d11_states;

    dxvk->d3d11_states = state;
    return true;
}

static bool vmsvga3d_dxvk_d3d11_state_destroy(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkStateKind kind, uint32_t cid,
    uint32_t state_id)
{
    VMSVGA3DDxvkState **link = NULL;
    VMSVGA3DDxvkState *state;

    if (dxvk == NULL) {
        return false;
    }

    state = vmsvga3d_dxvk_d3d11_state_find(
        dxvk, kind, cid, state_id, &link);

    if (state == NULL) {
        return true;
    }

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (state->state != NULL) {
        vmsvga3d_dxvk_d3d11_bound_state_invalidate(dxvk, state->state);
        vmsvga3d_dxvk_release(state->state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
#endif
    *link = state->next;

    g_free(state);
    return true;
}

bool vmsvga3d_dxvk_d3d11_blend_state_define(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id,
    const struct vmsvga3d_d3d10_blend_desc_s *desc)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateBlendState create_state = NULL;
    void *state = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        desc == NULL) {
        return false;
    }

    if (vmsvga3d_dxvk_d3d11_state_find(
            dxvk, VMSVGA3D_DXVK_STATE_BLEND, cid, state_id, NULL) != NULL) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_BLEND_STATE,
            &create_state, sizeof(create_state))) {
        return false;
    }

    result = create_state(dxvk->d3d11_device, desc, &state);
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-BLEND-REALIZE cid=%u id=%u hr=0x%08x native=%u result=%s",
        cid, state_id, (uint32_t)result, state != NULL ? 1u : 0u,
        vmsvga3d_dxvk_succeeded(result) && state != NULL ? "OK" : "FAIL");
    if (!vmsvga3d_dxvk_succeeded(result) || state == NULL) {
        if (state != NULL) {
            vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        return false;
    }

    if (!vmsvga3d_dxvk_d3d11_state_store(
            dxvk, VMSVGA3D_DXVK_STATE_BLEND, cid, state_id, state)) {
        vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)state_id;
    (void)desc;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_blend_state1_define(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id,
    const struct vmsvga3d_d3d11_blend_desc_s *desc)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateBlendState1 create_state = NULL;
    void *state = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || desc == NULL ||
        !vmsvga3d_dxvk_d3d11_device1_acquire(dxvk)) {
        return false;
    }

    if (vmsvga3d_dxvk_d3d11_state_find(
            dxvk, VMSVGA3D_DXVK_STATE_BLEND, cid, state_id, NULL) != NULL) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device1,
            VMSVGA3D_DXVK_ID3D11DEVICE1_CREATE_BLEND_STATE1,
            &create_state, sizeof(create_state))) {
        return false;
    }

    result = create_state(dxvk->d3d11_device1, desc, &state);
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-BLEND1-REALIZE cid=%u id=%u hr=0x%08x native=%u result=%s",
        cid, state_id, (uint32_t)result, state != NULL ? 1u : 0u,
        vmsvga3d_dxvk_succeeded(result) && state != NULL ? "OK" : "FAIL");
    if (!vmsvga3d_dxvk_succeeded(result) || state == NULL) {
        if (state != NULL) {
            vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        return false;
    }

    if (!vmsvga3d_dxvk_d3d11_state_store(
            dxvk, VMSVGA3D_DXVK_STATE_BLEND, cid, state_id, state)) {
        vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)state_id;
    (void)desc;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_blend_state_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id)
{
    return vmsvga3d_dxvk_d3d11_state_destroy(
        dxvk, VMSVGA3D_DXVK_STATE_BLEND, cid, state_id);
}

bool vmsvga3d_dxvk_d3d11_depth_stencil_state_define(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id,
    const struct vmsvga3d_d3d10_depth_stencil_desc_s *desc)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateDepthStencilState create_state = NULL;
    void *state = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        desc == NULL) {
        return false;
    }

    if (vmsvga3d_dxvk_d3d11_state_find(
            dxvk, VMSVGA3D_DXVK_STATE_DEPTH_STENCIL, cid, state_id, NULL) !=
        NULL) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_DEPTH_STENCIL_STATE,
            &create_state, sizeof(create_state))) {
        return false;
    }

    result = create_state(dxvk->d3d11_device, desc, &state);
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-DEPTH-REALIZE cid=%u id=%u hr=0x%08x native=%u result=%s",
        cid, state_id, (uint32_t)result, state != NULL ? 1u : 0u,
        vmsvga3d_dxvk_succeeded(result) && state != NULL ? "OK" : "FAIL");
    if (!vmsvga3d_dxvk_succeeded(result) || state == NULL) {
        if (state != NULL) {
            vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        return false;
    }

    if (!vmsvga3d_dxvk_d3d11_state_store(
            dxvk, VMSVGA3D_DXVK_STATE_DEPTH_STENCIL, cid, state_id, state)) {
        vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)state_id;
    (void)desc;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_depth_stencil_state_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id)
{
    return vmsvga3d_dxvk_d3d11_state_destroy(
        dxvk, VMSVGA3D_DXVK_STATE_DEPTH_STENCIL, cid, state_id);
}

bool vmsvga3d_dxvk_d3d11_rasterizer_state_define(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id,
    const struct vmsvga3d_d3d10_rasterizer_desc_s *desc)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateRasterizerState create_state = NULL;
    void *state = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        desc == NULL) {
        return false;
    }

    if (vmsvga3d_dxvk_d3d11_state_find(
            dxvk, VMSVGA3D_DXVK_STATE_RASTERIZER, cid, state_id, NULL) != NULL) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_RASTERIZER_STATE,
            &create_state, sizeof(create_state))) {
        return false;
    }

    result = create_state(dxvk->d3d11_device, desc, &state);
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-RASTER-REALIZE cid=%u id=%u hr=0x%08x native=%u result=%s",
        cid, state_id, (uint32_t)result, state != NULL ? 1u : 0u,
        vmsvga3d_dxvk_succeeded(result) && state != NULL ? "OK" : "FAIL");
    if (!vmsvga3d_dxvk_succeeded(result) || state == NULL) {
        if (state != NULL) {
            vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        return false;
    }

    if (!vmsvga3d_dxvk_d3d11_state_store(
            dxvk, VMSVGA3D_DXVK_STATE_RASTERIZER, cid, state_id, state)) {
        vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)state_id;
    (void)desc;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_rasterizer_state1_define(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id,
    const struct vmsvga3d_d3d11_rasterizer_desc_s *desc)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateRasterizerState1 create_state = NULL;
    void *state = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || desc == NULL ||
        !vmsvga3d_dxvk_d3d11_device1_acquire(dxvk)) {
        return false;
    }

    if (vmsvga3d_dxvk_d3d11_state_find(
            dxvk, VMSVGA3D_DXVK_STATE_RASTERIZER, cid, state_id, NULL) != NULL) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device1,
            VMSVGA3D_DXVK_ID3D11DEVICE1_CREATE_RASTERIZER_STATE1,
            &create_state, sizeof(create_state))) {
        return false;
    }

    result = create_state(dxvk->d3d11_device1, desc, &state);
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-RASTER1-REALIZE cid=%u id=%u hr=0x%08x native=%u result=%s",
        cid, state_id, (uint32_t)result, state != NULL ? 1u : 0u,
        vmsvga3d_dxvk_succeeded(result) && state != NULL ? "OK" : "FAIL");
    if (!vmsvga3d_dxvk_succeeded(result) || state == NULL) {
        if (state != NULL) {
            vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        return false;
    }

    if (!vmsvga3d_dxvk_d3d11_state_store(
            dxvk, VMSVGA3D_DXVK_STATE_RASTERIZER, cid, state_id, state)) {
        vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)state_id;
    (void)desc;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_rasterizer_state_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id)
{
    return vmsvga3d_dxvk_d3d11_state_destroy(
        dxvk, VMSVGA3D_DXVK_STATE_RASTERIZER, cid, state_id);
}

bool vmsvga3d_dxvk_d3d11_sampler_state_define(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id,
    const struct vmsvga3d_d3d10_sampler_desc_s *desc)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateSamplerState create_state = NULL;
    void *state = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        desc == NULL) {
        return false;
    }

    if (vmsvga3d_dxvk_d3d11_state_find(
            dxvk, VMSVGA3D_DXVK_STATE_SAMPLER, cid, state_id, NULL) != NULL) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_SAMPLER_STATE,
            &create_state, sizeof(create_state))) {
        return false;
    }

    result = create_state(dxvk->d3d11_device, desc, &state);

    if (!vmsvga3d_dxvk_succeeded(result) || state == NULL) {
        if (state != NULL) {
            vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        return false;
    }

    if (!vmsvga3d_dxvk_d3d11_state_store(
            dxvk, VMSVGA3D_DXVK_STATE_SAMPLER, cid, state_id, state)) {
        vmsvga3d_dxvk_release(state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)state_id;
    (void)desc;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_sampler_state_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id)
{
    return vmsvga3d_dxvk_d3d11_state_destroy(
        dxvk, VMSVGA3D_DXVK_STATE_SAMPLER, cid, state_id);
}

void vmsvga3d_dxvk_d3d11_state_context_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid)
{
    VMSVGA3DDxvkState **link;

    if (dxvk == NULL) {
        return;
    }

    link = &dxvk->d3d11_states;

    while (*link != NULL) {
        VMSVGA3DDxvkState *state = *link;

        if (state->cid != cid) {
            link = &state->next;
            continue;
        }
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
        if (state->state != NULL) {
            vmsvga3d_dxvk_d3d11_bound_state_invalidate(dxvk, state->state);
            vmsvga3d_dxvk_release(state->state, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
#endif
        *link = state->next;
        g_free(state);
    }
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_d3d11_state_object(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkStateKind kind, uint32_t cid,
    uint32_t state_id, void **native_state)
{
    VMSVGA3DDxvkState *state;

    if (native_state == NULL) {
        return false;
    }

    *native_state = NULL;

    if (state_id == SVGA3D_INVALID_ID) {
        return true;
    }

    state = vmsvga3d_dxvk_d3d11_state_find(
        dxvk, kind, cid, state_id, NULL);

    if (state != NULL) {
        *native_state = state->state;
    }

    /* VirtualBox still binds NULL when lazy state creation failed. */
    return true;
}
#endif

bool vmsvga3d_dxvk_d3d11_unbind_cs_unordered_access_views(
    VMSVGA3DDxvk *dxvk, uint32_t start_slot, uint32_t view_count,
    const uint64_t *modified)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CSSetUnorderedAccessViews set_views = NULL;
    void *null_view = NULL;
    uint32_t i;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        start_slot >= SVGA3D_DX11_1_MAX_UAVIEWS ||
        view_count > SVGA3D_DX11_1_MAX_UAVIEWS - start_slot ||
        (view_count != 0 && modified == NULL)) {
        return false;
    }

    if (view_count == 0) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CS_SET_UNORDERED_ACCESS_VIEWS,
            &set_views, sizeof(set_views))) {
        return false;
    }

    for (i = 0; i < view_count; i++) {
        uint32_t slot = start_slot + i;

        if ((modified[slot / 64u] &
             (UINT64_C(1) << (slot % 64u))) != 0) {
            set_views(dxvk->d3d11_context, slot, 1, &null_view, NULL);
            dxvk->d3d11_bound_cs_uav_surfaces[slot] = NULL;
        }
    }

    return true;
#else
    (void)dxvk;
    (void)start_slot;
    (void)view_count;
    (void)modified;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_cs_unordered_access_views(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t start_slot,
    uint32_t view_count, const uint32_t *view_ids,
    const uint32_t *initial_counts)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CSSetUnorderedAccessViews set_views = NULL;
    void *views[SVGA3D_DX11_1_MAX_UAVIEWS] = { NULL };
    VMSVGA3DDxvkSurface *surfaces[SVGA3D_DX11_1_MAX_UAVIEWS] = { NULL };
    uint32_t i;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        start_slot > SVGA3D_DX11_1_MAX_UAVIEWS ||
        view_count > SVGA3D_DX11_1_MAX_UAVIEWS - start_slot ||
        (view_count != 0 &&
         (view_ids == NULL || initial_counts == NULL))) {
        return false;
    }

    for (i = 0; i < view_count; i++) {
        if (view_ids[i] != SVGA3D_INVALID_ID) {
            VMSVGA3DDxvkView *v = vmsvga3d_dxvk_d3d11_view_find(
                dxvk, VMSVGA3D_DXVK_VIEW_UNORDERED_ACCESS, cid, view_ids[i],
                NULL);
            if (v == NULL || v->view == NULL) {
                return false;
            }
            views[i] = v->view;
            surfaces[i] = v->surface;
        }
    }

    if (view_count == 0) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CS_SET_UNORDERED_ACCESS_VIEWS,
            &set_views, sizeof(set_views))) {
        return false;
    }

    set_views(dxvk->d3d11_context, start_slot, view_count, views,
              initial_counts);
    for (i = 0; i < view_count; i++) {
        dxvk->d3d11_bound_cs_uav_surfaces[start_slot + i] = surfaces[i];
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)start_slot;
    (void)view_count;
    (void)view_ids;
    (void)initial_counts;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_render_targets_and_uavs(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t render_target_count,
    const uint32_t *render_target_ids, uint32_t depth_stencil_view_id,
    uint32_t uav_start_slot, uint32_t uav_count,
    const uint32_t *uav_ids, const uint32_t *initial_counts)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11OMSetRenderTargetsAndUAVs set_targets = NULL;
    void *render_targets[SVGA3D_MAX_RENDER_TARGETS] = { NULL };
    VMSVGA3DDxvkSurface *rtv_surfaces[SVGA3D_MAX_RENDER_TARGETS] = { NULL };
    void *unordered_access_views[SVGA3D_DX11_1_MAX_UAVIEWS] = { NULL };
    VMSVGA3DDxvkSurface *uav_surfaces[SVGA3D_DX11_1_MAX_UAVIEWS] = { NULL };
    void *depth_stencil = NULL;
    VMSVGA3DDxvkSurface *dsv_surface = NULL;
    uint32_t i;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        render_target_count > SVGA3D_MAX_RENDER_TARGETS ||
        uav_start_slot > SVGA3D_DX11_1_MAX_UAVIEWS ||
        uav_count > SVGA3D_DX11_1_MAX_UAVIEWS - uav_start_slot ||
        (render_target_count != 0 && render_target_ids == NULL) ||
        (uav_count != 0 &&
         (uav_ids == NULL || initial_counts == NULL))) {
        return false;
    }

    for (i = 0; i < render_target_count; i++) {
        if (render_target_ids[i] != SVGA3D_INVALID_ID) {
            VMSVGA3DDxvkView *v = vmsvga3d_dxvk_d3d11_view_find(
                dxvk, VMSVGA3D_DXVK_VIEW_RENDER_TARGET, cid,
                render_target_ids[i], NULL);
            if (v == NULL || v->view == NULL) {
                return false;
            }
            render_targets[i] = v->view;
            rtv_surfaces[i] = v->surface;
        }
    }

    if (depth_stencil_view_id != SVGA3D_INVALID_ID) {
        VMSVGA3DDxvkView *v = vmsvga3d_dxvk_d3d11_view_find(
            dxvk, VMSVGA3D_DXVK_VIEW_DEPTH_STENCIL, cid,
            depth_stencil_view_id, NULL);
        if (v == NULL || v->view == NULL) {
            return false;
        }
        depth_stencil = v->view;
        dsv_surface = v->surface;
    }

    for (i = 0; i < uav_count; i++) {
        if (uav_ids[i] != SVGA3D_INVALID_ID) {
            VMSVGA3DDxvkView *v = vmsvga3d_dxvk_d3d11_view_find(
                dxvk, VMSVGA3D_DXVK_VIEW_UNORDERED_ACCESS, cid,
                uav_ids[i], NULL);
            if (v == NULL || v->view == NULL) {
                return false;
            }
            unordered_access_views[i] = v->view;
            uav_surfaces[i] = v->surface;
        }
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_SET_RENDER_TARGETS_AND_UAVS,
            &set_targets, sizeof(set_targets))) {
        return false;
    }

    set_targets(dxvk->d3d11_context, render_target_count, render_targets,
                depth_stencil, uav_start_slot, uav_count,
                unordered_access_views, initial_counts);
    memset(dxvk->d3d11_bound_rtv_surfaces, 0,
           sizeof(dxvk->d3d11_bound_rtv_surfaces));
    for (i = 0; i < render_target_count; i++) {
        dxvk->d3d11_bound_rtv_surfaces[i] = rtv_surfaces[i];
    }
    dxvk->d3d11_bound_dsv_surface = dsv_surface;
    memset(dxvk->d3d11_bound_om_uav_surfaces, 0,
           sizeof(dxvk->d3d11_bound_om_uav_surfaces));
    for (i = 0; i < uav_count; i++) {
        dxvk->d3d11_bound_om_uav_surfaces[uav_start_slot + i] = uav_surfaces[i];
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)render_target_count;
    (void)render_target_ids;
    (void)depth_stencil_view_id;
    (void)uav_start_slot;
    (void)uav_count;
    (void)uav_ids;
    (void)initial_counts;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_render_targets(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t render_target_count,
    const uint32_t *render_target_ids, uint32_t depth_stencil_view_id,
    uint32_t uav_start_slot)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11OMSetRenderTargets set_targets = NULL;
    void *render_targets[SVGA3D_MAX_RENDER_TARGETS] = { NULL };
    VMSVGA3DDxvkSurface *rtv_surfaces[SVGA3D_MAX_RENDER_TARGETS] = { NULL };
    void *depth_stencil = NULL;
    VMSVGA3DDxvkSurface *dsv_surface = NULL;
    uint32_t i;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        render_target_count > SVGA3D_MAX_RENDER_TARGETS ||
        (render_target_count != 0 && render_target_ids == NULL)) {
        return false;
    }

    for (i = 0; i < render_target_count; i++) {
        if (render_target_ids[i] != SVGA3D_INVALID_ID) {
            VMSVGA3DDxvkView *v = vmsvga3d_dxvk_d3d11_view_find(
                dxvk, VMSVGA3D_DXVK_VIEW_RENDER_TARGET, cid,
                render_target_ids[i], NULL);
            if (v == NULL || v->view == NULL) {
                return false;
            }
            render_targets[i] = v->view;
            rtv_surfaces[i] = v->surface;
        }
    }

    if (depth_stencil_view_id != SVGA3D_INVALID_ID) {
        VMSVGA3DDxvkView *v = vmsvga3d_dxvk_d3d11_view_find(
            dxvk, VMSVGA3D_DXVK_VIEW_DEPTH_STENCIL, cid,
            depth_stencil_view_id, NULL);
        if (v == NULL || v->view == NULL) {
            return false;
        }
        depth_stencil = v->view;
        dsv_surface = v->surface;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_SET_RENDER_TARGETS,
            &set_targets, sizeof(set_targets))) {
        return false;
    }

    set_targets(dxvk->d3d11_context, render_target_count, render_targets,
                depth_stencil);
    memset(dxvk->d3d11_bound_rtv_surfaces, 0,
           sizeof(dxvk->d3d11_bound_rtv_surfaces));
    for (i = 0; i < render_target_count; i++) {
        dxvk->d3d11_bound_rtv_surfaces[i] = rtv_surfaces[i];
    }
    dxvk->d3d11_bound_dsv_surface = dsv_surface;
    memset(dxvk->d3d11_bound_om_uav_surfaces, 0,
           sizeof(dxvk->d3d11_bound_om_uav_surfaces));

    (void)uav_start_slot;
    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)render_target_count;
    (void)render_target_ids;
    (void)depth_stencil_view_id;
    (void)uav_start_slot;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_blend_state(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id,
    const float blend_factor[4], uint32_t sample_mask)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11OMSetBlendState set_state = NULL;
    void *state = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        (state_id != SVGA3D_INVALID_ID && blend_factor == NULL) ||
        !vmsvga3d_dxvk_d3d11_state_object(
            dxvk, VMSVGA3D_DXVK_STATE_BLEND, cid, state_id, &state) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_SET_BLEND_STATE,
            &set_state, sizeof(set_state))) {
        return false;
    }

    {
        float f0 = state_id == SVGA3D_INVALID_ID ? 1.0f : blend_factor[0];
        float f1 = state_id == SVGA3D_INVALID_ID ? 1.0f : blend_factor[1];
        float f2 = state_id == SVGA3D_INVALID_ID ? 1.0f : blend_factor[2];
        float f3 = state_id == SVGA3D_INVALID_ID ? 1.0f : blend_factor[3];
        if (vmsvga3d_dxvk_state_cache_enabled() &&
            dxvk->d3d11_bound_blend_valid &&
            dxvk->d3d11_bound_blend_state == state &&
            dxvk->d3d11_bound_sample_mask == sample_mask &&
            memcmp(dxvk->d3d11_bound_blend_factor,
                   (const float[4]){ f0, f1, f2, f3 },
                   sizeof(dxvk->d3d11_bound_blend_factor)) == 0) {
            dxvk->state_cache_stats.dx11_hit++;
            return true;
        }
        dxvk->state_cache_stats.dx11_miss++;
        set_state(dxvk->d3d11_context, state,
                  state_id == SVGA3D_INVALID_ID ? NULL : blend_factor,
                  sample_mask);
        dxvk->d3d11_bound_blend_state = state;
        dxvk->d3d11_bound_blend_factor[0] = f0;
        dxvk->d3d11_bound_blend_factor[1] = f1;
        dxvk->d3d11_bound_blend_factor[2] = f2;
        dxvk->d3d11_bound_blend_factor[3] = f3;
        dxvk->d3d11_bound_sample_mask = sample_mask;
        dxvk->d3d11_bound_blend_valid = true;
    }

    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-BLEND-BIND cid=%u id=%u native=%u sampleMask=0x%08x result=OK",
        cid, state_id, state != NULL ? 1u : 0u, sample_mask);
    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)state_id;
    (void)blend_factor;
    (void)sample_mask;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_depth_stencil_state(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id,
    uint32_t stencil_ref)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11OMSetDepthStencilState set_state = NULL;
    void *state = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_d3d11_state_object(
            dxvk, VMSVGA3D_DXVK_STATE_DEPTH_STENCIL, cid, state_id, &state) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_SET_DEPTH_STENCIL_STATE,
            &set_state, sizeof(set_state))) {
        return false;
    }

    {
        uint32_t eff_ref = state_id == SVGA3D_INVALID_ID ? 0u : stencil_ref;
        if (vmsvga3d_dxvk_state_cache_enabled() &&
            dxvk->d3d11_bound_ds_valid &&
            dxvk->d3d11_bound_ds_state == state &&
            dxvk->d3d11_bound_stencil_ref == eff_ref) {
            dxvk->state_cache_stats.dx11_hit++;
            return true;
        }
        dxvk->state_cache_stats.dx11_miss++;
        set_state(dxvk->d3d11_context, state, eff_ref);
        dxvk->d3d11_bound_ds_state = state;
        dxvk->d3d11_bound_stencil_ref = eff_ref;
        dxvk->d3d11_bound_ds_valid = true;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)state_id;
    (void)stencil_ref;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_rasterizer_state(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t state_id)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11RSSetState set_state = NULL;
    void *state = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_d3d11_state_object(
            dxvk, VMSVGA3D_DXVK_STATE_RASTERIZER, cid, state_id, &state) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_SET_STATE,
            &set_state, sizeof(set_state))) {
        return false;
    }

    if (vmsvga3d_dxvk_state_cache_enabled() &&
        dxvk->d3d11_bound_rs_valid &&
        dxvk->d3d11_bound_rs_state == state) {
        dxvk->state_cache_stats.dx11_hit++;
        return true;
    }
    dxvk->state_cache_stats.dx11_miss++;
    set_state(dxvk->d3d11_context, state);
    dxvk->d3d11_bound_rs_state = state;
    dxvk->d3d11_bound_rs_valid = true;
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-RASTER-BIND cid=%u id=%u native=%u result=OK",
        cid, state_id, state != NULL ? 1u : 0u);

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)state_id;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_samplers(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stage_index,
    uint32_t start_slot, uint32_t sampler_count, const uint32_t *state_ids)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11SetSamplers set_samplers = NULL;
    void *states[SVGA3D_DX_MAX_SAMPLERS] = { NULL };
    uint32_t method;
    uint32_t i;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        sampler_count > SVGA3D_DX_MAX_SAMPLERS ||
        start_slot > SVGA3D_DX_MAX_SAMPLERS ||
        sampler_count > SVGA3D_DX_MAX_SAMPLERS - start_slot ||
        (sampler_count != 0 && state_ids == NULL)) {
        return false;
    }

    switch (stage_index) {
    case 0:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_SET_SAMPLERS;
        break;
    case 1:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_SET_SAMPLERS;
        break;
    case 2:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GS_SET_SAMPLERS;
        break;
    case 3:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_HS_SET_SAMPLERS;
        break;
    case 4:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DS_SET_SAMPLERS;
        break;
    case 5:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CS_SET_SAMPLERS;
        break;
    default:
        return false;
    }

    for (i = 0; i < sampler_count; i++) {
        if (!vmsvga3d_dxvk_d3d11_state_object(
                dxvk, VMSVGA3D_DXVK_STATE_SAMPLER, cid, state_ids[i],
                &states[i])) {
            return false;
        }
    }

    if (vmsvga3d_dxvk_state_cache_enabled() &&
        stage_index < SVGA3D_NUM_SHADERTYPE) {
        bool all_match = true;
        for (i = 0; i < sampler_count; i++) {
            uint32_t slot = start_slot + i;
            if (!dxvk->d3d11_bound_sampler_valid[stage_index][slot] ||
                dxvk->d3d11_bound_samplers[stage_index][slot] != states[i]) {
                all_match = false;
                break;
            }
        }
        if (all_match) {
            dxvk->state_cache_stats.dx11_hit++;
            return true;
        }
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, method,
            &set_samplers, sizeof(set_samplers))) {
        return false;
    }

    dxvk->state_cache_stats.dx11_miss++;
    set_samplers(dxvk->d3d11_context, start_slot, sampler_count, states);
    if (stage_index < SVGA3D_NUM_SHADERTYPE) {
        for (i = 0; i < sampler_count; i++) {
            uint32_t slot = start_slot + i;
            dxvk->d3d11_bound_samplers[stage_index][slot] = states[i];
            dxvk->d3d11_bound_sampler_valid[stage_index][slot] = true;
        }
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)stage_index;
    (void)start_slot;
    (void)sampler_count;
    (void)state_ids;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_primitive_topology(
    VMSVGA3DDxvk *dxvk, uint32_t topology)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11IASetPrimitiveTopology set_topology = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_SET_PRIMITIVE_TOPOLOGY,
            &set_topology, sizeof(set_topology))) {
        return false;
    }

    if (vmsvga3d_dxvk_state_cache_enabled() &&
        dxvk->d3d11_bound_topology_valid &&
        dxvk->d3d11_bound_topology == topology) {
        dxvk->state_cache_stats.dx11_hit++;
        return true;
    }
    dxvk->state_cache_stats.dx11_miss++;
    set_topology(dxvk->d3d11_context, topology);
    dxvk->d3d11_bound_topology = topology;
    dxvk->d3d11_bound_topology_valid = true;

    return true;
#else
    (void)dxvk;
    (void)topology;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_viewports(
    VMSVGA3DDxvk *dxvk, uint32_t viewport_count, const void *viewports)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11RSSetViewports set_viewports = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        viewport_count > SVGA3D_DX_MAX_VIEWPORTS ||
        (viewport_count != 0 && viewports == NULL) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_SET_VIEWPORTS,
            &set_viewports, sizeof(set_viewports))) {
        return false;
    }

    if (vmsvga3d_dxvk_state_cache_enabled() &&
        dxvk->d3d11_bound_viewports_valid &&
        dxvk->d3d11_bound_viewport_count == viewport_count &&
        (viewport_count == 0 ||
         memcmp(dxvk->d3d11_bound_viewports, viewports,
                viewport_count * sizeof(SVGA3dViewport)) == 0)) {
        dxvk->state_cache_stats.dx11_hit++;
        return true;
    }

    dxvk->state_cache_stats.dx11_miss++;
    set_viewports(dxvk->d3d11_context, viewport_count,
                  (const SVGA3dViewport *)viewports);
    dxvk->d3d11_bound_viewport_count = viewport_count;
    if (viewport_count != 0) {
        memcpy(dxvk->d3d11_bound_viewports, viewports,
               viewport_count * sizeof(SVGA3dViewport));
    }
    dxvk->d3d11_bound_viewports_valid = true;

    return true;
#else
    (void)dxvk;
    (void)viewport_count;
    (void)viewports;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_scissor_rects(
    VMSVGA3DDxvk *dxvk, uint32_t rect_count, const void *rects)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11RSSetScissorRects set_rects = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        rect_count > SVGA3D_DX_MAX_SCISSORRECTS ||
        (rect_count != 0 && rects == NULL) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_SET_SCISSOR_RECTS,
            &set_rects, sizeof(set_rects))) {
        return false;
    }

    if (vmsvga3d_dxvk_state_cache_enabled() &&
        dxvk->d3d11_bound_scissor_rects_valid &&
        dxvk->d3d11_bound_scissor_rect_count == rect_count &&
        (rect_count == 0 ||
         memcmp(dxvk->d3d11_bound_scissor_rects, rects,
                rect_count * sizeof(SVGASignedRect)) == 0)) {
        dxvk->state_cache_stats.dx11_hit++;
        return true;
    }

    dxvk->state_cache_stats.dx11_miss++;
    set_rects(dxvk->d3d11_context, rect_count,
              (const SVGASignedRect *)rects);
    dxvk->d3d11_bound_scissor_rect_count = rect_count;
    if (rect_count != 0) {
        memcpy(dxvk->d3d11_bound_scissor_rects, rects,
               rect_count * sizeof(SVGASignedRect));
    }
    dxvk->d3d11_bound_scissor_rects_valid = true;

    return true;
#else
    (void)dxvk;
    (void)rect_count;
    (void)rects;
    return false;
#endif
}

typedef struct vmsvga3d_dxvk_d3d11_blit_constants_s {
    float src_scale_x;
    float src_scale_y;
    float src_offset_x;
    float src_offset_y;
    float dst_scale_x;
    float dst_scale_y;
    float dst_offset_x;
    float dst_offset_y;
} VMSVGA3DDxvkD3D11BlitConstants;

static bool vmsvga3d_dxvk_d3d11_blit_shader(
    VMSVGA3DDxvk *dxvk, uint32_t program_type,
    const uint32_t *tokens, uint32_t token_count, bool vertex, void **shader)
{
    VMSVGA3DD3D10ShaderInfo info = { 0 };
    VMSVGA3DD3D10ShaderDXBC dxbc = { 0 };
    VMSVGA3DDxvkD3D11CreateShader create_shader = NULL;
    uint32_t method;
    int32_t result;

    if (shader == NULL || tokens == NULL || token_count == 0) {
        return false;
    }

    info.program_type = program_type;
    info.rewritten_bytecode = (void *)tokens;
    info.rewritten_bytecode_size = token_count * sizeof(tokens[0]);

    if (vertex) {
        info.input_signature_count = 1;
        info.input_signature[0].registerIndex = 0;
        info.input_signature[0].semanticName = SVGADX_SIGNATURE_SEMANTIC_NAME_VERTEX_ID;
        info.input_signature[0].mask = 1;
        info.input_signature[0].componentType = VMSVGA3D_D3D10_SHADER_COMPONENT_UINT32;
        info.input_semantic[0].semantic_name = "SV_VertexID";
        info.input_semantic[0].read_write_mask = 0x01;

        info.output_signature_count = 3;
        info.output_signature[0].registerIndex = 0;
        info.output_signature[0].semanticName = SVGADX_SIGNATURE_SEMANTIC_NAME_POSITION;
        info.output_signature[0].mask = 0x0f;
        info.output_signature[0].componentType = VMSVGA3D_D3D10_SHADER_COMPONENT_FLOAT32;
        info.output_semantic[0].semantic_name = "SV_POSITION";
        info.output_signature[1].registerIndex = 1;
        info.output_signature[1].semanticName = SVGADX_SIGNATURE_SEMANTIC_NAME_UNDEFINED;
        info.output_signature[1].mask = 0x03;
        info.output_signature[1].componentType = VMSVGA3D_D3D10_SHADER_COMPONENT_FLOAT32;
        info.output_semantic[1].semantic_name = "TEXCOORD";
        info.output_semantic[1].read_write_mask = 0x0c;
        info.output_signature[2] = info.output_signature[1];
        info.output_signature[2].mask = 0x0c;
        info.output_semantic[2].semantic_name = "TEXCOORD";
        info.output_semantic[2].semantic_index = 1;
        info.output_semantic[2].read_write_mask = 0x03;
        method = VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_VERTEX_SHADER;
    } else {
        info.input_signature_count = 3;
        info.input_signature[0].registerIndex = 0;
        info.input_signature[0].semanticName = SVGADX_SIGNATURE_SEMANTIC_NAME_POSITION;
        info.input_signature[0].mask = 0x0f;
        info.input_signature[0].componentType = VMSVGA3D_D3D10_SHADER_COMPONENT_FLOAT32;
        info.input_semantic[0].semantic_name = "SV_POSITION";
        info.input_signature[1].registerIndex = 1;
        info.input_signature[1].semanticName = SVGADX_SIGNATURE_SEMANTIC_NAME_UNDEFINED;
        info.input_signature[1].mask = 0x03;
        info.input_signature[1].componentType = VMSVGA3D_D3D10_SHADER_COMPONENT_FLOAT32;
        info.input_semantic[1].semantic_name = "TEXCOORD";
        info.input_semantic[1].read_write_mask = 0x03;
        info.input_signature[2] = info.input_signature[1];
        info.input_signature[2].mask = 0x0c;
        info.input_semantic[2].semantic_name = "TEXCOORD";
        info.input_semantic[2].semantic_index = 1;
        info.input_semantic[2].read_write_mask = 0x04;
        info.output_signature_count = 1;
        info.output_signature[0].registerIndex = 0;
        info.output_signature[0].semanticName = SVGADX_SIGNATURE_SEMANTIC_NAME_UNDEFINED;
        info.output_signature[0].mask = 0x0f;
        info.output_signature[0].componentType = VMSVGA3D_D3D10_SHADER_COMPONENT_FLOAT32;
        info.output_semantic[0].semantic_name = "SV_TARGET";
        method = VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_PIXEL_SHADER;
    }

    if (vmsvga3d_d3d10_shader_create_dxbc(&info, &dxbc) ==
            VMSVGA3D_D3D10_LEVEL_INVALID ||
        dxbc.data == NULL || dxbc.size == 0 ||
        !vmsvga3d_dxvk_get_method(dxvk->d3d11_device, method,
                                  &create_shader, sizeof(create_shader))) {
        vmsvga3d_d3d10_shader_dxbc_release(&dxbc);
        return false;
    }

    result = create_shader(dxvk->d3d11_device, dxbc.data, dxbc.size, NULL, shader);

    vmsvga3d_d3d10_shader_dxbc_release(&dxbc);

    return vmsvga3d_dxvk_succeeded(result) && *shader != NULL;
}

static void vmsvga3d_dxvk_d3d11_blitter_reset(VMSVGA3DDxvk *dxvk)
{
    void **objects[] = {
        &dxvk->d3d11_blit_constant_buffer,
        &dxvk->d3d11_blit_vertex_shader,
        &dxvk->d3d11_blit_pixel_shader,
        &dxvk->d3d11_blit_pixel_shader_srgb,
        &dxvk->d3d11_blit_sampler_state,
        &dxvk->d3d11_blit_rasterizer_state,
        &dxvk->d3d11_blit_blend_state,
    };
    uint32_t i;

    for (i = 0; i < G_N_ELEMENTS(objects); i++) {
        if (*objects[i] != NULL) {
            vmsvga3d_dxvk_release(*objects[i], VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
            *objects[i] = NULL;
        }
    }

    dxvk->d3d11_blitter_initialized = false;
}

static bool vmsvga3d_dxvk_d3d11_blitter_init(VMSVGA3DDxvk *dxvk)
{
    static const uint32_t vs_tokens[] = {
        0x00010050,0x00000061,0x0100086a,0x04000059,0x00208e46,0x00000000,0x00000002,0x04000060,
        0x00101012,0x00000000,0x00000006,
        0x04000067,0x001020f2,0x00000000,0x00000001,0x03000065,0x00102032,0x00000001,0x03000065,
        0x001020c2,0x00000001,
        0x02000068,0x00000001,0x0a000001,0x00100032,0x00000000,0x00101006,0x00000000,0x00004002,
        0x00000001,0x00000002,0x00000000,0x00000000,
        0x0f000037,0x001000c2,0x00000000,0x00100406,0x00000000,0x00004002,0x00000000,0x00000000,
        0x3f800000,0xbf800000,0x00004002,0x00000000,0x00000000,0xbf800000,0x3f800000,
        0x0d000037,0x00100032,0x00000000,0x00100046,0x00000000,0x00208046,0x00000000,0x00000000,
        0x00004002,0x00000000,0x00000000,0x00000000,0x00000000,
        0x08000000,0x00102032,0x00000001,0x00100046,0x00000000,0x00208ae6,0x00000000,0x00000000,
        0x0b000032,0x00102032,0x00000000,0x00100ae6,0x00000000,0x00208046,0x00000000,0x00000001,
        0x00208ae6,0x00000000,0x00000001,
        0x08000036,0x001020c2,0x00000000,0x00004002,0x00000000,0x00000000,0x00000000,0x3f800000,
        0x08000036,0x001020c2,0x00000001,0x00004002,0x00000000,0x00000000,0x3f800000,0x00000000,
        0x0100003e
    };
    /* Preserve source alpha (r0.xyzw -> o0.xyzw) instead of forcing o0.w = 1.0
     * via v1.z: D3D11 apps with DwmExtendFrameIntoClientArea glass frames or
     * layered transparent popups (e.g. Chromium/Supermium on Win7 Aero) rely
     * on DX_PRESENTBLT preserving stored alpha when blitting into DWM's
     * A8R8G8B8 redirection surface. X8/B8G8R8X8 sources still sample alpha = 1
     * automatically through their DXGI_FORMAT_*X8 SRV view. */
    static const uint32_t ps_tokens[] = {
        0x00000050,0x0000002b,0x0100086a,0x0300005a,0x00106000,0x00000000,0x04001858,0x00107000,
        0x00000000,0x00005555,
        0x03001062,0x00101032,0x00000001,0x03001062,0x00101042,0x00000001,0x03000065,0x001020f2,
        0x00000000,0x02000068,0x00000001,
        0x8b000045,0x800000c2,0x00155543,0x001000f2,0x00000000,0x00101046,0x00000001,0x00107e46,
        0x00000000,0x00106000,0x00000000,
        0x05000036,0x00102072,0x00000000,0x00100246,0x00000000,
        0x05000036,0x00102082,0x00000000,0x0010003a,0x00000000,0x0100003e
    };
    static const uint32_t ps_srgb_tokens[] = {
        0x00000050,0x0000003a,0x0100086a,0x0300005a,0x00106000,0x00000000,0x04001858,0x00107000,
        0x00000000,0x00005555,
        0x03001062,0x00101032,0x00000001,0x03001062,0x00101042,0x00000001,0x03000065,0x001020f2,
        0x00000000,0x02000068,0x00000001,
        0x8b000045,0x800000c2,0x00155543,0x001000f2,0x00000000,0x00101046,0x00000001,0x00107e46,
        0x00000000,0x00106000,0x00000000,
        0x0500002f,0x00100072,0x00000000,0x00100246,0x00000000,
        0x0a000038,0x00100072,0x00000000,0x00100246,0x00000000,0x00004002,0x3ee8ba2f,0x3ee8ba2f,
        0x3ee8ba2f,0x00000000,
        0x05000019,0x00102072,0x00000000,0x00100246,0x00000000,
        0x05000036,0x00102082,0x00000000,0x0010003a,0x00000000,0x0100003e
    };

    VMSVGA3DDxvkD3D11CreateBuffer create_buffer = NULL;
    VMSVGA3DDxvkD3D11CreateSamplerState create_sampler = NULL;
    VMSVGA3DDxvkD3D11CreateRasterizerState create_rasterizer = NULL;
    VMSVGA3DDxvkD3D11CreateBlendState create_blend = NULL;
    VMSVGA3DDxvkD3D11BufferDesc buffer_desc = { 0 };
    VMSVGA3DD3D10SamplerDesc sampler = { 0 };
    VMSVGA3DD3D10RasterizerDesc rasterizer = { 0 };
    VMSVGA3DD3D10BlendDesc blend = { 0 };
    uint32_t i;

    if (dxvk->d3d11_blitter_initialized) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_BUFFER,
            &create_buffer, sizeof(create_buffer)) ||
        !vmsvga3d_dxvk_get_method(dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_SAMPLER_STATE,
            &create_sampler, sizeof(create_sampler)) ||
        !vmsvga3d_dxvk_get_method(dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_RASTERIZER_STATE,
            &create_rasterizer, sizeof(create_rasterizer)) ||
        !vmsvga3d_dxvk_get_method(dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_BLEND_STATE,
            &create_blend, sizeof(create_blend))) {
        return false;
    }

    buffer_desc.byte_width = sizeof(VMSVGA3DDxvkD3D11BlitConstants);
    buffer_desc.usage = VMSVGA3D_DXVK_D3D11_USAGE_DYNAMIC;
    buffer_desc.bind_flags = VMSVGA3D_DXVK_D3D11_BIND_CONSTANT_BUFFER;
    buffer_desc.cpu_access_flags = VMSVGA3D_DXVK_D3D11_CPU_ACCESS_WRITE;

    if (!vmsvga3d_dxvk_succeeded(create_buffer(dxvk->d3d11_device, &buffer_desc,
                                                NULL, &dxvk->d3d11_blit_constant_buffer)) ||
        dxvk->d3d11_blit_constant_buffer == NULL ||
        !vmsvga3d_dxvk_d3d11_blit_shader(dxvk,
            VMSVGA3D_D3D10_SHADER_PROGRAM_VERTEX, vs_tokens,
            G_N_ELEMENTS(vs_tokens), true, &dxvk->d3d11_blit_vertex_shader) ||
        !vmsvga3d_dxvk_d3d11_blit_shader(dxvk,
            VMSVGA3D_D3D10_SHADER_PROGRAM_PIXEL, ps_tokens,
            G_N_ELEMENTS(ps_tokens), false, &dxvk->d3d11_blit_pixel_shader) ||
        !vmsvga3d_dxvk_d3d11_blit_shader(dxvk,
            VMSVGA3D_D3D10_SHADER_PROGRAM_PIXEL, ps_srgb_tokens,
            G_N_ELEMENTS(ps_srgb_tokens), false,
            &dxvk->d3d11_blit_pixel_shader_srgb)) {
        goto fail;
    }

    sampler.filter = VMSVGA3D_DXVK_D3D11_FILTER_ANISOTROPIC;
    sampler.address_u = VMSVGA3D_DXVK_D3D11_TEXTURE_ADDRESS_WRAP;
    sampler.address_v = VMSVGA3D_DXVK_D3D11_TEXTURE_ADDRESS_WRAP;
    sampler.address_w = VMSVGA3D_DXVK_D3D11_TEXTURE_ADDRESS_WRAP;
    sampler.max_anisotropy = 4;
    sampler.comparison_func = VMSVGA3D_DXVK_D3D11_COMPARISON_ALWAYS;
    sampler.max_lod = 0.0f;

    if (!vmsvga3d_dxvk_succeeded(create_sampler(dxvk->d3d11_device, &sampler,
                                                 &dxvk->d3d11_blit_sampler_state)) ||
        dxvk->d3d11_blit_sampler_state == NULL) {
        goto fail;
    }

    rasterizer.fill_mode = VMSVGA3D_DXVK_D3D11_FILL_SOLID;
    rasterizer.cull_mode = VMSVGA3D_DXVK_D3D11_CULL_NONE;

    if (!vmsvga3d_dxvk_succeeded(create_rasterizer(dxvk->d3d11_device,
            &rasterizer, &dxvk->d3d11_blit_rasterizer_state)) ||
        dxvk->d3d11_blit_rasterizer_state == NULL) {
        goto fail;
    }

    for (i = 0; i < SVGA3D_DX_MAX_RENDER_TARGETS; i++) {
        blend.render_target[i].src_blend = VMSVGA3D_DXVK_D3D11_BLEND_SRC_COLOR;
        blend.render_target[i].dest_blend = VMSVGA3D_DXVK_D3D11_BLEND_ZERO;
        blend.render_target[i].blend_op = VMSVGA3D_DXVK_D3D11_BLEND_OP_ADD;
        blend.render_target[i].src_blend_alpha = VMSVGA3D_DXVK_D3D11_BLEND_SRC_ALPHA;
        blend.render_target[i].dest_blend_alpha = VMSVGA3D_DXVK_D3D11_BLEND_ZERO;
        blend.render_target[i].blend_op_alpha = VMSVGA3D_DXVK_D3D11_BLEND_OP_ADD;
        blend.render_target[i].write_mask = VMSVGA3D_DXVK_D3D11_COLOR_WRITE_ENABLE_ALL;
    }

    if (!vmsvga3d_dxvk_succeeded(create_blend(dxvk->d3d11_device, &blend,
                                               &dxvk->d3d11_blit_blend_state)) ||
        dxvk->d3d11_blit_blend_state == NULL) {
        goto fail;
    }

    dxvk->d3d11_blitter_initialized = true;

    return true;

fail:
    vmsvga3d_dxvk_d3d11_blitter_reset(dxvk);
    return false;
}

static bool vmsvga3d_dxvk_d3d11_present_copy_srv_get(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface,
    uint32_t subresource, uint32_t view_format, void **view)
{
    VMSVGA3DDxvkD3D11CreateTexture2D create_texture2d = NULL;
    VMSVGA3DDxvkD3D11CreateShaderResourceView create_srv = NULL;
    VMSVGA3DDxvkD3D11CopySubresourceRegion copy_region = NULL;
    VMSVGA3DDxvkD3D11Texture2DDesc desc = { 0 };
    VMSVGA3DDxvkD3D11SRVDesc srv_desc = { 0 };
    const VMSVGA3DD3D10CreateDesc *source_desc;
    uint64_t max_subresources;
    uint32_t mip_level;
    uint32_t width;
    uint32_t height;
    void *created = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        dxvk->d3d11_context == NULL || view == NULL || surface == NULL ||
        !surface->d3d11_resident || surface->d3d11_resource == NULL ||
        !surface->d3d11_desc.valid) {
        return false;
    }

    source_desc = &surface->d3d11_desc;
    max_subresources =
        (uint64_t)source_desc->mip_levels * source_desc->array_size;
    if (source_desc->resource_dimension !=
            VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE2D ||
        source_desc->mip_levels == 0 || source_desc->array_size == 0 ||
        source_desc->sample_count != 1 || subresource >= max_subresources ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_TEXTURE2D,
            &create_texture2d, sizeof(create_texture2d)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_SHADER_RESOURCE_VIEW,
            &create_srv, sizeof(create_srv)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_COPY_SUBRESOURCE_REGION,
            &copy_region, sizeof(copy_region))) {
        return false;
    }

    mip_level = subresource % source_desc->mip_levels;
    width = MAX(1u, source_desc->width >> mip_level);
    height = MAX(1u, source_desc->height >> mip_level);

    if (surface->d3d11_present_copy == NULL ||
        surface->d3d11_present_copy_width != width ||
        surface->d3d11_present_copy_height != height ||
        surface->d3d11_present_copy_resource_format != source_desc->format) {
        if (surface->d3d11_present_copy_srv != NULL) {
            vmsvga3d_dxvk_release(surface->d3d11_present_copy_srv,
                                  VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
            surface->d3d11_present_copy_srv = NULL;
        }
        if (surface->d3d11_present_copy != NULL) {
            vmsvga3d_dxvk_release(surface->d3d11_present_copy,
                                  VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
            surface->d3d11_present_copy = NULL;
        }

        desc.width = width;
        desc.height = height;
        desc.mip_levels = 1;
        desc.array_size = 1;
        desc.format = source_desc->format;
        desc.sample_desc.count = 1;
        desc.usage = VMSVGA3D_DXVK_D3D11_USAGE_DEFAULT;
        desc.bind_flags = VMSVGA3D_DXVK_D3D11_BIND_SHADER_RESOURCE;

        result = create_texture2d(dxvk->d3d11_device, &desc, NULL,
                                  &surface->d3d11_present_copy);
        if (!vmsvga3d_dxvk_succeeded(result) ||
            surface->d3d11_present_copy == NULL) {
            surface->d3d11_present_copy = NULL;
            return false;
        }

        surface->d3d11_present_copy_width = width;
        surface->d3d11_present_copy_height = height;
        surface->d3d11_present_copy_resource_format = source_desc->format;
        surface->d3d11_present_copy_view_format = 0;
    }

    if (surface->d3d11_present_copy_srv == NULL ||
        surface->d3d11_present_copy_view_format != view_format) {
        if (surface->d3d11_present_copy_srv != NULL) {
            vmsvga3d_dxvk_release(surface->d3d11_present_copy_srv,
                                  VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
            surface->d3d11_present_copy_srv = NULL;
        }

        srv_desc.format = view_format;
        srv_desc.view_dimension =
            VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE2D;
        srv_desc.data[0] = 0;
        srv_desc.data[1] = 1;
        result = create_srv(dxvk->d3d11_device,
                            surface->d3d11_present_copy, &srv_desc, &created);
        if (!vmsvga3d_dxvk_succeeded(result) || created == NULL) {
            return false;
        }

        surface->d3d11_present_copy_srv = created;
        surface->d3d11_present_copy_view_format = view_format;
    }

    /*
     * PRESENTBLT may legally use a render-target-only surface as its source.
     * Such a resource cannot have an SRV created directly.  Keep the original
     * guest resource flags intact and copy the selected subresource into this
     * cached SRV-capable texture entirely on the GPU before running the shader
     * blitter.
     */
    copy_region(dxvk->d3d11_context, surface->d3d11_present_copy, 0,
                0, 0, 0, surface->d3d11_resource, subresource, NULL);

    *view = surface->d3d11_present_copy_srv;
    return true;
}

static bool vmsvga3d_dxvk_d3d11_present_srv_get(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface,
    uint32_t subresource, uint32_t format, void **view)
{
    VMSVGA3DDxvkD3D11CreateShaderResourceView create_srv = NULL;
    VMSVGA3DDxvkD3D11SRVDesc desc = { 0 };
    void *created = NULL;
    int32_t result;

    if (view == NULL || surface == NULL || surface->d3d11_resource == NULL) {
        return false;
    }

    if ((surface->d3d11_desc.bind_flags &
         VMSVGA3D_DXVK_D3D11_BIND_SHADER_RESOURCE) == 0) {
        return vmsvga3d_dxvk_d3d11_present_copy_srv_get(
            dxvk, surface, subresource, format, view);
    }

    if (surface->d3d11_present_srv != NULL &&
        surface->d3d11_present_srv_subresource == subresource &&
        surface->d3d11_present_srv_format == format) {
        *view = surface->d3d11_present_srv;
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_SHADER_RESOURCE_VIEW,
            &create_srv, sizeof(create_srv))) {
        return false;
    }

    desc.format = format;
    desc.view_dimension = VMSVGA3D_DXVK_D3D11_SRV_DIMENSION_TEXTURE2D;
    desc.data[0] = subresource;
    desc.data[1] = 1;
    result = create_srv(dxvk->d3d11_device, surface->d3d11_resource,
                        &desc, &created);
    if (!vmsvga3d_dxvk_succeeded(result) || created == NULL) {
        return false;
    }

    if (surface->d3d11_present_srv != NULL) {
        vmsvga3d_dxvk_release(surface->d3d11_present_srv,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    surface->d3d11_present_srv = created;
    surface->d3d11_present_srv_subresource = subresource;
    surface->d3d11_present_srv_format = format;
    *view = created;
    return true;
}

static bool vmsvga3d_dxvk_d3d11_present_rtv_get(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface,
    uint32_t subresource, uint32_t format, void **view)
{
    VMSVGA3DDxvkD3D11CreateRenderTargetView create_rtv = NULL;
    VMSVGA3DDxvkD3D11RTVDesc desc = { 0 };
    void *created = NULL;
    int32_t result;

    if (view == NULL || surface == NULL || surface->d3d11_resource == NULL) {
        return false;
    }

    if (surface->d3d11_present_rtv != NULL &&
        surface->d3d11_present_rtv_subresource == subresource &&
        surface->d3d11_present_rtv_format == format) {
        *view = surface->d3d11_present_rtv;
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_RENDERTARGET_VIEW,
            &create_rtv, sizeof(create_rtv))) {
        return false;
    }

    desc.format = format;
    desc.view_dimension = VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE2D;
    desc.data[0] = subresource;
    result = create_rtv(dxvk->d3d11_device, surface->d3d11_resource,
                        &desc, &created);
    if (!vmsvga3d_dxvk_succeeded(result) || created == NULL) {
        return false;
    }

    if (surface->d3d11_present_rtv != NULL) {
        vmsvga3d_dxvk_release(surface->d3d11_present_rtv,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    surface->d3d11_present_rtv = created;
    surface->d3d11_present_rtv_subresource = subresource;
    surface->d3d11_present_rtv_format = format;
    *view = created;
    return true;
}

bool vmsvga3d_dxvk_d3d11_present_blt(
    VMSVGA3DDxvk *dxvk,
    VMSVGA3DDxvkSurface *source, uint32_t source_subresource,
    uint32_t source_format, const SVGA3dBox *source_box,
    const SVGA3dSize *source_size, bool source_srgb,
    VMSVGA3DDxvkSurface *destination, uint32_t destination_subresource,
    uint32_t destination_format, const SVGA3dBox *destination_box,
    const SVGA3dSize *destination_size)
{
    VMSVGA3DDxvkD3D11SetConstantBuffers set_vs_cb = NULL;
    VMSVGA3DDxvkD3D11IASetInputLayout set_layout = NULL;
    VMSVGA3DDxvkD3D11IASetPrimitiveTopology set_topology = NULL;
    VMSVGA3DDxvkD3D11SetShader set_vs = NULL, set_hs = NULL, set_ds = NULL;
    VMSVGA3DDxvkD3D11SetShader set_gs = NULL, set_ps = NULL;
    VMSVGA3DDxvkD3D11SetShaderResources set_ps_srv = NULL;
    VMSVGA3DDxvkD3D11SetSamplers set_ps_sampler = NULL;
    VMSVGA3DDxvkD3D11RSSetState set_rs = NULL;
    VMSVGA3DDxvkD3D11OMSetBlendState set_blend = NULL;
    VMSVGA3DDxvkD3D11OMSetRenderTargets set_rt = NULL;
    VMSVGA3DDxvkD3D11RSSetViewports set_viewports = NULL;
    VMSVGA3DDxvkD3D11Map map = NULL;
    VMSVGA3DDxvkD3D11Unmap unmap = NULL;
    VMSVGA3DDxvkD3D11Draw draw = NULL;
    VMSVGA3DDxvkD3D11MappedSubresource mapped = { 0 };
    VMSVGA3DDxvkD3D11BlitConstants constants;
    SVGA3dViewport viewport = { 0 };
    float blend_factor[4] = { 0, 0, 0, 0 };
    void *srv = NULL;
    void *rtv = NULL;
    void *null_shader = NULL;
    int32_t result;
    bool mapped_valid = false;
    bool success = false;

    if (!vmsvga3d_dxvk_ready(dxvk) || source == NULL || destination == NULL ||
        !source->d3d11_resident || !destination->d3d11_resident ||
        source->d3d11_resource == NULL || destination->d3d11_resource == NULL ||
        source_box == NULL || destination_box == NULL || source_size == NULL ||
        destination_size == NULL || source_size->width == 0 ||
        source_size->height == 0 || destination_size->width == 0 ||
        destination_size->height == 0 ||
        !vmsvga3d_dxvk_d3d11_blitter_init(dxvk)) {
        return false;
    }

    if (!vmsvga3d_dxvk_d3d11_present_rtv_get(
            dxvk, destination, destination_subresource, destination_format,
            &rtv) ||
        !vmsvga3d_dxvk_d3d11_present_srv_get(
            dxvk, source, source_subresource, source_format, &srv)) {
        goto out;
    }

#define GET_BLIT_METHOD(slot, fn) \
  vmsvga3d_dxvk_get_method(dxvk->d3d11_context, (slot), &(fn), sizeof(fn))
    if (!GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_SET_RENDER_TARGETS, set_rt) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_SET_CONSTANT_BUFFERS, set_vs_cb) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_SET_INPUT_LAYOUT, set_layout) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_SET_PRIMITIVE_TOPOLOGY, set_topology)
            ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_SET_SHADER, set_vs) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_HS_SET_SHADER, set_hs) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DS_SET_SHADER, set_ds) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GS_SET_SHADER, set_gs) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_SET_SHADER_RESOURCES, set_ps_srv) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_SET_SHADER, set_ps) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_SET_SAMPLERS, set_ps_sampler) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_SET_STATE, set_rs) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_OM_SET_BLEND_STATE, set_blend) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RS_SET_VIEWPORTS, set_viewports) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_MAP, map) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_UNMAP, unmap) ||
        !GET_BLIT_METHOD(VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DRAW, draw)) {
        goto out;
    }
#undef GET_BLIT_METHOD

    set_rt(dxvk->d3d11_context, 1, &rtv, NULL);
    set_vs_cb(dxvk->d3d11_context, 0, 1, &dxvk->d3d11_blit_constant_buffer);
    set_layout(dxvk->d3d11_context, NULL);
    set_topology(dxvk->d3d11_context,
                 VMSVGA3D_DXVK_D3D11_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
    set_vs(dxvk->d3d11_context, dxvk->d3d11_blit_vertex_shader, NULL, 0);
    set_hs(dxvk->d3d11_context, null_shader, NULL, 0);
    set_ds(dxvk->d3d11_context, null_shader, NULL, 0);
    set_gs(dxvk->d3d11_context, null_shader, NULL, 0);
    set_ps_srv(dxvk->d3d11_context, 0, 1, &srv);
    set_ps(dxvk->d3d11_context,
           source_srgb ? dxvk->d3d11_blit_pixel_shader_srgb
                       : dxvk->d3d11_blit_pixel_shader,
           NULL, 0);
    set_ps_sampler(dxvk->d3d11_context, 0, 1, &dxvk->d3d11_blit_sampler_state);
    set_rs(dxvk->d3d11_context, dxvk->d3d11_blit_rasterizer_state);
    set_blend(dxvk->d3d11_context, dxvk->d3d11_blit_blend_state,
              blend_factor, UINT32_MAX);

    viewport.width = (float)destination_size->width;
    viewport.height = (float)destination_size->height;
    viewport.maxDepth = 1.0f;

    set_viewports(dxvk->d3d11_context, 1, &viewport);

    constants.src_scale_x = (float)source_box->w / (float)source_size->width;
    constants.src_scale_y = (float)source_box->h / (float)source_size->height;
    constants.src_offset_x = (float)source_box->x / (float)source_size->width;
    constants.src_offset_y = (float)source_box->y / (float)source_size->height;
    constants.dst_scale_x = (float)destination_box->w / (float)destination_size->width;
    constants.dst_scale_y = (float)destination_box->h / (float)destination_size->height;
    constants.dst_offset_x =
        (float)(destination_box->x * 2u + destination_box->w) /
            (float)destination_size->width - 1.0f;
    constants.dst_offset_y = -((float)(destination_box->y * 2u + destination_box->h) /
            (float)destination_size->height - 1.0f);

    result = map(dxvk->d3d11_context, dxvk->d3d11_blit_constant_buffer, 0,
                 VMSVGA3D_DXVK_D3D11_MAP_WRITE_DISCARD, 0, &mapped);

    if (!vmsvga3d_dxvk_succeeded(result) || mapped.data == NULL) {
        goto out;
    }

    mapped_valid = true;
    memcpy(mapped.data, &constants, sizeof(constants));
    unmap(dxvk->d3d11_context, dxvk->d3d11_blit_constant_buffer, 0);
    mapped_valid = false;
    if (dxvk->co_resident_count != 0) {
        if (source->d3d9_resident &&
            source->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, source);
        }
        if (destination != source && destination->d3d9_resident &&
            destination->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, destination);
        }
    }
    draw(dxvk->d3d11_context, 4, 0);
    vmsvga3d_dxvk_mark_d3d11_write(destination);
    success = true;

out:
    if (mapped_valid && unmap != NULL) {
        unmap(dxvk->d3d11_context, dxvk->d3d11_blit_constant_buffer, 0);
    }
    vmsvga3d_dxvk_d3d11_binding_cache_reset(dxvk);

    return success;
}

static uint64_t vmsvga3d_dxvk_hash_u64(uint64_t x)
{
    x ^= x >> 30;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x *= UINT64_C(0x94d049bb133111eb);
    x ^= x >> 31;
    return x;
}

static uint64_t vmsvga3d_dxvk_hash_bytes(uint64_t seed, const void *data,
                                         size_t size)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = seed ^ UINT64_C(0xcbf29ce484222325);
    size_t i = 0;

    while (i + 8u <= size) {
        uint64_t v;
        memcpy(&v, p + i, sizeof(v));
        h = vmsvga3d_dxvk_hash_u64(h ^ v);
        i += 8u;
    }
    while (i < size) {
        h ^= p[i++];
        h *= UINT64_C(0x100000001b3);
    }
    return vmsvga3d_dxvk_hash_u64(h);
}

static inline uint32_t vmsvga3d_dxvk_next_pow2_u32(uint32_t v)
{
    uint32_t p = 1u;

    while (p < v && p < (1u << 30)) {
        p <<= 1u;
    }
    return p;
}

static bool vmsvga3d_dxvk_d3d11_shader_map_rehash(VMSVGA3DDxvk *dxvk,
                                                  uint32_t new_cap)
{
    VMSVGA3DDxvkShaderBucket *buckets;
    uint32_t mask;
    VMSVGA3DDxvkShader *shader;

    buckets = g_try_new0(VMSVGA3DDxvkShaderBucket, new_cap);
    if (buckets == NULL) {
        return false;
    }

    mask = new_cap - 1u;
    dxvk->d3d11_shader_map_count = 0;
    dxvk->d3d11_shader_map_tombstones = 0;
    for (shader = dxvk->d3d11_shaders; shader != NULL; shader = shader->next) {
        uint64_t key = ((uint64_t)shader->cid << 32) | shader->shader_id;
        uint32_t idx = (uint32_t)vmsvga3d_dxvk_hash_u64(key) & mask;

        while (buckets[idx].shader != NULL) {
            idx = (idx + 1u) & mask;
        }
        buckets[idx].cid = shader->cid;
        buckets[idx].shader_id = shader->shader_id;
        buckets[idx].shader = shader;
        dxvk->d3d11_shader_map_count++;
    }

    g_free(dxvk->d3d11_shader_map);
    dxvk->d3d11_shader_map = buckets;
    dxvk->d3d11_shader_map_cap = new_cap;
    return true;
}

static bool vmsvga3d_dxvk_d3d11_shader_map_insert(VMSVGA3DDxvk *dxvk,
                                                  VMSVGA3DDxvkShader *shader)
{
    uint32_t mask;
    uint32_t idx;
    uint32_t first_tombstone = UINT32_MAX;
    uint64_t key;

    if (dxvk->d3d11_shader_map_cap == 0) {
        if (!vmsvga3d_dxvk_d3d11_shader_map_rehash(dxvk, 256u)) {
            return false;
        }
    } else if ((dxvk->d3d11_shader_map_count +
                dxvk->d3d11_shader_map_tombstones + 1u) * 10u >=
               dxvk->d3d11_shader_map_cap * 7u) {
        uint32_t new_cap = dxvk->d3d11_shader_map_count * 2u >=
                           dxvk->d3d11_shader_map_cap
                               ? dxvk->d3d11_shader_map_cap * 2u
                               : dxvk->d3d11_shader_map_cap;
        if (!vmsvga3d_dxvk_d3d11_shader_map_rehash(dxvk, new_cap)) {
            return false;
        }
    }

    mask = dxvk->d3d11_shader_map_cap - 1u;
    key = ((uint64_t)shader->cid << 32) | shader->shader_id;
    idx = (uint32_t)vmsvga3d_dxvk_hash_u64(key) & mask;

    for (;;) {
        VMSVGA3DDxvkShader *cur = dxvk->d3d11_shader_map[idx].shader;

        if (cur == NULL) {
            uint32_t dst = first_tombstone != UINT32_MAX ? first_tombstone : idx;
            if (dst == first_tombstone) {
                dxvk->d3d11_shader_map_tombstones--;
            }
            dxvk->d3d11_shader_map[dst].cid = shader->cid;
            dxvk->d3d11_shader_map[dst].shader_id = shader->shader_id;
            dxvk->d3d11_shader_map[dst].shader = shader;
            dxvk->d3d11_shader_map_count++;
            return true;
        }
        if (cur == VMSVGA3D_DXVK_SHADER_MAP_TOMBSTONE) {
            if (first_tombstone == UINT32_MAX) {
                first_tombstone = idx;
            }
        } else if (dxvk->d3d11_shader_map[idx].cid == shader->cid &&
                   dxvk->d3d11_shader_map[idx].shader_id == shader->shader_id) {
            dxvk->d3d11_shader_map[idx].shader = shader;
            return true;
        }
        idx = (idx + 1u) & mask;
    }
}

static void vmsvga3d_dxvk_d3d11_shader_map_remove(VMSVGA3DDxvk *dxvk,
                                                  uint32_t cid,
                                                  uint32_t shader_id)
{
    uint32_t mask;
    uint32_t idx;
    uint64_t key;

    if (dxvk == NULL || dxvk->d3d11_shader_map == NULL ||
        dxvk->d3d11_shader_map_cap == 0) {
        return;
    }

    mask = dxvk->d3d11_shader_map_cap - 1u;
    key = ((uint64_t)cid << 32) | shader_id;
    idx = (uint32_t)vmsvga3d_dxvk_hash_u64(key) & mask;

    for (;;) {
        VMSVGA3DDxvkShader *cur = dxvk->d3d11_shader_map[idx].shader;

        if (cur == NULL) {
            return;
        }
        if (cur != VMSVGA3D_DXVK_SHADER_MAP_TOMBSTONE &&
            dxvk->d3d11_shader_map[idx].cid == cid &&
            dxvk->d3d11_shader_map[idx].shader_id == shader_id) {
            dxvk->d3d11_shader_map[idx].shader =
                VMSVGA3D_DXVK_SHADER_MAP_TOMBSTONE;
            if (dxvk->d3d11_shader_map_count > 0) {
                dxvk->d3d11_shader_map_count--;
            }
            dxvk->d3d11_shader_map_tombstones++;
            return;
        }
        idx = (idx + 1u) & mask;
    }
}

static void vmsvga3d_dxvk_d3d11_shader_unlink(VMSVGA3DDxvk *dxvk,
                                              VMSVGA3DDxvkShader *shader)
{
    if (dxvk == NULL || shader == NULL) {
        return;
    }
    vmsvga3d_dxvk_d3d11_shader_map_remove(dxvk, shader->cid, shader->shader_id);
    if (shader->prev != NULL) {
        shader->prev->next = shader->next;
    } else if (dxvk->d3d11_shaders == shader) {
        dxvk->d3d11_shaders = shader->next;
    }
    if (shader->next != NULL) {
        shader->next->prev = shader->prev;
    }
    shader->prev = NULL;
    shader->next = NULL;
}

static inline void vmsvga3d_dxvk_d3d11_bound_shader_invalidate(
    VMSVGA3DDxvk *dxvk, uint32_t shader_type, void *native_shader)
{
    uint32_t stage;

    if (dxvk == NULL || native_shader == NULL ||
        shader_type < SVGA3D_SHADERTYPE_MIN ||
        shader_type >= SVGA3D_SHADERTYPE_MAX) {
        return;
    }
    stage = shader_type - SVGA3D_SHADERTYPE_MIN;
    if (stage < SVGA3D_NUM_SHADERTYPE &&
        dxvk->d3d11_bound_shader_valid[stage] &&
        dxvk->d3d11_bound_shaders[stage] == native_shader) {
        dxvk->d3d11_bound_shaders[stage] = NULL;
        dxvk->d3d11_bound_shader_valid[stage] = false;
    }
}

static VMSVGA3DDxvkShader *vmsvga3d_dxvk_d3d11_shader_find(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id)
{
    VMSVGA3DDxvkShader *shader;

    if (dxvk == NULL) {
        return NULL;
    }

    if (dxvk->d3d11_shader_map != NULL && dxvk->d3d11_shader_map_cap != 0) {
        uint32_t mask = dxvk->d3d11_shader_map_cap - 1u;
        uint64_t key = ((uint64_t)cid << 32) | shader_id;
        uint32_t idx = (uint32_t)vmsvga3d_dxvk_hash_u64(key) & mask;

        for (;;) {
            VMSVGA3DDxvkShader *cur = dxvk->d3d11_shader_map[idx].shader;

            if (cur == NULL) {
                return NULL;
            }
            if (cur != VMSVGA3D_DXVK_SHADER_MAP_TOMBSTONE &&
                dxvk->d3d11_shader_map[idx].cid == cid &&
                dxvk->d3d11_shader_map[idx].shader_id == shader_id) {
                return cur;
            }
            idx = (idx + 1u) & mask;
        }
    }

    for (shader = dxvk->d3d11_shaders; shader != NULL; shader = shader->next) {
        if (shader->cid == cid && shader->shader_id == shader_id) {
            return shader;
        }
    }

    return NULL;
}

static void vmsvga3d_dxvk_d3d11_shader_variant_free(
    VMSVGA3DDxvk *dxvk, uint32_t shader_type,
    VMSVGA3DDxvkShaderVariant *variant)
{
    if (variant == NULL) {
        return;
    }

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (variant->shader != NULL) {
        vmsvga3d_dxvk_d3d11_bound_shader_invalidate(
            dxvk, shader_type, variant->shader);
        vmsvga3d_dxvk_release(
            variant->shader, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
#else
    (void)dxvk;
    (void)shader_type;
#endif
    g_free(variant->bytecode);
    g_free(variant);
}

static void vmsvga3d_dxvk_d3d11_shader_linkage_capture(
    const VMSVGA3DD3D10ShaderInfo *info,
    VMSVGA3DDxvkShaderLinkageState *state)
{
    if (info == NULL || state == NULL) {
        return;
    }

    memset(state, 0, sizeof(*state));
    state->semantics_complete = info->semantics_complete;
    state->match_masks_covered = info->match_masks_covered;
    state->input_signature_synthesized = info->input_signature_synthesized;
    state->output_signature_synthesized = info->output_signature_synthesized;
    state->pipeline_linked_input_semantic_mask =
        info->pipeline_linked_input_semantic_mask;
    state->pipeline_linked_input_component_mask =
        info->pipeline_linked_input_component_mask;
    state->pipeline_linked_output_component_mask =
        info->pipeline_linked_output_component_mask;
    state->pipeline_linked_patch_component_mask =
        info->pipeline_linked_patch_component_mask;
    state->input_signature_count = info->input_signature_count;
    state->output_signature_count = info->output_signature_count;
    state->patch_signature_count = info->patch_signature_count;
    memcpy(state->input_signature, info->input_signature,
           sizeof(state->input_signature));
    memcpy(state->output_signature, info->output_signature,
           sizeof(state->output_signature));
    memcpy(state->patch_signature, info->patch_signature,
           sizeof(state->patch_signature));
    memcpy(state->input_semantic, info->input_semantic,
           sizeof(state->input_semantic));
    memcpy(state->output_semantic, info->output_semantic,
           sizeof(state->output_semantic));
    memcpy(state->patch_semantic, info->patch_semantic,
           sizeof(state->patch_semantic));
}

static void vmsvga3d_dxvk_d3d11_shader_linkage_restore(
    VMSVGA3DD3D10ShaderInfo *info,
    const VMSVGA3DDxvkShaderLinkageState *state)
{
    if (info == NULL || state == NULL) {
        return;
    }

    info->semantics_complete = state->semantics_complete;
    info->match_masks_covered = state->match_masks_covered;
    info->input_signature_synthesized = state->input_signature_synthesized;
    info->output_signature_synthesized = state->output_signature_synthesized;
    info->pipeline_linked_input_semantic_mask =
        state->pipeline_linked_input_semantic_mask;
    info->pipeline_linked_input_component_mask =
        state->pipeline_linked_input_component_mask;
    info->pipeline_linked_output_component_mask =
        state->pipeline_linked_output_component_mask;
    info->pipeline_linked_patch_component_mask =
        state->pipeline_linked_patch_component_mask;
    info->input_signature_count = state->input_signature_count;
    info->output_signature_count = state->output_signature_count;
    info->patch_signature_count = state->patch_signature_count;
    memcpy(info->input_signature, state->input_signature,
           sizeof(info->input_signature));
    memcpy(info->output_signature, state->output_signature,
           sizeof(info->output_signature));
    memcpy(info->patch_signature, state->patch_signature,
           sizeof(info->patch_signature));
    memcpy(info->input_semantic, state->input_semantic,
           sizeof(info->input_semantic));
    memcpy(info->output_semantic, state->output_semantic,
           sizeof(info->output_semantic));
    memcpy(info->patch_semantic, state->patch_semantic,
           sizeof(info->patch_semantic));
}

static void vmsvga3d_dxvk_d3d11_shader_variant_activate_key(
    VMSVGA3DDxvkShader *shader, VMSVGA3DDxvkShaderVariant *variant,
    const VMSVGA3DDxvkShaderVariantKey *key)
{
    if (shader == NULL) {
        return;
    }

    shader->active_variant = variant;
    if (variant == NULL) {
        shader->shader = NULL;
        shader->bytecode = NULL;
        shader->bytecode_size = 0;
        shader->stream_output_id = SVGA3D_INVALID_ID;
        shader->active_linkage_valid = false;
        return;
    }

    variant->last_used = ++shader->variant_serial;
    shader->shader = variant->shader;
    shader->bytecode = variant->bytecode;
    shader->bytecode_size = variant->bytecode_size;
    shader->stream_output_id = variant->stream_output_id;
    if (key != NULL && shader->info_valid) {
        if (!shader->active_linkage_valid ||
            shader->active_linkage_index != key->linkage_index) {
            if (key->linkage_index < shader->linkage_pool_count) {
                vmsvga3d_dxvk_d3d11_shader_linkage_restore(
                    &shader->info,
                    &shader->linkage_pool[key->linkage_index].state);
                shader->active_linkage_index = key->linkage_index;
                shader->active_linkage_valid = true;
            } else {
                shader->active_linkage_valid = false;
            }
        }
    } else {
        shader->active_linkage_valid = false;
    }
}

static void vmsvga3d_dxvk_d3d11_shader_variant_activate(
    VMSVGA3DDxvkShader *shader, VMSVGA3DDxvkShaderVariant *variant)
{
    vmsvga3d_dxvk_d3d11_shader_variant_activate_key(shader, variant, NULL);
}

static void vmsvga3d_dxvk_d3d11_shader_variants_clear(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkShader *shader)
{
    VMSVGA3DDxvkShaderVariant *variant;

    if (shader == NULL) {
        return;
    }

    vmsvga3d_dxvk_d3d11_shader_variant_activate(shader, NULL);
    while (shader->variants != NULL) {
        variant = shader->variants;
        shader->variants = variant->next;
        vmsvga3d_dxvk_d3d11_shader_variant_free(
            dxvk, shader->shader_type, variant);
    }
    shader->variant_count = 0;
    shader->variant_serial = 0;

    g_free(shader->pipeline_keys);
    shader->pipeline_keys = NULL;
    shader->pipeline_key_capacity = 0;
    shader->pipeline_key_count = 0;
    shader->pipeline_key_next = 0;

    g_free(shader->pipeline_key_buckets);
    shader->pipeline_key_buckets = NULL;
    shader->pipeline_key_bucket_cap = 0;
    shader->pipeline_key_tombstones = 0;

    g_free(shader->linkage_pool);
    shader->linkage_pool = NULL;
    shader->linkage_pool_count = 0;
    shader->linkage_pool_capacity = 0;
}

static VMSVGA3DDxvkShaderVariant *
vmsvga3d_dxvk_d3d11_shader_variant_find(
    VMSVGA3DDxvkShader *shader, const void *bytecode, uint32_t bytecode_size,
    uint32_t stream_output_id)
{
    VMSVGA3DDxvkShaderVariant *variant;
    uint64_t hash;

    if (shader == NULL || bytecode == NULL || bytecode_size == 0) {
        return NULL;
    }

    hash = vmsvga3d_dxvk_hash_bytes(UINT64_C(0x517cc1b727220a95),
                                   bytecode, bytecode_size);
    for (variant = shader->variants; variant != NULL; variant = variant->next) {
        if (variant->stream_output_id == stream_output_id &&
            variant->bytecode_size == bytecode_size &&
            variant->bytecode_hash == hash &&
            variant->bytecode != NULL &&
            memcmp(variant->bytecode, bytecode, bytecode_size) == 0) {
            return variant;
        }
    }
    return NULL;
}

static uint64_t vmsvga3d_dxvk_pipeline_variant_key_hash(
    const VMSVGA3DD3D10PipelineVariantKey *key)
{
    uint32_t vs_cnt = MIN(key->vs_input_count,
                          (uint32_t)VMSVGA3D_D3D10_PIPELINE_VARIANT_MAX_INPUTS);
    uint32_t ps_cnt = MIN(key->ps_resource_count,
                          (uint32_t)SVGA3D_DX_MAX_SRVIEWS);
    uint64_t h;

    h = vmsvga3d_dxvk_hash_bytes(UINT64_C(0x9e3779b97f4a7c15),
                                key->shader_ids, sizeof(key->shader_ids));
    h = vmsvga3d_dxvk_hash_bytes(h, key->shader_generations,
                                sizeof(key->shader_generations));
    h = vmsvga3d_dxvk_hash_bytes(h, key->ps_output_types,
                                sizeof(key->ps_output_types));
    h = vmsvga3d_dxvk_hash_u64(h ^ (((uint64_t)vs_cnt << 32) | ps_cnt));
    if (vs_cnt != 0) {
        h = vmsvga3d_dxvk_hash_bytes(h, key->vs_inputs,
                                    vs_cnt * sizeof(key->vs_inputs[0]));
    }
    if (ps_cnt != 0) {
        h = vmsvga3d_dxvk_hash_bytes(h, key->ps_resources,
                                    ps_cnt * sizeof(key->ps_resources[0]));
    }
    return h;
}

static inline uint64_t vmsvga3d_dxvk_pipeline_variant_slot_hash(
    uint64_t key_hash, uint32_t stream_output_id)
{
    return key_hash ^
           ((uint64_t)stream_output_id * UINT64_C(0x9e3779b97f4a7c15));
}

static void vmsvga3d_dxvk_pipeline_variant_key_copy(
    VMSVGA3DD3D10PipelineVariantKey *dst,
    const VMSVGA3DD3D10PipelineVariantKey *src)
{
    uint32_t vs_cnt = MIN(src->vs_input_count,
                          (uint32_t)VMSVGA3D_D3D10_PIPELINE_VARIANT_MAX_INPUTS);
    uint32_t ps_cnt = MIN(src->ps_resource_count,
                          (uint32_t)SVGA3D_DX_MAX_SRVIEWS);

    memcpy(dst->shader_ids, src->shader_ids, sizeof(dst->shader_ids));
    memcpy(dst->shader_generations, src->shader_generations,
           sizeof(dst->shader_generations));
    dst->vs_input_count = vs_cnt;
    if (vs_cnt != 0) {
        memcpy(dst->vs_inputs, src->vs_inputs,
               vs_cnt * sizeof(dst->vs_inputs[0]));
    }
    dst->ps_resource_count = ps_cnt;
    if (ps_cnt != 0) {
        memcpy(dst->ps_resources, src->ps_resources,
               ps_cnt * sizeof(dst->ps_resources[0]));
    }
    memcpy(dst->ps_output_types, src->ps_output_types,
           sizeof(dst->ps_output_types));
}

static bool vmsvga3d_dxvk_pipeline_variant_key_equal(
    const VMSVGA3DD3D10PipelineVariantKey *a,
    const VMSVGA3DD3D10PipelineVariantKey *b)
{
    if (a->vs_input_count != b->vs_input_count ||
        a->ps_resource_count != b->ps_resource_count ||
        memcmp(a->shader_ids, b->shader_ids, sizeof(a->shader_ids)) != 0 ||
        memcmp(a->ps_output_types, b->ps_output_types,
               sizeof(a->ps_output_types)) != 0 ||
        memcmp(a->shader_generations, b->shader_generations,
               sizeof(a->shader_generations)) != 0) {
        return false;
    }
    if (a->vs_input_count != 0 &&
        memcmp(a->vs_inputs, b->vs_inputs,
               MIN(a->vs_input_count,
                   VMSVGA3D_D3D10_PIPELINE_VARIANT_MAX_INPUTS) *
                   sizeof(a->vs_inputs[0])) != 0) {
        return false;
    }
    if (a->ps_resource_count != 0 &&
        memcmp(a->ps_resources, b->ps_resources,
               MIN(a->ps_resource_count, SVGA3D_DX_MAX_SRVIEWS) *
                   sizeof(a->ps_resources[0])) != 0) {
        return false;
    }
    return true;
}

static bool vmsvga3d_dxvk_d3d11_shader_linkage_intern(
    VMSVGA3DDxvkShader *shader, const VMSVGA3DD3D10ShaderInfo *info,
    uint32_t *index_out)
{
    VMSVGA3DDxvkShaderLinkageState tmp;
    uint64_t hash;
    uint32_t i;

    vmsvga3d_dxvk_d3d11_shader_linkage_capture(info, &tmp);
    hash = vmsvga3d_dxvk_hash_bytes(UINT64_C(0xa0761d6478bd642f),
                                   &tmp, sizeof(tmp));
    for (i = 0; i < shader->linkage_pool_count; i++) {
        if (shader->linkage_pool[i].hash == hash &&
            memcmp(&shader->linkage_pool[i].state, &tmp, sizeof(tmp)) == 0) {
            *index_out = i;
            return true;
        }
    }

    if (shader->linkage_pool_count >= shader->linkage_pool_capacity) {
        uint32_t new_cap = shader->linkage_pool_capacity != 0
                               ? shader->linkage_pool_capacity * 2u
                               : 4u;
        VMSVGA3DDxvkShaderLinkageEntry *grown = g_try_renew(
            VMSVGA3DDxvkShaderLinkageEntry, shader->linkage_pool, new_cap);
        if (grown == NULL) {
            return false;
        }
        shader->linkage_pool = grown;
        shader->linkage_pool_capacity = new_cap;
    }

    i = shader->linkage_pool_count++;
    shader->linkage_pool[i].hash = hash;
    shader->linkage_pool[i].state = tmp;
    *index_out = i;
    return true;
}

static bool vmsvga3d_dxvk_d3d11_shader_key_buckets_rehash(
    VMSVGA3DDxvkShader *shader, uint32_t new_cap)
{
    uint32_t *buckets;
    uint32_t mask;
    uint32_t i;

    buckets = g_try_new(uint32_t, new_cap);
    if (buckets == NULL) {
        return false;
    }
    for (i = 0; i < new_cap; i++) {
        buckets[i] = VMSVGA3D_DXVK_SHADER_VARIANT_KEY_EMPTY;
    }

    mask = new_cap - 1u;
    for (i = 0; i < shader->pipeline_key_count; i++) {
        const VMSVGA3DDxvkShaderVariantKey *entry = &shader->pipeline_keys[i];
        uint32_t idx;

        if (entry->variant == NULL) {
            continue;
        }
        idx = (uint32_t)vmsvga3d_dxvk_pipeline_variant_slot_hash(
                  entry->key_hash, entry->stream_output_id) &
              mask;
        while (buckets[idx] != VMSVGA3D_DXVK_SHADER_VARIANT_KEY_EMPTY) {
            idx = (idx + 1u) & mask;
        }
        buckets[idx] = i;
    }

    g_free(shader->pipeline_key_buckets);
    shader->pipeline_key_buckets = buckets;
    shader->pipeline_key_bucket_cap = new_cap;
    shader->pipeline_key_tombstones = 0;
    return true;
}

static void vmsvga3d_dxvk_d3d11_shader_key_buckets_remove_index(
    VMSVGA3DDxvkShader *shader, uint32_t slot_index)
{
    const VMSVGA3DDxvkShaderVariantKey *entry;
    uint32_t mask;
    uint32_t idx;

    if (shader->pipeline_key_buckets == NULL ||
        shader->pipeline_key_bucket_cap == 0 ||
        slot_index >= shader->pipeline_key_count) {
        return;
    }

    entry = &shader->pipeline_keys[slot_index];
    if (entry->variant == NULL) {
        return;
    }

    mask = shader->pipeline_key_bucket_cap - 1u;
    idx = (uint32_t)vmsvga3d_dxvk_pipeline_variant_slot_hash(
              entry->key_hash, entry->stream_output_id) &
          mask;
    for (;;) {
        uint32_t cur = shader->pipeline_key_buckets[idx];
        if (cur == VMSVGA3D_DXVK_SHADER_VARIANT_KEY_EMPTY) {
            return;
        }
        if (cur == slot_index) {
            shader->pipeline_key_buckets[idx] =
                VMSVGA3D_DXVK_SHADER_VARIANT_KEY_TOMBSTONE;
            shader->pipeline_key_tombstones++;
            return;
        }
        idx = (idx + 1u) & mask;
    }
}

static void vmsvga3d_dxvk_d3d11_shader_key_buckets_insert_index(
    VMSVGA3DDxvkShader *shader, uint32_t slot_index)
{
    const VMSVGA3DDxvkShaderVariantKey *entry =
        &shader->pipeline_keys[slot_index];
    uint32_t mask = shader->pipeline_key_bucket_cap - 1u;
    uint32_t idx = (uint32_t)vmsvga3d_dxvk_pipeline_variant_slot_hash(
                       entry->key_hash, entry->stream_output_id) &
                   mask;
    uint32_t first_tombstone = VMSVGA3D_DXVK_SHADER_VARIANT_KEY_EMPTY;

    for (;;) {
        uint32_t cur = shader->pipeline_key_buckets[idx];
        if (cur == VMSVGA3D_DXVK_SHADER_VARIANT_KEY_EMPTY) {
            uint32_t dst = first_tombstone !=
                               VMSVGA3D_DXVK_SHADER_VARIANT_KEY_EMPTY
                               ? first_tombstone
                               : idx;
            if (dst == first_tombstone && shader->pipeline_key_tombstones > 0) {
                shader->pipeline_key_tombstones--;
            }
            shader->pipeline_key_buckets[dst] = slot_index;
            return;
        }
        if (cur == VMSVGA3D_DXVK_SHADER_VARIANT_KEY_TOMBSTONE &&
            first_tombstone == VMSVGA3D_DXVK_SHADER_VARIANT_KEY_EMPTY) {
            first_tombstone = idx;
        }
        idx = (idx + 1u) & mask;
    }
}

static VMSVGA3DDxvkShaderVariantKey *
vmsvga3d_dxvk_d3d11_shader_variant_key_find(
    const VMSVGA3DDxvkShader *shader, uint64_t key_hash,
    uint32_t stream_output_id, const VMSVGA3DD3D10PipelineVariantKey *key)
{
    uint32_t mask;
    uint32_t idx;

    if (shader == NULL || key == NULL || shader->pipeline_keys == NULL ||
        shader->pipeline_key_buckets == NULL ||
        shader->pipeline_key_bucket_cap == 0) {
        return NULL;
    }

    mask = shader->pipeline_key_bucket_cap - 1u;
    idx = (uint32_t)vmsvga3d_dxvk_pipeline_variant_slot_hash(
              key_hash, stream_output_id) &
          mask;
    for (;;) {
        uint32_t cur = shader->pipeline_key_buckets[idx];
        if (cur == VMSVGA3D_DXVK_SHADER_VARIANT_KEY_EMPTY) {
            return NULL;
        }
        if (cur != VMSVGA3D_DXVK_SHADER_VARIANT_KEY_TOMBSTONE &&
            cur < shader->pipeline_key_count) {
            VMSVGA3DDxvkShaderVariantKey *entry = &shader->pipeline_keys[cur];
            if (entry->variant != NULL &&
                entry->key_hash == key_hash &&
                entry->stream_output_id == stream_output_id &&
                vmsvga3d_dxvk_pipeline_variant_key_equal(&entry->key, key)) {
                return entry;
            }
        }
        idx = (idx + 1u) & mask;
    }
}

static VMSVGA3DDxvkShaderVariantKey *
vmsvga3d_dxvk_d3d11_shader_variant_key_record(
    VMSVGA3DDxvkShader *shader, VMSVGA3DDxvkShaderVariant *variant,
    const VMSVGA3DD3D10PipelineVariantKey *key)
{
    VMSVGA3DDxvkShaderVariantKey *existing;
    VMSVGA3DDxvkShaderVariantKey *slot;
    uint64_t key_hash;
    uint32_t linkage_index;
    uint32_t index;

    if (shader == NULL || variant == NULL || key == NULL ||
        !shader->info_valid) {
        return NULL;
    }

    if (!vmsvga3d_dxvk_d3d11_shader_linkage_intern(
            shader, &shader->info, &linkage_index)) {
        return NULL;
    }

    key_hash = vmsvga3d_dxvk_pipeline_variant_key_hash(key);
    existing = vmsvga3d_dxvk_d3d11_shader_variant_key_find(
        shader, key_hash, variant->stream_output_id, key);
    if (existing != NULL) {
        existing->variant = variant;
        existing->linkage_index = linkage_index;
        shader->active_linkage_index = linkage_index;
        shader->active_linkage_valid = true;
        return existing;
    }

    if (shader->pipeline_key_count < VMSVGA3D_DXVK_SHADER_VARIANT_KEY_LIMIT) {
        if (shader->pipeline_key_count >= shader->pipeline_key_capacity) {
            uint32_t new_cap = shader->pipeline_key_capacity != 0
                                   ? MIN(shader->pipeline_key_capacity * 4u,
                                         VMSVGA3D_DXVK_SHADER_VARIANT_KEY_LIMIT)
                                   : 16u;
            VMSVGA3DDxvkShaderVariantKey *grown = g_try_renew(
                VMSVGA3DDxvkShaderVariantKey, shader->pipeline_keys, new_cap);
            if (grown == NULL) {
                if (shader->pipeline_key_count == 0) {
                    return NULL;
                }
                index = shader->pipeline_key_next++ %
                        shader->pipeline_key_count;
                vmsvga3d_dxvk_d3d11_shader_key_buckets_remove_index(
                    shader, index);
            } else {
                shader->pipeline_keys = grown;
                shader->pipeline_key_capacity = new_cap;
                index = shader->pipeline_key_count++;
            }
        } else {
            index = shader->pipeline_key_count++;
        }
    } else {
        index = shader->pipeline_key_next++ %
                VMSVGA3D_DXVK_SHADER_VARIANT_KEY_LIMIT;
        vmsvga3d_dxvk_d3d11_shader_key_buckets_remove_index(shader, index);
    }

    shader->pipeline_keys[index].variant = NULL;

    if (shader->pipeline_key_bucket_cap == 0) {
        if (!vmsvga3d_dxvk_d3d11_shader_key_buckets_rehash(shader, 32u)) {
            if (index == shader->pipeline_key_count - 1u) {
                shader->pipeline_key_count--;
            }
            return NULL;
        }
    } else if ((shader->pipeline_key_count +
                shader->pipeline_key_tombstones) * 10u >=
               shader->pipeline_key_bucket_cap * 7u) {
        uint32_t min_cap = vmsvga3d_dxvk_next_pow2_u32(
            MAX(32u, shader->pipeline_key_count * 2u));
        if (!vmsvga3d_dxvk_d3d11_shader_key_buckets_rehash(shader, min_cap)) {
            if (index == shader->pipeline_key_count - 1u) {
                shader->pipeline_key_count--;
            }
            return NULL;
        }
    }

    slot = &shader->pipeline_keys[index];
    slot->key_hash = key_hash;
    slot->stream_output_id = variant->stream_output_id;
    slot->linkage_index = linkage_index;
    slot->variant = variant;
    vmsvga3d_dxvk_pipeline_variant_key_copy(&slot->key, key);
    vmsvga3d_dxvk_d3d11_shader_key_buckets_insert_index(shader, index);
    shader->active_linkage_index = linkage_index;
    shader->active_linkage_valid = true;
    return slot;
}

static void vmsvga3d_dxvk_d3d11_shader_unlink_variant_keys(
    VMSVGA3DDxvkShader *shader, VMSVGA3DDxvkShaderVariant *variant)
{
    uint32_t write_idx = 0;
    uint32_t read_idx;

    if (shader == NULL || variant == NULL || shader->pipeline_keys == NULL ||
        shader->pipeline_key_count == 0) {
        return;
    }

    for (read_idx = 0; read_idx < shader->pipeline_key_count; read_idx++) {
        if (shader->pipeline_keys[read_idx].variant == variant) {
            continue;
        }
        if (write_idx != read_idx) {
            shader->pipeline_keys[write_idx] = shader->pipeline_keys[read_idx];
        }
        write_idx++;
    }

    if (write_idx == shader->pipeline_key_count) {
        return;
    }

    shader->pipeline_key_count = write_idx;
    if (write_idx == 0) {
        shader->pipeline_key_next = 0;
        g_free(shader->pipeline_key_buckets);
        shader->pipeline_key_buckets = NULL;
        shader->pipeline_key_bucket_cap = 0;
        shader->pipeline_key_tombstones = 0;
    } else {
        uint32_t new_cap = vmsvga3d_dxvk_next_pow2_u32(MAX(32u, write_idx * 2u));
        shader->pipeline_key_next %= write_idx;
        (void)vmsvga3d_dxvk_d3d11_shader_key_buckets_rehash(shader, new_cap);
    }
}

static void vmsvga3d_dxvk_d3d11_shader_variant_trim(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkShader *shader)
{
    while (shader != NULL &&
           shader->variant_count > VMSVGA3D_DXVK_SHADER_VARIANT_LIMIT) {
        VMSVGA3DDxvkShaderVariant **link = &shader->variants;
        VMSVGA3DDxvkShaderVariant **oldest_link = NULL;
        uint64_t oldest_use = UINT64_MAX;

        while (*link != NULL) {
            VMSVGA3DDxvkShaderVariant *variant = *link;

            if (variant != shader->active_variant &&
                variant->last_used < oldest_use) {
                oldest_use = variant->last_used;
                oldest_link = link;
            }
            link = &variant->next;
        }

        if (oldest_link == NULL) {
            break;
        }

        {
            VMSVGA3DDxvkShaderVariant *variant = *oldest_link;

            *oldest_link = variant->next;
            shader->variant_count--;
            vmsvga3d_dxvk_d3d11_shader_unlink_variant_keys(shader, variant);
            VMVGA_TRACE_LOCAL(
                VMVGA_TRACE_3D,
                "DX-SHADER-VARIANT cid=%u shid=%u type=%u action=evict "
                "soid=%u bytes=%u variants=%u",
                shader->cid, shader->shader_id, shader->shader_type,
                variant->stream_output_id, variant->bytecode_size,
                shader->variant_count);
            vmsvga3d_dxvk_d3d11_shader_variant_free(
                dxvk, shader->shader_type, variant);
        }
    }
}

static bool vmsvga3d_dxvk_d3d11_shader_variant_add(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkShader *shader, void *native_shader,
    const void *bytecode, uint32_t bytecode_size, uint32_t stream_output_id,
    const VMSVGA3DD3D10PipelineVariantKey *pipeline_key)
{
    VMSVGA3DDxvkShaderVariant *variant;
    VMSVGA3DDxvkShaderVariantKey *matched_key = NULL;

    if (shader == NULL || native_shader == NULL || bytecode == NULL ||
        bytecode_size == 0) {
        return false;
    }

    variant = g_try_new0(VMSVGA3DDxvkShaderVariant, 1);
    if (variant == NULL) {
        return false;
    }
    variant->bytecode = g_try_malloc(bytecode_size);
    if (variant->bytecode == NULL) {
        g_free(variant);
        return false;
    }

    memcpy(variant->bytecode, bytecode, bytecode_size);
    variant->bytecode_size = bytecode_size;
    variant->bytecode_hash = vmsvga3d_dxvk_hash_bytes(
        UINT64_C(0x517cc1b727220a95), bytecode, bytecode_size);
    variant->stream_output_id = stream_output_id;
    variant->shader = native_shader;
    variant->next = shader->variants;
    shader->variants = variant;
    shader->variant_count++;
    if (pipeline_key != NULL) {
        matched_key = vmsvga3d_dxvk_d3d11_shader_variant_key_record(
            shader, variant, pipeline_key);
    }
    vmsvga3d_dxvk_d3d11_shader_variant_activate_key(
        shader, variant, matched_key);
    vmsvga3d_dxvk_d3d11_shader_variant_trim(dxvk, shader);
    return true;
}

static void vmsvga3d_dxvk_d3d11_shader_stream_output_proxy_release(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkShader *shader);

static void vmsvga3d_dxvk_d3d11_shader_variants_remove_stream_output(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkShader *shader, uint32_t stream_output_id)
{
    VMSVGA3DDxvkShaderVariant **link;

    if (shader == NULL) {
        return;
    }

    link = &shader->variants;
    while (*link != NULL) {
        VMSVGA3DDxvkShaderVariant *variant = *link;

        if (variant->stream_output_id != stream_output_id) {
            link = &variant->next;
            continue;
        }

        if (shader->active_variant == variant) {
            vmsvga3d_dxvk_d3d11_shader_variant_activate(shader, NULL);
        }
        *link = variant->next;
        assert(shader->variant_count != 0);
        shader->variant_count--;
        vmsvga3d_dxvk_d3d11_shader_unlink_variant_keys(shader, variant);
        vmsvga3d_dxvk_d3d11_shader_variant_free(
            dxvk, shader->shader_type, variant);
    }
}

static void vmsvga3d_dxvk_d3d11_shader_stream_output_proxy_release(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkShader *shader)
{
    if (shader == NULL) {
        return;
    }

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (shader->stream_output_proxy != NULL) {
        vmsvga3d_dxvk_d3d11_bound_shader_invalidate(
            dxvk, SVGA3D_SHADERTYPE_GS, shader->stream_output_proxy);
        vmsvga3d_dxvk_release(
            shader->stream_output_proxy, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        shader->stream_output_proxy = NULL;
    }
#else
    (void)dxvk;
#endif
    shader->stream_output_proxy_id = SVGA3D_INVALID_ID;
}

static void vmsvga3d_dxvk_d3d11_shader_free(VMSVGA3DDxvk *dxvk,
                                            VMSVGA3DDxvkShader *shader)
{
    if (shader == NULL) {
        return;
    }

    vmsvga3d_dxvk_d3d11_shader_stream_output_proxy_release(dxvk, shader);
    vmsvga3d_dxvk_d3d11_shader_variants_clear(dxvk, shader);

    if (shader->info_valid) {
        vmsvga3d_d3d10_shader_release(&shader->info);
    }

    g_free(shader);
}

bool vmsvga3d_dxvk_d3d11_shader_object_define(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id,
    uint32_t shader_type)
{
    VMSVGA3DDxvkShader *shader;

    if (dxvk == NULL || shader_type < SVGA3D_SHADERTYPE_MIN ||
        shader_type >= SVGA3D_SHADERTYPE_MAX ||
        vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id) != NULL) {
        return false;
    }

    shader = g_try_new0(VMSVGA3DDxvkShader, 1);
    if (shader == NULL) {
        return false;
    }

    shader->cid = cid;
    shader->shader_id = shader_id;
    shader->shader_type = shader_type;
    shader->definition_serial = ++dxvk->d3d11_shader_definition_serial;
    if (shader->definition_serial == 0) {
        shader->definition_serial = ++dxvk->d3d11_shader_definition_serial;
    }
    shader->stream_output_id = SVGA3D_INVALID_ID;
    shader->stream_output_proxy_id = SVGA3D_INVALID_ID;
    shader->prev = NULL;
    shader->next = dxvk->d3d11_shaders;
    if (dxvk->d3d11_shaders != NULL) {
        dxvk->d3d11_shaders->prev = shader;
    }
    dxvk->d3d11_shaders = shader;
    if (!vmsvga3d_dxvk_d3d11_shader_map_insert(dxvk, shader)) {
        dxvk->d3d11_shaders = shader->next;
        if (dxvk->d3d11_shaders != NULL) {
            dxvk->d3d11_shaders->prev = NULL;
        }
        g_free(shader);
        return false;
    }

    return true;
}

bool vmsvga3d_dxvk_d3d11_shader_object_exists(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id,
    uint32_t *shader_type)
{
    VMSVGA3DDxvkShader *shader;

    if (dxvk == NULL) {
        return false;
    }

    shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id);
    if (shader == NULL) {
        return false;
    }

    if (shader_type != NULL) {
        *shader_type = shader->shader_type;
    }

    return true;
}

bool vmsvga3d_dxvk_d3d11_shader_generation(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id,
    uint32_t shader_type, uint64_t *generation)
{
    VMSVGA3DDxvkShader *shader;

    if (dxvk == NULL || generation == NULL) {
        return false;
    }

    shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id);
    if (shader == NULL || shader->shader_type != shader_type ||
        shader->definition_serial == 0) {
        return false;
    }

    *generation = shader->definition_serial;
    return true;
}

bool vmsvga3d_dxvk_d3d11_shader_bind_info(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id,
    VMSVGA3DD3D10ShaderInfo *info)
{
    VMSVGA3DDxvkShader *shader;

    if (dxvk == NULL || info == NULL) {
        return false;
    }

    shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id);
    if (shader == NULL) {
        return false;
    }

    /* A new binding changes this guest shader definition even when the guest
     * reuses the same numeric shader id.  Give it a new generation so cached
     * variants of adjacent shaders cannot match a pipeline key that referred
     * to the previous definition.  Only this shader's own native variants need
     * to be discarded; neighbouring variants remain available under their old
     * generation keys and can be reused if equivalent DXBC is encountered.
     */
    vmsvga3d_dxvk_d3d11_shader_stream_output_proxy_release(dxvk, shader);
    vmsvga3d_dxvk_d3d11_shader_variants_clear(dxvk, shader);
    if (shader->info_valid) {
        vmsvga3d_d3d10_shader_release(&shader->info);
    }
    shader->definition_serial = ++dxvk->d3d11_shader_definition_serial;
    if (shader->definition_serial == 0) {
        shader->definition_serial = ++dxvk->d3d11_shader_definition_serial;
    }

    shader->info = *info;
    shader->info_valid = true;
    memset(info, 0, sizeof(*info));

    return true;
}

bool vmsvga3d_dxvk_d3d11_shader_info_for_realize(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id,
    uint32_t shader_type, VMSVGA3DD3D10ShaderInfo **info)
{
    VMSVGA3DDxvkShader *shader;

    if (dxvk == NULL || info == NULL) {
        return false;
    }

    *info = NULL;
    shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id);

    if (shader == NULL || shader->shader_type != shader_type ||
        !shader->info_valid) {
        return false;
    }

    /* Pipeline linkage may detach the active native variant while retaining it
     * in the small per-shader cache.  Only an actually active variant makes
     * this ShaderInfo immutable for the current setup pass.
     */
    if (shader->active_variant != NULL) {
        return true;
    }

    *info = &shader->info;

    return true;
}

bool vmsvga3d_dxvk_d3d11_shader_info(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id,
    uint32_t shader_type, const VMSVGA3DD3D10ShaderInfo **info)
{
    VMSVGA3DDxvkShader *shader;

    if (dxvk == NULL || info == NULL) {
        return false;
    }

    *info = NULL;
    shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id);
    if (shader == NULL || shader->shader_type != shader_type ||
        !shader->info_valid) {
        return false;
    }

    *info = &shader->info;
    return true;
}

static VMSVGA3DDxvkStreamOutput *vmsvga3d_dxvk_d3d11_stream_output_find(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stream_output_id,
    VMSVGA3DDxvkStreamOutput ***link_out)
{
    VMSVGA3DDxvkStreamOutput **link;

    if (dxvk == NULL) {
        return NULL;
    }

    for (link = &dxvk->d3d11_stream_outputs; *link != NULL;
         link = &(*link)->next) {
        if ((*link)->cid == cid &&
            (*link)->stream_output_id == stream_output_id) {
            if (link_out != NULL) {
                *link_out = link;
            }
            return *link;
        }
    }

    return NULL;
}

static bool vmsvga3d_dxvk_d3d11_stream_output_signature_equal(
    const VMSVGA3DDxvkStreamOutput *stream_output,
    const VMSVGA3DD3D10ShaderOutputSemantic *outputs, uint32_t output_count)
{
    uint32_t i;

    if (stream_output == NULL || output_count != stream_output->output_count ||
        output_count > VMSVGA3D_D3D10_MAX_SHADER_SIGNATURES ||
        (output_count != 0 && outputs == NULL)) {
        return false;
    }

    for (i = 0; i < output_count; i++) {
        const VMSVGA3DD3D10ShaderOutputSemantic *cached =
            &stream_output->outputs[i];
        const VMSVGA3DD3D10ShaderOutputSemantic *current = &outputs[i];

        if (cached->register_index != current->register_index ||
            cached->mask != current->mask ||
            cached->semantic_index != current->semantic_index ||
            (cached->semantic_name == NULL) != (current->semantic_name == NULL) ||
            (cached->semantic_name != NULL &&
             strcmp(cached->semantic_name, current->semantic_name) != 0)) {
            return false;
        }
    }

    return true;
}

bool vmsvga3d_dxvk_d3d11_stream_output_cached(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stream_output_id,
    const VMSVGA3DD3D10ShaderOutputSemantic *outputs, uint32_t output_count,
    VMSVGA3DD3D10StreamOutputPlan *plan)
{
    VMSVGA3DDxvkStreamOutput *stream_output;

    if (dxvk == NULL || plan == NULL ||
        output_count > VMSVGA3D_D3D10_MAX_SHADER_SIGNATURES ||
        (output_count != 0 && outputs == NULL)) {
        return false;
    }

    stream_output = vmsvga3d_dxvk_d3d11_stream_output_find(
        dxvk, cid, stream_output_id, NULL);

    /* An empty declaration is intentionally rebuilt every time, matching the
     * original cDeclarationEntry == 0 cache behavior.  A non-empty cached
     * declaration is reusable only with the exact shader output semantics it
     * was resolved against.
     */
    if (stream_output == NULL || stream_output->plan.declaration_count == 0 ||
        !vmsvga3d_dxvk_d3d11_stream_output_signature_equal(
            stream_output, outputs, output_count)) {
        return false;
    }

    *plan = stream_output->plan;

    return true;
}

bool vmsvga3d_dxvk_d3d11_stream_output_cache(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stream_output_id,
    const VMSVGA3DD3D10ShaderOutputSemantic *outputs, uint32_t output_count,
    const VMSVGA3DD3D10StreamOutputPlan *plan)
{
    VMSVGA3DDxvkStreamOutput *stream_output;

    if (dxvk == NULL || plan == NULL ||
        output_count > VMSVGA3D_D3D10_MAX_SHADER_SIGNATURES ||
        (output_count != 0 && outputs == NULL)) {
        return false;
    }

    stream_output = vmsvga3d_dxvk_d3d11_stream_output_find(
        dxvk, cid, stream_output_id, NULL);

    if (stream_output == NULL) {
        stream_output = g_try_new0(VMSVGA3DDxvkStreamOutput, 1);
        if (stream_output == NULL) {
            return false;
        }
        stream_output->cid = cid;
        stream_output->stream_output_id = stream_output_id;
        stream_output->next = dxvk->d3d11_stream_outputs;
        dxvk->d3d11_stream_outputs = stream_output;
    }

    stream_output->output_count = output_count;
    memset(stream_output->outputs, 0, sizeof(stream_output->outputs));
    if (output_count != 0) {
        memcpy(stream_output->outputs, outputs,
               output_count * sizeof(stream_output->outputs[0]));
    }
    stream_output->plan = *plan;
    return true;
}

bool vmsvga3d_dxvk_d3d11_stream_output_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t stream_output_id)
{
    VMSVGA3DDxvkStreamOutput **link = NULL;
    VMSVGA3DDxvkStreamOutput *stream_output;

    if (dxvk == NULL) {
        return false;
    }

    stream_output = vmsvga3d_dxvk_d3d11_stream_output_find(
        dxvk, cid, stream_output_id, &link);

    if (stream_output != NULL) {
        *link = stream_output->next;
        g_free(stream_output);
    }

    {
        VMSVGA3DDxvkShader *shader;

        for (shader = dxvk->d3d11_shaders; shader != NULL;
             shader = shader->next) {
            if (shader->cid != cid) {
                continue;
            }
            if (shader->stream_output_proxy_id == stream_output_id) {
                vmsvga3d_dxvk_d3d11_shader_stream_output_proxy_release(
                    dxvk, shader);
            }
            if (shader->shader_type == SVGA3D_SHADERTYPE_GS) {
                vmsvga3d_dxvk_d3d11_shader_variants_remove_stream_output(
                    dxvk, shader, stream_output_id);
            }
        }
    }

    return true;
}

bool vmsvga3d_dxvk_d3d11_pipeline_variant_activate(
    VMSVGA3DDxvk *dxvk, uint32_t cid,
    const VMSVGA3DD3D10PipelineVariantKey *key, uint32_t stream_output_id)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkShader *shaders[VMSVGA3D_D3D10_PIPELINE_GRAPHICS_STAGES] = { 0 };
    const VMSVGA3DDxvkShaderVariantKey
        *matched[VMSVGA3D_D3D10_PIPELINE_GRAPHICS_STAGES] = { 0 };
    uint64_t key_hash;
    uint32_t stage;

    if (!vmsvga3d_dxvk_ready(dxvk) || key == NULL) {
        return false;
    }

    key_hash = vmsvga3d_dxvk_pipeline_variant_key_hash(key);
    for (stage = 0; stage < VMSVGA3D_D3D10_PIPELINE_GRAPHICS_STAGES; stage++) {
        uint32_t shader_id = key->shader_ids[stage];
        uint32_t shader_type = stage + SVGA3D_SHADERTYPE_MIN;
        uint32_t variant_soid = shader_type == SVGA3D_SHADERTYPE_GS ?
            stream_output_id : SVGA3D_INVALID_ID;

        if (shader_id == SVGA3D_INVALID_ID) {
            continue;
        }
        shaders[stage] = vmsvga3d_dxvk_d3d11_shader_find(
            dxvk, cid, shader_id);
        if (shaders[stage] == NULL || !shaders[stage]->info_valid ||
            shaders[stage]->shader_type != shader_type) {
            return false;
        }
        matched[stage] = vmsvga3d_dxvk_d3d11_shader_variant_key_find(
            shaders[stage], key_hash, variant_soid, key);
        if (matched[stage] == NULL || matched[stage]->variant == NULL) {
            return false;
        }
    }

    for (stage = 0; stage < VMSVGA3D_D3D10_PIPELINE_GRAPHICS_STAGES; stage++) {
        if (shaders[stage] != NULL) {
            vmsvga3d_dxvk_d3d11_shader_variant_activate_key(
                shaders[stage], matched[stage]->variant, matched[stage]);
        }
    }
    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)key;
    (void)stream_output_id;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_shader_realize(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id,
    uint32_t stream_output_id,
    const VMSVGA3DD3D10StreamOutputPlan *stream_output,
    const VMSVGA3DD3D10PipelineVariantKey *pipeline_key)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateShader create_shader = NULL;
    VMSVGA3DDxvkD3D11CreateGeometryShaderWithSO create_gs_so = NULL;
    VMSVGA3DDxvkShader *shader;
    VMSVGA3DDxvkShaderVariant *variant;
    VMSVGA3DD3D10ShaderDXBC dxbc;
    VMSVGA3DD3D10Level level;
    const void *bytecode = NULL;
    uint32_t bytecode_size = 0;
    uint32_t variant_stream_output_id;
    uint32_t method;
    uint32_t i;
    void *native_shader = NULL;
    bool generated_dxbc = false;
    int64_t operation_start_us;
    uint32_t variant_count_before;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL) {
        return false;
    }

    shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id);

    if (shader == NULL || !shader->info_valid) {
        return false;
    }

    variant_stream_output_id =
        shader->shader_type == SVGA3D_SHADERTYPE_GS ?
            stream_output_id : SVGA3D_INVALID_ID;

    /* A native variant already active for the requested create-time state can
     * be rebound immediately.  GS is the only stage whose native object also
     * depends on the selected stream-output declaration.
     */
    if (shader->active_variant != NULL &&
        shader->active_variant->stream_output_id == variant_stream_output_id) {
        dxvk->perf.shader_active_hits++;
        if (pipeline_key != NULL) {
            (void)vmsvga3d_dxvk_d3d11_shader_variant_key_record(
                shader, shader->active_variant, pipeline_key);
        }
        return true;
    }

    switch (shader->shader_type) {
    case SVGA3D_SHADERTYPE_VS:
        method = VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_VERTEX_SHADER;
        break;
    case SVGA3D_SHADERTYPE_PS:
        method = VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_PIXEL_SHADER;
        break;
    case SVGA3D_SHADERTYPE_GS:
        method = VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_GEOMETRY_SHADER;
        break;
    case SVGA3D_SHADERTYPE_HS:
        method = VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_HULL_SHADER;
        break;
    case SVGA3D_SHADERTYPE_DS:
        method = VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_DOMAIN_SHADER;
        break;
    case SVGA3D_SHADERTYPE_CS:
        method = VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_COMPUTE_SHADER;
        break;
    default:
        return false;
    }

    memset(&dxbc, 0, sizeof(dxbc));

    if (shader->active_variant != NULL) {
        /* Only a GS stream-output change can reach here with an active variant.
         * Its linkage-resolved DXBC itself is unchanged, so reuse those exact
         * bytes to select/create the alternate SO native variant.
         */
        bytecode = shader->active_variant->bytecode;
        bytecode_size = shader->active_variant->bytecode_size;
    } else {
        /* No variant is active because this is the first realization or a real
         * linkage mutation detached the previous one.  Resolve the canonical
         * ShaderInfo for the current pipeline and use the finished DXBC bytes as
         * the variant key.
         */
        operation_start_us = g_get_monotonic_time();
        dxvk->perf.dxbc_builds++;
        level = vmsvga3d_d3d10_shader_resolve_component_types(&shader->info);
        if (level == VMSVGA3D_D3D10_LEVEL_INVALID) {
            dxvk->perf.dxbc_build_us +=
                g_get_monotonic_time() - operation_start_us;
            VMVGA_TRACE_LOCAL(
                VMVGA_TRACE_3D,
                "DX-SHADER-REALIZE cid=%u shid=%u type=%u result=FAIL "
                "reason=signature-types",
                cid, shader_id, shader->shader_type);
            return false;
        }

        level = vmsvga3d_d3d10_shader_create_dxbc(&shader->info, &dxbc);
        dxvk->perf.dxbc_build_us +=
            g_get_monotonic_time() - operation_start_us;
        if (level == VMSVGA3D_D3D10_LEVEL_INVALID ||
            dxbc.data == NULL || dxbc.size == 0) {
            VMVGA_TRACE_LOCAL(
                VMVGA_TRACE_3D,
                "DX-SHADER-REALIZE cid=%u shid=%u type=%u result=FAIL "
                "reason=dxbc",
                cid, shader_id, shader->shader_type);
            vmsvga3d_d3d10_shader_dxbc_release(&dxbc);
            return false;
        }
        bytecode = dxbc.data;
        bytecode_size = dxbc.size;
        generated_dxbc = true;
    }

    variant = vmsvga3d_dxvk_d3d11_shader_variant_find(
        shader, bytecode, bytecode_size, variant_stream_output_id);
    if (variant != NULL) {
        VMSVGA3DDxvkShaderVariantKey *matched_key = NULL;

        dxvk->perf.shader_variant_hits++;
        if (pipeline_key != NULL) {
            matched_key = vmsvga3d_dxvk_d3d11_shader_variant_key_record(
                shader, variant, pipeline_key);
        }
        vmsvga3d_dxvk_d3d11_shader_variant_activate_key(
            shader, variant, matched_key);
        if (generated_dxbc) {
            vmsvga3d_d3d10_shader_dxbc_release(&dxbc);
        }
        return true;
    }

    dxvk->perf.shader_variant_misses++;
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-SHADER-VARIANT cid=%u shid=%u type=%u action=miss "
        "soid=%u bytes=%u variants=%u",
        cid, shader_id, shader->shader_type, variant_stream_output_id,
        bytecode_size, shader->variant_count);

    if (shader->shader_type == SVGA3D_SHADERTYPE_GS &&
        stream_output_id != SVGA3D_INVALID_ID) {
        if (stream_output == NULL ||
            !vmsvga3d_dxvk_get_method(
                dxvk->d3d11_device,
                VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_GEOMETRY_SHADER_WITH_SO,
                &create_gs_so, sizeof(create_gs_so))) {
            if (generated_dxbc) {
                vmsvga3d_d3d10_shader_dxbc_release(&dxbc);
            }
            return false;
        }

        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DX-SO-REALIZE cid=%u shid=%u guest-type=%u program-type=%u "
            "soid=%u decls=%u stride-count=%u explicit=%u rasterized=%u "
            "resolved=%u",
            cid, shader_id, shader->shader_type, shader->info.program_type,
            stream_output_id, stream_output->declaration_count,
            stream_output->stride_count,
            stream_output->use_explicit_strides ? 1u : 0u,
            stream_output->rasterized_stream,
            stream_output->all_semantics_resolved ? 1u : 0u);
        for (i = 0; i < stream_output->declaration_count; i++) {
            const VMSVGA3DD3D10StreamOutputDecl *decl =
                &stream_output->declarations[i];

            VMVGA_TRACE_LOCAL(
                VMVGA_TRACE_3D,
                "DX-SO-REALIZE-DECL cid=%u shid=%u soid=%u index=%u "
                "stream=%u semantic=%s semantic-index=%u start=%u count=%u "
                "slot=%u",
                cid, shader_id, stream_output_id, i, decl->stream,
                decl->semantic_name != NULL ? decl->semantic_name : "<null>",
                decl->semantic_index, decl->start_component,
                decl->component_count, decl->output_slot);
        }

        operation_start_us = g_get_monotonic_time();
        dxvk->perf.native_shader_creates++;
        result = create_gs_so(
            dxvk->d3d11_device, bytecode, bytecode_size,
            stream_output->declarations, stream_output->declaration_count,
            stream_output->use_explicit_strides ? stream_output->strides : NULL,
            stream_output->stride_count, stream_output->rasterized_stream,
            NULL, &native_shader);
        dxvk->perf.native_shader_create_us +=
            g_get_monotonic_time() - operation_start_us;
    } else {
        if (!vmsvga3d_dxvk_get_method(dxvk->d3d11_device, method,
                                       &create_shader, sizeof(create_shader))) {
            VMVGA_TRACE_LOCAL(
                VMVGA_TRACE_3D,
                "DX-SHADER-REALIZE cid=%u shid=%u type=%u result=FAIL "
                "reason=missing-method",
                cid, shader_id, shader->shader_type);
            if (generated_dxbc) {
                vmsvga3d_d3d10_shader_dxbc_release(&dxbc);
            }
            return false;
        }
        operation_start_us = g_get_monotonic_time();
        dxvk->perf.native_shader_creates++;
        result = create_shader(
            dxvk->d3d11_device, bytecode, bytecode_size, NULL, &native_shader);
        dxvk->perf.native_shader_create_us +=
            g_get_monotonic_time() - operation_start_us;
    }
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-SHADER-REALIZE cid=%u shid=%u type=%u dxbc=%u hr=0x%08x "
        "native=%u result=%s",
        cid, shader_id, shader->shader_type, bytecode_size,
        (uint32_t)result, native_shader != NULL ? 1u : 0u,
        vmsvga3d_dxvk_succeeded(result) && native_shader != NULL ? "OK" : "FAIL");
    if (!vmsvga3d_dxvk_succeeded(result) || native_shader == NULL) {
        dxvk->perf.native_shader_create_failures++;
        if (native_shader != NULL) {
            vmsvga3d_dxvk_release(native_shader, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        if (generated_dxbc) {
            vmsvga3d_d3d10_shader_dxbc_release(&dxbc);
        }
        return false;
    }

    variant_count_before = shader->variant_count;
    if (!vmsvga3d_dxvk_d3d11_shader_variant_add(
            dxvk, shader, native_shader, bytecode, bytecode_size,
            variant_stream_output_id, pipeline_key)) {
        vmsvga3d_dxvk_release(native_shader, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        if (generated_dxbc) {
            vmsvga3d_d3d10_shader_dxbc_release(&dxbc);
        }
        return false;
    }
    if (variant_count_before >= VMSVGA3D_DXVK_SHADER_VARIANT_LIMIT) {
        dxvk->perf.shader_variant_evictions++;
    }

    if (generated_dxbc) {
        vmsvga3d_d3d10_shader_dxbc_release(&dxbc);
    }
    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)shader_id;
    (void)stream_output_id;
    (void)stream_output;
    (void)pipeline_key;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_stream_output_proxy_set(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t source_shader_id,
    uint32_t stream_output_id,
    const VMSVGA3DD3D10StreamOutputPlan *stream_output)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateGeometryShaderWithSO create_gs_so = NULL;
    VMSVGA3DDxvkD3D11SetShader set_shader = NULL;
    VMSVGA3DDxvkShader *shader;
    void *native_shader = NULL;
    uint32_t i;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        dxvk->d3d11_context == NULL || stream_output == NULL ||
        stream_output_id == SVGA3D_INVALID_ID) {
        return false;
    }

    shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, source_shader_id);
    if (shader == NULL || shader->shader_type != SVGA3D_SHADERTYPE_VS ||
        shader->bytecode == NULL || shader->bytecode_size == 0) {
        return false;
    }

    if (shader->stream_output_proxy == NULL ||
        shader->stream_output_proxy_id != stream_output_id) {
        vmsvga3d_dxvk_d3d11_shader_stream_output_proxy_release(dxvk, shader);

        if (!vmsvga3d_dxvk_get_method(
                dxvk->d3d11_device,
                VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_GEOMETRY_SHADER_WITH_SO,
                &create_gs_so, sizeof(create_gs_so))) {
            return false;
        }

        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DX-SO-PROXY-REALIZE cid=%u source-shid=%u source-type=%u "
            "program-type=%u soid=%u decls=%u stride-count=%u explicit=%u "
            "rasterized=%u resolved=%u",
            cid, source_shader_id, shader->shader_type,
            shader->info.program_type, stream_output_id,
            stream_output->declaration_count, stream_output->stride_count,
            stream_output->use_explicit_strides ? 1u : 0u,
            stream_output->rasterized_stream,
            stream_output->all_semantics_resolved ? 1u : 0u);
        for (i = 0; i < stream_output->declaration_count; i++) {
            const VMSVGA3DD3D10StreamOutputDecl *decl =
                &stream_output->declarations[i];

            VMVGA_TRACE_LOCAL(
                VMVGA_TRACE_3D,
                "DX-SO-PROXY-DECL cid=%u source-shid=%u soid=%u index=%u "
                "stream=%u semantic=%s semantic-index=%u start=%u count=%u "
                "slot=%u",
                cid, source_shader_id, stream_output_id, i, decl->stream,
                decl->semantic_name != NULL ? decl->semantic_name : "<null>",
                decl->semantic_index, decl->start_component,
                decl->component_count, decl->output_slot);
        }

        result = create_gs_so(
            dxvk->d3d11_device, shader->bytecode, shader->bytecode_size,
            stream_output->declarations, stream_output->declaration_count,
            stream_output->use_explicit_strides ? stream_output->strides : NULL,
            stream_output->stride_count, stream_output->rasterized_stream,
            NULL, &native_shader);
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DX-SO-PROXY-REALIZE-RESULT cid=%u source-shid=%u soid=%u "
            "dxbc=%u hr=0x%08x native=%u result=%s",
            cid, source_shader_id, stream_output_id, shader->bytecode_size,
            (uint32_t)result, native_shader != NULL ? 1u : 0u,
            vmsvga3d_dxvk_succeeded(result) && native_shader != NULL ?
                "OK" : "FAIL");
        if (!vmsvga3d_dxvk_succeeded(result) || native_shader == NULL) {
            if (native_shader != NULL) {
                vmsvga3d_dxvk_release(
                    native_shader, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
            }
            return false;
        }

        shader->stream_output_proxy = native_shader;
        shader->stream_output_proxy_id = stream_output_id;
    }

    {
        uint32_t gs_stage =
            (uint32_t)SVGA3D_SHADERTYPE_GS - (uint32_t)SVGA3D_SHADERTYPE_MIN;
        if (vmsvga3d_dxvk_state_cache_enabled() &&
            gs_stage < SVGA3D_NUM_SHADERTYPE &&
            dxvk->d3d11_bound_shader_valid[gs_stage] &&
            dxvk->d3d11_bound_shaders[gs_stage] == shader->stream_output_proxy) {
            dxvk->state_cache_stats.dx11_hit++;
            return true;
        }
        dxvk->state_cache_stats.dx11_miss++;
        if (!vmsvga3d_dxvk_get_method(
                dxvk->d3d11_context,
                VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GS_SET_SHADER,
                &set_shader, sizeof(set_shader))) {
            return false;
        }

        set_shader(dxvk->d3d11_context, shader->stream_output_proxy, NULL, 0);
        if (gs_stage < SVGA3D_NUM_SHADERTYPE) {
            dxvk->d3d11_bound_shaders[gs_stage] = shader->stream_output_proxy;
            dxvk->d3d11_bound_shader_valid[gs_stage] = true;
        }
    }
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-SO-PROXY-BIND cid=%u source-shid=%u soid=%u native=1 result=OK",
        cid, source_shader_id, stream_output_id);

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)source_shader_id;
    (void)stream_output_id;
    (void)stream_output;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_shader_set(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id,
    uint32_t shader_type)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11SetShader set_shader = NULL;
    VMSVGA3DDxvkShader *shader = NULL;
    void *native_shader = NULL;
    uint32_t method;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        return false;
    }

    switch (shader_type) {
    case SVGA3D_SHADERTYPE_VS:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_VS_SET_SHADER;
        break;
    case SVGA3D_SHADERTYPE_PS:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_PS_SET_SHADER;
        break;
    case SVGA3D_SHADERTYPE_GS:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GS_SET_SHADER;
        break;
    case SVGA3D_SHADERTYPE_HS:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_HS_SET_SHADER;
        break;
    case SVGA3D_SHADERTYPE_DS:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_DS_SET_SHADER;
        break;
    case SVGA3D_SHADERTYPE_CS:
        method = VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CS_SET_SHADER;
        break;
    default:
        return false;
    }

    uint32_t stage = shader_type - SVGA3D_SHADERTYPE_MIN;

    if (shader_id != SVGA3D_INVALID_ID) {
        shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id);
        if (shader == NULL || shader->shader_type != shader_type ||
            shader->shader == NULL) {
            return false;
        }
        native_shader = shader->shader;
    }

    if (vmsvga3d_dxvk_state_cache_enabled() &&
        stage < SVGA3D_NUM_SHADERTYPE &&
        dxvk->d3d11_bound_shader_valid[stage] &&
        dxvk->d3d11_bound_shaders[stage] == native_shader) {
        dxvk->state_cache_stats.dx11_hit++;
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, method, &set_shader, sizeof(set_shader))) {
        return false;
    }

    /* VirtualBox calls *SetShader for every stage on every dxSetupPipeline,
     * including NULL to explicitly unbind an inactive stage.
     */
    dxvk->state_cache_stats.dx11_miss++;
    set_shader(dxvk->d3d11_context, native_shader, NULL, 0);
    if (stage < SVGA3D_NUM_SHADERTYPE) {
        dxvk->d3d11_bound_shaders[stage] = native_shader;
        dxvk->d3d11_bound_shader_valid[stage] = true;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)shader_id;
    (void)shader_type;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_shader_invalidate(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id)
{
    VMSVGA3DDxvkShader *shader;

    if (dxvk == NULL) {
        return false;
    }

    shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id);
    if (shader == NULL) {
        return true;
    }

    dxvk->perf.shader_invalidations++;

    /* Linkage invalidation makes the current ShaderInfo mutable again but does
     * not invalidate the guest shader program.  Detach the active native
     * variant and keep it cached in case a later pipeline resolves to the same
     * finished DXBC.
     */
    vmsvga3d_dxvk_d3d11_shader_stream_output_proxy_release(dxvk, shader);
    vmsvga3d_dxvk_d3d11_shader_variant_activate(shader, NULL);

    return true;
}

bool vmsvga3d_dxvk_d3d11_shader_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id)
{
    VMSVGA3DDxvkShader *shader;

    if (dxvk == NULL) {
        return false;
    }

    shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id);
    if (shader == NULL) {
        return true;
    }

    vmsvga3d_dxvk_d3d11_shader_unlink(dxvk, shader);
    vmsvga3d_dxvk_d3d11_shader_free(dxvk, shader);

    return true;
}

bool vmsvga3d_dxvk_d3d11_shader_bytecode(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t shader_id,
    uint32_t shader_type, const void **bytecode, uint32_t *bytecode_size)
{
    VMSVGA3DDxvkShader *shader;

    if (dxvk == NULL || bytecode == NULL || bytecode_size == NULL) {
        return false;
    }

    shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id);
    if (shader == NULL || shader->shader_type != shader_type ||
        shader->shader == NULL || shader->bytecode == NULL ||
        shader->bytecode_size == 0) {
        return false;
    }

    *bytecode = shader->bytecode;
    *bytecode_size = shader->bytecode_size;

    return true;
}


static VMSVGA3DDxvkInputLayout *vmsvga3d_dxvk_d3d11_input_layout_find(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t layout_id,
    VMSVGA3DDxvkInputLayout ***link_out)
{
    VMSVGA3DDxvkInputLayout **link;

    if (dxvk == NULL) {
        return NULL;
    }

    for (link = &dxvk->d3d11_input_layouts; *link != NULL;
         link = &(*link)->next) {
        VMSVGA3DDxvkInputLayout *layout = *link;

        if (layout->cid == cid && layout->layout_id == layout_id) {
            if (link_out != NULL) {
                *link_out = link;
            }
            return layout;
        }
    }

    return NULL;
}

static void vmsvga3d_dxvk_d3d11_input_layout_free(
    VMSVGA3DDxvkInputLayout *layout)
{
    if (layout == NULL) {
        return;
    }

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (layout->layout != NULL) {
        vmsvga3d_dxvk_release(layout->layout, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
#endif

    g_free(layout);
}

bool vmsvga3d_dxvk_d3d11_input_layout_ensure(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t layout_id,
    uint32_t shader_id,
    const struct vmsvga3d_d3d10_input_element_s *elements,
    uint32_t element_count)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    const VMSVGA3DD3D10InputElement *translated = elements;
    VMSVGA3DDxvkD3D11InputElementDesc *native = NULL;
    VMSVGA3DDxvkD3D11CreateInputLayout create_input_layout = NULL;
    VMSVGA3DDxvkShader *shader;
    bool trace_3d;
    VMSVGA3DDxvkInputLayout *layout;
    void *native_layout = NULL;
    uint32_t i;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        element_count > 32u || (element_count != 0 && translated == NULL)) {
        return false;
    }

    if (vmsvga3d_dxvk_d3d11_input_layout_find(
            dxvk, cid, layout_id, NULL) != NULL) {
        return true;
    }

    trace_3d = VMVGA_TRACE_LOCAL_ENABLED(VMVGA_TRACE_3D);

    shader = vmsvga3d_dxvk_d3d11_shader_find(dxvk, cid, shader_id);
    if (shader == NULL || shader->shader_type != SVGA3D_SHADERTYPE_VS ||
        shader->bytecode == NULL || shader->bytecode_size == 0) {
        VMVGA_TRACE_LOCAL_CACHED(
            trace_3d,
            "DX-LAYOUT-REALIZE cid=%u layout=%u vs=%u result=FAIL "
            "reason=missing-vs-dxbc",
            cid, layout_id, shader_id);
        return false;
    }
    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_INPUT_LAYOUT,
            &create_input_layout, sizeof(create_input_layout))) {
        VMVGA_TRACE_LOCAL_CACHED(
            trace_3d,
            "DX-LAYOUT-REALIZE cid=%u layout=%u vs=%u result=FAIL "
            "reason=missing-method",
            cid, layout_id, shader_id);
        return false;
    }

    if (element_count != 0) {
        native = g_try_new0(VMSVGA3DDxvkD3D11InputElementDesc, element_count);
        if (native == NULL) {
            return false;
        }
        for (i = 0; i < element_count; i++) {
            native[i].semantic_name = VMSVGA3D_D3D10_INPUT_SEMANTIC;
            native[i].semantic_index = translated[i].semantic_index;
            native[i].format = translated[i].format;
            native[i].input_slot = translated[i].input_slot;
            native[i].aligned_byte_offset = translated[i].aligned_byte_offset;
            native[i].input_slot_class = translated[i].input_slot_class;
            native[i].instance_data_step_rate =
                translated[i].instance_data_step_rate;
            VMVGA_TRACE_LOCAL_CACHED(
                trace_3d,
                "DX-LAYOUT-ELEM cid=%u layout=%u elem=%u semantic=%s%u "
                "format=%u slot=%u offset=%u class=%u step=%u",
                cid, layout_id, i, VMSVGA3D_D3D10_INPUT_SEMANTIC,
                native[i].semantic_index, native[i].format, native[i].input_slot,
                native[i].aligned_byte_offset, native[i].input_slot_class,
                native[i].instance_data_step_rate);
        }
    }

    result = create_input_layout(
        dxvk->d3d11_device, native, element_count, shader->bytecode,
        shader->bytecode_size, &native_layout);

    VMVGA_TRACE_LOCAL_CACHED(
        trace_3d,
        "DX-LAYOUT-REALIZE cid=%u layout=%u vs=%u elements=%u dxbc=%u "
        "hr=0x%08x native=%u result=%s",
        cid, layout_id, shader_id, element_count, shader->bytecode_size,
        (uint32_t)result, native_layout != NULL ? 1u : 0u,
        vmsvga3d_dxvk_succeeded(result) && native_layout != NULL ? "OK" : "FAIL");

    g_free(native);

    if (!vmsvga3d_dxvk_succeeded(result) || native_layout == NULL) {
        if (native_layout != NULL) {
            vmsvga3d_dxvk_release(native_layout, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        return false;
    }

    layout = g_try_new0(VMSVGA3DDxvkInputLayout, 1);
    if (layout == NULL) {
        vmsvga3d_dxvk_release(native_layout, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    layout->cid = cid;
    layout->layout_id = layout_id;
    layout->layout = native_layout;
    layout->next = dxvk->d3d11_input_layouts;

    dxvk->d3d11_input_layouts = layout;

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)layout_id;
    (void)shader_id;
    (void)elements;
    (void)element_count;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_input_layout(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t layout_id)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11IASetInputLayout set_layout = NULL;
    VMSVGA3DDxvkInputLayout *layout = NULL;
    void *native_layout = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        return false;
    }

    if (layout_id != SVGA3D_INVALID_ID) {
        layout = vmsvga3d_dxvk_d3d11_input_layout_find(
            dxvk, cid, layout_id, NULL);
        if (layout != NULL) {
            native_layout = layout->layout;
        }
    }

    if (vmsvga3d_dxvk_state_cache_enabled() &&
        dxvk->d3d11_bound_input_layout_valid &&
        dxvk->d3d11_bound_input_layout == native_layout) {
        dxvk->state_cache_stats.dx11_hit++;
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_IA_SET_INPUT_LAYOUT,
            &set_layout, sizeof(set_layout))) {
        return false;
    }

    dxvk->state_cache_stats.dx11_miss++;
    set_layout(dxvk->d3d11_context, native_layout);
    dxvk->d3d11_bound_input_layout = native_layout;
    dxvk->d3d11_bound_input_layout_valid = true;
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-LAYOUT-BIND cid=%u layout=%u native=%u result=%s",
        cid, layout_id, native_layout != NULL ? 1u : 0u,
        layout_id == SVGA3D_INVALID_ID || native_layout != NULL ? "OK" : "NULL");

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)layout_id;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_input_layout_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t layout_id)
{
    VMSVGA3DDxvkInputLayout **link;

    if (dxvk == NULL) {
        return false;
    }

    link = &dxvk->d3d11_input_layouts;

    while (*link != NULL) {
        VMSVGA3DDxvkInputLayout *layout = *link;

        if (layout->cid != cid || layout->layout_id != layout_id) {
            link = &layout->next;
            continue;
        }
        *link = layout->next;
        if (dxvk->d3d11_bound_input_layout_valid &&
            layout->layout == dxvk->d3d11_bound_input_layout) {
            dxvk->d3d11_bound_input_layout = NULL;
            dxvk->d3d11_bound_input_layout_valid = false;
        }
        vmsvga3d_dxvk_d3d11_input_layout_free(layout);
    }

    return true;
}

void vmsvga3d_dxvk_d3d11_input_layout_context_invalidate(
    VMSVGA3DDxvk *dxvk, uint32_t cid)
{
    VMSVGA3DDxvkInputLayout **link;

    if (dxvk == NULL) {
        return;
    }

    link = &dxvk->d3d11_input_layouts;

    while (*link != NULL) {
        VMSVGA3DDxvkInputLayout *layout = *link;

        if (layout->cid != cid) {
            link = &layout->next;
            continue;
        }
        *link = layout->next;
        if (dxvk->d3d11_bound_input_layout_valid &&
            layout->layout == dxvk->d3d11_bound_input_layout) {
            dxvk->d3d11_bound_input_layout = NULL;
            dxvk->d3d11_bound_input_layout_valid = false;
        }
        vmsvga3d_dxvk_d3d11_input_layout_free(layout);
    }
}

void vmsvga3d_dxvk_d3d11_input_layout_context_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid)
{
    vmsvga3d_dxvk_d3d11_input_layout_context_invalidate(dxvk, cid);
}

void vmsvga3d_dxvk_d3d11_shader_context_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid)
{
    VMSVGA3DDxvkShader *shader;

    if (dxvk == NULL) {
        return;
    }

    vmsvga3d_dxvk_d3d11_input_layout_context_destroy(dxvk, cid);
    {
        VMSVGA3DDxvkStreamOutput **so_link = &dxvk->d3d11_stream_outputs;
        while (*so_link != NULL) {
            VMSVGA3DDxvkStreamOutput *stream_output = *so_link;
            if (stream_output->cid != cid) {
                so_link = &stream_output->next;
                continue;
            }
            *so_link = stream_output->next;
            g_free(stream_output);
        }
    }

    shader = dxvk->d3d11_shaders;
    while (shader != NULL) {
        VMSVGA3DDxvkShader *next = shader->next;

        if (shader->cid == cid) {
            vmsvga3d_dxvk_d3d11_shader_unlink(dxvk, shader);
            vmsvga3d_dxvk_d3d11_shader_free(dxvk, shader);
        }
        shader = next;
    }
}

static VMSVGA3DDxvkD3D9Query *vmsvga3d_dxvk_d3d9_query_find(
    VMSVGA3DDxvk *dxvk, uint32_t cid, VMSVGA3DDxvkD3D9Query ***link_out)
{
    VMSVGA3DDxvkD3D9Query **link;

    if (dxvk == NULL) {
        return NULL;
    }

    link = &dxvk->d3d9_queries;

    while (*link != NULL) {
        if ((*link)->cid == cid) {
            if (link_out != NULL) {
                *link_out = link;
            }
            return *link;
        }
        link = &(*link)->next;
    }

    if (link_out != NULL) {
        *link_out = link;
    }

    return NULL;
}

static void vmsvga3d_dxvk_d3d9_query_delete_link(
    VMSVGA3DDxvkD3D9Query **link)
{
    VMSVGA3DDxvkD3D9Query *query;

    if (link == NULL || *link == NULL) {
        return;
    }

    query = *link;
    *link = query->next;

    if (query->query != NULL) {
        vmsvga3d_dxvk_release(query->query,
                              VMSVGA3D_DXVK_IDIRECT3DQUERY9_RELEASE);
    }

    g_free(query);
}

static VMSVGA3DDxvkD3D9Query *vmsvga3d_dxvk_d3d9_query_ensure(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_type)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkCreateQuery create_query = NULL;
    VMSVGA3DDxvkD3D9Query *query;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return NULL;
    }

    query = vmsvga3d_dxvk_d3d9_query_find(dxvk, cid, NULL);
    if (query != NULL) {
        return query->query != NULL ? query : NULL;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_QUERY,
            &create_query, sizeof(create_query))) {
        return NULL;
    }

    query = g_try_new0(VMSVGA3DDxvkD3D9Query, 1);
    if (query == NULL) {
        return NULL;
    }

    result = create_query(dxvk->d3d9_device, query_type, &query->query);
    if (result != 0 || query->query == NULL) {
        if (query->query != NULL) {
            vmsvga3d_dxvk_release(query->query,
                                  VMSVGA3D_DXVK_IDIRECT3DQUERY9_RELEASE);
        }
        g_free(query);
        return NULL;
    }

    query->cid = cid;
    query->next = dxvk->d3d9_queries;

    dxvk->d3d9_queries = query;

    return query;
#else
    (void)dxvk;
    (void)cid;
    (void)query_type;
    return NULL;
#endif
}

bool vmsvga3d_dxvk_d3d9_query_begin(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_type,
    uint32_t issue_flags)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D9Query **link = NULL;
    VMSVGA3DDxvkD3D9Query *query;
    VMSVGA3DDxvkQueryIssue issue = NULL;
    int32_t result;

    query = vmsvga3d_dxvk_d3d9_query_ensure(dxvk, cid, query_type);
    if (query == NULL) {
        return false;
    }

    (void)vmsvga3d_dxvk_d3d9_query_find(dxvk, cid, &link);
    if (!vmsvga3d_dxvk_get_method(query->query,
                                   VMSVGA3D_DXVK_IDIRECT3DQUERY9_ISSUE,
                                   &issue, sizeof(issue))) {
        vmsvga3d_dxvk_d3d9_query_delete_link(link);
        return false;
    }

    result = issue(query->query, issue_flags);
    if (result == 0) {
        return true;
    }

    vmsvga3d_dxvk_d3d9_query_delete_link(link);

    return false;
#else
    (void)dxvk;
    (void)cid;
    (void)query_type;
    (void)issue_flags;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d9_query_end(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t issue_flags)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D9Query **link = NULL;
    VMSVGA3DDxvkD3D9Query *query;
    VMSVGA3DDxvkQueryIssue issue = NULL;
    int32_t result;

    query = vmsvga3d_dxvk_d3d9_query_find(dxvk, cid, &link);
    if (query == NULL || query->query == NULL) {
        return false;
    }

    if (!vmsvga3d_dxvk_get_method(query->query,
                                   VMSVGA3D_DXVK_IDIRECT3DQUERY9_ISSUE,
                                   &issue, sizeof(issue))) {
        vmsvga3d_dxvk_d3d9_query_delete_link(link);
        return false;
    }

    result = issue(query->query, issue_flags);
    if (result == 0) {
        return true;
    }

    vmsvga3d_dxvk_d3d9_query_delete_link(link);

    return false;
#else
    (void)dxvk;
    (void)cid;
    (void)issue_flags;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d9_query_get_data(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t data_size,
    uint32_t flags, uint32_t *value)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D9Query **link = NULL;
    VMSVGA3DDxvkD3D9Query *query;
    VMSVGA3DDxvkQueryGetData get_data = NULL;
    int32_t result;
    uint32_t data = 0;

    if (value == NULL || data_size != sizeof(data)) {
        return false;
    }

    query = vmsvga3d_dxvk_d3d9_query_find(dxvk, cid, &link);
    if (query == NULL || query->query == NULL) {
        return false;
    }

    if (!vmsvga3d_dxvk_get_method(query->query,
                                   VMSVGA3D_DXVK_IDIRECT3DQUERY9_GET_DATA,
                                   &get_data, sizeof(get_data))) {
        vmsvga3d_dxvk_d3d9_query_delete_link(link);
        return false;
    }

    do {
        result = get_data(query->query, &data, data_size, flags);
        if (result == VMSVGA3D_DXVK_D3D_S_FALSE) {
            g_thread_yield();
        }
    } while (result == VMSVGA3D_DXVK_D3D_S_FALSE);

    if (result != 0) {
        vmsvga3d_dxvk_d3d9_query_delete_link(link);
        return false;
    }

    *value = data;
    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)data_size;
    (void)flags;
    (void)value;
    return false;
#endif
}

static VMSVGA3DDxvkD3D9GBQuery *vmsvga3d_dxvk_d3d9_gb_query_find_active(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_type,
    VMSVGA3DDxvkD3D9GBQuery ***link_out)
{
    VMSVGA3DDxvkD3D9GBQuery **link;

    if (dxvk == NULL) {
        return NULL;
    }

    link = &dxvk->d3d9_gb_queries;
    while (*link != NULL) {
        if (!(*link)->ended && (*link)->cid == cid &&
            (*link)->query_type == query_type) {
            if (link_out != NULL) {
                *link_out = link;
            }
            return *link;
        }
        link = &(*link)->next;
    }

    if (link_out != NULL) {
        *link_out = link;
    }
    return NULL;
}

static VMSVGA3DDxvkD3D9GBQuery *vmsvga3d_dxvk_d3d9_gb_query_find_token(
    VMSVGA3DDxvk *dxvk, uint64_t token,
    VMSVGA3DDxvkD3D9GBQuery ***link_out)
{
    VMSVGA3DDxvkD3D9GBQuery **link;

    if (dxvk == NULL || token == 0) {
        return NULL;
    }

    link = &dxvk->d3d9_gb_queries;
    while (*link != NULL) {
        if ((*link)->ended && (*link)->token == token) {
            if (link_out != NULL) {
                *link_out = link;
            }
            return *link;
        }
        link = &(*link)->next;
    }

    if (link_out != NULL) {
        *link_out = link;
    }
    return NULL;
}

static void vmsvga3d_dxvk_d3d9_gb_query_delete_link(
    VMSVGA3DDxvkD3D9GBQuery **link)
{
    VMSVGA3DDxvkD3D9GBQuery *query;

    if (link == NULL || *link == NULL) {
        return;
    }

    query = *link;
    *link = query->next;
    if (query->query != NULL) {
        vmsvga3d_dxvk_release(query->query,
                              VMSVGA3D_DXVK_IDIRECT3DQUERY9_RELEASE);
    }
    g_free(query);
}

static VMSVGA3DDxvkD3D9GBQuery *vmsvga3d_dxvk_d3d9_gb_query_create(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_type)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkCreateQuery create_query = NULL;
    VMSVGA3DDxvkD3D9GBQuery *query;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_QUERY,
            &create_query, sizeof(create_query))) {
        return NULL;
    }

    query = g_try_new0(VMSVGA3DDxvkD3D9GBQuery, 1);
    if (query == NULL) {
        return NULL;
    }

    result = create_query(dxvk->d3d9_device, query_type, &query->query);
    if (result != 0 || query->query == NULL) {
        if (query->query != NULL) {
            vmsvga3d_dxvk_release(query->query,
                                  VMSVGA3D_DXVK_IDIRECT3DQUERY9_RELEASE);
        }
        g_free(query);
        return NULL;
    }

    query->cid = cid;
    query->query_type = query_type;
    query->next = dxvk->d3d9_gb_queries;
    dxvk->d3d9_gb_queries = query;
    return query;
#else
    (void)dxvk;
    (void)cid;
    (void)query_type;
    return NULL;
#endif
}

bool vmsvga3d_dxvk_d3d9_gb_query_begin(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_type,
    uint32_t issue_flags)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D9GBQuery **link = NULL;
    VMSVGA3DDxvkD3D9GBQuery *query;
    VMSVGA3DDxvkQueryIssue issue = NULL;
    int32_t result;

    query = vmsvga3d_dxvk_d3d9_gb_query_find_active(
        dxvk, cid, query_type, &link);
    if (query == NULL) {
        query = vmsvga3d_dxvk_d3d9_gb_query_create(dxvk, cid, query_type);
        if (query == NULL) {
            return false;
        }
        link = &dxvk->d3d9_gb_queries;
    }

    if (!vmsvga3d_dxvk_get_method(query->query,
                                   VMSVGA3D_DXVK_IDIRECT3DQUERY9_ISSUE,
                                   &issue, sizeof(issue))) {
        vmsvga3d_dxvk_d3d9_gb_query_delete_link(link);
        return false;
    }

    result = issue(query->query, issue_flags);
    if (result == 0) {
        return true;
    }

    vmsvga3d_dxvk_d3d9_gb_query_delete_link(link);
    return false;
#else
    (void)dxvk;
    (void)cid;
    (void)query_type;
    (void)issue_flags;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d9_gb_query_end(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_type,
    uint32_t issue_flags, uint64_t *token)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D9GBQuery **link = NULL;
    VMSVGA3DDxvkD3D9GBQuery *query;
    VMSVGA3DDxvkQueryIssue issue = NULL;
    int32_t result;

    if (token == NULL) {
        return false;
    }
    *token = 0;

    query = vmsvga3d_dxvk_d3d9_gb_query_find_active(
        dxvk, cid, query_type, &link);
    if (query == NULL) {
        /* D3D9 accepts END on a fresh query.  DXVK implements that by
         * implicitly beginning and ending the query, which is also required
         * for the edge cases exercised by the native D3D9 tests. */
        query = vmsvga3d_dxvk_d3d9_gb_query_create(dxvk, cid, query_type);
        if (query == NULL) {
            return false;
        }
        link = &dxvk->d3d9_gb_queries;
    }

    if (!vmsvga3d_dxvk_get_method(query->query,
                                   VMSVGA3D_DXVK_IDIRECT3DQUERY9_ISSUE,
                                   &issue, sizeof(issue))) {
        vmsvga3d_dxvk_d3d9_gb_query_delete_link(link);
        return false;
    }

    result = issue(query->query, issue_flags);
    if (result != 0) {
        vmsvga3d_dxvk_d3d9_gb_query_delete_link(link);
        return false;
    }

    query->ended = true;
    query->token = ++dxvk->d3d9_gb_query_next_token;
    if (query->token == 0) {
        query->token = ++dxvk->d3d9_gb_query_next_token;
    }
    *token = query->token;
    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)query_type;
    (void)issue_flags;
    if (token != NULL) {
        *token = 0;
    }
    return false;
#endif
}

VMSVGA3DD3D9GBQueryPollResult vmsvga3d_dxvk_d3d9_gb_query_poll(
    VMSVGA3DDxvk *dxvk, uint64_t token, uint32_t data_size,
    uint32_t flags, bool wait, uint32_t *value)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D9GBQuery **link = NULL;
    VMSVGA3DDxvkD3D9GBQuery *query;
    VMSVGA3DDxvkQueryGetData get_data = NULL;
    uint32_t data = 0;
    int32_t result;

    if (value == NULL || data_size != sizeof(data)) {
        return VMSVGA3D_D3D9_GB_QUERY_POLL_FAILED;
    }

    query = vmsvga3d_dxvk_d3d9_gb_query_find_token(dxvk, token, &link);
    if (query == NULL || query->query == NULL ||
        !vmsvga3d_dxvk_get_method(query->query,
                                   VMSVGA3D_DXVK_IDIRECT3DQUERY9_GET_DATA,
                                   &get_data, sizeof(get_data))) {
        if (query != NULL) {
            vmsvga3d_dxvk_d3d9_gb_query_delete_link(link);
        }
        return VMSVGA3D_D3D9_GB_QUERY_POLL_FAILED;
    }

    do {
        result = get_data(query->query, &data, data_size, flags);
        if (result == VMSVGA3D_DXVK_D3D_S_FALSE && wait) {
            g_thread_yield();
        }
    } while (result == VMSVGA3D_DXVK_D3D_S_FALSE && wait);

    if (result == VMSVGA3D_DXVK_D3D_S_FALSE) {
        return VMSVGA3D_D3D9_GB_QUERY_POLL_PENDING;
    }

    if (result != 0) {
        vmsvga3d_dxvk_d3d9_gb_query_delete_link(link);
        return VMSVGA3D_D3D9_GB_QUERY_POLL_FAILED;
    }

    *value = data;
    vmsvga3d_dxvk_d3d9_gb_query_delete_link(link);
    return VMSVGA3D_D3D9_GB_QUERY_POLL_READY;
#else
    (void)dxvk;
    (void)token;
    (void)data_size;
    (void)flags;
    (void)wait;
    (void)value;
    return VMSVGA3D_D3D9_GB_QUERY_POLL_FAILED;
#endif
}

void vmsvga3d_dxvk_d3d9_gb_query_cancel(
    VMSVGA3DDxvk *dxvk, uint64_t token)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D9GBQuery **link = NULL;

    if (vmsvga3d_dxvk_d3d9_gb_query_find_token(dxvk, token, &link) != NULL) {
        vmsvga3d_dxvk_d3d9_gb_query_delete_link(link);
    }
#else
    (void)dxvk;
    (void)token;
#endif
}

void vmsvga3d_dxvk_d3d9_query_context_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D9Query **link = NULL;
    VMSVGA3DDxvkD3D9GBQuery **gb_link;

    if (vmsvga3d_dxvk_d3d9_query_find(dxvk, cid, &link) != NULL) {
        vmsvga3d_dxvk_d3d9_query_delete_link(link);
    }

    if (dxvk == NULL) {
        return;
    }

    gb_link = &dxvk->d3d9_gb_queries;
    while (*gb_link != NULL) {
        if ((*gb_link)->cid != cid) {
            gb_link = &(*gb_link)->next;
            continue;
        }
        vmsvga3d_dxvk_d3d9_gb_query_delete_link(gb_link);
    }
#else
    (void)dxvk;
    (void)cid;
#endif
}

static VMSVGA3DDxvkQuery *vmsvga3d_dxvk_d3d11_query_find(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_id,
    VMSVGA3DDxvkQuery ***link_out)
{
    VMSVGA3DDxvkQuery **link;

    if (dxvk == NULL) {
        return NULL;
    }

    for (link = &dxvk->d3d11_queries; *link != NULL; link = &(*link)->next) {
        VMSVGA3DDxvkQuery *query = *link;

        if (query->cid == cid && query->query_id == query_id) {
            if (link_out != NULL) {
                *link_out = link;
            }
            return query;
        }
    }

    return NULL;
}

static void vmsvga3d_dxvk_d3d11_query_completion_reset(
    VMSVGA3DDxvkQuery *query)
{
    if (query == NULL) {
        return;
    }

    g_free(query->completion_data);
    query->completion_data = NULL;
    query->completion_size = 0;
    query->completion_valid = false;
    query->completion_failed = false;
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_d3d11_query_completion_store(
    VMSVGA3DDxvkQuery *query, const void *data, uint32_t data_size)
{
    uint8_t *copy;

    if (query == NULL || data == NULL || data_size == 0) {
        return false;
    }

    /* Completed D3D11 query payloads are tiny.  Use the normal GLib allocator
     * so a successfully completed query always has an authoritative raw result
     * available for a later MOVE replay instead of silently losing the cache. */
    copy = g_malloc(data_size);
    memcpy(copy, data, data_size);
    vmsvga3d_dxvk_d3d11_query_completion_reset(query);
    query->completion_data = copy;
    query->completion_size = data_size;
    query->completion_valid = true;
    return true;
}

static void vmsvga3d_dxvk_d3d11_query_completion_store_failure(
    VMSVGA3DDxvkQuery *query)
{
    vmsvga3d_dxvk_d3d11_query_completion_reset(query);
    if (query != NULL) {
        query->completion_valid = true;
        query->completion_failed = true;
    }
}
#endif

static inline void vmsvga3d_dxvk_d3d11_query_set_pending(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkQuery *query, bool pending)
{
    if (query == NULL || query->pending == pending) {
        return;
    }
    query->pending = pending;
    if (dxvk != NULL) {
        if (pending) {
            dxvk->d3d11_pending_query_count++;
        } else if (dxvk->d3d11_pending_query_count > 0) {
            dxvk->d3d11_pending_query_count--;
        }
    }
}

bool vmsvga3d_dxvk_d3d11_query_exists(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_id)
{
    VMSVGA3DDxvkQuery *query =
        vmsvga3d_dxvk_d3d11_query_find(dxvk, cid, query_id, NULL);

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    return query != NULL && (query->query != NULL || query->synthetic_zero);
#else
    (void)query;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_query_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_id)
{
    VMSVGA3DDxvkQuery **link = NULL;
    VMSVGA3DDxvkQuery *query;

    if (dxvk == NULL) {
        return false;
    }

    query = vmsvga3d_dxvk_d3d11_query_find(dxvk, cid, query_id, &link);
    if (query == NULL) {
        return true;
    }

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    if (query->query != NULL) {
        vmsvga3d_dxvk_release(query->query, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
#endif

    *link = query->next;

    vmsvga3d_dxvk_d3d11_query_set_pending(dxvk, query, false);
    vmsvga3d_dxvk_d3d11_query_completion_reset(query);
    g_free(query);
    return true;
}

void vmsvga3d_dxvk_d3d11_query_context_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid)
{
    VMSVGA3DDxvkQuery **link;

    if (dxvk == NULL) {
        return;
    }

    link = &dxvk->d3d11_queries;

    while (*link != NULL) {
        VMSVGA3DDxvkQuery *query = *link;

        if (query->cid != cid) {
            link = &query->next;
            continue;
        }
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
        if (query->query != NULL) {
            vmsvga3d_dxvk_release(query->query, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
#endif
        *link = query->next;
        vmsvga3d_dxvk_d3d11_query_set_pending(dxvk, query, false);
        vmsvga3d_dxvk_d3d11_query_completion_reset(query);
        g_free(query);
    }
}

bool vmsvga3d_dxvk_d3d11_query_define(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_id,
    uint32_t d3d_query, uint32_t misc_flags)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateQuery create_query = NULL;
    VMSVGA3DDxvkD3D11CreatePredicate create_predicate = NULL;
    VMSVGA3DDxvkD3D11QueryDesc desc = {
        .query = d3d_query,
        .misc_flags = misc_flags,
    };
    VMSVGA3DDxvkQuery *query;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        !vmsvga3d_dxvk_d3d11_query_destroy(dxvk, cid, query_id)) {
        return false;
    }

    if (d3d_query == VMSVGA3D_DXVK_D3D11_QUERY_PIPELINE_STATISTICS &&
        (misc_flags & VMSVGA3D_D3D10_QUERY_MISC_PREDICATEHINT) == 0 &&
        !g_vmsvga3d_vk_pipeline_stats_supported) {
        query = g_try_new0(VMSVGA3DDxvkQuery, 1);
        if (query == NULL) {
            return false;
        }
        query->cid = cid;
        query->query_id = query_id;
        query->d3d_query = d3d_query;
        query->misc_flags = misc_flags;
        query->synthetic_zero = true;
        query->next = dxvk->d3d11_queries;
        dxvk->d3d11_queries = query;
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DX-QUERY-NATIVE-DEFINE cid=%u query=%u d3d=%u misc=0x%08x "
            "native=0 synthetic=zero result=OK",
            cid, query_id, d3d_query, misc_flags);
        return true;
    }

    if ((misc_flags & VMSVGA3D_D3D10_QUERY_MISC_PREDICATEHINT) != 0) {
        if (!vmsvga3d_dxvk_get_method(
                dxvk->d3d11_device,
                VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_PREDICATE,
                &create_predicate, sizeof(create_predicate))) {
            return false;
        }
    } else if (!vmsvga3d_dxvk_get_method(
                   dxvk->d3d11_device,
                   VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_QUERY,
                   &create_query, sizeof(create_query))) {
        return false;
    }

    query = g_try_new0(VMSVGA3DDxvkQuery, 1);
    if (query == NULL) {
        return false;
    }

    if (d3d_query == VMSVGA3D_DXVK_D3D11_QUERY_PIPELINE_STATISTICS &&
        (misc_flags & VMSVGA3D_D3D10_QUERY_MISC_PREDICATEHINT) == 0 &&
        !g_vmsvga3d_vk_pipeline_stats_supported) {
        query = g_try_new0(VMSVGA3DDxvkQuery, 1);
        if (query == NULL) {
            return false;
        }
        query->cid = cid;
        query->query_id = query_id;
        query->d3d_query = d3d_query;
        query->misc_flags = misc_flags;
        query->synthetic_zero = true;
        query->next = dxvk->d3d11_queries;
        dxvk->d3d11_queries = query;
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DX-QUERY-NATIVE-DEFINE cid=%u query=%u d3d=%u misc=0x%08x "
            "native=0 synthetic=zero result=OK",
            cid, query_id, d3d_query, misc_flags);
        return true;
    }

    if ((misc_flags & VMSVGA3D_D3D10_QUERY_MISC_PREDICATEHINT) != 0) {
        result = create_predicate(dxvk->d3d11_device, &desc, &query->query);
    } else {
        result = create_query(dxvk->d3d11_device, &desc, &query->query);
    }

    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-QUERY-NATIVE-DEFINE cid=%u query=%u d3d=%u misc=0x%08x "
        "hr=0x%08x native=%u result=%s",
        cid, query_id, d3d_query, misc_flags, (uint32_t)result,
        query->query != NULL ? 1u : 0u,
        vmsvga3d_dxvk_succeeded(result) && query->query != NULL ? "OK" : "FAIL");

    if (!vmsvga3d_dxvk_succeeded(result) || query->query == NULL) {
        if (query->query != NULL) {
            vmsvga3d_dxvk_release(query->query, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        g_free(query);
        return false;
    }

    query->cid = cid;
    query->query_id = query_id;
    query->d3d_query = d3d_query;
    query->misc_flags = misc_flags;
    query->next = dxvk->d3d11_queries;

    dxvk->d3d11_queries = query;

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)query_id;
    (void)d3d_query;
    (void)misc_flags;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_query_begin(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_id, bool issue_begin)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11Begin begin = NULL;
    VMSVGA3DDxvkQuery *query;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        return false;
    }

    query = vmsvga3d_dxvk_d3d11_query_find(dxvk, cid, query_id, NULL);
    if (query == NULL || (query->query == NULL && !query->synthetic_zero)) {
        return false;
    }

    if (!issue_begin) {
        return true;
    }

    if (query->synthetic_zero) {
        vmsvga3d_dxvk_d3d11_query_completion_reset(query);
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_BEGIN,
            &begin, sizeof(begin))) {
        return false;
    }

    /* A new Begin starts a new logical query generation.  Any completed raw
     * result from the previous generation must not be replayed by a later
     * DX_MOVE_QUERY. */
    vmsvga3d_dxvk_d3d11_query_completion_reset(query);
    begin(dxvk->d3d11_context, query->query);
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-QUERY-NATIVE-BEGIN cid=%u query=%u d3d=%u issue=1 result=OK",
        cid, query_id, query->d3d_query);

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)query_id;
    (void)issue_begin;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_query_end(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_id, bool issue_end)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11End end_query = NULL;
    VMSVGA3DDxvkQuery *query;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        return false;
    }

    query = vmsvga3d_dxvk_d3d11_query_find(dxvk, cid, query_id, NULL);
    if (query == NULL || (query->query == NULL && !query->synthetic_zero)) {
        return false;
    }

    if (!issue_end) {
        return true;
    }

    if (query->synthetic_zero) {
        vmsvga3d_dxvk_d3d11_query_completion_reset(query);
        vmsvga3d_dxvk_d3d11_query_set_pending(dxvk, query, true);
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_END,
            &end_query, sizeof(end_query))) {
        return false;
    }

    /* End is the generation boundary for timestamp queries, and clearing here
     * is harmless for Begin/End queries whose Begin already cleared the cache. */
    vmsvga3d_dxvk_d3d11_query_completion_reset(query);
    end_query(dxvk->d3d11_context, query->query);

    /* VBox keeps backend-pending membership separate from the guest COTable
     * state.  Predicate-hint queries deliberately never enter that list. */
    vmsvga3d_dxvk_d3d11_query_set_pending(
        dxvk, query,
        (query->misc_flags & VMSVGA3D_D3D10_QUERY_MISC_PREDICATEHINT) == 0);
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-QUERY-NATIVE-END cid=%u query=%u d3d=%u issue=1 pending=%u "
        "result=OK",
        cid, query_id, query->d3d_query, query->pending ? 1u : 0u);

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)query_id;
    (void)issue_end;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_query_get_data(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_id, void *data,
    uint32_t data_size, uint32_t getdata_flags, bool *ready)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11GetData get_data = NULL;
    VMSVGA3DDxvkQuery *query;
    int32_t result;

    if (ready != NULL) {
        *ready = false;
    }

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        data == NULL || data_size == 0 || ready == NULL) {
        return false;
    }

    query = vmsvga3d_dxvk_d3d11_query_find(dxvk, cid, query_id, NULL);

    if (query != NULL && query->synthetic_zero) {
        memset(data, 0, data_size);
        (void)vmsvga3d_dxvk_d3d11_query_completion_store(
            query, data, data_size);
        vmsvga3d_dxvk_d3d11_query_set_pending(dxvk, query, false);
        *ready = true;
        return true;
    }

    if (query == NULL || query->query == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GET_DATA,
            &get_data, sizeof(get_data))) {
        return false;
    }

    result = get_data(dxvk->d3d11_context, query->query, data, data_size,
                      getdata_flags);
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-QUERY-NATIVE-GETDATA cid=%u query=%u d3d=%u size=%u "
        "flags=0x%08x hr=0x%08x pending-before=%u",
        cid, query_id, query->d3d_query, data_size, getdata_flags,
        (uint32_t)result, query->pending ? 1u : 0u);
    if (result == 0) { /* S_OK */
        bool cache_ok = vmsvga3d_dxvk_d3d11_query_completion_store(
            query, data, data_size);

        vmsvga3d_dxvk_d3d11_query_set_pending(dxvk, query, false);
        *ready = true;
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DX-QUERY-NATIVE-GETDATA cid=%u query=%u hr=S_OK ready=1 "
            "pending-after=0 cache=%s size=%u",
            cid, query_id, cache_ok ? "OK" : "FAIL", data_size);
        return true;
    }

    if (result == 1) { /* S_FALSE: query is still pending. */
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DX-QUERY-NATIVE-GETDATA cid=%u query=%u hr=S_FALSE ready=0 "
            "pending-after=1",
            cid, query_id);
        return true;
    }

    vmsvga3d_dxvk_d3d11_query_set_pending(dxvk, query, false);
    vmsvga3d_dxvk_d3d11_query_completion_store_failure(query);
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "DX-QUERY-NATIVE-GETDATA cid=%u query=%u hr=0x%08x ready=0 "
        "pending-after=0 result=FAIL cache=FAILED",
        cid, query_id, (uint32_t)result);

    return false;
#else
    (void)dxvk;
    (void)cid;
    (void)query_id;
    (void)data;
    (void)data_size;
    (void)getdata_flags;
    (void)ready;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_query_cached_result(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_id,
    const void **data, uint32_t *data_size, bool *failed)
{
    VMSVGA3DDxvkQuery *query =
        vmsvga3d_dxvk_d3d11_query_find(dxvk, cid, query_id, NULL);

    if (data != NULL) {
        *data = NULL;
    }
    if (data_size != NULL) {
        *data_size = 0;
    }
    if (failed != NULL) {
        *failed = false;
    }

    if (query == NULL || !query->completion_valid) {
        return false;
    }

    if (failed != NULL) {
        *failed = query->completion_failed;
    }
    if (!query->completion_failed) {
        if (data != NULL) {
            *data = query->completion_data;
        }
        if (data_size != NULL) {
            *data_size = query->completion_size;
        }
    }

    return true;
}

bool vmsvga3d_dxvk_d3d11_query_pending(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_id)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkQuery *query =
        vmsvga3d_dxvk_d3d11_query_find(dxvk, cid, query_id, NULL);

    return query != NULL && (query->query != NULL || query->synthetic_zero) &&
           query->pending;
#else
    (void)dxvk;
    (void)cid;
    (void)query_id;
    return false;
#endif
}

static bool vmsvga3d_dxvk_d3d11_any_query_pending(VMSVGA3DDxvk *dxvk)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    return dxvk != NULL && dxvk->d3d11_pending_query_count != 0;
#else
    (void)dxvk;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_set_predication(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t query_id, bool enabled,
    bool predicate_value)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11SetPredication set_predication = NULL;
    VMSVGA3DDxvkQuery *query = NULL;
    void *predicate = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_SET_PREDICATION,
            &set_predication, sizeof(set_predication))) {
        return false;
    }

    if (enabled) {
        query = vmsvga3d_dxvk_d3d11_query_find(dxvk, cid, query_id, NULL);
        if (query == NULL || query->query == NULL) {
            return false;
        }
        /* Current VirtualBox binds the object created by DEFINE_QUERY.  In debug
         * builds it asserts that this was a predicate-hint query, but release
         * builds do not add a guest-visible validation here.
         */
        predicate = query->query;
    }

    set_predication(dxvk->d3d11_context, predicate,
                    predicate_value ? 1 : 0);
    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)query_id;
    (void)enabled;
    (void)predicate_value;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_copy_subresource_region(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *destination,
    uint32_t destination_subresource, uint32_t destination_x,
    uint32_t destination_y, uint32_t destination_z,
    VMSVGA3DDxvkSurface *source, uint32_t source_subresource,
    const struct vmsvga3d_d3d10_box_s *source_box)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CopySubresourceRegion copy_region = NULL;
    const VMSVGA3DD3D10Box *box = source_box;
    VMSVGA3DDxvkD3D11Box native;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        destination == NULL || source == NULL || box == NULL ||
        !destination->d3d11_resident || destination->d3d11_resource == NULL ||
        !source->d3d11_resident || source->d3d11_resource == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_COPY_SUBRESOURCE_REGION,
            &copy_region, sizeof(copy_region))) {
        return false;
    }

    native.left = box->left;
    native.top = box->top;
    native.front = box->front;
    native.right = box->right;
    native.bottom = box->bottom;
    native.back = box->back;

    if (dxvk->co_resident_count != 0) {
        if (source->d3d9_resident &&
            source->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, source);
        }
        if (destination != source && destination->d3d9_resident &&
            destination->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, destination);
        }
    }

    copy_region(dxvk->d3d11_context, destination->d3d11_resource,
                destination_subresource, destination_x, destination_y,
                destination_z, source->d3d11_resource, source_subresource,
                &native);
    vmsvga3d_dxvk_mark_d3d11_write(destination);

    return true;
#else
    (void)dxvk;
    (void)destination;
    (void)destination_subresource;
    (void)destination_x;
    (void)destination_y;
    (void)destination_z;
    (void)source;
    (void)source_subresource;
    (void)source_box;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_copy_resource(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *destination,
    VMSVGA3DDxvkSurface *source)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CopyResource copy_resource = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        destination == NULL || source == NULL ||
        !destination->d3d11_resident || destination->d3d11_resource == NULL ||
        !source->d3d11_resident || source->d3d11_resource == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_COPY_RESOURCE,
            &copy_resource, sizeof(copy_resource))) {
        return false;
    }

    if (dxvk->co_resident_count != 0 && source->d3d9_resident &&
        source->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
        (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, source);
    }

    copy_resource(dxvk->d3d11_context, destination->d3d11_resource,
                  source->d3d11_resource);
    vmsvga3d_dxvk_mark_d3d11_write(destination);

    return true;
#else
    (void)dxvk;
    (void)destination;
    (void)source;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_resolve_subresource(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *destination,
    uint32_t destination_subresource, VMSVGA3DDxvkSurface *source,
    uint32_t source_subresource, uint32_t format)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11ResolveSubresource resolve_subresource = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        destination == NULL || source == NULL ||
        !destination->d3d11_resident || destination->d3d11_resource == NULL ||
        !source->d3d11_resident || source->d3d11_resource == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_RESOLVE_SUBRESOURCE,
            &resolve_subresource, sizeof(resolve_subresource))) {
        return false;
    }

    resolve_subresource(dxvk->d3d11_context, destination->d3d11_resource,
                        destination_subresource, source->d3d11_resource,
                        source_subresource, format);
    vmsvga3d_dxvk_mark_d3d11_write(destination);

    return true;
#else
    (void)dxvk;
    (void)destination;
    (void)destination_subresource;
    (void)source;
    (void)source_subresource;
    (void)format;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_update_subresource(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t subresource,
    const struct vmsvga3d_d3d10_box_s *box, const void *data,
    uint32_t row_pitch, uint32_t depth_pitch)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11UpdateSubresource update = NULL;
    const VMSVGA3DD3D10Box *source_box = box;
    VMSVGA3DDxvkD3D11Box native;

    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL ||
        data == NULL || row_pitch == 0 || depth_pitch == 0) {
        return false;
    }

    if (!surface->d3d11_resident) {
        return true;
    }

    if (dxvk->d3d11_context == NULL || surface->d3d11_resource == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_UPDATE_SUBRESOURCE,
            &update, sizeof(update))) {
        return false;
    }

    if (source_box != NULL) {
        native.left = source_box->left;
        native.top = source_box->top;
        native.front = source_box->front;
        native.right = source_box->right;
        native.bottom = source_box->bottom;
        native.back = source_box->back;
        update(dxvk->d3d11_context, surface->d3d11_resource, subresource,
               &native, data, row_pitch, depth_pitch);
    } else {
        update(dxvk->d3d11_context, surface->d3d11_resource, subresource,
               NULL, data, row_pitch, depth_pitch);
    }
    vmsvga3d_dxvk_mark_d3d11_subresource_write(surface, subresource);

    return true;
#else
    (void)dxvk;
    (void)surface;
    (void)subresource;
    (void)box;
    (void)data;
    (void)row_pitch;
    (void)depth_pitch;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_readback_subresource(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t subresource,
    void *data, uint32_t row_bytes, uint32_t row_pitch, uint32_t row_count,
    uint32_t depth_pitch, uint32_t depth_count)
{
    return vmsvga3d_dxvk_d3d11_readback_subresource_box(
        dxvk, surface, subresource, NULL, data, row_bytes, row_pitch,
        row_count, depth_pitch, depth_count);
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
/*
 * Retain and grow the largest matching Texture2D staging resource on @surface
 * across boxed screen-sync and full-subresource readbacks so repeated
 * readbacks avoid CreateTexture2D/Release churn.
 */
static bool vmsvga3d_dxvk_d3d11_ensure_readback_staging_2d(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface,
    uint32_t width, uint32_t height, uint32_t format,
    uint32_t trace_native_format, uint32_t trace_subresource, bool trace_full)
{
    VMSVGA3DDxvkD3D11CreateTexture2D create_texture2d = NULL;
    VMSVGA3DDxvkD3D11Texture2DDesc staging_desc = {0};
    void *new_staging = NULL;
    int32_t result;

    if (surface->d3d11_readback_staging_2d != NULL &&
        surface->d3d11_readback_staging_width >= width &&
        surface->d3d11_readback_staging_height >= height &&
        surface->d3d11_readback_staging_format == format) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_TEXTURE2D,
            &create_texture2d, sizeof(create_texture2d))) {
        return false;
    }

    staging_desc.width = width;
    staging_desc.height = height;
    if (surface->d3d11_readback_staging_format == format) {
        staging_desc.width = MAX(width, surface->d3d11_readback_staging_width);
        staging_desc.height = MAX(height, surface->d3d11_readback_staging_height);
    }
    staging_desc.mip_levels = 1;
    staging_desc.array_size = 1;
    staging_desc.format = format;
    staging_desc.sample_desc.count = 1;
    staging_desc.usage = VMSVGA3D_DXVK_D3D11_USAGE_STAGING;
    staging_desc.cpu_access_flags = VMSVGA3D_DXVK_D3D11_CPU_ACCESS_READ;

    if (trace_full) {
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DX-READBACK-TEX2D stage=create sid=%u sub=%u native=%u "
            "staging=%u size=%ux%u",
            surface->sid, trace_subresource, trace_native_format,
            staging_desc.format, staging_desc.width, staging_desc.height);
    }
    result = create_texture2d(dxvk->d3d11_device, &staging_desc, NULL,
                              &new_staging);
    if (!vmsvga3d_dxvk_succeeded(result) || new_staging == NULL) {
        if (trace_full) {
            VMVGA_TRACE_LOCAL(
                VMVGA_TRACE_3D,
                "DX-READBACK-TEX2D stage=create-result sid=%u sub=%u "
                "result=FAIL hr=0x%08x",
                surface->sid, trace_subresource, (uint32_t)result);
        }
        if (new_staging != NULL) {
            vmsvga3d_dxvk_release(new_staging, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        return false;
    }
    if (trace_full) {
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DX-READBACK-TEX2D stage=create-result sid=%u sub=%u result=OK",
            surface->sid, trace_subresource);
    }

    if (surface->d3d11_readback_staging_2d != NULL) {
        vmsvga3d_dxvk_release(surface->d3d11_readback_staging_2d,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    surface->d3d11_readback_staging_2d = new_staging;
    surface->d3d11_readback_staging_width = staging_desc.width;
    surface->d3d11_readback_staging_height = staging_desc.height;
    surface->d3d11_readback_staging_format = staging_desc.format;
    return true;
}
#endif

bool vmsvga3d_dxvk_d3d11_readback_subresource_box(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t subresource,
    const struct vmsvga3d_d3d10_box_s *source_box, void *data,
    uint32_t row_bytes, uint32_t row_pitch, uint32_t row_count,
    uint32_t depth_pitch, uint32_t depth_count)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateBuffer create_buffer = NULL;
    VMSVGA3DDxvkD3D11CreateTexture1D create_texture1d = NULL;
    VMSVGA3DDxvkD3D11CreateTexture3D create_texture3d = NULL;
    VMSVGA3DDxvkD3D11CopySubresourceRegion copy_region = NULL;
    VMSVGA3DDxvkD3D11Map map = NULL;
    VMSVGA3DDxvkD3D11Unmap unmap = NULL;
    VMSVGA3DDxvkD3D11MappedSubresource mapped = {0};
    const VMSVGA3DD3D10CreateDesc *desc;
    void *staging = NULL;
    bool staging_transient = true;
    uint32_t mip_level;
    uint64_t max_subresources;
    uint32_t z;
    uint32_t y;
    int32_t result;
    bool success = false;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        dxvk->d3d11_context == NULL || surface == NULL || data == NULL ||
        row_bytes == 0 || row_pitch < row_bytes || row_count == 0 ||
        depth_pitch == 0 || depth_count == 0) {
        return false;
    }

    /* Like VirtualBox's map helper, a non-resident resource is already backed
     * by the CPU shadow and therefore needs no GPU readback. */
    if (!surface->d3d11_resident) {
        return true;
    }

    if (surface->d3d11_resource == NULL || !surface->d3d11_desc.valid ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_COPY_SUBRESOURCE_REGION,
            &copy_region, sizeof(copy_region)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_MAP,
            &map, sizeof(map)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_UNMAP,
            &unmap, sizeof(unmap))) {
        return false;
    }

    desc = &surface->d3d11_desc;

    switch (desc->resource_dimension) {
    case VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_BUFFER: {
          VMSVGA3DDxvkD3D11BufferDesc staging_desc = {0};
          VMSVGA3DDxvkD3D11Box native_box;

          if (source_box != NULL || subresource != 0 || row_count != 1 ||
              depth_count != 1 || row_bytes > desc->byte_width) {
              return false;
          }

          /* A guest staging buffer is already the CPU-readable resource that
           * READBACK_SUBRESOURCE ultimately needs.  Mapping it directly avoids
           * an unnecessary staging-to-staging CopySubresourceRegion, and keeps
           * the GPU copy issued by PRED_STAGING_COPY/STAGING_COPY as the only
           * synchronization point before the CPU read. */
          if (desc->usage == VMSVGA3D_DXVK_D3D11_USAGE_STAGING &&
              (desc->cpu_access_flags &
               VMSVGA3D_DXVK_D3D11_CPU_ACCESS_READ) != 0) {
              staging = surface->d3d11_resource;
              staging_transient = false;
              VMVGA_TRACE_LOCAL(
                  VMVGA_TRACE_3D,
                  "DX-READBACK-BUFFER path=direct-staging sid=%u bytes=%u",
                  surface->sid, row_bytes);
              break;
          }

          if (!vmsvga3d_dxvk_get_method(
                  dxvk->d3d11_device,
                  VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_BUFFER,
                  &create_buffer, sizeof(create_buffer))) {
              return false;
          }
          staging_desc.byte_width = row_bytes;
          staging_desc.usage = VMSVGA3D_DXVK_D3D11_USAGE_STAGING;
          staging_desc.cpu_access_flags = VMSVGA3D_DXVK_D3D11_CPU_ACCESS_READ;
          result = create_buffer(dxvk->d3d11_device, &staging_desc, NULL,
                                 &staging);
          if (!vmsvga3d_dxvk_succeeded(result) || staging == NULL) {
              return false;
          }
          native_box.left = 0;
          native_box.top = 0;
          native_box.front = 0;
          native_box.right = row_bytes;
          native_box.bottom = 1;
          native_box.back = 1;
          copy_region(dxvk->d3d11_context, staging, 0, 0, 0, 0,
                      surface->d3d11_resource, 0, &native_box);
          break;
      }
    case VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE1D: {
          VMSVGA3DDxvkD3D11Texture1DDesc staging_desc = {0};

          max_subresources = (uint64_t)desc->mip_levels * desc->array_size;
          if (source_box != NULL || desc->mip_levels == 0 ||
              desc->array_size == 0 || subresource >= max_subresources ||
              !vmsvga3d_dxvk_get_method(
                  dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_TEXTURE1D,
                  &create_texture1d, sizeof(create_texture1d))) {
              return false;
          }
          mip_level = subresource % desc->mip_levels;
          staging_desc.width = MAX(1u, desc->width >> mip_level);
          staging_desc.mip_levels = 1;
          staging_desc.array_size = 1;
          staging_desc.format = desc->readback_format != 0
                                    ? desc->readback_format
                                    : desc->format;
          staging_desc.usage = VMSVGA3D_DXVK_D3D11_USAGE_STAGING;
          staging_desc.cpu_access_flags = VMSVGA3D_DXVK_D3D11_CPU_ACCESS_READ;
          result = create_texture1d(dxvk->d3d11_device, &staging_desc, NULL,
                                    &staging);
          if (!vmsvga3d_dxvk_succeeded(result) || staging == NULL) {
              return false;
          }
          copy_region(dxvk->d3d11_context, staging, 0, 0, 0, 0,
                      surface->d3d11_resource, subresource, NULL);
          break;
      }
    case VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE2D: {
          VMSVGA3DDxvkD3D11Box native_box;
          const VMSVGA3DDxvkD3D11Box *copy_box = NULL;
          uint32_t source_width;
          uint32_t source_height;
          uint32_t staging_width;
          uint32_t staging_height;
          uint32_t staging_format;

          max_subresources = (uint64_t)desc->mip_levels * desc->array_size;
          if (desc->mip_levels == 0 || desc->array_size == 0 ||
              desc->sample_count != 1 ||
              subresource >= max_subresources) {
              return false;
          }
          mip_level = subresource % desc->mip_levels;
          source_width = MAX(1u, desc->width >> mip_level);
          source_height = MAX(1u, desc->height >> mip_level);
          staging_width = source_width;
          staging_height = source_height;

          if (source_box != NULL) {
              if (source_box->front != 0 || source_box->back != 1 ||
                  source_box->left >= source_box->right ||
                  source_box->top >= source_box->bottom ||
                  source_box->right > source_width ||
                  source_box->bottom > source_height || depth_count != 1 ||
                  row_count != source_box->bottom - source_box->top) {
                  return false;
              }

              staging_width = source_box->right - source_box->left;
              staging_height = source_box->bottom - source_box->top;
              native_box.left = source_box->left;
              native_box.top = source_box->top;
              native_box.front = 0;
              native_box.right = source_box->right;
              native_box.bottom = source_box->bottom;
              native_box.back = 1;
              copy_box = &native_box;
          }

          staging_format = desc->readback_format != 0
                               ? desc->readback_format
                               : desc->format;
          if (!vmsvga3d_dxvk_d3d11_ensure_readback_staging_2d(
                  dxvk, surface, staging_width, staging_height, staging_format,
                  desc->format, subresource, source_box == NULL)) {
              return false;
          }

          staging = surface->d3d11_readback_staging_2d;
          staging_transient = false;
          if (source_box == NULL) {
              VMVGA_TRACE_LOCAL(
                  VMVGA_TRACE_3D,
                  "DX-READBACK-TEX2D stage=copy sid=%u sub=%u",
                  surface->sid, subresource);
          }
          copy_region(dxvk->d3d11_context, staging, 0, 0, 0, 0,
                      surface->d3d11_resource, subresource, copy_box);
          if (source_box == NULL) {
              VMVGA_TRACE_LOCAL(
                  VMVGA_TRACE_3D,
                  "DX-READBACK-TEX2D stage=copy-result sid=%u sub=%u "
                  "result=OK",
                  surface->sid, subresource);
          }
          break;
      }
    case VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE3D: {
          VMSVGA3DDxvkD3D11Texture3DDesc staging_desc = {0};

          if (source_box != NULL || desc->mip_levels == 0 ||
              subresource >= desc->mip_levels ||
              !vmsvga3d_dxvk_get_method(
                  dxvk->d3d11_device, VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_TEXTURE3D,
                  &create_texture3d, sizeof(create_texture3d))) {
              return false;
          }
          mip_level = subresource;
          staging_desc.width = MAX(1u, desc->width >> mip_level);
          staging_desc.height = MAX(1u, desc->height >> mip_level);
          staging_desc.depth = MAX(1u, desc->depth >> mip_level);
          staging_desc.mip_levels = 1;
          staging_desc.format = desc->readback_format != 0
                                    ? desc->readback_format
                                    : desc->format;
          staging_desc.usage = VMSVGA3D_DXVK_D3D11_USAGE_STAGING;
          staging_desc.cpu_access_flags = VMSVGA3D_DXVK_D3D11_CPU_ACCESS_READ;
          result = create_texture3d(dxvk->d3d11_device, &staging_desc, NULL,
                                    &staging);
          if (!vmsvga3d_dxvk_succeeded(result) || staging == NULL) {
              return false;
          }
          copy_region(dxvk->d3d11_context, staging, 0, 0, 0, 0,
                      surface->d3d11_resource, subresource, NULL);
          break;
      }
    default:
        return false;
    }

    if (desc->resource_dimension ==
            VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE2D &&
        source_box == NULL) {
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DX-READBACK-TEX2D stage=map sid=%u sub=%u",
            surface->sid, subresource);
    }
    result = map(dxvk->d3d11_context, staging, 0,
                 VMSVGA3D_DXVK_D3D11_MAP_READ, 0, &mapped);
    if (!vmsvga3d_dxvk_succeeded(result) || mapped.data == NULL) {
        if (desc->resource_dimension ==
                VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE2D &&
            source_box == NULL) {
            VMVGA_TRACE_LOCAL(
                VMVGA_TRACE_3D,
                "DX-READBACK-TEX2D stage=map-result sid=%u sub=%u "
                "result=FAIL hr=0x%08x data=%u",
                surface->sid, subresource, (uint32_t)result,
                mapped.data != NULL ? 1u : 0u);
        }
        goto out;
    }
    if (desc->resource_dimension ==
            VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE2D &&
        source_box == NULL) {
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "DX-READBACK-TEX2D stage=map-result sid=%u sub=%u result=OK "
            "rowPitch=%u depthPitch=%u",
            surface->sid, subresource, mapped.row_pitch, mapped.depth_pitch);
    }

    if (desc->resource_dimension ==
        VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_BUFFER) {
        memcpy(data, mapped.data, row_bytes);
    } else {
        if (mapped.row_pitch < row_bytes ||
            (depth_count > 1 && mapped.depth_pitch == 0)) {
            unmap(dxvk->d3d11_context, staging, 0);
            goto out;
        }
        for (z = 0; z < depth_count; z++) {
            const uint8_t *source_plane =
                (const uint8_t *)mapped.data +
                (size_t)z * (depth_count > 1 ? mapped.depth_pitch : 0);
            uint8_t *destination_plane = (uint8_t *)data + (size_t)z * depth_pitch;

            for (y = 0; y < row_count; y++) {
                memcpy(destination_plane + (size_t)y * row_pitch,
                       source_plane + (size_t)y * mapped.row_pitch, row_bytes);
            }
        }
    }

    unmap(dxvk->d3d11_context, staging, 0);
    success = true;

out:
    if (staging_transient) {
        vmsvga3d_dxvk_release(staging, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }

    return success;
#else
    (void)dxvk;
    (void)surface;
    (void)subresource;
    (void)source_box;
    (void)data;
    (void)row_bytes;
    (void)row_pitch;
    (void)row_count;
    (void)depth_pitch;
    (void)depth_count;
    return false;
#endif
}


bool vmsvga3d_dxvk_d3d11_readback_subresource_boxes(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t subresource,
    const struct vmsvga3d_d3d10_box_s *source_boxes, uint32_t box_count,
    void *data, uint32_t bytes_per_pixel, uint32_t row_pitch,
    uint32_t data_size, void *secondary_data, uint32_t secondary_row_pitch,
    uint32_t secondary_data_size)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CopySubresourceRegion copy_region = NULL;
    VMSVGA3DDxvkD3D11Map map = NULL;
    VMSVGA3DDxvkD3D11Unmap unmap = NULL;
    VMSVGA3DDxvkD3D11MappedSubresource mapped = {0};
    const VMSVGA3DD3D10CreateDesc *desc;
    uint32_t staging_width;
    uint32_t staging_height;
    uint32_t staging_format;
    uint64_t max_subresources;
    uint32_t mip_level;
    uint32_t source_width;
    uint32_t source_height;
    uint32_t batch_left = UINT32_MAX;
    uint32_t batch_top = UINT32_MAX;
    uint32_t batch_right = 0;
    uint32_t batch_bottom = 0;
    uint32_t i;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        dxvk->d3d11_context == NULL || surface == NULL ||
        source_boxes == NULL || box_count == 0 || data == NULL ||
        bytes_per_pixel == 0 || row_pitch == 0 || data_size == 0 ||
        (secondary_data != NULL &&
         (secondary_row_pitch == 0 || secondary_data_size == 0))) {
        return false;
    }

    /* Like the single-box path, a non-resident resource is already backed by
     * the CPU shadow and therefore needs no GPU readback. */
    if (!surface->d3d11_resident) {
        return secondary_data == NULL;
    }

    if (surface->d3d11_resource == NULL || !surface->d3d11_desc.valid ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_COPY_SUBRESOURCE_REGION,
            &copy_region, sizeof(copy_region)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_MAP,
            &map, sizeof(map)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_UNMAP,
            &unmap, sizeof(unmap))) {
        return false;
    }

    desc = &surface->d3d11_desc;
    max_subresources = (uint64_t)desc->mip_levels * desc->array_size;
    if (desc->resource_dimension !=
            VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE2D ||
        desc->mip_levels == 0 || desc->array_size == 0 ||
        desc->sample_count != 1 || subresource >= max_subresources) {
        return false;
    }

    mip_level = subresource % desc->mip_levels;
    source_width = MAX(1u, desc->width >> mip_level);
    source_height = MAX(1u, desc->height >> mip_level);

    for (i = 0; i < box_count; i++) {
        const struct vmsvga3d_d3d10_box_s *box = &source_boxes[i];
        uint64_t row_bytes;
        uint64_t destination_offset;
        uint64_t secondary_destination_offset;
        uint64_t secondary_destination_end;

        if (box->front != 0 || box->back != 1 ||
            box->left >= box->right || box->top >= box->bottom ||
            box->right > source_width || box->bottom > source_height) {
            return false;
        }

        row_bytes = (uint64_t)(box->right - box->left) * bytes_per_pixel;
        destination_offset = (uint64_t)box->top * row_pitch +
                             (uint64_t)box->left * bytes_per_pixel;
        if (row_bytes == 0 || row_bytes > row_pitch ||
            (uint64_t)box->right * bytes_per_pixel > row_pitch ||
            destination_offset > data_size ||
            row_bytes > (uint64_t)data_size - destination_offset ||
            (uint64_t)(box->bottom - box->top - 1) * row_pitch >
                (uint64_t)data_size - destination_offset - row_bytes) {
            return false;
        }

        if (secondary_data != NULL) {
            secondary_destination_offset =
                (uint64_t)box->top * secondary_row_pitch +
                (uint64_t)box->left * bytes_per_pixel;
            secondary_destination_end = secondary_destination_offset +
                (uint64_t)(box->bottom - box->top - 1) *
                    secondary_row_pitch +
                row_bytes;
            if (row_bytes > secondary_row_pitch ||
                (uint64_t)box->right * bytes_per_pixel >
                    secondary_row_pitch ||
                secondary_destination_end > secondary_data_size) {
                return false;
            }
        }

        batch_left = MIN(batch_left, box->left);
        batch_top = MIN(batch_top, box->top);
        batch_right = MAX(batch_right, box->right);
        batch_bottom = MAX(batch_bottom, box->bottom);
    }

    staging_width = batch_right - batch_left;
    staging_height = batch_bottom - batch_top;
    staging_format = desc->readback_format != 0
                         ? desc->readback_format
                         : desc->format;
    if (!vmsvga3d_dxvk_d3d11_ensure_readback_staging_2d(
            dxvk, surface, staging_width, staging_height, staging_format,
            desc->format, subresource, false)) {
        return false;
    }

    for (i = 0; i < box_count; i++) {
        const struct vmsvga3d_d3d10_box_s *box = &source_boxes[i];
        VMSVGA3DDxvkD3D11Box native_box = {
            .left = box->left,
            .top = box->top,
            .front = 0,
            .right = box->right,
            .bottom = box->bottom,
            .back = 1,
        };

        copy_region(dxvk->d3d11_context, surface->d3d11_readback_staging_2d,
                    0, box->left - batch_left, box->top - batch_top, 0,
                    surface->d3d11_resource, subresource, &native_box);
    }

    result = map(dxvk->d3d11_context, surface->d3d11_readback_staging_2d, 0,
                 VMSVGA3D_DXVK_D3D11_MAP_READ, 0, &mapped);
    if (!vmsvga3d_dxvk_succeeded(result) || mapped.data == NULL) {
        return false;
    }

    for (i = 0; i < box_count; i++) {
        const struct vmsvga3d_d3d10_box_s *box = &source_boxes[i];
        uint32_t source_x = box->left - batch_left;
        uint32_t source_y = box->top - batch_top;
        uint32_t width = box->right - box->left;
        uint32_t height = box->bottom - box->top;
        uint64_t row_bytes = (uint64_t)width * bytes_per_pixel;
        uint32_t y;

        if ((uint64_t)source_x * bytes_per_pixel + row_bytes >
            mapped.row_pitch) {
            unmap(dxvk->d3d11_context,
                  surface->d3d11_readback_staging_2d, 0);
            return false;
        }

        for (y = 0; y < height; y++) {
            const uint8_t *source =
                (const uint8_t *)mapped.data +
                (size_t)(source_y + y) * mapped.row_pitch +
                (size_t)source_x * bytes_per_pixel;
            uint8_t *destination =
                (uint8_t *)data + (size_t)(box->top + y) * row_pitch +
                (size_t)box->left * bytes_per_pixel;

            memcpy(destination, source, (size_t)row_bytes);
            if (secondary_data != NULL) {
                uint8_t *secondary_destination =
                    (uint8_t *)secondary_data +
                    (size_t)(box->top + y) * secondary_row_pitch +
                    (size_t)box->left * bytes_per_pixel;

                memcpy(secondary_destination, source, (size_t)row_bytes);
            }
        }
    }

    unmap(dxvk->d3d11_context, surface->d3d11_readback_staging_2d, 0);
    return true;
#else
    (void)dxvk;
    (void)surface;
    (void)subresource;
    (void)source_boxes;
    (void)box_count;
    (void)data;
    (void)bytes_per_pixel;
    (void)row_pitch;
    (void)data_size;
    (void)secondary_data;
    (void)secondary_row_pitch;
    (void)secondary_data_size;
    return false;
#endif
}


#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_d3d11_rtv_desc(
    const VMSVGA3DD3D10RTVDesc *src, VMSVGA3DDxvkD3D11RTVDesc *dst)
{
    if (src == NULL || dst == NULL) {
        return false;
    }

    memset(dst, 0, sizeof(*dst));
    dst->format = src->format;
    dst->view_dimension = src->view_dimension;

    switch (src->view_dimension) {
    case VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_BUFFER:
        dst->data[0] = src->first_element;
        dst->data[1] = src->num_elements;
        break;
    case VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE1D:
    case VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE2D:
        dst->data[0] = src->mip_slice;
        break;
    case VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE1DARRAY:
    case VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE2DARRAY:
        dst->data[0] = src->mip_slice;
        dst->data[1] = src->first_array_slice;
        dst->data[2] = src->array_size;
        break;
    case VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE2DMS:
        break;
    case VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE2DMSARRAY:
        dst->data[0] = src->first_array_slice;
        dst->data[1] = src->array_size;
        break;
    case VMSVGA3D_DXVK_D3D11_RTV_DIMENSION_TEXTURE3D:
        dst->data[0] = src->mip_slice;
        dst->data[1] = src->first_w_slice;
        dst->data[2] = src->w_size;
        break;
    default:
        return false;
    }

    return true;
}
#endif

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_d3d11_uav_desc(
    const VMSVGA3DD3D11UAVDesc *src, VMSVGA3DDxvkD3D11UAVDesc *dst)
{
    if (src == NULL || dst == NULL) {
        return false;
    }

    memset(dst, 0, sizeof(*dst));
    dst->format = src->format;
    dst->view_dimension = src->view_dimension;

    switch (src->view_dimension) {
    case 0:
        dst->data[0] = src->mip_slice;
        dst->data[1] = src->first_w_slice;
        dst->data[2] = src->w_size;
        break;
    case 1:
        dst->data[0] = src->first_element;
        dst->data[1] = src->num_elements;
        dst->data[2] = src->flags;
        break;
    case 2:
    case 4:
        dst->data[0] = src->mip_slice;
        break;
    case 3:
    case 5:
        dst->data[0] = src->mip_slice;
        dst->data[1] = src->first_array_slice;
        dst->data[2] = src->array_size;
        break;
    case 8:
        dst->data[0] = src->mip_slice;
        dst->data[1] = src->first_w_slice;
        dst->data[2] = src->w_size;
        break;
    default:
        return false;
    }

    return true;
}
#endif

bool vmsvga3d_dxvk_d3d11_unordered_access_view_ensure(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id,
    VMSVGA3DDxvkSurface *surface,
    const struct vmsvga3d_d3d11_uav_desc_s *desc)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateUnorderedAccessView create_view = NULL;
    VMSVGA3DDxvkD3D11UAVDesc native;
    const VMSVGA3DD3D11UAVDesc *view_desc = desc;
    void *view = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        view_id == SVGA3D_INVALID_ID || surface == NULL ||
        !surface->d3d11_resident || surface->d3d11_resource == NULL) {
        return false;
    }

    if (vmsvga3d_dxvk_d3d11_view_find(
            dxvk, VMSVGA3D_DXVK_VIEW_UNORDERED_ACCESS, cid, view_id, NULL) !=
        NULL) {
        return true;
    }

    if (view_desc == NULL ||
        !vmsvga3d_dxvk_d3d11_uav_desc(view_desc, &native) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_UNORDERED_ACCESS_VIEW,
            &create_view, sizeof(create_view))) {
        return false;
    }

    result = create_view(dxvk->d3d11_device, surface->d3d11_resource, &native,
                         &view);
    if (!vmsvga3d_dxvk_succeeded(result) || view == NULL) {
        return false;
    }

    if (!vmsvga3d_dxvk_d3d11_view_store(
            dxvk, VMSVGA3D_DXVK_VIEW_UNORDERED_ACCESS, cid, view_id,
            surface, view)) {
        vmsvga3d_dxvk_release(view, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)view_id;
    (void)surface;
    (void)desc;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_unordered_access_view_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id)
{
    return vmsvga3d_dxvk_d3d11_view_destroy(
        dxvk, VMSVGA3D_DXVK_VIEW_UNORDERED_ACCESS, cid, view_id);
}

bool vmsvga3d_dxvk_d3d11_clear_unordered_access_view_uint(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id,
    const uint32_t values[4])
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11ClearUnorderedAccessViewUint clear_view = NULL;
    VMSVGA3DDxvkView *view_entry;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        values == NULL) {
        return false;
    }

    view_entry = vmsvga3d_dxvk_d3d11_view_find(
        dxvk, VMSVGA3D_DXVK_VIEW_UNORDERED_ACCESS, cid, view_id, NULL);

    if (view_entry == NULL || view_entry->view == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CLEAR_UAV_UINT,
            &clear_view, sizeof(clear_view))) {
        return false;
    }

    clear_view(dxvk->d3d11_context, view_entry->view, values);
    vmsvga3d_dxvk_mark_d3d11_write(view_entry->surface);

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)view_id;
    (void)values;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_clear_unordered_access_view_float(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id,
    const float values[4])
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11ClearUnorderedAccessViewFloat clear_view = NULL;
    VMSVGA3DDxvkView *view_entry;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        values == NULL) {
        return false;
    }

    view_entry = vmsvga3d_dxvk_d3d11_view_find(
        dxvk, VMSVGA3D_DXVK_VIEW_UNORDERED_ACCESS, cid, view_id, NULL);

    if (view_entry == NULL || view_entry->view == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CLEAR_UAV_FLOAT,
            &clear_view, sizeof(clear_view))) {
        return false;
    }

    clear_view(dxvk->d3d11_context, view_entry->view, values);
    vmsvga3d_dxvk_mark_d3d11_write(view_entry->surface);

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)view_id;
    (void)values;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_copy_structure_count(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *destination,
    uint32_t destination_byte_offset, uint32_t cid, uint32_t source_view_id)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CopyStructureCount copy_structure_count = NULL;
    void *destination_buffer = NULL;
    void *source_view = NULL;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        return false;
    }

    if (destination != NULL) {
        if (!destination->d3d11_resident ||
            destination->d3d11_resource == NULL ||
            !destination->d3d11_desc.valid ||
            destination->d3d11_desc.resource_dimension !=
                VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_BUFFER) {
            return false;
        }
        destination_buffer = destination->d3d11_resource;
    }

    if (source_view_id != SVGA3D_INVALID_ID) {
        source_view = vmsvga3d_dxvk_d3d11_view_object(
            dxvk, VMSVGA3D_DXVK_VIEW_UNORDERED_ACCESS, cid, source_view_id);
        if (source_view == NULL) {
            return false;
        }
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_COPY_STRUCTURE_COUNT,
            &copy_structure_count, sizeof(copy_structure_count))) {
        return false;
    }

    copy_structure_count(dxvk->d3d11_context, destination_buffer,
                         destination_byte_offset, source_view);
    vmsvga3d_dxvk_mark_d3d11_write(destination);

    return true;
#else
    (void)dxvk;
    (void)destination;
    (void)destination_byte_offset;
    (void)cid;
    (void)source_view_id;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_render_target_view_ensure(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id,
    VMSVGA3DDxvkSurface *surface,
    const struct vmsvga3d_d3d10_rtv_desc_s *desc)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateRenderTargetView create_view = NULL;
    VMSVGA3DDxvkD3D11RTVDesc native;
    const VMSVGA3DD3D10RTVDesc *view_desc = desc;
    void *view = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        view_id == SVGA3D_INVALID_ID || surface == NULL ||
        !surface->d3d11_resident || surface->d3d11_resource == NULL) {
        return false;
    }

    if (vmsvga3d_dxvk_d3d11_view_find(
            dxvk, VMSVGA3D_DXVK_VIEW_RENDER_TARGET, cid, view_id, NULL) !=
        NULL) {
        return true;
    }

    if (view_desc == NULL ||
        !vmsvga3d_dxvk_d3d11_rtv_desc(view_desc, &native) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_RENDERTARGET_VIEW,
            &create_view, sizeof(create_view))) {
        return false;
    }

    result = create_view(dxvk->d3d11_device, surface->d3d11_resource, &native,
                         &view);
    if (!vmsvga3d_dxvk_succeeded(result) || view == NULL) {
        return false;
    }

    if (!vmsvga3d_dxvk_d3d11_view_store(
            dxvk, VMSVGA3D_DXVK_VIEW_RENDER_TARGET, cid, view_id,
            surface, view)) {
        vmsvga3d_dxvk_release(view, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)view_id;
    (void)surface;
    (void)desc;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_render_target_view_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id)
{
    return vmsvga3d_dxvk_d3d11_view_destroy(
        dxvk, VMSVGA3D_DXVK_VIEW_RENDER_TARGET, cid, view_id);
}

bool vmsvga3d_dxvk_d3d11_clear_render_target_view(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id,
    const float color[4])
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11ClearRenderTargetView clear_view = NULL;
    VMSVGA3DDxvkView *view_entry;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        color == NULL) {
        return false;
    }

    view_entry = vmsvga3d_dxvk_d3d11_view_find(
        dxvk, VMSVGA3D_DXVK_VIEW_RENDER_TARGET, cid, view_id, NULL);

    if (view_entry == NULL || view_entry->view == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CLEAR_RENDERTARGET_VIEW,
            &clear_view, sizeof(clear_view))) {
        return false;
    }

    clear_view(dxvk->d3d11_context, view_entry->view, color);
    vmsvga3d_dxvk_mark_d3d11_write(view_entry->surface);

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)view_id;
    (void)color;
    return false;
#endif
}

static bool vmsvga3d_dxvk_d3d11_clear_view_region_common(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkViewKind kind, uint32_t cid,
    uint32_t view_id, const float color[4], int32_t left, int32_t top,
    int32_t right, int32_t bottom)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11ClearView clear_view = NULL;
    VMSVGA3DDxvkView *view_entry;
    VMSVGA3DD3D9Rect rect;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context1 == NULL ||
        color == NULL) {
        return false;
    }

    if (right <= left || bottom <= top) {
        return true;
    }

    view_entry = vmsvga3d_dxvk_d3d11_view_find(dxvk, kind, cid, view_id, NULL);
    if (view_entry == NULL || view_entry->view == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context1,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT1_CLEAR_VIEW,
            &clear_view, sizeof(clear_view))) {
        return false;
    }

    if (dxvk->co_resident_count != 0 && view_entry->surface != NULL &&
        view_entry->surface->d3d9_resident &&
        view_entry->surface->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
        (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk,
                                                        view_entry->surface);
    }

    rect.left = left;
    rect.top = top;
    rect.right = right;
    rect.bottom = bottom;
    clear_view(dxvk->d3d11_context1, view_entry->view, color, &rect, 1u);
    vmsvga3d_dxvk_mark_d3d11_write(view_entry->surface);
    return true;
#else
    (void)dxvk;
    (void)kind;
    (void)cid;
    (void)view_id;
    (void)color;
    (void)left;
    (void)top;
    (void)right;
    (void)bottom;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_clear_render_target_view_region(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id,
    const float color[4], int32_t left, int32_t top,
    int32_t right, int32_t bottom)
{
    return vmsvga3d_dxvk_d3d11_clear_view_region_common(
        dxvk, VMSVGA3D_DXVK_VIEW_RENDER_TARGET, cid, view_id, color,
        left, top, right, bottom);
}

bool vmsvga3d_dxvk_d3d11_clear_unordered_access_view_region(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id,
    const float color[4], int32_t left, int32_t top,
    int32_t right, int32_t bottom)
{
    return vmsvga3d_dxvk_d3d11_clear_view_region_common(
        dxvk, VMSVGA3D_DXVK_VIEW_UNORDERED_ACCESS, cid, view_id, color,
        left, top, right, bottom);
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_d3d11_video_acquire(VMSVGA3DDxvk *dxvk)
{
    static const VMSVGA3DDxvkGuid iid_d3d11_video_device = {
        0x10ec4d5b, 0x975a, 0x4689,
        { 0xb9, 0xe4, 0xd0, 0xaa, 0xc3, 0x0f, 0xe3, 0x33 }
    };
    static const VMSVGA3DDxvkGuid iid_d3d11_video_context = {
        0x61f21c45, 0x3c0e, 0x4a74,
        { 0x9c, 0xea, 0x67, 0x10, 0x0d, 0x9a, 0xd5, 0xe4 }
    };
    VMSVGA3DDxvkQueryInterface qi = NULL;
    int32_t hr;

    if (dxvk->d3d11_video_device != NULL && dxvk->d3d11_video_context != NULL) {
        return true;
    }
    if (dxvk->d3d11_video_probed) {
        return false;
    }
    dxvk->d3d11_video_probed = true;

    if (dxvk->d3d11_device == NULL || dxvk->d3d11_context == NULL) {
        return false;
    }
    if (!vmsvga3d_dxvk_get_method(dxvk->d3d11_device,
                                  VMSVGA3D_DXVK_IUNKNOWN_QUERY_INTERFACE,
                                  &qi, sizeof(qi))) {
        return false;
    }
    hr = qi(dxvk->d3d11_device, &iid_d3d11_video_device,
            &dxvk->d3d11_video_device);
    if (!vmsvga3d_dxvk_succeeded(hr) || dxvk->d3d11_video_device == NULL) {
        dxvk->d3d11_video_device = NULL;
        return false;
    }

    qi = NULL;
    if (!vmsvga3d_dxvk_get_method(dxvk->d3d11_context,
                                  VMSVGA3D_DXVK_IUNKNOWN_QUERY_INTERFACE,
                                  &qi, sizeof(qi))) {
        return false;
    }
    hr = qi(dxvk->d3d11_context, &iid_d3d11_video_context,
            &dxvk->d3d11_video_context);
    if (!vmsvga3d_dxvk_succeeded(hr) || dxvk->d3d11_video_context == NULL) {
        dxvk->d3d11_video_context = NULL;
        return false;
    }
    return true;
}
#endif

bool vmsvga3d_dxvk_d3d11_video_processor_blt(
    VMSVGA3DDxvk *dxvk,
    VMSVGA3DDxvkSurface *source, uint32_t src_mip_slice,
    uint32_t src_array_slice, uint32_t src_width, uint32_t src_height,
    bool src_is_yuv,
    int32_t src_left, int32_t src_top, int32_t src_right, int32_t src_bottom,
    VMSVGA3DDxvkSurface *destination, uint32_t dst_mip_slice,
    uint32_t dst_first_array_slice, uint32_t dst_array_size,
    uint32_t dst_width, uint32_t dst_height,
    int32_t dst_left, int32_t dst_top, int32_t dst_right, int32_t dst_bottom,
    uint32_t output_frame, uint32_t output_index, uint32_t input_frame_or_field)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateVPEnumerator create_enum = NULL;
    VMSVGA3DDxvkD3D11CreateVP create_vp = NULL;
    VMSVGA3DDxvkD3D11CreateVPInputView create_piv = NULL;
    VMSVGA3DDxvkD3D11CreateVPOutputView create_pov = NULL;
    VMSVGA3DDxvkD3D11VPSetOutputColorSpace set_out_cs = NULL;
    VMSVGA3DDxvkD3D11VPSetStreamColorSpace set_stream_cs = NULL;
    VMSVGA3DDxvkD3D11VPSetStreamRect set_stream_dst = NULL;
    VMSVGA3DDxvkD3D11VPBlt vp_blt = NULL;
    VMSVGA3DDxvkD3D11VPContentDesc content_desc = { 0 };
    VMSVGA3DDxvkD3D11VPInputViewDesc piv_desc = { 0 };
    VMSVGA3DDxvkD3D11VPOutputViewDesc pov_desc = { 0 };
    VMSVGA3DDxvkD3D11VPStream stream = { 0 };
    VMSVGA3DD3D9Rect dst_rect;
    void *vp_enum = NULL;
    void *vp = NULL;
    void *piv = NULL;
    void *pov = NULL;
    int32_t hr;
    bool success = false;

    (void)src_left;
    (void)src_top;
    (void)src_right;
    (void)src_bottom;

    if (!vmsvga3d_dxvk_ready(dxvk) || source == NULL || destination == NULL ||
        !source->d3d11_resident || !destination->d3d11_resident ||
        source->d3d11_resource == NULL || destination->d3d11_resource == NULL ||
        src_width == 0 || src_height == 0 ||
        dst_width == 0 || dst_height == 0 ||
        !vmsvga3d_dxvk_d3d11_video_acquire(dxvk)) {
        return false;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_video_device,
            VMSVGA3D_DXVK_ID3D11VIDEODEVICE_CREATE_VP_ENUMERATOR,
            &create_enum, sizeof(create_enum)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_video_device,
            VMSVGA3D_DXVK_ID3D11VIDEODEVICE_CREATE_VIDEO_PROCESSOR,
            &create_vp, sizeof(create_vp)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_video_device,
            VMSVGA3D_DXVK_ID3D11VIDEODEVICE_CREATE_VP_INPUT_VIEW,
            &create_piv, sizeof(create_piv)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_video_device,
            VMSVGA3D_DXVK_ID3D11VIDEODEVICE_CREATE_VP_OUTPUT_VIEW,
            &create_pov, sizeof(create_pov)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_video_context,
            VMSVGA3D_DXVK_ID3D11VIDEOCONTEXT_VP_SET_OUTPUT_COLOR_SPACE,
            &set_out_cs, sizeof(set_out_cs)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_video_context,
            VMSVGA3D_DXVK_ID3D11VIDEOCONTEXT_VP_SET_STREAM_COLOR_SPACE,
            &set_stream_cs, sizeof(set_stream_cs)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_video_context,
            VMSVGA3D_DXVK_ID3D11VIDEOCONTEXT_VP_SET_STREAM_DEST_RECT,
            &set_stream_dst, sizeof(set_stream_dst)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_video_context,
            VMSVGA3D_DXVK_ID3D11VIDEOCONTEXT_VP_BLT,
            &vp_blt, sizeof(vp_blt))) {
        return false;
    }

    content_desc.input_frame_format = 0u; /* PROGRESSIVE */
    content_desc.input_frame_rate_num = 60u;
    content_desc.input_frame_rate_den = 1u;
    content_desc.input_width = src_width;
    content_desc.input_height = src_height;
    content_desc.output_frame_rate_num = 60u;
    content_desc.output_frame_rate_den = 1u;
    content_desc.output_width = dst_width;
    content_desc.output_height = dst_height;
    content_desc.usage = 0u; /* PLAYBACK_NORMAL */

    hr = create_enum(dxvk->d3d11_video_device, &content_desc, &vp_enum);
    if (!vmsvga3d_dxvk_succeeded(hr) || vp_enum == NULL) {
        goto out;
    }

    hr = create_vp(dxvk->d3d11_video_device, vp_enum, 0u, &vp);
    if (!vmsvga3d_dxvk_succeeded(hr) || vp == NULL) {
        goto out;
    }

    piv_desc.fourcc = 0u;
    piv_desc.view_dimension = 1u; /* D3D11_VPIV_DIMENSION_TEXTURE2D */
    piv_desc.mip_slice = src_mip_slice;
    piv_desc.array_slice = src_array_slice;
    hr = create_piv(dxvk->d3d11_video_device, source->d3d11_resource,
                    vp_enum, &piv_desc, &piv);
    if (!vmsvga3d_dxvk_succeeded(hr) || piv == NULL) {
        goto out;
    }

    if (dst_array_size > 1u || dst_first_array_slice != 0u) {
        pov_desc.view_dimension = 2u; /* TEXTURE2DARRAY */
        pov_desc.mip_slice = dst_mip_slice;
        pov_desc.first_array_slice = dst_first_array_slice;
        pov_desc.array_size = dst_array_size != 0u ? dst_array_size : 1u;
    } else {
        pov_desc.view_dimension = 1u; /* TEXTURE2D */
        pov_desc.mip_slice = dst_mip_slice;
    }
    hr = create_pov(dxvk->d3d11_video_device, destination->d3d11_resource,
                    vp_enum, &pov_desc, &pov);
    if (!vmsvga3d_dxvk_succeeded(hr) || pov == NULL) {
        goto out;
    }

    if (src_is_yuv) {
        /* BT.709 for HD/4K (>= 720p), BT.601 for SD, limited 16-235 range. */
        uint32_t in_cs = (src_height >= 720u || src_width >= 1280u)
                             ? ((1u << 2) | (1u << 4))
                             : (1u << 4);
        uint32_t out_cs = 0u; /* RGB full range 0-255 */
        set_stream_cs(dxvk->d3d11_video_context, vp, 0u, &in_cs);
        set_out_cs(dxvk->d3d11_video_context, vp, &out_cs);
    }

    if (dst_right > dst_left && dst_bottom > dst_top &&
        (dst_left != 0 || dst_top != 0 ||
         (uint32_t)dst_right != dst_width ||
         (uint32_t)dst_bottom != dst_height)) {
        dst_rect.left = dst_left;
        dst_rect.top = dst_top;
        dst_rect.right = dst_right;
        dst_rect.bottom = dst_bottom;
        set_stream_dst(dxvk->d3d11_video_context, vp, 0u, 1, &dst_rect);
    }

    if (dxvk->co_resident_count != 0) {
        if (source->d3d9_resident &&
            source->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, source);
        }
        if (destination != source && destination->d3d9_resident &&
            destination->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D9) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(dxvk, destination);
        }
    }

    stream.enable = 1;
    stream.output_index = output_index;
    stream.input_frame_or_field = input_frame_or_field;
    stream.input_surface = piv;
    hr = vp_blt(dxvk->d3d11_video_context, vp, pov, output_frame, 1u, &stream);
    if (!vmsvga3d_dxvk_succeeded(hr)) {
        goto out;
    }

    vmsvga3d_dxvk_mark_d3d11_write(destination);
    vmsvga3d_dxvk_d3d11_binding_cache_reset(dxvk);
    success = true;

out:
    if (pov != NULL) {
        vmsvga3d_dxvk_release(pov, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (piv != NULL) {
        vmsvga3d_dxvk_release(piv, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (vp != NULL) {
        vmsvga3d_dxvk_release(vp, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (vp_enum != NULL) {
        vmsvga3d_dxvk_release(vp_enum, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    return success;
#else
    (void)dxvk;
    (void)source;
    (void)src_mip_slice;
    (void)src_array_slice;
    (void)src_width;
    (void)src_height;
    (void)src_is_yuv;
    (void)src_left;
    (void)src_top;
    (void)src_right;
    (void)src_bottom;
    (void)destination;
    (void)dst_mip_slice;
    (void)dst_first_array_slice;
    (void)dst_array_size;
    (void)dst_width;
    (void)dst_height;
    (void)dst_left;
    (void)dst_top;
    (void)dst_right;
    (void)dst_bottom;
    (void)output_frame;
    (void)output_index;
    (void)input_frame_or_field;
    return false;
#endif
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_d3d11_dsv_desc(
    const VMSVGA3DD3D10DSVDesc *src, VMSVGA3DDxvkD3D11DSVDesc *dst)
{
    if (src == NULL || dst == NULL) {
        return false;
    }

    memset(dst, 0, sizeof(*dst));
    dst->format = src->format;
    dst->view_dimension = src->view_dimension;
    dst->flags = src->flags;

    switch (src->view_dimension) {
    case VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE1D:
    case VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE2D:
        dst->data[0] = src->mip_slice;
        break;
    case VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE1DARRAY:
    case VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE2DARRAY:
        dst->data[0] = src->mip_slice;
        dst->data[1] = src->first_array_slice;
        dst->data[2] = src->array_size;
        break;
    case VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE2DMS:
        break;
    case VMSVGA3D_DXVK_D3D11_DSV_DIMENSION_TEXTURE2DMSARRAY:
        dst->data[0] = src->first_array_slice;
        dst->data[1] = src->array_size;
        break;
    default:
        return false;
    }

    return true;
}
#endif

bool vmsvga3d_dxvk_d3d11_depth_stencil_view_ensure(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id,
    VMSVGA3DDxvkSurface *surface,
    const struct vmsvga3d_d3d10_dsv_desc_s *desc)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11CreateDepthStencilView create_view = NULL;
    VMSVGA3DDxvkD3D11DSVDesc native;
    const VMSVGA3DD3D10DSVDesc *view_desc = desc;
    void *view = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        view_id == SVGA3D_INVALID_ID || surface == NULL ||
        !surface->d3d11_resident || surface->d3d11_resource == NULL) {
        return false;
    }

    if (vmsvga3d_dxvk_d3d11_view_find(
            dxvk, VMSVGA3D_DXVK_VIEW_DEPTH_STENCIL, cid, view_id, NULL) !=
        NULL) {
        return true;
    }

    if (view_desc == NULL ||
        !vmsvga3d_dxvk_d3d11_dsv_desc(view_desc, &native) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_DEPTH_STENCIL_VIEW,
            &create_view, sizeof(create_view))) {
        return false;
    }

    result = create_view(dxvk->d3d11_device, surface->d3d11_resource, &native,
                         &view);
    if (!vmsvga3d_dxvk_succeeded(result) || view == NULL) {
        return false;
    }

    if (!vmsvga3d_dxvk_d3d11_view_store(
            dxvk, VMSVGA3D_DXVK_VIEW_DEPTH_STENCIL, cid, view_id,
            surface, view)) {
        vmsvga3d_dxvk_release(view, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        return false;
    }

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)view_id;
    (void)surface;
    (void)desc;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_depth_stencil_view_destroy(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id)
{
    return vmsvga3d_dxvk_d3d11_view_destroy(
        dxvk, VMSVGA3D_DXVK_VIEW_DEPTH_STENCIL, cid, view_id);
}

bool vmsvga3d_dxvk_d3d11_clear_depth_stencil_view(
    VMSVGA3DDxvk *dxvk, uint32_t cid, uint32_t view_id,
    uint32_t clear_flags, float depth, uint8_t stencil)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11ClearDepthStencilView clear_view = NULL;
    VMSVGA3DDxvkView *view_entry;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL) {
        return false;
    }

    view_entry = vmsvga3d_dxvk_d3d11_view_find(
        dxvk, VMSVGA3D_DXVK_VIEW_DEPTH_STENCIL, cid, view_id, NULL);

    if (view_entry == NULL || view_entry->view == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_CLEAR_DEPTH_STENCIL_VIEW,
            &clear_view, sizeof(clear_view))) {
        return false;
    }

    clear_view(dxvk->d3d11_context, view_entry->view, clear_flags, depth,
               stencil);
    vmsvga3d_dxvk_mark_d3d11_write(view_entry->surface);

    return true;
#else
    (void)dxvk;
    (void)cid;
    (void)view_id;
    (void)clear_flags;
    (void)depth;
    (void)stencil;
    return false;
#endif
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
static bool vmsvga3d_dxvk_surface_level_acquire(
    const VMSVGA3DDxvkSurface *surface, bool bounce, uint32_t level,
    void **d3d_surface)
{
    VMSVGA3DDxvkTextureGetSurfaceLevel get_surface_level = NULL;
    void *object;
    int32_t result;

    if (surface == NULL || d3d_surface == NULL || !surface->d3d9_resident) {
        return false;
    }

    *d3d_surface = NULL;
    object = bounce ? surface->d3d9_bounce : surface->d3d9_resource;

    if (object == NULL) {
        return false;
    }

    if (surface->d3d9_resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE) {
        if (!vmsvga3d_dxvk_get_method(
                object, VMSVGA3D_DXVK_IDIRECT3DTEXTURE9_GET_SURFACE_LEVEL,
                &get_surface_level, sizeof(get_surface_level))) {
            return false;
        }
        result = get_surface_level(object, level, d3d_surface);
        return vmsvga3d_dxvk_succeeded(result) && *d3d_surface != NULL;
    }

    if (surface->d3d9_resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE &&
        level == 0 &&
        vmsvga3d_dxvk_addref(object, VMSVGA3D_DXVK_IUNKNOWN_ADDREF)) {
        *d3d_surface = object;
        return true;
    }

    return false;
}
#endif

/* VMVGA_UPLOAD_FRESH_STAGING=1: every CPU -> GPU upload of a 32-bpp 2D
 * level gets its own freshly created SYSTEMMEM staging surface instead of
 * reusing the surface's persistent bounce.  DXVK keeps the staging object
 * alive until its UpdateSurface has executed, so a later upload can never
 * overwrite data a still-pending copy has yet to read (an intermittent,
 * timing-dependent corruption of DWM caption/glass bitmaps). */
static void *vmsvga3d_dxvk_fresh_staging(VMSVGA3DDxvk *dxvk,
                                         const VMSVGA3DDxvkSurface *surface,
                                         const void *data, uint32_t row_bytes,
                                         uint32_t rows)
{
    static int enabled = -1;
    VMSVGA3DDxvkCreateOffscreenPlainSurface create_offscreen = NULL;
    VMSVGA3DDxvkSurfaceLockRect lock_rect = NULL;
    VMSVGA3DDxvkSurfaceUnlockRect unlock_rect = NULL;
    VMSVGA3DDxvkLockedRect locked = { 0 };
    void *staging = NULL;
    uint32_t y;
    int32_t result;

    if (enabled < 0) {
        enabled = g_strcmp0(getenv("VMVGA_UPLOAD_FRESH_STAGING"), "1") == 0;
        if (enabled) {
            fprintf(stderr, "VMVGA-UPLOAD-FRESH-STAGING enabled\n");
        }
    }
    if (!enabled || surface == NULL ||
        (surface->d3d9_format != 21u && surface->d3d9_format != 22u) ||
        row_bytes % 4 != 0 || rows == 0 ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_OFFSCREEN_PLAIN_SURFACE,
            &create_offscreen, sizeof(create_offscreen))) {
        return NULL;
    }
    result = create_offscreen(dxvk->d3d9_device, row_bytes / 4, rows,
                              surface->d3d9_format,
                              VMSVGA3D_DXVK_D3DPOOL_SYSTEMMEM, &staging, NULL);
    if (!vmsvga3d_dxvk_succeeded(result) || staging == NULL) {
        return NULL;
    }
    if (!vmsvga3d_dxvk_get_method(staging,
                                  VMSVGA3D_DXVK_IDIRECT3DSURFACE9_LOCK_RECT,
                                  &lock_rect, sizeof(lock_rect)) ||
        !vmsvga3d_dxvk_get_method(staging,
                                  VMSVGA3D_DXVK_IDIRECT3DSURFACE9_UNLOCK_RECT,
                                  &unlock_rect, sizeof(unlock_rect)) ||
        !vmsvga3d_dxvk_succeeded(lock_rect(staging, &locked, NULL, 0)) ||
        locked.bits == NULL || locked.pitch < 0 ||
        (uint32_t)locked.pitch < row_bytes) {
        vmsvga3d_dxvk_release(staging, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        return NULL;
    }
    for (y = 0; y < rows; y++) {
        memcpy((uint8_t *)locked.bits + (size_t)y * (uint32_t)locked.pitch,
               (const uint8_t *)data + (size_t)y * row_bytes, row_bytes);
    }
    unlock_rect(staging);
    return staging;
}

bool vmsvga3d_dxvk_surface_upload_level(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t level,
    const void *data, uint32_t row_bytes, uint32_t rows,
    uint32_t depth, uint32_t slice_bytes)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSurfaceLockRect lock_rect = NULL;
    VMSVGA3DDxvkSurfaceUnlockRect unlock_rect = NULL;
    VMSVGA3DDxvkCubeTextureLockRect cube_lock_rect = NULL;
    VMSVGA3DDxvkCubeTextureUnlockRect cube_unlock_rect = NULL;
    VMSVGA3DDxvkVolumeTextureLockBox volume_lock_box = NULL;
    VMSVGA3DDxvkVolumeTextureUnlockBox volume_unlock_box = NULL;
    VMSVGA3DDxvkUpdateSurface update_surface = NULL;
    VMSVGA3DDxvkUpdateTexture update_texture = NULL;
    VMSVGA3DDxvkLockedRect locked = { 0 };
    VMSVGA3DDxvkLockedBox locked_box = { 0 };
    void *source_surface = NULL;
    void *destination_surface = NULL;
    const uint8_t *source = data;
    uint8_t *destination;
    uint32_t y;
    uint32_t z;
    int32_t result;
    bool success = false;
    bool direct_lock_texture;

    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL ||
        !surface->d3d9_resident || surface->d3d9_resource == NULL ||
        data == NULL || row_bytes == 0 || rows == 0 || depth == 0 ||
        slice_bytes < row_bytes || slice_bytes < row_bytes * (uint64_t)rows) {
        return false;
    }

    direct_lock_texture =
        surface->d3d9_resource_type ==
            VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE &&
        !surface->d3d9_has_bounce && surface->d3d9_bounce == NULL &&
        vmsvga3d_dxvk_is_depth_texture_format(surface->d3d9_format) &&
        (surface->d3d9_usage & VMSVGA3D_DXVK_D3DUSAGE_DEPTHSTENCIL) != 0;

    if (!direct_lock_texture &&
        (!surface->d3d9_has_bounce || surface->d3d9_bounce == NULL)) {
        return false;
    }

    if (direct_lock_texture) {
        if (depth != 1 ||
            !vmsvga3d_dxvk_surface_level_acquire(surface, false, level,
                                                 &source_surface) ||
            !vmsvga3d_dxvk_get_method(
                source_surface, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_LOCK_RECT,
                &lock_rect, sizeof(lock_rect)) ||
            !vmsvga3d_dxvk_get_method(
                source_surface, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_UNLOCK_RECT,
                &unlock_rect, sizeof(unlock_rect))) {
            goto out;
        }

        result = lock_rect(source_surface, &locked, NULL, 0);
        if (!vmsvga3d_dxvk_succeeded(result) || locked.bits == NULL ||
            locked.pitch < 0 || (uint32_t)locked.pitch < row_bytes) {
            if (vmsvga3d_dxvk_succeeded(result)) {
                unlock_rect(source_surface);
            }
            goto out;
        }

        destination = locked.bits;
        for (y = 0; y < rows; y++) {
            memcpy(destination + (size_t)y * (uint32_t)locked.pitch,
                   source + (size_t)y * row_bytes, row_bytes);
        }

        result = unlock_rect(source_surface);
        success = vmsvga3d_dxvk_succeeded(result);
        goto out;
    }

    if (surface->d3d9_resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE) {
        uint32_t face;
        uint32_t mip;

        if (depth != 1 || surface->d3d9_levels == 0) {
            return false;
        }
        face = level / surface->d3d9_levels;
        mip = level % surface->d3d9_levels;
        if (face >= 6 ||
            !vmsvga3d_dxvk_get_method(
                surface->d3d9_bounce,
                VMSVGA3D_DXVK_IDIRECT3DCUBETEXTURE9_LOCK_RECT,
                &cube_lock_rect, sizeof(cube_lock_rect)) ||
            !vmsvga3d_dxvk_get_method(
                surface->d3d9_bounce,
                VMSVGA3D_DXVK_IDIRECT3DCUBETEXTURE9_UNLOCK_RECT,
                &cube_unlock_rect, sizeof(cube_unlock_rect)) ||
            !vmsvga3d_dxvk_get_method(
                dxvk->d3d9_device,
                VMSVGA3D_DXVK_IDIRECT3DDEVICE9_UPDATE_TEXTURE,
                &update_texture, sizeof(update_texture))) {
            return false;
        }

        result = cube_lock_rect(surface->d3d9_bounce, face, mip, &locked,
                                NULL, 0);
        if (!vmsvga3d_dxvk_succeeded(result) || locked.bits == NULL ||
            locked.pitch < 0 || (uint32_t)locked.pitch < row_bytes) {
            if (vmsvga3d_dxvk_succeeded(result)) {
                cube_unlock_rect(surface->d3d9_bounce, face, mip);
            }
            return false;
        }

        destination = locked.bits;
        for (y = 0; y < rows; y++) {
            memcpy(destination + (size_t)y * (uint32_t)locked.pitch,
                   source + (size_t)y * row_bytes, row_bytes);
        }
        result = cube_unlock_rect(surface->d3d9_bounce, face, mip);
        if (!vmsvga3d_dxvk_succeeded(result)) {
            return false;
        }
        result = update_texture(dxvk->d3d9_device, surface->d3d9_bounce,
                                surface->d3d9_resource);
        if (vmsvga3d_dxvk_succeeded(result)) {
            vmsvga3d_dxvk_mark_d3d9_write(surface);
            return true;
        }
        return false;
    }

    if (surface->d3d9_resource_type ==
        VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE) {
        if (level >= surface->d3d9_levels ||
            !vmsvga3d_dxvk_get_method(
                surface->d3d9_bounce,
                VMSVGA3D_DXVK_IDIRECT3DVOLUMETEXTURE9_LOCK_BOX,
                &volume_lock_box, sizeof(volume_lock_box)) ||
            !vmsvga3d_dxvk_get_method(
                surface->d3d9_bounce,
                VMSVGA3D_DXVK_IDIRECT3DVOLUMETEXTURE9_UNLOCK_BOX,
                &volume_unlock_box, sizeof(volume_unlock_box)) ||
            !vmsvga3d_dxvk_get_method(
                dxvk->d3d9_device,
                VMSVGA3D_DXVK_IDIRECT3DDEVICE9_UPDATE_TEXTURE,
                &update_texture, sizeof(update_texture))) {
            return false;
        }

        result = volume_lock_box(surface->d3d9_bounce, level, &locked_box,
                                 NULL, 0);
        if (!vmsvga3d_dxvk_succeeded(result) || locked_box.bits == NULL ||
            locked_box.row_pitch < 0 || locked_box.slice_pitch < 0 ||
            (uint32_t)locked_box.row_pitch < row_bytes ||
            (uint32_t)locked_box.slice_pitch < row_bytes * (uint64_t)rows) {
            if (vmsvga3d_dxvk_succeeded(result)) {
                volume_unlock_box(surface->d3d9_bounce, level);
            }
            return false;
        }

        for (z = 0; z < depth; z++) {
            destination = (uint8_t *)locked_box.bits +
                          (size_t)z * (uint32_t)locked_box.slice_pitch;
            source = (const uint8_t *)data + (size_t)z * slice_bytes;
            for (y = 0; y < rows; y++) {
                memcpy(destination + (size_t)y * (uint32_t)locked_box.row_pitch,
                       source + (size_t)y * row_bytes, row_bytes);
            }
        }
        result = volume_unlock_box(surface->d3d9_bounce, level);
        if (!vmsvga3d_dxvk_succeeded(result)) {
            return false;
        }
        result = update_texture(dxvk->d3d9_device, surface->d3d9_bounce,
                                surface->d3d9_resource);
        if (vmsvga3d_dxvk_succeeded(result)) {
            vmsvga3d_dxvk_mark_d3d9_write(surface);
            return true;
        }
        return false;
    }

    if (depth == 1) {
        void *fresh = vmsvga3d_dxvk_fresh_staging(dxvk, surface, data,
                                                  row_bytes, rows);

        if (fresh != NULL) {
            if (vmsvga3d_dxvk_surface_level_acquire(surface, false, level,
                                                    &destination_surface) &&
                vmsvga3d_dxvk_get_method(
                    dxvk->d3d9_device,
                    VMSVGA3D_DXVK_IDIRECT3DDEVICE9_UPDATE_SURFACE,
                    &update_surface, sizeof(update_surface))) {
                result = update_surface(dxvk->d3d9_device, fresh, NULL,
                                        destination_surface, NULL);
                success = vmsvga3d_dxvk_succeeded(result);
            }
            vmsvga3d_dxvk_release(fresh, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
            if (success) {
                goto out;
            }
            if (destination_surface != NULL) {
                vmsvga3d_dxvk_release(destination_surface,
                                      VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
                destination_surface = NULL;
            }
        }
    }

    if (depth != 1 ||
        !vmsvga3d_dxvk_surface_level_acquire(surface, true, level,
                                             &source_surface) ||
        !vmsvga3d_dxvk_surface_level_acquire(surface, false, level,
                                             &destination_surface) ||
        !vmsvga3d_dxvk_get_method(
            source_surface, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_LOCK_RECT,
            &lock_rect, sizeof(lock_rect)) ||
        !vmsvga3d_dxvk_get_method(
            source_surface, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_UNLOCK_RECT,
            &unlock_rect, sizeof(unlock_rect)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_UPDATE_SURFACE,
            &update_surface, sizeof(update_surface))) {
        goto out;
    }

    result = lock_rect(source_surface, &locked, NULL, 0);
    if (!vmsvga3d_dxvk_succeeded(result) || locked.bits == NULL ||
        locked.pitch < 0 || (uint32_t)locked.pitch < row_bytes) {
        if (vmsvga3d_dxvk_succeeded(result)) {
            unlock_rect(source_surface);
        }
        goto out;
    }

    destination = locked.bits;
    source = data;
    for (y = 0; y < rows; y++) {
        memcpy(destination + (size_t)y * (uint32_t)locked.pitch,
               source + (size_t)y * row_bytes, row_bytes);
    }

    result = unlock_rect(source_surface);
    if (!vmsvga3d_dxvk_succeeded(result)) {
        goto out;
    }

    result = update_surface(dxvk->d3d9_device, source_surface, NULL,
                            destination_surface, NULL);
    success = vmsvga3d_dxvk_succeeded(result);

out:
    if (success) {
        vmsvga3d_dxvk_mark_d3d9_write(surface);
    }
    if (destination_surface != NULL) {
        vmsvga3d_dxvk_release(destination_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }
    if (source_surface != NULL) {
        vmsvga3d_dxvk_release(source_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }
    return success;
#else
    (void)dxvk;
    (void)surface;
    (void)level;
    (void)data;
    (void)row_bytes;
    (void)rows;
    (void)depth;
    (void)slice_bytes;
    return false;
#endif
}

bool vmsvga3d_dxvk_surface_upload_rects(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t level,
    const void *data, uint32_t row_bytes, uint32_t rows,
    const struct vmsvga3d_d3d9_rect_s *rects, uint32_t rect_count)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSurfaceLockRect lock_rect = NULL;
    VMSVGA3DDxvkSurfaceUnlockRect unlock_rect = NULL;
    VMSVGA3DDxvkUpdateSurface update_surface = NULL;
    VMSVGA3DDxvkLockedRect locked = { 0 };
    void *source_surface = NULL;
    void *destination_surface = NULL;
    const uint8_t *source = data;
    uint8_t *destination;
    uint32_t y;
    uint32_t i;
    int32_t result;
    bool success = false;

    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL ||
        !surface->d3d9_resident || surface->d3d9_resource == NULL ||
        data == NULL || row_bytes == 0 || rows == 0 || rects == NULL ||
        rect_count == 0 ||
        surface->d3d9_resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE ||
        surface->d3d9_resource_type ==
            VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE ||
        !surface->d3d9_has_bounce || surface->d3d9_bounce == NULL) {
        return false;
    }

    source_surface = vmsvga3d_dxvk_fresh_staging(dxvk, surface, data,
                                                 row_bytes, rows);
    if (source_surface != NULL) {
        if (!vmsvga3d_dxvk_surface_level_acquire(surface, false, level,
                                                 &destination_surface) ||
            !vmsvga3d_dxvk_get_method(
                dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_UPDATE_SURFACE,
                &update_surface, sizeof(update_surface))) {
            goto out;
        }
        goto update_rects;
    }

    if (!vmsvga3d_dxvk_surface_level_acquire(surface, true, level,
                                             &source_surface) ||
        !vmsvga3d_dxvk_surface_level_acquire(surface, false, level,
                                             &destination_surface) ||
        !vmsvga3d_dxvk_get_method(
            source_surface, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_LOCK_RECT,
            &lock_rect, sizeof(lock_rect)) ||
        !vmsvga3d_dxvk_get_method(
            source_surface, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_UNLOCK_RECT,
            &unlock_rect, sizeof(unlock_rect)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_UPDATE_SURFACE,
            &update_surface, sizeof(update_surface))) {
        goto out;
    }

    /* Stage the whole CPU image: the bounce is system memory, so this is a
     * plain memcpy, and only the rects below are sent to the GPU. */
    result = lock_rect(source_surface, &locked, NULL, 0);
    if (!vmsvga3d_dxvk_succeeded(result) || locked.bits == NULL ||
        locked.pitch < 0 || (uint32_t)locked.pitch < row_bytes) {
        if (vmsvga3d_dxvk_succeeded(result)) {
            unlock_rect(source_surface);
        }
        goto out;
    }

    destination = locked.bits;
    for (y = 0; y < rows; y++) {
        memcpy(destination + (size_t)y * (uint32_t)locked.pitch,
               source + (size_t)y * row_bytes, row_bytes);
    }

    result = unlock_rect(source_surface);
    if (!vmsvga3d_dxvk_succeeded(result)) {
        goto out;
    }

update_rects:
    for (i = 0; i < rect_count; i++) {
        /* D3D9 RECT and POINT are LONG-based; DXVK native LONG is int32_t. */
        const int32_t point[2] = { rects[i].left, rects[i].top };

        if (rects[i].left < 0 || rects[i].top < 0 ||
            rects[i].right <= rects[i].left ||
            rects[i].bottom <= rects[i].top) {
            goto out;
        }
        result = update_surface(dxvk->d3d9_device, source_surface, &rects[i],
                                destination_surface, point);
        if (!vmsvga3d_dxvk_succeeded(result)) {
            goto out;
        }
    }
    success = true;

out:
    if (success) {
        vmsvga3d_dxvk_mark_d3d9_write(surface);
    }
    if (destination_surface != NULL) {
        vmsvga3d_dxvk_release(destination_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }
    if (source_surface != NULL) {
        vmsvga3d_dxvk_release(source_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }
    return success;
#else
    (void)dxvk;
    (void)surface;
    (void)level;
    (void)data;
    (void)row_bytes;
    (void)rows;
    (void)rects;
    (void)rect_count;
    return false;
#endif
}

bool vmsvga3d_dxvk_surface_readback_level(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t level,
    void *data, uint32_t row_bytes, uint32_t rows)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkGetRenderTargetData get_render_target_data = NULL;
    VMSVGA3DDxvkSurfaceLockRect lock_rect = NULL;
    VMSVGA3DDxvkSurfaceUnlockRect unlock_rect = NULL;
    VMSVGA3DDxvkLockedRect locked = { 0 };
    void *source_surface = NULL;
    void *bounce_surface = NULL;
    void *lock_surface = NULL;
    const uint8_t *source;
    uint8_t *destination = data;
    uint32_t y;
    int32_t result;
    bool success = false;

    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL || !surface->d3d9_resident ||
        surface->d3d9_resource == NULL || data == NULL || row_bytes == 0 ||
        rows == 0 ||
        surface->d3d9_format == VMSVGA3D_D3D9_MAKE_FOURCC('N', 'V', '1', '2') ||
        surface->d3d9_format == VMSVGA3D_D3D9_MAKE_FOURCC('Y', 'V', '1', '2') ||
        surface->d3d9_format == VMSVGA3D_D3D9_MAKE_FOURCC('Y', 'U', 'Y', '2') ||
        surface->d3d9_format == VMSVGA3D_D3D9_MAKE_FOURCC('U', 'Y', 'V', 'Y') ||
        !vmsvga3d_dxvk_surface_level_acquire(surface, false, level,
                                             &source_surface)) {
        goto out;
    }

    if ((surface->d3d9_usage & VMSVGA3D_DXVK_D3DUSAGE_RENDERTARGET) != 0 ||
        surface->d3d9_resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE) {
        if (!surface->d3d9_has_bounce || surface->d3d9_bounce == NULL ||
            !vmsvga3d_dxvk_surface_level_acquire(surface, true, level,
                                                 &bounce_surface) ||
            !vmsvga3d_dxvk_get_method(
                dxvk->d3d9_device,
                VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_RENDER_TARGET_DATA,
                &get_render_target_data, sizeof(get_render_target_data))) {
            goto out;
        }
        result = get_render_target_data(dxvk->d3d9_device, source_surface,
                                        bounce_surface);
        if (!vmsvga3d_dxvk_succeeded(result)) {
            goto out;
        }
        lock_surface = bounce_surface;
    } else {
        lock_surface = source_surface;
    }

    if (!vmsvga3d_dxvk_get_method(
            lock_surface, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_LOCK_RECT,
            &lock_rect, sizeof(lock_rect)) ||
        !vmsvga3d_dxvk_get_method(
            lock_surface, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_UNLOCK_RECT,
            &unlock_rect, sizeof(unlock_rect))) {
        goto out;
    }

    result = lock_rect(lock_surface, &locked, NULL,
                       VMSVGA3D_DXVK_D3DLOCK_READONLY);

    if (!vmsvga3d_dxvk_succeeded(result) || locked.bits == NULL ||
        locked.pitch < 0 || (uint32_t)locked.pitch < row_bytes) {
        if (vmsvga3d_dxvk_succeeded(result)) {
            unlock_rect(lock_surface);
        }
        goto out;
    }

    source = locked.bits;

    for (y = 0; y < rows; y++) {
        memcpy(destination + (size_t)y * row_bytes,
               source + (size_t)y * (uint32_t)locked.pitch, row_bytes);
    }

    result = unlock_rect(lock_surface);
    success = vmsvga3d_dxvk_succeeded(result);

out:
    if (bounce_surface != NULL) {
        vmsvga3d_dxvk_release(bounce_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }

    if (source_surface != NULL) {
        vmsvga3d_dxvk_release(source_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }

    return success;
#else
    (void)dxvk;
    (void)surface;
    (void)level;
    (void)data;
    (void)row_bytes;
    (void)rows;
    return false;
#endif
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
#define VMSVGA3D_TRACE_PRESENT_BAND_ROWS 80u

typedef struct VMSVGA3DDxvkTraceBandHash {
    uint32_t hash;
    uint32_t nonzero_rows;
    uint32_t first_row;
    uint32_t rows;
    bool valid;
} VMSVGA3DDxvkTraceBandHash;

static bool vmsvga3d_dxvk_trace_hash_bottom_rows(
    const void *data, uint32_t row_bytes, uint32_t row_pitch,
    uint32_t total_rows, VMSVGA3DDxvkTraceBandHash *result)
{
    const uint8_t *bytes = data;
    uint32_t first_row;
    uint32_t row_count;
    uint32_t hash = 2166136261u;
    uint32_t nonzero_rows = 0;
    uint32_t row;

    if (data == NULL || result == NULL || row_bytes == 0 || row_pitch == 0 ||
        row_bytes > row_pitch || total_rows == 0 ||
        (uint64_t)(total_rows - 1) * row_pitch + row_bytes > SIZE_MAX) {
        return false;
    }

    row_count = MIN(total_rows, VMSVGA3D_TRACE_PRESENT_BAND_ROWS);
    first_row = total_rows - row_count;

    for (row = 0; row < row_count; row++) {
        const uint8_t *source =
            bytes + (size_t)(first_row + row) * row_pitch;
        size_t i;
        bool row_nonzero = false;

        for (i = 0; i < row_bytes; i++) {
            uint8_t value = source[i];

            hash ^= value;
            hash *= 16777619u;
            row_nonzero |= value != 0;
        }
        if (row_nonzero) {
            nonzero_rows++;
        }
    }

    result->hash = hash;
    result->nonzero_rows = nonzero_rows;
    result->first_row = first_row;
    result->rows = row_count;
    result->valid = true;
    return true;
}

static bool vmsvga3d_dxvk_trace_d3d9_renderer_bottom_rows(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface,
    void *source_surface, uint32_t source_width, uint32_t source_height,
    uint32_t bytes_per_pixel, VMSVGA3DDxvkTraceBandHash *hash)
{
    VMSVGA3DDxvkCreateRenderTarget create_render_target = NULL;
    VMSVGA3DDxvkCreateOffscreenPlainSurface create_offscreen = NULL;
    VMSVGA3DDxvkGetRenderTargetData get_render_target_data = NULL;
    VMSVGA3DDxvkStretchRect stretch_rect = NULL;
    VMSVGA3DDxvkSurfaceLockRect lock_rect = NULL;
    VMSVGA3DDxvkSurfaceUnlockRect unlock_rect = NULL;
    VMSVGA3DDxvkLockedRect locked = { 0 };
    VMSVGA3DD3D9Rect source_rect;
    VMSVGA3DD3D9Rect destination_rect;
    void *render_target = NULL;
    void *staging = NULL;
    uint32_t row_count;
    uint64_t row_bytes64;
    uint32_t row_bytes;
    int32_t call_result;
    bool locked_staging = false;
    bool success = false;

    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL ||
        source_surface == NULL || source_width == 0 || source_height == 0 ||
        source_width > INT32_MAX || source_height > INT32_MAX ||
        bytes_per_pixel == 0 || hash == NULL) {
        goto out;
    }

    row_bytes64 = (uint64_t)source_width * bytes_per_pixel;
    if (row_bytes64 == 0 || row_bytes64 > UINT32_MAX) {
        goto out;
    }
    row_bytes = (uint32_t)row_bytes64;
    row_count = MIN(source_height, VMSVGA3D_TRACE_PRESENT_BAND_ROWS);

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_RENDER_TARGET,
            &create_render_target, sizeof(create_render_target)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_OFFSCREEN_PLAIN_SURFACE,
            &create_offscreen, sizeof(create_offscreen)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_RENDER_TARGET_DATA,
            &get_render_target_data, sizeof(get_render_target_data)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_STRETCH_RECT,
            &stretch_rect, sizeof(stretch_rect))) {
        goto out;
    }

    call_result = create_render_target(
        dxvk->d3d9_device, source_width, row_count, surface->d3d9_format,
        0, 0, 0, &render_target, NULL);
    if (!vmsvga3d_dxvk_succeeded(call_result) || render_target == NULL) {
        goto out;
    }

    call_result = create_offscreen(
        dxvk->d3d9_device, source_width, row_count, surface->d3d9_format,
        VMSVGA3D_DXVK_D3DPOOL_SYSTEMMEM, &staging, NULL);
    if (!vmsvga3d_dxvk_succeeded(call_result) || staging == NULL) {
        goto out;
    }

    source_rect.left = 0;
    source_rect.top = (int32_t)(source_height - row_count);
    source_rect.right = (int32_t)source_width;
    source_rect.bottom = (int32_t)source_height;
    destination_rect.left = 0;
    destination_rect.top = 0;
    destination_rect.right = (int32_t)source_width;
    destination_rect.bottom = (int32_t)row_count;

    call_result = stretch_rect(
        dxvk->d3d9_device, source_surface, &source_rect, render_target,
        &destination_rect, VMSVGA3D_DXVK_D3DTEXF_NONE);
    if (!vmsvga3d_dxvk_succeeded(call_result)) {
        goto out;
    }

    call_result = get_render_target_data(dxvk->d3d9_device, render_target,
                                         staging);
    if (!vmsvga3d_dxvk_succeeded(call_result) ||
        !vmsvga3d_dxvk_get_method(
            staging, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_LOCK_RECT,
            &lock_rect, sizeof(lock_rect)) ||
        !vmsvga3d_dxvk_get_method(
            staging, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_UNLOCK_RECT,
            &unlock_rect, sizeof(unlock_rect))) {
        goto out;
    }

    call_result = lock_rect(staging, &locked, NULL,
                            VMSVGA3D_DXVK_D3DLOCK_READONLY);
    if (!vmsvga3d_dxvk_succeeded(call_result) || locked.bits == NULL ||
        locked.pitch < 0 || (uint32_t)locked.pitch < row_bytes) {
        if (vmsvga3d_dxvk_succeeded(call_result)) {
            unlock_rect(staging);
        }
        goto out;
    }
    locked_staging = true;

    success = vmsvga3d_dxvk_trace_hash_bottom_rows(
        locked.bits, row_bytes, (uint32_t)locked.pitch, row_count, hash);
    if (success) {
        hash->first_row = source_height - row_count;
    }

    call_result = unlock_rect(staging);
    locked_staging = false;
    success = success && vmsvga3d_dxvk_succeeded(call_result);

out:
    if (locked_staging && unlock_rect != NULL) {
        unlock_rect(staging);
    }
    if (staging != NULL) {
        vmsvga3d_dxvk_release(staging,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }
    if (render_target != NULL) {
        vmsvga3d_dxvk_release(render_target,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }
    return success;
}
#endif

bool vmsvga3d_dxvk_surface_readback_rects(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t level,
    const struct vmsvga3d_d3d9_rect_s *rects, uint32_t rect_count,
    uint32_t source_width, uint32_t source_height, void *data,
    uint32_t bytes_per_pixel, uint32_t row_pitch, uint32_t data_size,
    void *secondary_data, uint32_t secondary_row_pitch,
    uint32_t secondary_data_size)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkCreateRenderTarget create_render_target = NULL;
    VMSVGA3DDxvkCreateOffscreenPlainSurface create_offscreen = NULL;
    VMSVGA3DDxvkGetRenderTargetData get_render_target_data = NULL;
    VMSVGA3DDxvkStretchRect stretch_rect = NULL;
    VMSVGA3DDxvkSurfaceLockRect lock_rect = NULL;
    VMSVGA3DDxvkSurfaceUnlockRect unlock_rect = NULL;
    VMSVGA3DDxvkLockedRect locked = { 0 };
    void *source_surface = NULL;
    uint32_t batch_left = UINT32_MAX;
    uint32_t batch_top = UINT32_MAX;
    uint32_t batch_right = 0;
    uint32_t batch_bottom = 0;
    uint32_t batch_width;
    uint32_t batch_height;
    uint32_t i;
    int32_t result;
    bool locked_staging = false;
    bool success = false;

    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL || rects == NULL ||
        rect_count == 0 || source_width == 0 || source_height == 0 ||
        data == NULL || bytes_per_pixel == 0 || row_pitch == 0 ||
        data_size == 0 || !surface->d3d9_resident ||
        surface->d3d9_resource == NULL ||
        (surface->d3d9_usage & VMSVGA3D_DXVK_D3DUSAGE_RENDERTARGET) == 0 ||
        (secondary_data != NULL &&
         (secondary_row_pitch == 0 || secondary_data_size == 0)) ||
        !vmsvga3d_dxvk_surface_level_acquire(surface, false, level,
                                             &source_surface)) {
        goto out;
    }

    for (i = 0; i < rect_count; i++) {
        const VMSVGA3DD3D9Rect *rect = &rects[i];
        uint32_t left;
        uint32_t top;
        uint32_t right;
        uint32_t bottom;
        uint64_t row_bytes;
        uint64_t destination_offset;
        uint64_t destination_end;

        if (rect->left < 0 || rect->top < 0 || rect->right <= rect->left ||
            rect->bottom <= rect->top) {
            goto out;
        }

        left = (uint32_t)rect->left;
        top = (uint32_t)rect->top;
        right = (uint32_t)rect->right;
        bottom = (uint32_t)rect->bottom;
        if (right > source_width || bottom > source_height) {
            goto out;
        }

        row_bytes = (uint64_t)(right - left) * bytes_per_pixel;
        destination_offset = (uint64_t)top * row_pitch +
                             (uint64_t)left * bytes_per_pixel;
        destination_end = destination_offset +
                          (uint64_t)(bottom - top - 1) * row_pitch +
                          row_bytes;
        if (row_bytes == 0 || row_bytes > row_pitch ||
            (uint64_t)right * bytes_per_pixel > row_pitch ||
            destination_end > data_size) {
            goto out;
        }

        if (secondary_data != NULL) {
            uint64_t secondary_offset =
                (uint64_t)top * secondary_row_pitch +
                (uint64_t)left * bytes_per_pixel;
            uint64_t secondary_end =
                secondary_offset +
                (uint64_t)(bottom - top - 1) * secondary_row_pitch +
                row_bytes;

            if (row_bytes > secondary_row_pitch ||
                (uint64_t)right * bytes_per_pixel > secondary_row_pitch ||
                secondary_end > secondary_data_size) {
                goto out;
            }
        }

        batch_left = MIN(batch_left, left);
        batch_top = MIN(batch_top, top);
        batch_right = MAX(batch_right, right);
        batch_bottom = MAX(batch_bottom, bottom);
    }

    batch_width = batch_right - batch_left;
    batch_height = batch_bottom - batch_top;

    /* GetRenderTargetData has no source rectangle.  When the dirty bounding
     * box already spans the whole image, the surface's normal full-size bounce
     * is cheaper than adding an extra StretchRect pass. */
    if (batch_left == 0 && batch_top == 0 && batch_width == source_width &&
        batch_height == source_height &&
        (uint64_t)row_pitch * source_height <= data_size) {
        /* This path already has a runtime trace gate for D3D9-READBACK.  Keep
         * the non-debug path behind exactly that one master check: no trace
         * allocation, hashing, row scan, or extra GPU transfer is performed
         * when debug tracing is disabled. */
        if (!VMVGA_TRACE_LOCAL_MASTER_ENABLED()) {
            if (!vmsvga3d_dxvk_surface_readback_level(
                    dxvk, surface, level, data, row_pitch, source_height)) {
                goto out;
            }

            if (secondary_data != NULL) {
                for (i = 0; i < rect_count; i++) {
                    const VMSVGA3DD3D9Rect *rect = &rects[i];
                    uint32_t width = (uint32_t)(rect->right - rect->left);
                    uint32_t height = (uint32_t)(rect->bottom - rect->top);
                    size_t row_bytes = (size_t)width * bytes_per_pixel;
                    uint32_t y;

                    for (y = 0; y < height; y++) {
                        const uint8_t *source =
                            (const uint8_t *)data +
                            (size_t)((uint32_t)rect->top + y) * row_pitch +
                            (size_t)(uint32_t)rect->left * bytes_per_pixel;
                        uint8_t *destination =
                            (uint8_t *)secondary_data +
                            (size_t)((uint32_t)rect->top + y) *
                                secondary_row_pitch +
                            (size_t)(uint32_t)rect->left * bytes_per_pixel;

                        memcpy(destination, source, row_bytes);
                    }
                }
            }
            success = true;
            goto out;
        } else {
            VMSVGA3DDxvkTraceBandHash renderer_hash = { 0 };
            VMSVGA3DDxvkTraceBandHash shadow_hash = { 0 };
            VMSVGA3DDxvkTraceBandHash mirror_hash = { 0 };
            uint64_t row_bytes64 =
                (uint64_t)source_width * bytes_per_pixel;
            uint32_t trace_row_bytes =
                row_bytes64 <= UINT32_MAX ? (uint32_t)row_bytes64 : 0;

            if (VMVGA_TRACE_FLIGHT && trace_row_bytes != 0) {
                renderer_hash.valid =
                    vmsvga3d_dxvk_trace_d3d9_renderer_bottom_rows(
                        dxvk, surface, source_surface, source_width,
                        source_height, bytes_per_pixel, &renderer_hash);
                if (renderer_hash.valid) {
                    fprintf(stderr,
                            "VMVGA-D3D9-BAND phase=renderer-before-readback "
                            "sid=%u y=%u rows=%u row-bytes=%u hash=0x%08x "
                            "nonzero-rows=%u result=OK\n",
                            surface->sid, renderer_hash.first_row,
                            renderer_hash.rows, trace_row_bytes,
                            renderer_hash.hash, renderer_hash.nonzero_rows);
                } else {
                    fprintf(stderr,
                            "VMVGA-D3D9-BAND phase=renderer-before-readback "
                            "sid=%u y=%u rows=%u row-bytes=%u result=FAILED\n",
                            surface->sid,
                            source_height > VMSVGA3D_TRACE_PRESENT_BAND_ROWS
                                ? source_height -
                                      VMSVGA3D_TRACE_PRESENT_BAND_ROWS
                                : 0,
                            MIN(source_height,
                                VMSVGA3D_TRACE_PRESENT_BAND_ROWS),
                            trace_row_bytes);
                }
            }

            if (!vmsvga3d_dxvk_surface_readback_level(
                    dxvk, surface, level, data, row_pitch, source_height)) {
                goto out;
            }

            if (secondary_data != NULL) {
                for (i = 0; i < rect_count; i++) {
                    const VMSVGA3DD3D9Rect *rect = &rects[i];
                    uint32_t width = (uint32_t)(rect->right - rect->left);
                    uint32_t height = (uint32_t)(rect->bottom - rect->top);
                    size_t row_bytes = (size_t)width * bytes_per_pixel;
                    uint32_t y;

                    for (y = 0; y < height; y++) {
                        const uint8_t *source =
                            (const uint8_t *)data +
                            (size_t)((uint32_t)rect->top + y) * row_pitch +
                            (size_t)(uint32_t)rect->left * bytes_per_pixel;
                        uint8_t *destination =
                            (uint8_t *)secondary_data +
                            (size_t)((uint32_t)rect->top + y) *
                                secondary_row_pitch +
                            (size_t)(uint32_t)rect->left * bytes_per_pixel;

                        memcpy(destination, source, row_bytes);
                    }
                }
            }

            if (VMVGA_TRACE_FLIGHT && trace_row_bytes != 0) {
                shadow_hash.valid = vmsvga3d_dxvk_trace_hash_bottom_rows(
                    data, trace_row_bytes, row_pitch, source_height,
                    &shadow_hash);
                if (secondary_data != NULL) {
                    mirror_hash.valid = vmsvga3d_dxvk_trace_hash_bottom_rows(
                        secondary_data, trace_row_bytes,
                        secondary_row_pitch, source_height, &mirror_hash);
                }

                if (shadow_hash.valid) {
                    fprintf(stderr,
                            "VMVGA-D3D9-BAND phase=shadow-after-readback "
                            "sid=%u y=%u rows=%u row-bytes=%u hash=0x%08x "
                            "nonzero-rows=%u result=OK\n",
                            surface->sid, shadow_hash.first_row,
                            shadow_hash.rows, trace_row_bytes,
                            shadow_hash.hash, shadow_hash.nonzero_rows);
                }
                if (secondary_data != NULL && mirror_hash.valid) {
                    fprintf(stderr,
                            "VMVGA-D3D9-BAND phase=mirror-after-readback "
                            "sid=%u y=%u rows=%u row-bytes=%u hash=0x%08x "
                            "nonzero-rows=%u result=OK\n",
                            surface->sid, mirror_hash.first_row,
                            mirror_hash.rows, trace_row_bytes,
                            mirror_hash.hash, mirror_hash.nonzero_rows);
                }
                fprintf(stderr,
                        "VMVGA-D3D9-BAND-COMPARE sid=%u "
                        "renderer-shadow=%s shadow-mirror=%s mirror=%s\n",
                        surface->sid,
                        renderer_hash.valid && shadow_hash.valid
                            ? (renderer_hash.hash == shadow_hash.hash ?
                                   "MATCH" : "DIFF")
                            : "UNKNOWN",
                        shadow_hash.valid && mirror_hash.valid
                            ? (shadow_hash.hash == mirror_hash.hash ?
                                   "MATCH" : "DIFF")
                            : "UNKNOWN",
                        secondary_data != NULL ? "present" : "absent");
            }

            VMVGA_TRACE_LOCAL_CACHED(
                VMVGA_TRACE_3D,
                "D3D9-READBACK sid=%u mode=full rects=%u bbox=%u,%u/%ux%u",
                surface->sid, rect_count, batch_left, batch_top, batch_width,
                batch_height);
            success = true;
            goto out;
        }
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_RENDER_TARGET,
            &create_render_target, sizeof(create_render_target)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_OFFSCREEN_PLAIN_SURFACE,
            &create_offscreen, sizeof(create_offscreen)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_RENDER_TARGET_DATA,
            &get_render_target_data, sizeof(get_render_target_data)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_STRETCH_RECT,
            &stretch_rect, sizeof(stretch_rect))) {
        goto out;
    }

    /* Unlike the D3D11 staging cache, keep the D3D9 scratch pair at the exact
     * current bounding-box size.  GetRenderTargetData transfers the complete
     * scratch surface, so retaining a previous larger allocation would erase
     * the bandwidth benefit of later small updates. */
    if (surface->d3d9_readback_render_target == NULL ||
        surface->d3d9_readback_staging == NULL ||
        surface->d3d9_readback_width != batch_width ||
        surface->d3d9_readback_height != batch_height) {
        void *new_render_target = NULL;
        void *new_staging = NULL;

        result = create_render_target(
            dxvk->d3d9_device, batch_width, batch_height,
            surface->d3d9_format, 0, 0, 0, &new_render_target, NULL);
        if (!vmsvga3d_dxvk_succeeded(result) || new_render_target == NULL) {
            if (new_render_target != NULL) {
                vmsvga3d_dxvk_release(
                    new_render_target,
                    VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
            }
            goto out;
        }

        result = create_offscreen(
            dxvk->d3d9_device, batch_width, batch_height,
            surface->d3d9_format, VMSVGA3D_DXVK_D3DPOOL_SYSTEMMEM,
            &new_staging, NULL);
        if (!vmsvga3d_dxvk_succeeded(result) || new_staging == NULL) {
            if (new_staging != NULL) {
                vmsvga3d_dxvk_release(
                    new_staging, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
            }
            vmsvga3d_dxvk_release(
                new_render_target,
                VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
            goto out;
        }

        if (surface->d3d9_readback_staging != NULL) {
            vmsvga3d_dxvk_release(
                surface->d3d9_readback_staging,
                VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        }
        if (surface->d3d9_readback_render_target != NULL) {
            vmsvga3d_dxvk_release(
                surface->d3d9_readback_render_target,
                VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        }

        surface->d3d9_readback_render_target = new_render_target;
        surface->d3d9_readback_staging = new_staging;
        surface->d3d9_readback_width = batch_width;
        surface->d3d9_readback_height = batch_height;
    }

    for (i = 0; i < rect_count; i++) {
        const VMSVGA3DD3D9Rect *source_rect = &rects[i];
        VMSVGA3DD3D9Rect destination_rect = {
            .left = source_rect->left - (int32_t)batch_left,
            .top = source_rect->top - (int32_t)batch_top,
            .right = source_rect->right - (int32_t)batch_left,
            .bottom = source_rect->bottom - (int32_t)batch_top,
        };

        result = stretch_rect(
            dxvk->d3d9_device, source_surface, source_rect,
            surface->d3d9_readback_render_target, &destination_rect,
            VMSVGA3D_DXVK_D3DTEXF_NONE);
        if (!vmsvga3d_dxvk_succeeded(result)) {
            goto out;
        }
    }

    result = get_render_target_data(
        dxvk->d3d9_device, surface->d3d9_readback_render_target,
        surface->d3d9_readback_staging);
    if (!vmsvga3d_dxvk_succeeded(result) ||
        !vmsvga3d_dxvk_get_method(
            surface->d3d9_readback_staging,
            VMSVGA3D_DXVK_IDIRECT3DSURFACE9_LOCK_RECT,
            &lock_rect, sizeof(lock_rect)) ||
        !vmsvga3d_dxvk_get_method(
            surface->d3d9_readback_staging,
            VMSVGA3D_DXVK_IDIRECT3DSURFACE9_UNLOCK_RECT,
            &unlock_rect, sizeof(unlock_rect))) {
        goto out;
    }

    result = lock_rect(surface->d3d9_readback_staging, &locked, NULL,
                       VMSVGA3D_DXVK_D3DLOCK_READONLY);
    if (!vmsvga3d_dxvk_succeeded(result) || locked.bits == NULL ||
        locked.pitch < 0 ||
        (uint64_t)(uint32_t)locked.pitch <
            (uint64_t)batch_width * bytes_per_pixel) {
        if (vmsvga3d_dxvk_succeeded(result)) {
            unlock_rect(surface->d3d9_readback_staging);
        }
        goto out;
    }
    locked_staging = true;

    for (i = 0; i < rect_count; i++) {
        const VMSVGA3DD3D9Rect *rect = &rects[i];
        uint32_t source_x = (uint32_t)rect->left - batch_left;
        uint32_t source_y = (uint32_t)rect->top - batch_top;
        uint32_t width = (uint32_t)(rect->right - rect->left);
        uint32_t height = (uint32_t)(rect->bottom - rect->top);
        size_t row_bytes = (size_t)width * bytes_per_pixel;
        uint32_t y;

        for (y = 0; y < height; y++) {
            const uint8_t *source =
                (const uint8_t *)locked.bits +
                (size_t)(source_y + y) * (uint32_t)locked.pitch +
                (size_t)source_x * bytes_per_pixel;
            uint8_t *destination =
                (uint8_t *)data +
                (size_t)((uint32_t)rect->top + y) * row_pitch +
                (size_t)(uint32_t)rect->left * bytes_per_pixel;

            memcpy(destination, source, row_bytes);
            if (secondary_data != NULL) {
                uint8_t *secondary_destination =
                    (uint8_t *)secondary_data +
                    (size_t)((uint32_t)rect->top + y) *
                        secondary_row_pitch +
                    (size_t)(uint32_t)rect->left * bytes_per_pixel;

                memcpy(secondary_destination, source, row_bytes);
            }
        }
    }

    result = unlock_rect(surface->d3d9_readback_staging);
    locked_staging = false;
    success = vmsvga3d_dxvk_succeeded(result);
    if (success) {
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "D3D9-READBACK sid=%u mode=rects rects=%u bbox=%u,%u/%ux%u",
            surface->sid, rect_count, batch_left, batch_top, batch_width,
            batch_height);
    }

out:
    if (locked_staging && unlock_rect != NULL) {
        unlock_rect(surface->d3d9_readback_staging);
    }
    if (source_surface != NULL) {
        vmsvga3d_dxvk_release(source_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }
    return success;
#else
    (void)dxvk;
    (void)surface;
    (void)level;
    (void)rects;
    (void)rect_count;
    (void)source_width;
    (void)source_height;
    (void)data;
    (void)bytes_per_pixel;
    (void)row_pitch;
    (void)data_size;
    (void)secondary_data;
    (void)secondary_row_pitch;
    (void)secondary_data_size;
    return false;
#endif
}

static bool vmsvga3d_dxvk_screen_readback_rect_bounds(
    const VMSVGA3DD3D9Rect *rects, uint32_t rect_count,
    uint32_t source_width, uint32_t source_height, uint32_t *left,
    uint32_t *top, uint32_t *right, uint32_t *bottom)
{
    uint32_t batch_left = UINT32_MAX;
    uint32_t batch_top = UINT32_MAX;
    uint32_t batch_right = 0;
    uint32_t batch_bottom = 0;
    uint32_t i;

    if (rects == NULL || rect_count == 0 ||
        rect_count > VMSVGA3D_DXVK_SCREEN_READBACK_RECTS ||
        source_width == 0 || source_height == 0 || left == NULL ||
        top == NULL || right == NULL || bottom == NULL) {
        return false;
    }

    for (i = 0; i < rect_count; i++) {
        const VMSVGA3DD3D9Rect *rect = &rects[i];

        if (rect->left < 0 || rect->top < 0 || rect->right <= rect->left ||
            rect->bottom <= rect->top || (uint32_t)rect->right > source_width ||
            (uint32_t)rect->bottom > source_height) {
            return false;
        }
        batch_left = MIN(batch_left, (uint32_t)rect->left);
        batch_top = MIN(batch_top, (uint32_t)rect->top);
        batch_right = MAX(batch_right, (uint32_t)rect->right);
        batch_bottom = MAX(batch_bottom, (uint32_t)rect->bottom);
    }

    *left = batch_left;
    *top = batch_top;
    *right = batch_right;
    *bottom = batch_bottom;
    return true;
}

static uint32_t vmsvga3d_dxvk_screen_readback_pending_backend(
    const VMSVGA3DDxvkSurface *surface)
{
    bool pending_d3d9 = false;
    bool pending_d3d11 = false;
    uint32_t i;

    if (surface == NULL) {
        return 0;
    }

    for (i = 0; i < VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS; i++) {
        pending_d3d9 |= surface->d3d9_screen_readback[i].pending;
        pending_d3d11 |= surface->d3d11_screen_readback[i].pending;
    }

    if (pending_d3d9 && pending_d3d11) {
        return 10;
    }
    if (pending_d3d9) {
        return 9;
    }
    if (pending_d3d11) {
        return 11;
    }
    return 0;
}

static VMSVGA3DDxvkScreenReadbackSlot *
vmsvga3d_dxvk_screen_readback_free_slot(
    VMSVGA3DDxvkScreenReadbackSlot *slots)
{
    uint32_t i;

    for (i = 0; i < VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS; i++) {
        if (!slots[i].pending) {
            return &slots[i];
        }
    }
    return NULL;
}

static VMSVGA3DDxvkScreenReadbackSlot *
vmsvga3d_dxvk_screen_readback_oldest_slot(
    VMSVGA3DDxvkScreenReadbackSlot *slots, uint64_t min_sequence)
{
    VMSVGA3DDxvkScreenReadbackSlot *oldest = NULL;
    uint32_t i;

    for (i = 0; i < VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS; i++) {
        if (!slots[i].pending ||
            (min_sequence != 0 && slots[i].sequence < min_sequence)) {
            continue;
        }
        if (oldest == NULL || slots[i].sequence < oldest->sequence) {
            oldest = &slots[i];
        }
    }
    return oldest;
}

static bool vmsvga3d_dxvk_screen_readback_accumulate_pending_bounds(
    const VMSVGA3DDxvkScreenReadbackSlot *slots,
    const VMSVGA3DD3D9Rect *rects, uint32_t rect_count,
    uint32_t source_width, uint32_t source_height,
    VMSVGA3DD3D9Rect *merged_rect, bool *cumulative,
    uint32_t *left, uint32_t *top, uint32_t *right, uint32_t *bottom)
{
    uint32_t merged_left;
    uint32_t merged_top;
    uint32_t merged_right;
    uint32_t merged_bottom;
    uint32_t i;

    if (slots == NULL || merged_rect == NULL || cumulative == NULL ||
        left == NULL || top == NULL || right == NULL || bottom == NULL ||
        !vmsvga3d_dxvk_screen_readback_rect_bounds(
            rects, rect_count, source_width, source_height,
            &merged_left, &merged_top, &merged_right, &merged_bottom)) {
        return false;
    }

    *cumulative = false;
    for (i = 0; i < VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS; i++) {
        uint32_t slot_left;
        uint32_t slot_top;
        uint32_t slot_right;
        uint32_t slot_bottom;

        if (!slots[i].pending) {
            continue;
        }
        if (slots[i].source_width != source_width ||
            slots[i].source_height != source_height ||
            !vmsvga3d_dxvk_screen_readback_rect_bounds(
                slots[i].rects, slots[i].rect_count,
                source_width, source_height, &slot_left, &slot_top,
                &slot_right, &slot_bottom)) {
            return false;
        }

        merged_left = MIN(merged_left, slot_left);
        merged_top = MIN(merged_top, slot_top);
        merged_right = MAX(merged_right, slot_right);
        merged_bottom = MAX(merged_bottom, slot_bottom);
        *cumulative = true;
    }

    merged_rect->left = (int32_t)merged_left;
    merged_rect->top = (int32_t)merged_top;
    merged_rect->right = (int32_t)merged_right;
    merged_rect->bottom = (int32_t)merged_bottom;
    *left = merged_left;
    *top = merged_top;
    *right = merged_right;
    *bottom = merged_bottom;
    return true;
}

static uint32_t vmsvga3d_dxvk_screen_readback_drop_older_slots(
    VMSVGA3DDxvkScreenReadbackSlot *slots, uint64_t sequence)
{
    uint32_t dropped = 0;
    uint32_t i;

    if (slots == NULL || sequence == 0) {
        return 0;
    }

    for (i = 0; i < VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS; i++) {
        if (!slots[i].pending || slots[i].sequence >= sequence) {
            continue;
        }
        slots[i].pending = false;
        slots[i].rect_count = 0;
        dropped++;
    }
    return dropped;
}

VMSVGA3DDxvkScreenReadbackSubmitResult
vmsvga3d_dxvk_d3d9_screen_readback_submit(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t level,
    const struct vmsvga3d_d3d9_rect_s *rects, uint32_t rect_count,
    uint32_t source_width, uint32_t source_height, uint32_t bytes_per_pixel,
    uint64_t *sequence_out)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkScreenReadbackSlot *slot;
    VMSVGA3DD3D9Rect merged_rect;
    const VMSVGA3DD3D9Rect *submit_rects = rects;
    uint32_t submit_rect_count = rect_count;
    VMSVGA3DDxvkCreateRenderTarget create_render_target = NULL;
    VMSVGA3DDxvkCreateOffscreenPlainSurface create_offscreen = NULL;
    VMSVGA3DDxvkStretchRect stretch_rect = NULL;
    VMSVGA3DDxvkCreateQuery create_query = NULL;
    VMSVGA3DDxvkQueryIssue issue = NULL;
    VMSVGA3DDxvkQueryGetData get_data = NULL;
    void *source_surface = NULL;
    uint32_t left;
    uint32_t top;
    uint32_t right;
    uint32_t bottom;
    uint32_t width;
    uint32_t height;
    uint32_t i;
    bool cumulative = false;
    uint32_t query_data = 0;
    int32_t result;

    if (sequence_out != NULL) {
        *sequence_out = 0;
    }
    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL ||
        !surface->d3d9_resident ||
        surface->d3d9_resource == NULL || bytes_per_pixel == 0) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMIT_FAILED;
    }

    if (!vmsvga3d_dxvk_screen_readback_accumulate_pending_bounds(
            surface->d3d9_screen_readback, rects, rect_count,
            source_width, source_height, &merged_rect, &cumulative,
            &left, &top, &right, &bottom)) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMIT_FAILED;
    }
    if (cumulative) {
        submit_rects = &merged_rect;
        submit_rect_count = 1;
    }

    slot = vmsvga3d_dxvk_screen_readback_free_slot(
        surface->d3d9_screen_readback);
    if (slot == NULL) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMIT_BUSY;
    }

    if (!vmsvga3d_dxvk_surface_level_acquire(surface, false, level,
                                             &source_surface) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_RENDER_TARGET,
            &create_render_target, sizeof(create_render_target)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_OFFSCREEN_PLAIN_SURFACE,
            &create_offscreen, sizeof(create_offscreen)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_STRETCH_RECT,
            &stretch_rect, sizeof(stretch_rect)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_QUERY,
            &create_query, sizeof(create_query))) {
        goto fail;
    }

    width = right - left;
    height = bottom - top;
    if (slot->render_target == NULL || slot->staging == NULL ||
        slot->width != width || slot->height != height ||
        slot->format != surface->d3d9_format) {
        if (slot->staging != NULL) {
            vmsvga3d_dxvk_release(slot->staging,
                                  VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
            slot->staging = NULL;
        }
        if (slot->render_target != NULL) {
            vmsvga3d_dxvk_release(slot->render_target,
                                  VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
            slot->render_target = NULL;
        }

        result = create_render_target(
            dxvk->d3d9_device, width, height, surface->d3d9_format,
            0, 0, 0, &slot->render_target, NULL);
        if (!vmsvga3d_dxvk_succeeded(result) || slot->render_target == NULL) {
            goto fail;
        }
        result = create_offscreen(
            dxvk->d3d9_device, width, height, surface->d3d9_format,
            VMSVGA3D_DXVK_D3DPOOL_SYSTEMMEM, &slot->staging, NULL);
        if (!vmsvga3d_dxvk_succeeded(result) || slot->staging == NULL) {
            goto fail;
        }
        slot->width = width;
        slot->height = height;
        slot->format = surface->d3d9_format;
    }

    if (slot->query == NULL) {
        result = create_query(dxvk->d3d9_device,
                              VMSVGA3D_DXVK_D3DQUERYTYPE_EVENT,
                              &slot->query);
        if (!vmsvga3d_dxvk_succeeded(result) || slot->query == NULL) {
            goto fail;
        }
    }
    if (!vmsvga3d_dxvk_get_method(
            slot->query, VMSVGA3D_DXVK_IDIRECT3DQUERY9_ISSUE,
            &issue, sizeof(issue))) {
        goto fail;
    }

    for (i = 0; i < submit_rect_count; i++) {
        const VMSVGA3DD3D9Rect *source_rect = &submit_rects[i];
        VMSVGA3DD3D9Rect destination_rect = {
            .left = source_rect->left - (int32_t)left,
            .top = source_rect->top - (int32_t)top,
            .right = source_rect->right - (int32_t)left,
            .bottom = source_rect->bottom - (int32_t)top,
        };

        result = stretch_rect(dxvk->d3d9_device, source_surface, source_rect,
                              slot->render_target, &destination_rect,
                              VMSVGA3D_DXVK_D3DTEXF_NONE);
        if (!vmsvga3d_dxvk_succeeded(result)) {
            goto fail;
        }
    }

    result = issue(slot->query, VMSVGA3D_DXVK_D3DISSUE_END);
    if (!vmsvga3d_dxvk_succeeded(result) ||
        !vmsvga3d_dxvk_get_method(
            slot->query, VMSVGA3D_DXVK_IDIRECT3DQUERY9_GET_DATA,
            &get_data, sizeof(get_data))) {
        goto fail;
    }

    /* D3D9 has no D3D11-style explicit nonblocking Flush.  Kick submission
     * exactly once when the slot is queued, then keep ordinary readiness polls
     * NOFLUSH.  S_FALSE is the expected nonblocking result here. */
    result = get_data(slot->query, &query_data, sizeof(query_data),
                      VMSVGA3D_DXVK_D3DGETDATA_FLUSH);
    if (result != VMSVGA3D_DXVK_D3D_S_FALSE &&
        !vmsvga3d_dxvk_succeeded(result)) {
        goto fail;
    }

    memcpy(slot->rects, submit_rects,
           submit_rect_count * sizeof(slot->rects[0]));
    slot->rect_count = submit_rect_count;
    slot->subresource = level;
    slot->source_width = source_width;
    slot->source_height = source_height;
    slot->bytes_per_pixel = bytes_per_pixel;
    slot->sequence = ++surface->d3d9_screen_readback_sequence;
    if (slot->sequence == 0) {
        slot->sequence = ++surface->d3d9_screen_readback_sequence;
    }
    slot->pending = true;
    if (sequence_out != NULL) {
        *sequence_out = slot->sequence;
    }

    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "SCREEN-READBACK backend=d3d9 phase=submit sid=%u seq=%" PRIu64
        " slot=%td rects=%u source-rects=%u cumulative=%u "
        "bbox=%u,%u/%ux%u",
        surface->sid, slot->sequence,
        slot - surface->d3d9_screen_readback, submit_rect_count, rect_count,
        cumulative ? 1u : 0u, left, top, width, height);

    vmsvga3d_dxvk_release(source_surface,
                          VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMITTED;

fail:
    if (source_surface != NULL) {
        vmsvga3d_dxvk_release(source_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }
    if (!slot->pending) {
        vmsvga3d_dxvk_screen_readback_slot_release_d3d9(slot);
    }
    return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMIT_FAILED;
#else
    (void)dxvk;
    (void)surface;
    (void)level;
    (void)rects;
    (void)rect_count;
    (void)source_width;
    (void)source_height;
    (void)bytes_per_pixel;
    if (sequence_out != NULL) {
        *sequence_out = 0;
    }
    return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMIT_FAILED;
#endif
}

VMSVGA3DDxvkScreenReadbackPollResult
vmsvga3d_dxvk_d3d9_screen_readback_poll(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, bool wait, void *data,
    uint32_t bytes_per_pixel, uint32_t row_pitch, uint32_t data_size,
    struct vmsvga3d_d3d9_rect_s *rects, uint32_t rect_capacity,
    uint32_t *rect_count, uint64_t min_sequence, uint64_t *sequence_out)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkScreenReadbackSlot *slot = NULL;
    VMSVGA3DDxvkQueryGetData get_data = NULL;
    VMSVGA3DDxvkGetRenderTargetData get_render_target_data = NULL;
    VMSVGA3DDxvkSurfaceLockRect lock_rect = NULL;
    VMSVGA3DDxvkSurfaceUnlockRect unlock_rect = NULL;
    VMSVGA3DDxvkLockedRect locked = {0};
    uint32_t query_data = 0;
    uint32_t left = UINT32_MAX;
    uint32_t top = UINT32_MAX;
    uint32_t right = 0;
    uint32_t bottom = 0;
    uint32_t dropped = 0;
    uint32_t i;
    bool pending = false;
    int32_t result;

    if (rect_count != NULL) {
        *rect_count = 0;
    }
    if (sequence_out != NULL) {
        *sequence_out = 0;
    }
    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL || data == NULL ||
        rects == NULL || rect_count == NULL || bytes_per_pixel == 0 ||
        row_pitch == 0 || data_size == 0) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
    }

    if (wait) {
        slot = vmsvga3d_dxvk_screen_readback_oldest_slot(
            surface->d3d9_screen_readback, min_sequence);
        if (slot == NULL) {
            return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_IDLE;
        }
        if (slot->query == NULL ||
            !vmsvga3d_dxvk_get_method(
                slot->query, VMSVGA3D_DXVK_IDIRECT3DQUERY9_GET_DATA,
                &get_data, sizeof(get_data))) {
            return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
        }
    } else {
        /* D3D9 readback itself is synchronous, but normal refreshes still avoid
         * waiting for render completion.  Select the newest event-complete slot
         * and skip older frames whose damage has been accumulated into it. */
        for (i = 0; i < VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS; i++) {
            VMSVGA3DDxvkScreenReadbackSlot *candidate =
                &surface->d3d9_screen_readback[i];
            VMSVGA3DDxvkQueryGetData candidate_get_data = NULL;

            if (!candidate->pending ||
                (min_sequence != 0 && candidate->sequence < min_sequence)) {
                continue;
            }
            pending = true;
            if (candidate->query == NULL ||
                !vmsvga3d_dxvk_get_method(
                    candidate->query,
                    VMSVGA3D_DXVK_IDIRECT3DQUERY9_GET_DATA,
                    &candidate_get_data, sizeof(candidate_get_data))) {
                return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
            }

            result = candidate_get_data(
                candidate->query, &query_data, sizeof(query_data),
                VMSVGA3D_DXVK_D3DGETDATA_NOFLUSH);
            if (result == VMSVGA3D_DXVK_D3D_S_FALSE) {
                continue;
            }
            if (!vmsvga3d_dxvk_succeeded(result)) {
                return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
            }
            if (slot == NULL || candidate->sequence > slot->sequence) {
                slot = candidate;
            }
        }

        if (slot == NULL) {
            return pending ? VMSVGA3D_DXVK_SCREEN_READBACK_POLL_PENDING
                           : VMSVGA3D_DXVK_SCREEN_READBACK_POLL_IDLE;
        }
    }

    if (slot->rect_count == 0 || slot->rect_count > rect_capacity ||
        slot->bytes_per_pixel != bytes_per_pixel || slot->query == NULL ||
        slot->render_target == NULL || slot->staging == NULL ||
        !vmsvga3d_dxvk_screen_readback_rect_bounds(
            slot->rects, slot->rect_count, slot->source_width,
            slot->source_height, &left, &top, &right, &bottom)) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
    }

    if (wait) {
        do {
            result = get_data(slot->query, &query_data, sizeof(query_data),
                              VMSVGA3D_DXVK_D3DGETDATA_FLUSH);
            if (result == VMSVGA3D_DXVK_D3D_S_FALSE) {
                g_thread_yield();
            }
        } while (result == VMSVGA3D_DXVK_D3D_S_FALSE);

        if (!vmsvga3d_dxvk_succeeded(result)) {
            return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
        }
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_RENDER_TARGET_DATA,
            &get_render_target_data, sizeof(get_render_target_data)) ||
        !vmsvga3d_dxvk_get_method(
            slot->staging, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_LOCK_RECT,
            &lock_rect, sizeof(lock_rect)) ||
        !vmsvga3d_dxvk_get_method(
            slot->staging, VMSVGA3D_DXVK_IDIRECT3DSURFACE9_UNLOCK_RECT,
            &unlock_rect, sizeof(unlock_rect))) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
    }

    result = get_render_target_data(dxvk->d3d9_device, slot->render_target,
                                    slot->staging);
    if (!vmsvga3d_dxvk_succeeded(result)) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
    }
    result = lock_rect(slot->staging, &locked, NULL,
                       VMSVGA3D_DXVK_D3DLOCK_READONLY);
    if (!vmsvga3d_dxvk_succeeded(result) || locked.bits == NULL ||
        locked.pitch < 0 ||
        (uint64_t)(uint32_t)locked.pitch <
            (uint64_t)slot->width * bytes_per_pixel) {
        if (vmsvga3d_dxvk_succeeded(result)) {
            unlock_rect(slot->staging);
        }
        return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
    }

    for (i = 0; i < slot->rect_count; i++) {
        const VMSVGA3DD3D9Rect *rect = &slot->rects[i];
        uint32_t source_x = (uint32_t)rect->left - left;
        uint32_t source_y = (uint32_t)rect->top - top;
        uint32_t width = (uint32_t)(rect->right - rect->left);
        uint32_t height = (uint32_t)(rect->bottom - rect->top);
        uint64_t row_bytes = (uint64_t)width * bytes_per_pixel;
        uint64_t destination_offset =
            (uint64_t)(uint32_t)rect->top * row_pitch +
            (uint64_t)(uint32_t)rect->left * bytes_per_pixel;
        uint32_t y;

        if ((uint64_t)source_x * bytes_per_pixel + row_bytes >
                (uint32_t)locked.pitch ||
            row_bytes > row_pitch || destination_offset > data_size ||
            row_bytes > (uint64_t)data_size - destination_offset ||
            (uint64_t)(height - 1) * row_pitch >
                (uint64_t)data_size - destination_offset - row_bytes) {
            unlock_rect(slot->staging);
            return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
        }

        for (y = 0; y < height; y++) {
            memcpy((uint8_t *)data +
                       (size_t)((uint32_t)rect->top + y) * row_pitch +
                       (size_t)(uint32_t)rect->left * bytes_per_pixel,
                   (const uint8_t *)locked.bits +
                       (size_t)(source_y + y) * (uint32_t)locked.pitch +
                       (size_t)source_x * bytes_per_pixel,
                   (size_t)row_bytes);
        }
    }

    result = unlock_rect(slot->staging);
    if (!vmsvga3d_dxvk_succeeded(result)) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
    }

    memcpy(rects, slot->rects, slot->rect_count * sizeof(rects[0]));
    *rect_count = slot->rect_count;
    if (!wait) {
        dropped = vmsvga3d_dxvk_screen_readback_drop_older_slots(
            surface->d3d9_screen_readback, slot->sequence);
    }
    if (sequence_out != NULL) {
        *sequence_out = slot->sequence;
    }
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "SCREEN-READBACK backend=d3d9 phase=ready sid=%u seq=%" PRIu64
        " rects=%u wait=%u dropped=%u",
        surface->sid, slot->sequence, slot->rect_count, wait ? 1u : 0u,
        dropped);
    slot->pending = false;
    slot->rect_count = 0;
    return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_READY;
#else
    (void)dxvk;
    (void)surface;
    (void)wait;
    (void)data;
    (void)bytes_per_pixel;
    (void)row_pitch;
    (void)data_size;
    (void)rects;
    (void)rect_capacity;
    (void)min_sequence;
    if (sequence_out != NULL) {
        *sequence_out = 0;
    }
    if (rect_count != NULL) {
        *rect_count = 0;
    }
    return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
#endif
}

VMSVGA3DDxvkScreenReadbackSubmitResult
vmsvga3d_dxvk_d3d11_screen_readback_submit(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t subresource,
    const struct vmsvga3d_d3d9_rect_s *rects, uint32_t rect_count,
    uint32_t source_width, uint32_t source_height, uint32_t bytes_per_pixel,
    uint64_t *sequence_out)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkScreenReadbackSlot *slot;
    VMSVGA3DD3D9Rect merged_rect;
    const VMSVGA3DD3D9Rect *submit_rects = rects;
    uint32_t submit_rect_count = rect_count;
    VMSVGA3DDxvkD3D11CreateTexture2D create_texture2d = NULL;
    VMSVGA3DDxvkD3D11CreateQuery create_query = NULL;
    VMSVGA3DDxvkD3D11CopySubresourceRegion copy_region = NULL;
    VMSVGA3DDxvkD3D11End end_query = NULL;
    VMSVGA3DDxvkD3D11Texture2DDesc staging_desc = {0};
    VMSVGA3DDxvkD3D11QueryDesc query_desc = {
        .query = VMSVGA3D_DXVK_D3D11_QUERY_EVENT,
        .misc_flags = 0,
    };
    const VMSVGA3DD3D10CreateDesc *desc;
    uint64_t max_subresources;
    uint32_t left;
    uint32_t top;
    uint32_t right;
    uint32_t bottom;
    uint32_t width;
    uint32_t height;
    uint32_t format;
    uint32_t i;
    bool cumulative = false;
    int32_t result;

    if (sequence_out != NULL) {
        *sequence_out = 0;
    }
    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_device == NULL ||
        dxvk->d3d11_context == NULL || surface == NULL ||
        !surface->d3d11_resident ||
        surface->d3d11_resource == NULL || !surface->d3d11_desc.valid ||
        bytes_per_pixel == 0) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMIT_FAILED;
    }

    if (!vmsvga3d_dxvk_screen_readback_accumulate_pending_bounds(
            surface->d3d11_screen_readback, rects, rect_count,
            source_width, source_height, &merged_rect, &cumulative,
            &left, &top, &right, &bottom)) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMIT_FAILED;
    }
    if (cumulative) {
        submit_rects = &merged_rect;
        submit_rect_count = 1;
    }

    desc = &surface->d3d11_desc;
    max_subresources = (uint64_t)desc->mip_levels * desc->array_size;
    if (desc->resource_dimension !=
            VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE2D ||
        desc->mip_levels == 0 || desc->array_size == 0 ||
        desc->sample_count != 1 || subresource >= max_subresources) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMIT_FAILED;
    }

    slot = vmsvga3d_dxvk_screen_readback_free_slot(
        surface->d3d11_screen_readback);
    if (slot == NULL) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMIT_BUSY;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_TEXTURE2D,
            &create_texture2d, sizeof(create_texture2d)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_device,
            VMSVGA3D_DXVK_ID3D11DEVICE_CREATE_QUERY,
            &create_query, sizeof(create_query)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_COPY_SUBRESOURCE_REGION,
            &copy_region, sizeof(copy_region)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_END,
            &end_query, sizeof(end_query))) {
        goto fail;
    }

    width = right - left;
    height = bottom - top;
    format = desc->readback_format != 0 ? desc->readback_format : desc->format;
    staging_desc.width = width;
    staging_desc.height = height;
    staging_desc.mip_levels = 1;
    staging_desc.array_size = 1;
    staging_desc.format = format;
    staging_desc.sample_desc.count = 1;
    staging_desc.usage = VMSVGA3D_DXVK_D3D11_USAGE_STAGING;
    staging_desc.cpu_access_flags = VMSVGA3D_DXVK_D3D11_CPU_ACCESS_READ;

    if (slot->staging == NULL || slot->width < width ||
        slot->height < height || slot->format != format) {
        if (slot->staging != NULL && slot->format == format) {
            staging_desc.width = MAX(staging_desc.width, slot->width);
            staging_desc.height = MAX(staging_desc.height, slot->height);
        }
        if (slot->staging != NULL) {
            vmsvga3d_dxvk_release(slot->staging,
                                  VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
            slot->staging = NULL;
        }
        result = create_texture2d(dxvk->d3d11_device, &staging_desc, NULL,
                                  &slot->staging);
        if (!vmsvga3d_dxvk_succeeded(result) || slot->staging == NULL) {
            goto fail;
        }
        slot->width = staging_desc.width;
        slot->height = staging_desc.height;
        slot->format = format;
    }

    if (slot->query == NULL) {
        result = create_query(dxvk->d3d11_device, &query_desc, &slot->query);
        if (!vmsvga3d_dxvk_succeeded(result) || slot->query == NULL) {
            goto fail;
        }
    }

    for (i = 0; i < submit_rect_count; i++) {
        const VMSVGA3DD3D9Rect *rect = &submit_rects[i];
        VMSVGA3DDxvkD3D11Box box = {
            .left = (uint32_t)rect->left,
            .top = (uint32_t)rect->top,
            .front = 0,
            .right = (uint32_t)rect->right,
            .bottom = (uint32_t)rect->bottom,
            .back = 1,
        };

        copy_region(dxvk->d3d11_context, slot->staging, 0,
                    (uint32_t)rect->left - left,
                    (uint32_t)rect->top - top, 0,
                    surface->d3d11_resource, subresource, &box);
    }
    end_query(dxvk->d3d11_context, slot->query);

    /* DONOTFLUSH polling must not be responsible for submitting this work.
     * Flush once after the copy/query pair: D3D11 Flush is nonblocking, so
     * this starts GPU progress without recreating the old CPU/GPU wait. */
    vmsvga3d_dxvk_d3d11_flush(dxvk);

    memcpy(slot->rects, submit_rects,
           submit_rect_count * sizeof(slot->rects[0]));
    slot->rect_count = submit_rect_count;
    slot->subresource = subresource;
    slot->source_width = source_width;
    slot->source_height = source_height;
    slot->bytes_per_pixel = bytes_per_pixel;
    slot->sequence = ++surface->d3d11_screen_readback_sequence;
    if (slot->sequence == 0) {
        slot->sequence = ++surface->d3d11_screen_readback_sequence;
    }
    slot->pending = true;
    if (sequence_out != NULL) {
        *sequence_out = slot->sequence;
    }

    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "SCREEN-READBACK backend=d3d11 phase=submit sid=%u seq=%" PRIu64
        " slot=%td rects=%u source-rects=%u cumulative=%u "
        "bbox=%u,%u/%ux%u",
        surface->sid, slot->sequence,
        slot - surface->d3d11_screen_readback, submit_rect_count, rect_count,
        cumulative ? 1u : 0u, left, top, width, height);
    return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMITTED;

fail:
    if (!slot->pending) {
        vmsvga3d_dxvk_screen_readback_slot_release_d3d11(slot);
    }
    return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMIT_FAILED;
#else
    (void)dxvk;
    (void)surface;
    (void)subresource;
    (void)rects;
    (void)rect_count;
    (void)source_width;
    (void)source_height;
    (void)bytes_per_pixel;
    if (sequence_out != NULL) {
        *sequence_out = 0;
    }
    return VMSVGA3D_DXVK_SCREEN_READBACK_SUBMIT_FAILED;
#endif
}

VMSVGA3DDxvkScreenReadbackPollResult
vmsvga3d_dxvk_d3d11_screen_readback_poll(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, bool wait, void *data,
    uint32_t bytes_per_pixel, uint32_t row_pitch, uint32_t data_size,
    struct vmsvga3d_d3d9_rect_s *rects, uint32_t rect_capacity,
    uint32_t *rect_count, uint64_t min_sequence, uint64_t *sequence_out)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkScreenReadbackSlot *slot = NULL;
    VMSVGA3DDxvkD3D11GetData get_data = NULL;
    VMSVGA3DDxvkD3D11Map map = NULL;
    VMSVGA3DDxvkD3D11Unmap unmap = NULL;
    VMSVGA3DDxvkD3D11MappedSubresource mapped = {0};
    uint32_t query_data = 0;
    uint32_t left = UINT32_MAX;
    uint32_t top = UINT32_MAX;
    uint32_t right = 0;
    uint32_t bottom = 0;
    uint32_t dropped = 0;
    uint32_t i;
    bool pending = false;
    int32_t result;

    if (rect_count != NULL) {
        *rect_count = 0;
    }
    if (sequence_out != NULL) {
        *sequence_out = 0;
    }
    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d11_context == NULL ||
        surface == NULL || data == NULL || rects == NULL ||
        rect_count == NULL || bytes_per_pixel == 0 || row_pitch == 0 ||
        data_size == 0 ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context,
            VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_GET_DATA,
            &get_data, sizeof(get_data)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_MAP,
            &map, sizeof(map)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_UNMAP,
            &unmap, sizeof(unmap))) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
    }

    if (wait) {
        slot = vmsvga3d_dxvk_screen_readback_oldest_slot(
            surface->d3d11_screen_readback, min_sequence);
        if (slot == NULL) {
            return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_IDLE;
        }
    } else {
        /* Normal display refreshes are lossy by design.  Probe every in-flight
         * event without flushing and select the newest completed frame.  Each
         * newer submission contains accumulated unpresented damage, so older
         * completed slots can be dropped after the selected frame is copied. */
        for (i = 0; i < VMSVGA3D_DXVK_SCREEN_READBACK_SLOTS; i++) {
            VMSVGA3DDxvkScreenReadbackSlot *candidate =
                &surface->d3d11_screen_readback[i];

            if (!candidate->pending ||
                (min_sequence != 0 && candidate->sequence < min_sequence)) {
                continue;
            }
            pending = true;
            if (candidate->query == NULL) {
                return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
            }

            result = get_data(
                dxvk->d3d11_context, candidate->query, &query_data,
                sizeof(query_data),
                VMSVGA3D_DXVK_D3D11_ASYNC_GETDATA_DONOTFLUSH);
            if (result == VMSVGA3D_DXVK_D3D_S_FALSE) {
                continue;
            }
            if (!vmsvga3d_dxvk_succeeded(result)) {
                return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
            }
            if (slot == NULL || candidate->sequence > slot->sequence) {
                slot = candidate;
            }
        }

        if (slot == NULL) {
            return pending ? VMSVGA3D_DXVK_SCREEN_READBACK_POLL_PENDING
                           : VMSVGA3D_DXVK_SCREEN_READBACK_POLL_IDLE;
        }
    }

    if (slot->rect_count == 0 || slot->rect_count > rect_capacity ||
        slot->bytes_per_pixel != bytes_per_pixel || slot->query == NULL ||
        slot->staging == NULL ||
        !vmsvga3d_dxvk_screen_readback_rect_bounds(
            slot->rects, slot->rect_count, slot->source_width,
            slot->source_height, &left, &top, &right, &bottom)) {
        return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
    }

    if (wait) {
        do {
            result = get_data(dxvk->d3d11_context, slot->query, &query_data,
                              sizeof(query_data), 0);
            if (result == VMSVGA3D_DXVK_D3D_S_FALSE) {
                g_thread_yield();
            }
        } while (result == VMSVGA3D_DXVK_D3D_S_FALSE);

        if (!vmsvga3d_dxvk_succeeded(result)) {
            return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
        }
    }

    result = map(dxvk->d3d11_context, slot->staging, 0,
                 VMSVGA3D_DXVK_D3D11_MAP_READ, 0, &mapped);
    if (!vmsvga3d_dxvk_succeeded(result) || mapped.data == NULL ||
        (uint64_t)mapped.row_pitch <
            (uint64_t)slot->width * bytes_per_pixel) {
        if (vmsvga3d_dxvk_succeeded(result)) {
            unmap(dxvk->d3d11_context, slot->staging, 0);
        }
        return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
    }

    for (i = 0; i < slot->rect_count; i++) {
        const VMSVGA3DD3D9Rect *rect = &slot->rects[i];
        uint32_t source_x = (uint32_t)rect->left - left;
        uint32_t source_y = (uint32_t)rect->top - top;
        uint32_t width = (uint32_t)(rect->right - rect->left);
        uint32_t height = (uint32_t)(rect->bottom - rect->top);
        uint64_t row_bytes = (uint64_t)width * bytes_per_pixel;
        uint64_t destination_offset =
            (uint64_t)(uint32_t)rect->top * row_pitch +
            (uint64_t)(uint32_t)rect->left * bytes_per_pixel;
        uint32_t y;

        if ((uint64_t)source_x * bytes_per_pixel + row_bytes >
                mapped.row_pitch ||
            row_bytes > row_pitch || destination_offset > data_size ||
            row_bytes > (uint64_t)data_size - destination_offset ||
            (uint64_t)(height - 1) * row_pitch >
                (uint64_t)data_size - destination_offset - row_bytes) {
            unmap(dxvk->d3d11_context, slot->staging, 0);
            return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
        }

        for (y = 0; y < height; y++) {
            memcpy((uint8_t *)data +
                       (size_t)((uint32_t)rect->top + y) * row_pitch +
                       (size_t)(uint32_t)rect->left * bytes_per_pixel,
                   (const uint8_t *)mapped.data +
                       (size_t)(source_y + y) * mapped.row_pitch +
                       (size_t)source_x * bytes_per_pixel,
                   (size_t)row_bytes);
        }
    }

    unmap(dxvk->d3d11_context, slot->staging, 0);
    memcpy(rects, slot->rects, slot->rect_count * sizeof(rects[0]));
    *rect_count = slot->rect_count;
    if (!wait) {
        dropped = vmsvga3d_dxvk_screen_readback_drop_older_slots(
            surface->d3d11_screen_readback, slot->sequence);
    }
    if (sequence_out != NULL) {
        *sequence_out = slot->sequence;
    }
    VMVGA_TRACE_LOCAL(
        VMVGA_TRACE_3D,
        "SCREEN-READBACK backend=d3d11 phase=ready sid=%u seq=%" PRIu64
        " rects=%u wait=%u dropped=%u",
        surface->sid, slot->sequence, slot->rect_count, wait ? 1u : 0u,
        dropped);
    slot->pending = false;
    slot->rect_count = 0;
    return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_READY;
#else
    (void)dxvk;
    (void)surface;
    (void)wait;
    (void)data;
    (void)bytes_per_pixel;
    (void)row_pitch;
    (void)data_size;
    (void)rects;
    (void)rect_capacity;
    (void)min_sequence;
    if (sequence_out != NULL) {
        *sequence_out = 0;
    }
    if (rect_count != NULL) {
        *rect_count = 0;
    }
    return VMSVGA3D_DXVK_SCREEN_READBACK_POLL_FAILED;
#endif
}

bool vmsvga3d_dxvk_surface_upload_buffer(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface,
    const void *data, uint32_t size)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkBufferLock lock = NULL;
    VMSVGA3DDxvkBufferUnlock unlock = NULL;
    void *destination = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL || !surface->d3d9_resident ||
        surface->d3d9_resource == NULL || data == NULL || size == 0 ||
        size > surface->d3d9_length ||
        (surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_VERTEX_BUFFER &&
         surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_INDEX_BUFFER) ||
        !vmsvga3d_dxvk_get_method(
            surface->d3d9_resource, VMSVGA3D_DXVK_IDIRECT3DBUFFER9_LOCK,
            &lock, sizeof(lock)) ||
        !vmsvga3d_dxvk_get_method(
            surface->d3d9_resource, VMSVGA3D_DXVK_IDIRECT3DBUFFER9_UNLOCK,
            &unlock, sizeof(unlock))) {
        return false;
    }

    result = lock(surface->d3d9_resource, 0, size, &destination,
                  VMSVGA3D_DXVK_D3DLOCK_DISCARD);

    if (!vmsvga3d_dxvk_succeeded(result) || destination == NULL) {
        return false;
    }

    memcpy(destination, data, size);
    result = unlock(surface->d3d9_resource);

    if (vmsvga3d_dxvk_succeeded(result)) {
        vmsvga3d_dxvk_mark_d3d9_write(surface);
        return true;
    }
    return false;
#else
    (void)dxvk;
    (void)surface;
    (void)data;
    (void)size;
    return false;
#endif
}

bool vmsvga3d_dxvk_surface_upload_buffer_range(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, uint32_t offset,
    const void *data, uint32_t size)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkBufferLock lock = NULL;
    VMSVGA3DDxvkBufferUnlock unlock = NULL;
    void *destination = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || surface == NULL || !surface->d3d9_resident ||
        surface->d3d9_resource == NULL || data == NULL || size == 0 ||
        offset > surface->d3d9_length || size > surface->d3d9_length - offset ||
        (surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_VERTEX_BUFFER &&
         surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_INDEX_BUFFER) ||
        !vmsvga3d_dxvk_get_method(
            surface->d3d9_resource, VMSVGA3D_DXVK_IDIRECT3DBUFFER9_LOCK,
            &lock, sizeof(lock)) ||
        !vmsvga3d_dxvk_get_method(
            surface->d3d9_resource, VMSVGA3D_DXVK_IDIRECT3DBUFFER9_UNLOCK,
            &unlock, sizeof(unlock))) {
        return false;
    }

    result = lock(surface->d3d9_resource, offset, size, &destination, 0);
    if (!vmsvga3d_dxvk_succeeded(result) || destination == NULL) {
        return false;
    }

    memcpy(destination, data, size);
    result = unlock(surface->d3d9_resource);

    if (vmsvga3d_dxvk_succeeded(result)) {
        vmsvga3d_dxvk_mark_d3d9_write(surface);
        return true;
    }
    return false;
#else
    (void)dxvk;
    (void)surface;
    (void)offset;
    (void)data;
    (void)size;
    return false;
#endif
}

static bool vmsvga3d_dxvk_d3d9_legacy_present_ensure(
    VMSVGA3DDxvk *dxvk, uint32_t width, uint32_t height, uint32_t format)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkCreateRenderTarget create_render_target = NULL;
    void *render_target = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || width == 0 || height == 0 ||
        format == 0) {
        return false;
    }

    if (dxvk->d3d9_legacy_present_render_target != NULL &&
        dxvk->d3d9_legacy_present_width == width &&
        dxvk->d3d9_legacy_present_height == height &&
        dxvk->d3d9_legacy_present_format == format) {
        return true;
    }

    vmsvga3d_dxvk_d3d9_legacy_present_reset(dxvk);
    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_RENDER_TARGET,
            &create_render_target, sizeof(create_render_target))) {
        return false;
    }

    result = create_render_target(
        dxvk->d3d9_device, width, height, format,
        VMSVGA3D_DXVK_D3DMULTISAMPLE_NONE, 0, 0, &render_target, NULL);
    if (!vmsvga3d_dxvk_succeeded(result) || render_target == NULL) {
        if (render_target != NULL) {
            vmsvga3d_dxvk_release(render_target,
                                  VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        }
        return false;
    }

    dxvk->d3d9_legacy_present_render_target = render_target;
    dxvk->d3d9_legacy_present_width = width;
    dxvk->d3d9_legacy_present_height = height;
    dxvk->d3d9_legacy_present_format = format;
    return true;
#else
    (void)dxvk;
    (void)width;
    (void)height;
    (void)format;
    return false;
#endif
}

/* VMVGA_ZERO_COPY: present a resident D3D9 surface straight to the DXVK
 * window through the device's implicit swapchain - GPU StretchRect into the
 * back buffer, then Present.  DXVK scales the back buffer to the window's
 * current size, so a host resize needs no device Reset.  Returns false if
 * anything is unavailable; the caller then uses the readback path. */
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_PRESENT 17u
#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_BACK_BUFFER 18u
#define VMSVGA3D_DXVK_D3DTEXF_LINEAR 2u
typedef int32_t (*VMSVGA3DDxvkDevicePresent)(void *device,
                                             const void *source_rect,
                                             const void *destination_rect,
                                             void *window, const void *dirty);
typedef int32_t (*VMSVGA3DDxvkGetBackBuffer)(void *device, uint32_t swapchain,
                                             uint32_t index, uint32_t type,
                                             void **surface);

#define VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_ADDITIONAL_SWAP_CHAIN 13u
#define VMSVGA3D_DXVK_IDIRECT3DSWAPCHAIN9_PRESENT 3u
#define VMSVGA3D_DXVK_IDIRECT3DSWAPCHAIN9_GET_BACK_BUFFER 5u
typedef int32_t (*VMSVGA3DDxvkCreateSwapChain)(void *device, void *params,
                                               void **swapchain);
typedef int32_t (*VMSVGA3DDxvkSwapChainPresent)(void *swapchain,
                                                const void *src,
                                                const void *dst, void *window,
                                                const void *dirty,
                                                uint32_t flags);
typedef int32_t (*VMSVGA3DDxvkSwapChainGetBackBuffer)(void *swapchain,
                                                      uint32_t index,
                                                      uint32_t type,
                                                      void **surface);

/* Dedicated zero-copy swapchain, back buffer = guest resolution.  The
 * device's implicit swapchain (created at 640x480) is never presented. */
static void *vmsvga3d_zc_swapchain;
static uint32_t vmsvga3d_zc_width, vmsvga3d_zc_height;

static bool vmsvga3d_dxvk_zc_swapchain_ensure(VMSVGA3DDxvk *dxvk,
                                               uint32_t width, uint32_t height)
{
    VMSVGA3DDxvkCreateSwapChain create = NULL;
    VMSVGA3DDxvkPresentParameters params = {
        .back_buffer_width = width,
        .back_buffer_height = height,
        .back_buffer_format = VMSVGA3D_DXVK_D3DFMT_X8R8G8B8,
        .back_buffer_count = 1,
        .multisample_type = VMSVGA3D_DXVK_D3DMULTISAMPLE_NONE,
        .swap_effect = VMSVGA3D_DXVK_D3DSWAPEFFECT_DISCARD,
        .device_window = vmsvga3d_dxvk_wsi_window(dxvk->wsi),
        .windowed = 1,
        .presentation_interval = VMSVGA3D_DXVK_D3DPRESENT_INTERVAL_IMMEDIATE,
    };
    int32_t result;

    if (vmsvga3d_zc_swapchain != NULL && vmsvga3d_zc_width == width &&
        vmsvga3d_zc_height == height) {
        return true;
    }
    if (vmsvga3d_zc_swapchain != NULL) {
        vmsvga3d_dxvk_release(vmsvga3d_zc_swapchain,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
        vmsvga3d_zc_swapchain = NULL;
    }
    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_ADDITIONAL_SWAP_CHAIN,
            &create, sizeof(create))) {
        return false;
    }
    vmsvga3d_zc_report_w = width;
    vmsvga3d_zc_report_h = height;
    result = create(dxvk->d3d9_device, &params, &vmsvga3d_zc_swapchain);
    if (!vmsvga3d_dxvk_succeeded(result) || vmsvga3d_zc_swapchain == NULL) {
        vmsvga3d_zc_swapchain = NULL;
        fprintf(stderr, "VMVGA-ZERO-COPY swapchain %ux%u failed 0x%08x\n",
                width, height, (uint32_t)result);
        return false;
    }
    vmsvga3d_zc_width = width;
    vmsvga3d_zc_height = height;
    fprintf(stderr, "VMVGA-ZERO-COPY swapchain %ux%u\n", width, height);
    return true;
}

bool vmsvga3d_dxvk_d3d9_zero_copy_present(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *source, uint32_t source_level,
    const struct vmsvga3d_d3d9_rect_s *source_rect)
{
#if defined(__APPLE__)
    VMSVGA3DDxvkStretchRect stretch_rect = NULL;
    VMSVGA3DDxvkSwapChainPresent present = NULL;
    VMSVGA3DDxvkSwapChainGetBackBuffer get_back_buffer = NULL;
    void *source_surface = NULL;
    void *back_buffer = NULL;
    uint32_t width, height;
    int32_t result;
    bool success = false;

    if (!vmsvga3d_dxvk_ready(dxvk) || source == NULL ||
        !source->d3d9_resident || source_rect == NULL ||
        source_rect->right <= source_rect->left ||
        source_rect->bottom <= source_rect->top) {
        return false;
    }
    width = (uint32_t)(source_rect->right - source_rect->left);
    height = (uint32_t)(source_rect->bottom - source_rect->top);
    if (!vmsvga3d_dxvk_zc_swapchain_ensure(dxvk, width, height) ||
        !vmsvga3d_dxvk_surface_level_acquire(source, false, source_level,
                                             &source_surface) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_STRETCH_RECT,
            &stretch_rect, sizeof(stretch_rect)) ||
        !vmsvga3d_dxvk_get_method(
            vmsvga3d_zc_swapchain, VMSVGA3D_DXVK_IDIRECT3DSWAPCHAIN9_PRESENT,
            &present, sizeof(present)) ||
        !vmsvga3d_dxvk_get_method(
            vmsvga3d_zc_swapchain,
            VMSVGA3D_DXVK_IDIRECT3DSWAPCHAIN9_GET_BACK_BUFFER,
            &get_back_buffer, sizeof(get_back_buffer))) {
        goto out;
    }
    result = get_back_buffer(vmsvga3d_zc_swapchain, 0, 0, &back_buffer);
    if (!vmsvga3d_dxvk_succeeded(result) || back_buffer == NULL) {
        goto out;
    }
    result = stretch_rect(dxvk->d3d9_device, source_surface, source_rect,
                          back_buffer, NULL, VMSVGA3D_DXVK_D3DTEXF_NONE);
    if (!vmsvga3d_dxvk_succeeded(result)) {
        goto out;
    }
    result = present(vmsvga3d_zc_swapchain, NULL, NULL, NULL, NULL, 0);
    success = vmsvga3d_dxvk_succeeded(result);
out:
    if (back_buffer != NULL) {
        vmsvga3d_dxvk_release(back_buffer, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (source_surface != NULL) {
        vmsvga3d_dxvk_release(source_surface, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    return success;
#else
    (void)dxvk;
    (void)source;
    (void)source_level;
    (void)source_rect;
    return false;
#endif
}

void *vmsvga3d_dxvk_zero_copy_window(VMSVGA3DDxvk *dxvk)
{
    (void)dxvk;
    return NULL;
}

#if defined(__APPLE__)
typedef struct {
    uint32_t aspect_mask;
    uint32_t base_mip_level;
    uint32_t level_count;
    uint32_t base_array_layer;
    uint32_t layer_count;
} VMSVGA3DVkSubresourceRange;

typedef void (*VMSVGA3DVkInteropGetQueueD3D9)(void *, void **, uint32_t *,
                                               uint32_t *);
typedef void (*VMSVGA3DVkInteropGetQueueD3D11)(void *, void **, uint32_t *);
typedef void (*VMSVGA3DVkInteropTransition)(void *, void *,
                                            const VMSVGA3DVkSubresourceRange *,
                                            uint32_t, uint32_t);
typedef void (*VMSVGA3DVkInteropVoidFn)(void *);
typedef int32_t (*VMSVGA3DVkInteropGetImageInfo)(void *, uint64_t *,
                                                 uint32_t *, void *);

static void vmsvga3d_dxvk_vk_lock_queue_cb(void *ctx)
{
    VMSVGA3DVkInteropVoidFn lock_fn = NULL;
    if (ctx != NULL && vmsvga3d_dxvk_get_method(ctx, 7u, &lock_fn,
                                                sizeof(lock_fn))) {
        lock_fn(ctx);
    }
}

static void vmsvga3d_dxvk_vk_unlock_queue_cb(void *ctx)
{
    VMSVGA3DVkInteropVoidFn unlock_fn = NULL;
    if (ctx != NULL && vmsvga3d_dxvk_get_method(ctx, 8u, &unlock_fn,
                                                sizeof(unlock_fn))) {
        unlock_fn(ctx);
    }
}

static bool vmsvga3d_dxvk_d3d9_vk_interop_ensure(VMSVGA3DDxvk *dxvk)
{
    static const VMSVGA3DDxvkGuid iid_d3d9_vk_dev = {
        0x2eaa4b89u, 0x0107u, 0x4bdbu,
        { 0x87u, 0xf7u, 0x0fu, 0x54u, 0x1cu, 0x49u, 0x3cu, 0xe0u }
    };
    VMSVGA3DDxvkQueryInterface qi = NULL;
    VMSVGA3DVkInteropGetQueueD3D9 get_q = NULL;
    uint32_t q_idx = 0, q_fam = 0;

    if (dxvk == NULL || dxvk->d3d9_device == NULL) {
        return false;
    }
    if (dxvk->d3d9_vk_interop_dev != NULL) {
        return true;
    }
    if (!vmsvga3d_dxvk_get_method(dxvk->d3d9_device,
                                  VMSVGA3D_DXVK_IUNKNOWN_QUERY_INTERFACE,
                                  &qi, sizeof(qi))) {
        return false;
    }
    if (!vmsvga3d_dxvk_succeeded(qi(dxvk->d3d9_device, &iid_d3d9_vk_dev,
                                    &dxvk->d3d9_vk_interop_dev)) ||
        dxvk->d3d9_vk_interop_dev == NULL) {
        dxvk->d3d9_vk_interop_dev = NULL;
        return false;
    }
    if (vmsvga3d_dxvk_get_method(dxvk->d3d9_vk_interop_dev, 4u, &get_q,
                                 sizeof(get_q))) {
        get_q(dxvk->d3d9_vk_interop_dev, &dxvk->d3d9_vk_queue, &q_idx, &q_fam);
    }
    return true;
}

static bool vmsvga3d_dxvk_d3d11_vk_interop_ensure(VMSVGA3DDxvk *dxvk)
{
    static const VMSVGA3DDxvkGuid iid_dxgi_vk_dev = {
        0xe2ef5fa5u, 0xdc21u, 0x4af7u,
        { 0x90u, 0xc4u, 0xf6u, 0x7eu, 0xf6u, 0xa0u, 0x93u, 0x23u }
    };
    VMSVGA3DDxvkQueryInterface qi = NULL;
    VMSVGA3DVkInteropGetQueueD3D11 get_q = NULL;
    uint32_t q_fam = 0;

    if (dxvk == NULL || dxvk->d3d11_device == NULL) {
        return false;
    }
    if (dxvk->d3d11_vk_interop_dev != NULL) {
        return true;
    }
    if (!vmsvga3d_dxvk_get_method(dxvk->d3d11_device,
                                  VMSVGA3D_DXVK_IUNKNOWN_QUERY_INTERFACE,
                                  &qi, sizeof(qi))) {
        return false;
    }
    if (!vmsvga3d_dxvk_succeeded(qi(dxvk->d3d11_device, &iid_dxgi_vk_dev,
                                    &dxvk->d3d11_vk_interop_dev)) ||
        dxvk->d3d11_vk_interop_dev == NULL) {
        dxvk->d3d11_vk_interop_dev = NULL;
        return false;
    }
    if (vmsvga3d_dxvk_get_method(dxvk->d3d11_vk_interop_dev, 4u, &get_q,
                                 sizeof(get_q))) {
        get_q(dxvk->d3d11_vk_interop_dev, &dxvk->d3d11_vk_queue, &q_fam);
    }
    return true;
}
#endif

#if defined(__APPLE__)
extern bool vmsvga_metal_zc_submit_vk_image_rects(
    uint64_t vk_image, void *vk_queue, uint32_t width, uint32_t height,
    const VMSVGAMetalRect *dirty_rects, uint32_t dirty_rect_count,
    VMSVGAMetalQueueLockFn lock_queue, VMSVGAMetalQueueLockFn unlock_queue,
    void *lock_ctx);
#endif

static bool vmsvga3d_dxvk_d3d9_metal_present_rects(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *source, uint32_t source_level,
    uint32_t width, uint32_t height, const VMSVGAMetalRect *dirty_rects,
    uint32_t dirty_rect_count, bool use_iosurface, bool force_full,
    int *tilediff_rc)
{
#if defined(__APPLE__)
    static const VMSVGA3DDxvkGuid iid_d3d9_vk_tex = {
        0xd56344f5u, 0x8d35u, 0x46fdu,
        { 0x80u, 0x6du, 0x94u, 0xc3u, 0x51u, 0xb4u, 0x72u, 0xc1u }
    };
    VMSVGA3DDxvkQueryInterface qi = NULL;
    VMSVGA3DVkInteropGetImageInfo get_info = NULL;
    VMSVGA3DVkInteropTransition transition = NULL;
    VMSVGA3DVkInteropVoidFn flush_cmds = NULL;
    void *vk_tex = NULL;
    uint64_t vk_image = 0;
    uint32_t vk_layout = 0;
    VMSVGA3DVkSubresourceRange subres = { 1u, source_level, 1u, 0u, 1u };
    bool ok = false;

    if (tilediff_rc != NULL) {
        *tilediff_rc = -1;
    }
    if (!vmsvga3d_dxvk_ready(dxvk) || source == NULL ||
        !source->d3d9_resident || source->d3d9_resource == NULL ||
        source_level != 0 || width == 0 || height == 0 ||
        !vmsvga3d_dxvk_d3d9_vk_interop_ensure(dxvk)) {
        return false;
    }
    if (!vmsvga3d_dxvk_get_method(source->d3d9_resource,
                                  VMSVGA3D_DXVK_IUNKNOWN_QUERY_INTERFACE,
                                  &qi, sizeof(qi)) ||
        !vmsvga3d_dxvk_succeeded(qi(source->d3d9_resource, &iid_d3d9_vk_tex,
                                    &vk_tex)) ||
        vk_tex == NULL) {
        return false;
    }
    if (!vmsvga3d_dxvk_get_method(vk_tex, 3u, &get_info, sizeof(get_info)) ||
        !vmsvga3d_dxvk_succeeded(get_info(vk_tex, &vk_image, &vk_layout, NULL)) ||
        vk_image == 0) {
        goto out;
    }
    if (vmsvga3d_dxvk_get_method(dxvk->d3d9_vk_interop_dev, 5u, &transition,
                                 sizeof(transition))) {
        transition(dxvk->d3d9_vk_interop_dev, vk_tex, &subres, vk_layout, 6u);
        transition(dxvk->d3d9_vk_interop_dev, vk_tex, &subres, 6u, vk_layout);
    }
    if (vmsvga3d_dxvk_get_method(dxvk->d3d9_vk_interop_dev, 6u, &flush_cmds,
                                 sizeof(flush_cmds))) {
        flush_cmds(dxvk->d3d9_vk_interop_dev);
    }
    if (use_iosurface) {
        ok = vmsvga_metal_zc_submit_vk_image_rects(
            vk_image, dxvk->d3d9_vk_queue, width, height,
            force_full ? NULL : dirty_rects,
            force_full ? 0u : dirty_rect_count,
            vmsvga3d_dxvk_vk_lock_queue_cb, vmsvga3d_dxvk_vk_unlock_queue_cb,
            dxvk->d3d9_vk_interop_dev);
    } else {
        int rc = vmsvga_metal_tilediff_submit_vk_image(
            vk_image, dxvk->d3d9_vk_queue, width, height, force_full,
            vmsvga3d_dxvk_vk_lock_queue_cb, vmsvga3d_dxvk_vk_unlock_queue_cb,
            dxvk->d3d9_vk_interop_dev);
        if (tilediff_rc != NULL) {
            *tilediff_rc = rc;
        }
        ok = (rc == 1);
    }
out:
    if (vk_tex != NULL) {
        vmsvga3d_dxvk_release(vk_tex, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    return ok;
#else
    (void)dxvk; (void)source; (void)source_level;
    (void)width; (void)height; (void)dirty_rects; (void)dirty_rect_count;
    (void)use_iosurface; (void)force_full;
    if (tilediff_rc != NULL) {
        *tilediff_rc = -1;
    }
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d9_metal_present(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *source, uint32_t source_level,
    uint32_t width, uint32_t height, bool use_iosurface, bool force_full,
    int *tilediff_rc)
{
    return vmsvga3d_dxvk_d3d9_metal_present_rects(
        dxvk, source, source_level, width, height, NULL, 0u,
        use_iosurface, force_full, tilediff_rc);
}

static bool vmsvga3d_dxvk_d3d11_metal_present_rects(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *source, uint32_t subresource,
    uint32_t width, uint32_t height, const VMSVGAMetalRect *dirty_rects,
    uint32_t dirty_rect_count, bool use_iosurface, bool force_full,
    int *tilediff_rc)
{
#if defined(__APPLE__)
    static const VMSVGA3DDxvkGuid iid_dxgi_vk_surf = {
        0x5546cf8cu, 0x77e7u, 0x4341u,
        { 0xb0u, 0x5du, 0x8du, 0x4du, 0x50u, 0x00u, 0xe7u, 0x7du }
    };
    VMSVGA3DDxvkQueryInterface qi = NULL;
    VMSVGA3DVkInteropGetImageInfo get_info = NULL;
    VMSVGA3DVkInteropTransition transition = NULL;
    VMSVGA3DVkInteropVoidFn flush_cmds = NULL;
    VMSVGA3DDxvkD3D11Flush ctx_flush = NULL;
    void *vk_surf = NULL;
    uint64_t vk_image = 0;
    uint32_t vk_layout = 0;
    VMSVGA3DVkSubresourceRange subres = { 1u, 0u, 1u, 0u, 1u };
    bool ok = false;

    if (tilediff_rc != NULL) {
        *tilediff_rc = -1;
    }
    if (!vmsvga3d_dxvk_ready(dxvk) || !dxvk->d3d11_ready ||
        dxvk->d3d11_context == NULL || source == NULL ||
        !source->d3d11_resident || source->d3d11_resource == NULL ||
        subresource != 0 || width == 0 || height == 0 ||
        !vmsvga3d_dxvk_d3d11_vk_interop_ensure(dxvk)) {
        return false;
    }
    int64_t t_mp0 = g_get_monotonic_time();
    if (!vmsvga3d_dxvk_get_method(source->d3d11_resource,
                                  VMSVGA3D_DXVK_IUNKNOWN_QUERY_INTERFACE,
                                  &qi, sizeof(qi)) ||
        !vmsvga3d_dxvk_succeeded(qi(source->d3d11_resource, &iid_dxgi_vk_surf,
                                    &vk_surf)) ||
        vk_surf == NULL) {
        return false;
    }
    if (!vmsvga3d_dxvk_get_method(vk_surf, 4u, &get_info, sizeof(get_info)) ||
        !vmsvga3d_dxvk_succeeded(get_info(vk_surf, &vk_image, &vk_layout,
                                          NULL)) ||
        vk_image == 0) {
        goto out;
    }
    if (vmsvga3d_dxvk_get_method(dxvk->d3d11_vk_interop_dev, 5u, &transition,
                                 sizeof(transition))) {
        transition(dxvk->d3d11_vk_interop_dev, vk_surf, &subres, vk_layout, 6u);
        transition(dxvk->d3d11_vk_interop_dev, vk_surf, &subres, 6u, vk_layout);
    }
    int64_t t_mp1 = g_get_monotonic_time();
    /* FlushRenderingCommands() calls m_context->Flush() before syncing the CS
     * thread; only fall back to ctx_flush if interop FlushRenderingCommands is
     * unavailable. */
    if (vmsvga3d_dxvk_get_method(dxvk->d3d11_vk_interop_dev, 6u, &flush_cmds,
                                 sizeof(flush_cmds))) {
        flush_cmds(dxvk->d3d11_vk_interop_dev);
    } else if (vmsvga3d_dxvk_get_method(dxvk->d3d11_context,
                                        VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_FLUSH,
                                        &ctx_flush, sizeof(ctx_flush))) {
        ctx_flush(dxvk->d3d11_context);
    }
    int64_t t_mp2 = g_get_monotonic_time();
    if (use_iosurface) {
        ok = vmsvga_metal_zc_submit_vk_image_rects(
            vk_image, dxvk->d3d11_vk_queue, width, height,
            force_full ? NULL : dirty_rects,
            force_full ? 0u : dirty_rect_count,
            vmsvga3d_dxvk_vk_lock_queue_cb, vmsvga3d_dxvk_vk_unlock_queue_cb,
            dxvk->d3d11_vk_interop_dev);
        int64_t t_mp3 = g_get_monotonic_time();
        dxvk->state_cache_stats.mp_qi_us += (uint64_t)(t_mp1 - t_mp0);
        dxvk->state_cache_stats.mp_flush_us += (uint64_t)(t_mp2 - t_mp1);
        dxvk->state_cache_stats.mp_zc_us += (uint64_t)(t_mp3 - t_mp2);
    } else {
        int rc = vmsvga_metal_tilediff_submit_vk_image(
            vk_image, dxvk->d3d11_vk_queue, width, height, force_full,
            vmsvga3d_dxvk_vk_lock_queue_cb, vmsvga3d_dxvk_vk_unlock_queue_cb,
            dxvk->d3d11_vk_interop_dev);
        if (tilediff_rc != NULL) {
            *tilediff_rc = rc;
        }
        ok = (rc == 1);
    }
out:
    if (vk_surf != NULL) {
        vmsvga3d_dxvk_release(vk_surf, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    return ok;
#else
    (void)dxvk; (void)source; (void)subresource;
    (void)width; (void)height; (void)dirty_rects; (void)dirty_rect_count;
    (void)use_iosurface; (void)force_full;
    if (tilediff_rc != NULL) {
        *tilediff_rc = -1;
    }
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d11_metal_present(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *source, uint32_t subresource,
    uint32_t width, uint32_t height, bool use_iosurface, bool force_full,
    int *tilediff_rc)
{
    return vmsvga3d_dxvk_d3d11_metal_present_rects(
        dxvk, source, subresource, width, height, NULL, 0u,
        use_iosurface, force_full, tilediff_rc);
}

static bool vmsvga3d_dxvk_cross_api_sync_metal(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface, bool d3d11_to_d3d9)
{
#if defined(__APPLE__)
    static const VMSVGA3DDxvkGuid iid_d3d9_vk_tex = {
        0xd56344f5u, 0x8d35u, 0x46fdu,
        { 0x80u, 0x6du, 0x94u, 0xc3u, 0x51u, 0xb4u, 0x72u, 0xc1u }
    };
    static const VMSVGA3DDxvkGuid iid_dxgi_vk_surf = {
        0x5546cf8cu, 0x77e7u, 0x4341u,
        { 0xb0u, 0x5du, 0x8du, 0x4du, 0x50u, 0x00u, 0xe7u, 0x7du }
    };
    VMSVGA3DDxvkQueryInterface qi = NULL;
    VMSVGA3DVkInteropGetImageInfo get_info = NULL;
    VMSVGA3DVkInteropTransition transition = NULL;
    VMSVGA3DVkInteropVoidFn flush_cmds = NULL;
    VMSVGA3DDxvkD3D11Flush ctx_flush = NULL;
    void *vk_tex = NULL;
    void *vk_surf = NULL;
    uint64_t d3d9_vk_image = 0;
    uint32_t d3d9_vk_layout = 0;
    uint64_t d3d11_vk_image = 0;
    uint32_t d3d11_vk_layout = 0;
    uint32_t mip_levels;
    uint32_t d3d11_target_layout;
    uint32_t d3d9_target_layout;
    VMSVGA3DVkSubresourceRange subres;
    bool ok = false;

    if (!vmsvga_metal_cross_api_sync_enabled() ||
        !vmsvga3d_dxvk_ready(dxvk) || !dxvk->d3d11_ready ||
        dxvk->d3d11_context == NULL || surface == NULL ||
        !surface->d3d9_resident || !surface->d3d11_resident ||
        surface->d3d9_resource == NULL || surface->d3d11_resource == NULL ||
        !surface->d3d11_desc.valid ||
        surface->d3d11_desc.resource_dimension !=
            VMSVGA3D_DXVK_D3D11_RESOURCE_DIMENSION_TEXTURE2D ||
        surface->d3d11_desc.sample_count != 1 ||
        surface->d3d11_desc.array_size != 1 ||
        (surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE &&
         surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE)) {
        return false;
    }

    mip_levels = surface->d3d11_desc.mip_levels;
    if (mip_levels == 0 ||
        (surface->d3d9_resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_SURFACE &&
         mip_levels != 1) ||
        (surface->d3d9_resource_type == VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE &&
         surface->d3d9_levels != 0 && surface->d3d9_levels != mip_levels)) {
        return false;
    }

    if (!vmsvga3d_dxvk_d3d9_vk_interop_ensure(dxvk) ||
        !vmsvga3d_dxvk_d3d11_vk_interop_ensure(dxvk) ||
        dxvk->d3d9_vk_queue == NULL || dxvk->d3d11_vk_queue == NULL) {
        return false;
    }

    if (!vmsvga3d_dxvk_get_method(surface->d3d9_resource,
                                  VMSVGA3D_DXVK_IUNKNOWN_QUERY_INTERFACE,
                                  &qi, sizeof(qi)) ||
        !vmsvga3d_dxvk_succeeded(qi(surface->d3d9_resource, &iid_d3d9_vk_tex,
                                    &vk_tex)) ||
        vk_tex == NULL) {
        goto out;
    }
    if (!vmsvga3d_dxvk_get_method(vk_tex, 3u, &get_info, sizeof(get_info)) ||
        !vmsvga3d_dxvk_succeeded(get_info(vk_tex, &d3d9_vk_image,
                                          &d3d9_vk_layout, NULL)) ||
        d3d9_vk_image == 0) {
        goto out;
    }

    qi = NULL;
    get_info = NULL;
    if (!vmsvga3d_dxvk_get_method(surface->d3d11_resource,
                                  VMSVGA3D_DXVK_IUNKNOWN_QUERY_INTERFACE,
                                  &qi, sizeof(qi)) ||
        !vmsvga3d_dxvk_succeeded(qi(surface->d3d11_resource, &iid_dxgi_vk_surf,
                                    &vk_surf)) ||
        vk_surf == NULL) {
        goto out;
    }
    if (!vmsvga3d_dxvk_get_method(vk_surf, 4u, &get_info, sizeof(get_info)) ||
        !vmsvga3d_dxvk_succeeded(get_info(vk_surf, &d3d11_vk_image,
                                          &d3d11_vk_layout, NULL)) ||
        d3d11_vk_image == 0) {
        goto out;
    }

    subres.aspect_mask = 1u; /* VK_IMAGE_ASPECT_COLOR_BIT */
    subres.base_mip_level = 0u;
    subres.level_count = mip_levels;
    subres.base_array_layer = 0u;
    subres.layer_count = 1u;

    d3d11_target_layout = d3d11_to_d3d9 ? 6u : 7u;
    d3d9_target_layout = d3d11_to_d3d9 ? 7u : 6u;

    if (d3d11_vk_layout != 0 &&
        vmsvga3d_dxvk_get_method(dxvk->d3d11_vk_interop_dev, 5u, &transition,
                                 sizeof(transition))) {
        transition(dxvk->d3d11_vk_interop_dev, vk_surf, &subres,
                   d3d11_vk_layout, d3d11_target_layout);
        transition(dxvk->d3d11_vk_interop_dev, vk_surf, &subres,
                   d3d11_target_layout, d3d11_vk_layout);
    }
    if (vmsvga3d_dxvk_get_method(dxvk->d3d11_vk_interop_dev, 6u, &flush_cmds,
                                 sizeof(flush_cmds))) {
        flush_cmds(dxvk->d3d11_vk_interop_dev);
    } else if (vmsvga3d_dxvk_get_method(dxvk->d3d11_context,
                                        VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_FLUSH,
                                        &ctx_flush, sizeof(ctx_flush))) {
        ctx_flush(dxvk->d3d11_context);
    }

    transition = NULL;
    flush_cmds = NULL;
    if (d3d9_vk_layout != 0 &&
        vmsvga3d_dxvk_get_method(dxvk->d3d9_vk_interop_dev, 5u, &transition,
                                 sizeof(transition))) {
        transition(dxvk->d3d9_vk_interop_dev, vk_tex, &subres,
                   d3d9_vk_layout, d3d9_target_layout);
        transition(dxvk->d3d9_vk_interop_dev, vk_tex, &subres,
                   d3d9_target_layout, d3d9_vk_layout);
    }
    if (vmsvga3d_dxvk_get_method(dxvk->d3d9_vk_interop_dev, 6u, &flush_cmds,
                                 sizeof(flush_cmds))) {
        flush_cmds(dxvk->d3d9_vk_interop_dev);
    }

    if (d3d11_to_d3d9) {
        ok = vmsvga_metal_gpu_copy_vk_images(
            d3d11_vk_image, dxvk->d3d11_vk_queue,
            vmsvga3d_dxvk_vk_lock_queue_cb, vmsvga3d_dxvk_vk_unlock_queue_cb,
            dxvk->d3d11_vk_interop_dev,
            d3d9_vk_image, dxvk->d3d9_vk_queue,
            vmsvga3d_dxvk_vk_lock_queue_cb, vmsvga3d_dxvk_vk_unlock_queue_cb,
            dxvk->d3d9_vk_interop_dev,
            mip_levels, 1u);
    } else {
        ok = vmsvga_metal_gpu_copy_vk_images(
            d3d9_vk_image, dxvk->d3d9_vk_queue,
            vmsvga3d_dxvk_vk_lock_queue_cb, vmsvga3d_dxvk_vk_unlock_queue_cb,
            dxvk->d3d9_vk_interop_dev,
            d3d11_vk_image, dxvk->d3d11_vk_queue,
            vmsvga3d_dxvk_vk_lock_queue_cb, vmsvga3d_dxvk_vk_unlock_queue_cb,
            dxvk->d3d11_vk_interop_dev,
            mip_levels, 1u);
    }

    if (ok) {
        surface->gpu_auth = VMSVGA3D_DXVK_AUTH_BOTH;
        if (!d3d11_to_d3d9) {
            vmsvga3d_dxvk_mark_d3d11_write(surface);
        }
    }

out:
    if (vk_surf != NULL) {
        vmsvga3d_dxvk_release(vk_surf, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    if (vk_tex != NULL) {
        vmsvga3d_dxvk_release(vk_tex, VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    return ok;
#else
    (void)dxvk; (void)surface; (void)d3d11_to_d3d9;
    return false;
#endif
}

bool vmsvga3d_dxvk_cross_api_sync_d3d11_to_d3d9(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface)
{
    return vmsvga3d_dxvk_cross_api_sync_metal(dxvk, surface, true);
}

bool vmsvga3d_dxvk_cross_api_sync_d3d9_to_d3d11(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *surface)
{
    return vmsvga3d_dxvk_cross_api_sync_metal(dxvk, surface, false);
}

bool vmsvga3d_dxvk_d3d9_legacy_present_copy(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *source,
    uint32_t source_level, uint32_t width, uint32_t height, uint32_t format,
    const struct vmsvga3d_d3d9_rect_s *source_rect,
    const struct vmsvga3d_d3d9_rect_s *destination_rect)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkStretchRect stretch_rect = NULL;
    void *source_surface = NULL;
    int32_t result;
    bool success = false;

    if (!vmsvga3d_dxvk_ready(dxvk) || source == NULL ||
        !source->d3d9_resident || source->d3d9_format != format ||
        source_rect == NULL || destination_rect == NULL ||
        !vmsvga3d_dxvk_d3d9_legacy_present_ensure(
            dxvk, width, height, format) ||
        !vmsvga3d_dxvk_surface_level_acquire(source, false, source_level,
                                             &source_surface) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_STRETCH_RECT,
            &stretch_rect, sizeof(stretch_rect))) {
        goto out;
    }

    result = stretch_rect(
        dxvk->d3d9_device, source_surface, source_rect,
        dxvk->d3d9_legacy_present_render_target, destination_rect,
        VMSVGA3D_DXVK_D3DTEXF_NONE);
    success = vmsvga3d_dxvk_succeeded(result);

out:
    if (source_surface != NULL) {
        vmsvga3d_dxvk_release(source_surface,
                              VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
    }
    return success;
#else
    (void)dxvk;
    (void)source;
    (void)source_level;
    (void)width;
    (void)height;
    (void)format;
    (void)source_rect;
    (void)destination_rect;
    return false;
#endif
}

bool vmsvga3d_dxvk_d3d9_legacy_present_readback(
    VMSVGA3DDxvk *dxvk, void *data, uint32_t row_bytes, uint32_t rows)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkCreateOffscreenPlainSurface create_offscreen = NULL;
    VMSVGA3DDxvkGetRenderTargetData get_render_target_data = NULL;
    VMSVGA3DDxvkSurfaceLockRect lock_rect = NULL;
    VMSVGA3DDxvkSurfaceUnlockRect unlock_rect = NULL;
    VMSVGA3DDxvkLockedRect locked = { 0 };
    uint8_t *destination = data;
    uint32_t y;
    int32_t result;
    bool locked_staging = false;
    bool success = false;

    if (!vmsvga3d_dxvk_ready(dxvk) || data == NULL || row_bytes == 0 ||
        rows == 0 || rows != dxvk->d3d9_legacy_present_height ||
        dxvk->d3d9_legacy_present_render_target == NULL ||
        dxvk->d3d9_legacy_present_width == 0 ||
        dxvk->d3d9_legacy_present_format == 0 ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_OFFSCREEN_PLAIN_SURFACE,
            &create_offscreen, sizeof(create_offscreen)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_RENDER_TARGET_DATA,
            &get_render_target_data, sizeof(get_render_target_data))) {
        return false;
    }

    if (dxvk->d3d9_legacy_present_staging == NULL) {
        result = create_offscreen(
            dxvk->d3d9_device, dxvk->d3d9_legacy_present_width,
            dxvk->d3d9_legacy_present_height,
            dxvk->d3d9_legacy_present_format,
            VMSVGA3D_DXVK_D3DPOOL_SYSTEMMEM,
            &dxvk->d3d9_legacy_present_staging, NULL);
        if (!vmsvga3d_dxvk_succeeded(result) ||
            dxvk->d3d9_legacy_present_staging == NULL) {
            if (dxvk->d3d9_legacy_present_staging != NULL) {
                vmsvga3d_dxvk_release(
                    dxvk->d3d9_legacy_present_staging,
                    VMSVGA3D_DXVK_IUNKNOWN_RELEASE);
                dxvk->d3d9_legacy_present_staging = NULL;
            }
            return false;
        }
    }

    result = get_render_target_data(
        dxvk->d3d9_device, dxvk->d3d9_legacy_present_render_target,
        dxvk->d3d9_legacy_present_staging);
    if (!vmsvga3d_dxvk_succeeded(result) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_legacy_present_staging,
            VMSVGA3D_DXVK_IDIRECT3DSURFACE9_LOCK_RECT,
            &lock_rect, sizeof(lock_rect)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_legacy_present_staging,
            VMSVGA3D_DXVK_IDIRECT3DSURFACE9_UNLOCK_RECT,
            &unlock_rect, sizeof(unlock_rect))) {
        return false;
    }

    result = lock_rect(dxvk->d3d9_legacy_present_staging, &locked, NULL,
                       VMSVGA3D_DXVK_D3DLOCK_READONLY);
    if (!vmsvga3d_dxvk_succeeded(result) || locked.bits == NULL ||
        locked.pitch < 0 || (uint32_t)locked.pitch < row_bytes) {
        if (vmsvga3d_dxvk_succeeded(result)) {
            unlock_rect(dxvk->d3d9_legacy_present_staging);
        }
        return false;
    }
    locked_staging = true;

    for (y = 0; y < rows; y++) {
        memcpy(destination + (size_t)y * row_bytes,
               (const uint8_t *)locked.bits +
                   (size_t)y * (uint32_t)locked.pitch,
               row_bytes);
    }

    result = unlock_rect(dxvk->d3d9_legacy_present_staging);
    locked_staging = false;
    success = vmsvga3d_dxvk_succeeded(result);

    if (locked_staging && unlock_rect != NULL) {
        unlock_rect(dxvk->d3d9_legacy_present_staging);
    }
    return success;
#else
    (void)dxvk;
    (void)data;
    (void)row_bytes;
    (void)rows;
    return false;
#endif
}

bool vmsvga3d_dxvk_surface_stretch_rect(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *source,
    uint32_t source_level, const struct vmsvga3d_d3d9_rect_s *source_rect,
    VMSVGA3DDxvkSurface *destination, uint32_t destination_level,
    const struct vmsvga3d_d3d9_rect_s *destination_rect, uint32_t filter)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkStretchRect stretch_rect = NULL;
    void *source_surface = NULL;
    void *destination_surface = NULL;
    int32_t result;
    bool success = false;

    if (!vmsvga3d_dxvk_ready(dxvk) || source == NULL || destination == NULL ||
        !source->d3d9_resident || !destination->d3d9_resident ||
        !vmsvga3d_dxvk_surface_level_acquire(source, false, source_level,
                                             &source_surface) ||
        !vmsvga3d_dxvk_surface_level_acquire(destination, false,
                                             destination_level,
                                             &destination_surface) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_STRETCH_RECT,
            &stretch_rect, sizeof(stretch_rect))) {
        goto out;
    }

    if (dxvk->co_resident_count != 0) {
        if (source->d3d11_resident &&
            source->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D11) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d11_to_d3d9(dxvk, source);
        }
        if (destination != source && destination_rect != NULL &&
            destination->d3d11_resident &&
            destination->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D11) {
            (void)vmsvga3d_dxvk_cross_api_sync_d3d11_to_d3d9(dxvk, destination);
        }
    }

    result = stretch_rect(dxvk->d3d9_device, source_surface, source_rect,
                          destination_surface, destination_rect, filter);

    success = vmsvga3d_dxvk_succeeded(result);
    if (success) {
        vmsvga3d_dxvk_mark_d3d9_write(destination);
    }

out:
    if (destination_surface != NULL) {
        vmsvga3d_dxvk_release(destination_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }

    if (source_surface != NULL) {
        vmsvga3d_dxvk_release(source_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }

    return success;
#else
    (void)dxvk;
    (void)source;
    (void)source_level;
    (void)source_rect;
    (void)destination;
    (void)destination_level;
    (void)destination_rect;
    (void)filter;
    return false;
#endif
}

bool vmsvga3d_dxvk_clear(
    VMSVGA3DDxvk *dxvk, VMSVGA3DDxvkSurface *const color_targets[8],
    const uint32_t color_levels[8], VMSVGA3DDxvkSurface *depth_stencil,
    uint32_t depth_stencil_level,
    const struct vmsvga3d_d3d9_rect_s *rects, uint32_t rect_count,
    const struct vmsvga3d_d3d9_rect_s *clear_scissor, uint32_t flags,
    uint32_t color, float depth, uint32_t stencil)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetRenderTarget set_render_target = NULL;
    VMSVGA3DDxvkGetRenderTarget get_render_target = NULL;
    VMSVGA3DDxvkSetDepthStencilSurface set_depth_stencil = NULL;
    VMSVGA3DDxvkGetDepthStencilSurface get_depth_stencil = NULL;
    VMSVGA3DDxvkClear clear = NULL;
    VMSVGA3DDxvkSetScissorRect set_scissor = NULL;
    VMSVGA3DDxvkGetScissorRect get_scissor = NULL;
    VMSVGA3DDxvkSetViewport set_viewport = NULL;
    VMSVGA3DDxvkGetViewport get_viewport = NULL;
    void *saved_targets[8] = { 0 };
    void *bound_targets[8] = { 0 };
    void *saved_depth_stencil = NULL;
    void *bound_depth_stencil = NULL;
    VMSVGA3DD3D9Rect saved_scissor;
    VMSVGA3DD3D9Viewport saved_viewport;
    uint32_t highest_target = 0;
    uint32_t i;
    int32_t result;
    bool have_saved_depth = false;
    bool have_saved_scissor = false;
    bool have_saved_viewport = false;
    bool state_mutated = false;
    bool success = false;

    if (!vmsvga3d_dxvk_ready(dxvk) || color_targets == NULL ||
        color_levels == NULL || color_targets[0] == NULL ||
        (rect_count != 0 && rects == NULL) ||
        clear_scissor == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_RENDER_TARGET,
            &set_render_target, sizeof(set_render_target)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_RENDER_TARGET,
            &get_render_target, sizeof(get_render_target)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_DEPTH_STENCIL_SURFACE,
            &set_depth_stencil, sizeof(set_depth_stencil)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_DEPTH_STENCIL_SURFACE,
            &get_depth_stencil, sizeof(get_depth_stencil)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CLEAR,
            &clear, sizeof(clear)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_SCISSOR_RECT,
            &set_scissor, sizeof(set_scissor)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_SCISSOR_RECT,
            &get_scissor, sizeof(get_scissor)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VIEWPORT,
            &set_viewport, sizeof(set_viewport)) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_GET_VIEWPORT,
            &get_viewport, sizeof(get_viewport))) {
        return false;
    }

    for (i = 0; i < 8; i++) {
        if (color_targets[i] != NULL) {
            highest_target = i;
        }
    }

    for (i = 0; i <= highest_target; i++) {
        result = get_render_target(dxvk->d3d9_device, i, &saved_targets[i]);
        if (!vmsvga3d_dxvk_succeeded(result)) {
            saved_targets[i] = NULL;
            if (i == 0) {
                goto restore;
            }
        }
        if (color_targets[i] != NULL &&
            !vmsvga3d_dxvk_surface_level_acquire(
                color_targets[i], false, color_levels[i], &bound_targets[i])) {
            goto restore;
        }
    }

    result = get_depth_stencil(dxvk->d3d9_device, &saved_depth_stencil);
    have_saved_depth = vmsvga3d_dxvk_succeeded(result);
    if (!have_saved_depth) {
        saved_depth_stencil = NULL;
    }

    if (depth_stencil != NULL &&
        !vmsvga3d_dxvk_surface_level_acquire(
            depth_stencil, false, depth_stencil_level,
            &bound_depth_stencil)) {
        goto restore;
    }

    result = get_scissor(dxvk->d3d9_device, &saved_scissor);
    if (!vmsvga3d_dxvk_succeeded(result)) {
        goto restore;
    }

    have_saved_scissor = true;

    result = get_viewport(dxvk->d3d9_device, &saved_viewport);
    if (!vmsvga3d_dxvk_succeeded(result)) {
        goto restore;
    }
    have_saved_viewport = true;

    /* This helper temporarily bypasses the cached target setters below.  Drop
     * the cache before changing native targets so a partial failure or restore
     * failure can never leave a stale binding recorded. */
    vmsvga3d_dxvk_d3d9_target_cache_invalidate(dxvk);
    state_mutated = true;

    for (i = 0; i <= highest_target; i++) {
        result = set_render_target(dxvk->d3d9_device, i, bound_targets[i]);
        if (!vmsvga3d_dxvk_succeeded(result)) {
            goto restore;
        }
    }

    result = set_depth_stencil(dxvk->d3d9_device, bound_depth_stencil);
    if (!vmsvga3d_dxvk_succeeded(result)) {
        goto restore;
    }

    result = set_scissor(dxvk->d3d9_device, clear_scissor);
    if (!vmsvga3d_dxvk_succeeded(result)) {
        goto restore;
    }

    if (dxvk->co_resident_count != 0 && rect_count != 0) {
        for (i = 0; i <= highest_target; i++) {
            if (color_targets[i] != NULL &&
                color_targets[i]->d3d11_resident &&
                color_targets[i]->gpu_auth == VMSVGA3D_DXVK_AUTH_D3D11) {
                (void)vmsvga3d_dxvk_cross_api_sync_d3d11_to_d3d9(
                    dxvk, color_targets[i]);
            }
        }
    }

    result = clear(dxvk->d3d9_device, rect_count, rects, flags, color, depth,
                   stencil);

    success = vmsvga3d_dxvk_succeeded(result);
    if (success) {
        if ((flags & 1u /* D3DCLEAR_TARGET */) != 0) {
            for (i = 0; i <= highest_target; i++) {
                vmsvga3d_dxvk_mark_d3d9_write(color_targets[i]);
            }
        }
        if ((flags & (2u | 4u) /* D3DCLEAR_ZBUFFER | STENCIL */) != 0) {
            vmsvga3d_dxvk_mark_d3d9_write(depth_stencil);
        }
    }

restore:
    if (state_mutated) {
        for (i = 0; i <= highest_target; i++) {
            result = set_render_target(dxvk->d3d9_device, i,
                                       saved_targets[i]);
            if (!vmsvga3d_dxvk_succeeded(result)) {
                success = false;
            }
        }

        result = set_depth_stencil(dxvk->d3d9_device,
                                   have_saved_depth ? saved_depth_stencil : NULL);
        if (!vmsvga3d_dxvk_succeeded(result)) {
            success = false;
        }

        if (have_saved_scissor) {
            result = set_scissor(dxvk->d3d9_device, &saved_scissor);
            if (!vmsvga3d_dxvk_succeeded(result)) {
                success = false;
            }
        }
        if (have_saved_viewport) {
            result = set_viewport(dxvk->d3d9_device, &saved_viewport);
            if (!vmsvga3d_dxvk_succeeded(result)) {
                success = false;
            }
        }
    }

    for (i = 0; i < 8; i++) {
        if (bound_targets[i] != NULL) {
            vmsvga3d_dxvk_release(bound_targets[i],
                                  VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        }
        if (saved_targets[i] != NULL) {
            vmsvga3d_dxvk_release(saved_targets[i],
                                  VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
        }
    }

    if (bound_depth_stencil != NULL) {
        vmsvga3d_dxvk_release(bound_depth_stencil,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }

    if (saved_depth_stencil != NULL) {
        vmsvga3d_dxvk_release(saved_depth_stencil,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }

    return success;
#else
    (void)dxvk;
    (void)color_targets;
    (void)color_levels;
    (void)depth_stencil;
    (void)depth_stencil_level;
    (void)rects;
    (void)rect_count;
    (void)clear_scissor;
    (void)flags;
    (void)color;
    (void)depth;
    (void)stencil;
    return false;
#endif
}

void vmsvga3d_dxvk_d3d11_flush(VMSVGA3DDxvk *dxvk)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkD3D11Flush flush = NULL;

    if (!vmsvga3d_dxvk_d3d11_ready(dxvk) || dxvk->d3d11_context == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d11_context, VMSVGA3D_DXVK_ID3D11DEVICECONTEXT_FLUSH,
            &flush, sizeof(flush))) {
        return;
    }

    flush(dxvk->d3d11_context);
#else
    (void)dxvk;
#endif
}

bool vmsvga3d_dxvk_reset_state(VMSVGA3DDxvk *dxvk)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkStateBlockApply apply = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || dxvk->d3d9_pristine_state == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_pristine_state, VMSVGA3D_DXVK_IDIRECT3DSTATEBLOCK9_APPLY,
            &apply, sizeof(apply))) {
        return false;
    }

    /* D3DSBT_ALL does not include render-target or depth/stencil bindings, so
     * applying the pristine state does not invalidate the target cache.  It
     * does restore stream/index/vertex-declaration state, so those cached
     * bindings must be forgotten even when Apply itself reports failure. */
    result = apply(dxvk->d3d9_pristine_state);
    vmsvga3d_dxvk_d3d9_binding_cache_reset(dxvk);

    return vmsvga3d_dxvk_succeeded(result);
#else
    (void)dxvk;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_render_target(VMSVGA3DDxvk *dxvk, uint32_t index,
                                     VMSVGA3DDxvkSurface *surface,
                                     uint32_t level)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetRenderTarget set_render_target = NULL;
    void *d3d_surface = NULL;
    bool cacheable;
    bool success;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return false;
    }

    cacheable = index < G_N_ELEMENTS(dxvk->d3d9_bound_render_targets);
    if (cacheable && dxvk->d3d9_bound_render_target_valid[index] &&
        dxvk->d3d9_bound_render_targets[index] == surface &&
        dxvk->d3d9_bound_render_target_levels[index] == level) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_RENDER_TARGET,
            &set_render_target, sizeof(set_render_target))) {
        return false;
    }

    if (surface != NULL &&
        !vmsvga3d_dxvk_surface_level_acquire(surface, false, level,
                                             &d3d_surface)) {
        return false;
    }

    result = set_render_target(dxvk->d3d9_device, index, d3d_surface);
    success = vmsvga3d_dxvk_succeeded(result);

    if (d3d_surface != NULL) {
        vmsvga3d_dxvk_release(d3d_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }

    if (cacheable) {
        if (success) {
            dxvk->d3d9_bound_render_targets[index] = surface;
            dxvk->d3d9_bound_render_target_levels[index] = level;
            dxvk->d3d9_bound_render_target_valid[index] = true;
            if (index == 0) {
                /* D3D9 resets viewport to the new RT0 dimensions. */
                dxvk->d3d9_cached_viewport_valid = false;
                dxvk->d3d9_cached_scissor_valid = false;
            }
        } else {
            dxvk->d3d9_bound_render_target_valid[index] = false;
        }
    }

    return success;
#else
    (void)dxvk;
    (void)index;
    (void)surface;
    (void)level;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_depth_stencil(VMSVGA3DDxvk *dxvk,
                                     VMSVGA3DDxvkSurface *surface,
                                     uint32_t level)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetDepthStencilSurface set_depth_stencil = NULL;
    void *d3d_surface = NULL;
    bool success;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return false;
    }

    if (dxvk->d3d9_bound_depth_stencil_valid &&
        dxvk->d3d9_bound_depth_stencil == surface &&
        dxvk->d3d9_bound_depth_stencil_level == level) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_DEPTH_STENCIL_SURFACE,
            &set_depth_stencil, sizeof(set_depth_stencil))) {
        return false;
    }

    if (surface != NULL &&
        !vmsvga3d_dxvk_surface_level_acquire(surface, false, level,
                                             &d3d_surface)) {
        return false;
    }

    result = set_depth_stencil(dxvk->d3d9_device, d3d_surface);
    success = vmsvga3d_dxvk_succeeded(result);

    if (d3d_surface != NULL) {
        vmsvga3d_dxvk_release(d3d_surface,
                              VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
    }

    if (success) {
        dxvk->d3d9_bound_depth_stencil = surface;
        dxvk->d3d9_bound_depth_stencil_level = level;
        dxvk->d3d9_bound_depth_stencil_valid = true;
    } else {
        dxvk->d3d9_bound_depth_stencil_valid = false;
    }

    return success;
#else
    (void)dxvk;
    (void)surface;
    (void)level;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_render_state(VMSVGA3DDxvk *dxvk, uint32_t state,
                                    uint32_t value)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetRenderState set_state = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return false;
    }
    if (vmsvga3d_dxvk_state_cache_enabled() &&
        state < G_N_ELEMENTS(dxvk->d3d9_render_states) &&
        dxvk->d3d9_render_state_valid[state] &&
        dxvk->d3d9_render_states[state] == value) {
        dxvk->state_cache_stats.rs_hit++;
        return true;
    }
    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_RENDER_STATE,
            &set_state, sizeof(set_state))) {
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "D3D9-SETRENDERSTATE fail stage=method state=%u "
            "value=0x%08x",
            state, value);
        return false;
    }

    dxvk->state_cache_stats.rs_miss++;
    result = set_state(dxvk->d3d9_device, state, value);

    if (!vmsvga3d_dxvk_succeeded(result)) {
        if (state < G_N_ELEMENTS(dxvk->d3d9_render_states)) {
            dxvk->d3d9_render_state_valid[state] = false;
        }
        VMVGA_TRACE_LOCAL(
            VMVGA_TRACE_3D,
            "D3D9-SETRENDERSTATE fail stage=call state=%u "
            "value=0x%08x hr=0x%08x",
            state, value, (uint32_t)result);
        return false;
    }

    if (state < G_N_ELEMENTS(dxvk->d3d9_render_states)) {
        dxvk->d3d9_render_states[state] = value;
        dxvk->d3d9_render_state_valid[state] = true;
    }
    return true;
#else
    (void)dxvk;
    (void)state;
    (void)value;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_texture(VMSVGA3DDxvk *dxvk, uint32_t stage,
                               VMSVGA3DDxvkSurface *surface)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetTexture set_texture = NULL;
    void *texture = NULL;
    int slot;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return false;
    }

    if (surface != NULL) {
        if (!surface->d3d9_resident || surface->d3d9_resource == NULL ||
            (surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_TEXTURE &&
             surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_CUBE_TEXTURE &&
             surface->d3d9_resource_type != VMSVGA3D_D3D9_HOST_RESOURCE_VOLUME_TEXTURE)) {
            return false;
        }
        texture = surface->d3d9_resource;
    }

    slot = vmsvga3d_dxvk_d3d9_sampler_slot(stage);
    if (vmsvga3d_dxvk_state_cache_enabled() && slot >= 0 &&
        dxvk->d3d9_bound_texture_valid[slot] &&
        dxvk->d3d9_bound_textures[slot] == texture) {
        dxvk->d3d9_bound_texture_surfaces[slot] = surface;
        dxvk->state_cache_stats.tex_hit++;
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_TEXTURE,
            &set_texture, sizeof(set_texture))) {
        return false;
    }

    dxvk->state_cache_stats.tex_miss++;
    result = set_texture(dxvk->d3d9_device, stage, texture);

    if (vmsvga3d_dxvk_succeeded(result)) {
        if (slot >= 0) {
            dxvk->d3d9_bound_textures[slot] = texture;
            dxvk->d3d9_bound_texture_surfaces[slot] = surface;
            dxvk->d3d9_bound_texture_valid[slot] = true;
        }
        return true;
    }
    if (slot >= 0) {
        dxvk->d3d9_bound_texture_surfaces[slot] = NULL;
        dxvk->d3d9_bound_texture_valid[slot] = false;
    }
    return false;
#else
    (void)dxvk;
    (void)stage;
    (void)surface;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_texture_stage_state(VMSVGA3DDxvk *dxvk,
                                           uint32_t stage, uint32_t state,
                                           uint32_t value)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetTextureStageState set_state = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return false;
    }
    if (vmsvga3d_dxvk_state_cache_enabled() &&
        stage < G_N_ELEMENTS(dxvk->d3d9_tss_values) &&
        state < G_N_ELEMENTS(dxvk->d3d9_tss_values[0]) &&
        dxvk->d3d9_tss_valid[stage][state] &&
        dxvk->d3d9_tss_values[stage][state] == value) {
        dxvk->state_cache_stats.tss_hit++;
        return true;
    }
    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_TEXTURE_STAGE_STATE,
            &set_state, sizeof(set_state))) {
        return false;
    }

    dxvk->state_cache_stats.tss_miss++;
    result = set_state(dxvk->d3d9_device, stage, state, value);

    if (vmsvga3d_dxvk_succeeded(result)) {
        if (stage < G_N_ELEMENTS(dxvk->d3d9_tss_values) &&
            state < G_N_ELEMENTS(dxvk->d3d9_tss_values[0])) {
            dxvk->d3d9_tss_values[stage][state] = value;
            dxvk->d3d9_tss_valid[stage][state] = true;
        }
        return true;
    }
    if (stage < G_N_ELEMENTS(dxvk->d3d9_tss_values) &&
        state < G_N_ELEMENTS(dxvk->d3d9_tss_values[0])) {
        dxvk->d3d9_tss_valid[stage][state] = false;
    }
    return false;
#else
    (void)dxvk;
    (void)stage;
    (void)state;
    (void)value;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_sampler_state(VMSVGA3DDxvk *dxvk, uint32_t sampler,
                                     uint32_t state, uint32_t value)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetSamplerState set_state = NULL;
    int slot;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return false;
    }
    slot = vmsvga3d_dxvk_d3d9_sampler_slot(sampler);
    if (vmsvga3d_dxvk_state_cache_enabled() && slot >= 0 &&
        state < G_N_ELEMENTS(dxvk->d3d9_sampler_states[0]) &&
        dxvk->d3d9_sampler_state_valid[slot][state] &&
        dxvk->d3d9_sampler_states[slot][state] == value) {
        dxvk->state_cache_stats.samp_hit++;
        return true;
    }
    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_SAMPLER_STATE,
            &set_state, sizeof(set_state))) {
        return false;
    }

    dxvk->state_cache_stats.samp_miss++;
    result = set_state(dxvk->d3d9_device, sampler, state, value);

    if (vmsvga3d_dxvk_succeeded(result)) {
        if (slot >= 0 && state < G_N_ELEMENTS(dxvk->d3d9_sampler_states[0])) {
            dxvk->d3d9_sampler_states[slot][state] = value;
            dxvk->d3d9_sampler_state_valid[slot][state] = true;
        }
        return true;
    }
    if (slot >= 0 && state < G_N_ELEMENTS(dxvk->d3d9_sampler_states[0])) {
        dxvk->d3d9_sampler_state_valid[slot][state] = false;
    }
    return false;
#else
    (void)dxvk;
    (void)sampler;
    (void)state;
    (void)value;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_transform(VMSVGA3DDxvk *dxvk, uint32_t type,
                                 const float matrix[16])
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetTransform set_transform = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || matrix == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_TRANSFORM,
            &set_transform, sizeof(set_transform))) {
        return false;
    }

    result = set_transform(dxvk->d3d9_device, type, matrix);

    return vmsvga3d_dxvk_succeeded(result);
#else
    (void)dxvk;
    (void)type;
    (void)matrix;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_viewport(
    VMSVGA3DDxvk *dxvk, const struct vmsvga3d_d3d9_viewport_s *viewport)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetViewport set_viewport = NULL;
    int32_t result;

    QEMU_BUILD_BUG_ON(sizeof(VMSVGA3DD3D9Viewport) != 24);
    if (!vmsvga3d_dxvk_ready(dxvk) || viewport == NULL) {
        return false;
    }
    if (vmsvga3d_dxvk_state_cache_enabled() &&
        dxvk->d3d9_cached_viewport_valid &&
        memcmp(&dxvk->d3d9_cached_viewport, viewport, sizeof(*viewport)) == 0) {
        dxvk->state_cache_stats.vp_sc_hit++;
        return true;
    }
    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VIEWPORT,
            &set_viewport, sizeof(set_viewport))) {
        return false;
    }

    dxvk->state_cache_stats.vp_sc_miss++;
    result = set_viewport(dxvk->d3d9_device, viewport);

    if (vmsvga3d_dxvk_succeeded(result)) {
        dxvk->d3d9_cached_viewport = *viewport;
        dxvk->d3d9_cached_viewport_valid = true;
        return true;
    }
    dxvk->d3d9_cached_viewport_valid = false;
    return false;
#else
    (void)dxvk;
    (void)viewport;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_scissor(
    VMSVGA3DDxvk *dxvk, const struct vmsvga3d_d3d9_rect_s *rect)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetScissorRect set_scissor = NULL;
    int32_t result;

    QEMU_BUILD_BUG_ON(sizeof(VMSVGA3DD3D9Rect) != 16);
    if (!vmsvga3d_dxvk_ready(dxvk) || rect == NULL) {
        return false;
    }
    if (vmsvga3d_dxvk_state_cache_enabled() &&
        dxvk->d3d9_cached_scissor_valid &&
        memcmp(&dxvk->d3d9_cached_scissor, rect, sizeof(*rect)) == 0) {
        dxvk->state_cache_stats.vp_sc_hit++;
        return true;
    }
    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_SCISSOR_RECT,
            &set_scissor, sizeof(set_scissor))) {
        return false;
    }

    dxvk->state_cache_stats.vp_sc_miss++;
    result = set_scissor(dxvk->d3d9_device, rect);

    if (vmsvga3d_dxvk_succeeded(result)) {
        dxvk->d3d9_cached_scissor = *rect;
        dxvk->d3d9_cached_scissor_valid = true;
        return true;
    }
    dxvk->d3d9_cached_scissor_valid = false;
    return false;
#else
    (void)dxvk;
    (void)rect;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_material(
    VMSVGA3DDxvk *dxvk, const struct vmsvga3d_d3d9_material_s *material)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetMaterial set_material = NULL;
    int32_t result;

    QEMU_BUILD_BUG_ON(sizeof(VMSVGA3DD3D9Material) != 68);
    if (!vmsvga3d_dxvk_ready(dxvk) || material == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_MATERIAL,
            &set_material, sizeof(set_material))) {
        return false;
    }

    result = set_material(dxvk->d3d9_device, material);

    return vmsvga3d_dxvk_succeeded(result);
#else
    (void)dxvk;
    (void)material;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_light(
    VMSVGA3DDxvk *dxvk, uint32_t index,
    const struct vmsvga3d_d3d9_light_s *light)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetLight set_light = NULL;
    int32_t result;

    QEMU_BUILD_BUG_ON(sizeof(VMSVGA3DD3D9Light) != 104);
    if (!vmsvga3d_dxvk_ready(dxvk) || light == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_LIGHT,
            &set_light, sizeof(set_light))) {
        return false;
    }

    result = set_light(dxvk->d3d9_device, index, light);

    return vmsvga3d_dxvk_succeeded(result);
#else
    (void)dxvk;
    (void)index;
    (void)light;
    return false;
#endif
}

bool vmsvga3d_dxvk_light_enable(VMSVGA3DDxvk *dxvk, uint32_t index,
                                bool enabled)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkLightEnable light_enable = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_LIGHT_ENABLE,
            &light_enable, sizeof(light_enable))) {
        return false;
    }

    result = light_enable(dxvk->d3d9_device, index, enabled ? 1 : 0);

    return vmsvga3d_dxvk_succeeded(result);
#else
    (void)dxvk;
    (void)index;
    (void)enabled;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_clip_plane(VMSVGA3DDxvk *dxvk, uint32_t index,
                                  const float plane[4])
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetClipPlane set_clip_plane = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || plane == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_CLIP_PLANE,
            &set_clip_plane, sizeof(set_clip_plane))) {
        return false;
    }

    result = set_clip_plane(dxvk->d3d9_device, index, plane);

    return vmsvga3d_dxvk_succeeded(result);
#else
    (void)dxvk;
    (void)index;
    (void)plane;
    return false;
#endif
}

#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
/* Aero: Windows' DWM keeps destroying and re-defining byte-identical shaders
 * (the shader ids climb, the code does not change).  Each re-definition used
 * to cost a full DXVK/MoltenVK compile on QEMU's main loop, which is where
 * the multi-second display freezes came from.  VMVGA_SHADER_CACHE=1 keeps
 * one native shader per (stage, bytecode) and hands out extra references. */
static GHashTable *vmsvga3d_shader_cache;

static bool vmsvga3d_shader_cache_enabled(void)
{
    static int enabled = -1;

    if (enabled < 0) {
        enabled = g_strcmp0(getenv("VMVGA_SHADER_CACHE"), "1") == 0;
    }
    return enabled;
}

static GBytes *vmsvga3d_shader_cache_key(uint32_t stage,
                                         const uint32_t *bytecode)
{
    size_t words = 1;
    GByteArray *key;

    /* SM1-3 token stream: version token, ..., D3DSIO_END (0x0000FFFF). */
    while (words < 65536 && bytecode[words] != 0x0000FFFFu) {
        words++;
    }
    if (words >= 65536) {
        return NULL;
    }
    words++;

    key = g_byte_array_sized_new(sizeof(stage) + words * sizeof(uint32_t));
    g_byte_array_append(key, (const guint8 *)&stage, sizeof(stage));
    g_byte_array_append(key, (const guint8 *)bytecode,
                        words * sizeof(uint32_t));
    return g_byte_array_free_to_bytes(key);
}

static void vmsvga3d_shader_cache_value_free(gpointer shader)
{
    vmsvga3d_dxvk_release(shader, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
}

static void vmsvga3d_shader_cache_flush(void)
{
    if (vmsvga3d_shader_cache != NULL) {
        g_hash_table_destroy(vmsvga3d_shader_cache);
        vmsvga3d_shader_cache = NULL;
    }
}
#endif

void *vmsvga3d_dxvk_shader_create(VMSVGA3DDxvk *dxvk, uint32_t stage,
                                  const uint32_t *bytecode)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkCreateShader create_shader = NULL;
    uint32_t method;
    void *shader = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) || bytecode == NULL) {
        return NULL;
    }

    if (stage == VMSVGA3D_D3D9_SHADER_STAGE_VERTEX) {
        method = VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_VERTEX_SHADER;
    } else if (stage == VMSVGA3D_D3D9_SHADER_STAGE_PIXEL) {
        method = VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_PIXEL_SHADER;
    } else {
        return NULL;
    }

    if (!vmsvga3d_dxvk_get_method(dxvk->d3d9_device, method, &create_shader,
                                   sizeof(create_shader))) {
        return NULL;
    }

    {
        g_autoptr(GBytes) key = NULL;
        int64_t t0;

        if (vmsvga3d_shader_cache_enabled() &&
            (key = vmsvga3d_shader_cache_key(stage, bytecode)) != NULL) {
            void *cached;

            if (vmsvga3d_shader_cache == NULL) {
                vmsvga3d_shader_cache = g_hash_table_new_full(
                    g_bytes_hash, g_bytes_equal,
                    (GDestroyNotify)g_bytes_unref,
                    vmsvga3d_shader_cache_value_free);
            }
            cached = g_hash_table_lookup(vmsvga3d_shader_cache, key);
            if (cached != NULL &&
                vmsvga3d_dxvk_addref(cached, VMSVGA3D_DXVK_IUNKNOWN_ADDREF)) {
                return cached;
            }
        }

        t0 = g_get_monotonic_time();
        result = create_shader(dxvk->d3d9_device, bytecode, &shader);
        t0 = g_get_monotonic_time() - t0;
        if (t0 >= 5000) {
            fprintf(stderr, "AERO-SHADER-CREATE stage=%u %" PRId64 " ms\n",
                    stage, t0 / 1000);
        }

        if (!vmsvga3d_dxvk_succeeded(result) || shader == NULL) {
            return NULL;
        }

        /* The cache owns one reference; the caller gets its own. */
        if (key != NULL &&
            vmsvga3d_dxvk_addref(shader, VMSVGA3D_DXVK_IUNKNOWN_ADDREF)) {
            g_hash_table_insert(vmsvga3d_shader_cache,
                                g_bytes_ref(key), shader);
        }
        return shader;
    }
#else
    (void)dxvk;
    (void)stage;
    (void)bytecode;
    return NULL;
#endif
}

void vmsvga3d_dxvk_shader_destroy(void *shader)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    vmsvga3d_dxvk_release(shader, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
#else
    (void)shader;
#endif
}

bool vmsvga3d_dxvk_shader_bind(VMSVGA3DDxvk *dxvk, uint32_t stage,
                               void *shader)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetShader set_shader = NULL;
    uint32_t method;
    uint32_t idx;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return false;
    }

    if (stage == VMSVGA3D_D3D9_SHADER_STAGE_VERTEX) {
        method = VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VERTEX_SHADER;
        idx = 0u;
    } else if (stage == VMSVGA3D_D3D9_SHADER_STAGE_PIXEL) {
        method = VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_PIXEL_SHADER;
        idx = 1u;
    } else {
        return false;
    }

    if (vmsvga3d_dxvk_state_cache_enabled() &&
        dxvk->d3d9_bound_shader_valid[idx] &&
        dxvk->d3d9_bound_shaders[idx] == shader) {
        dxvk->state_cache_stats.shader_hit++;
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(dxvk->d3d9_device, method, &set_shader,
                                   sizeof(set_shader))) {
        return false;
    }

    dxvk->state_cache_stats.shader_miss++;
    result = set_shader(dxvk->d3d9_device, shader);

    if (vmsvga3d_dxvk_succeeded(result)) {
        dxvk->d3d9_bound_shaders[idx] = shader;
        dxvk->d3d9_bound_shader_valid[idx] = true;
        /* Binding a different shader applies its inline `def` constants;
         * invalidate the native constant shadow cache for this stage. */
        memset(dxvk->d3d9_const_f_valid[idx], 0,
               sizeof(dxvk->d3d9_const_f_valid[idx]));
        memset(dxvk->d3d9_const_i_valid[idx], 0,
               sizeof(dxvk->d3d9_const_i_valid[idx]));
        memset(dxvk->d3d9_const_b_valid[idx], 0,
               sizeof(dxvk->d3d9_const_b_valid[idx]));
        return true;
    }
    dxvk->d3d9_bound_shader_valid[idx] = false;
    return false;
#else
    (void)dxvk;
    (void)stage;
    (void)shader;
    return false;
#endif
}

bool vmsvga3d_dxvk_shader_constants_range(VMSVGA3DDxvk *dxvk, uint32_t target,
                                          uint32_t start_reg, uint32_t count,
                                          const uint32_t (*values)[4])
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkComFunction entry;
    uint32_t method;
    uint32_t stage_idx;
    bool use_cache = vmsvga3d_dxvk_state_cache_enabled();

    if (!vmsvga3d_dxvk_ready(dxvk) || (count != 0 && values == NULL)) {
        return false;
    }
    if (count == 0) {
        return true;
    }

    switch (target) {
    case VMSVGA3D_D3D9_CONST_TARGET_VS_FLOAT:
        method = VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VERTEX_SHADER_CONSTANT_F;
        stage_idx = 0u;
        break;
    case VMSVGA3D_D3D9_CONST_TARGET_VS_INT:
        method = VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VERTEX_SHADER_CONSTANT_I;
        stage_idx = 0u;
        break;
    case VMSVGA3D_D3D9_CONST_TARGET_VS_BOOL:
        method = VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VERTEX_SHADER_CONSTANT_B;
        stage_idx = 0u;
        break;
    case VMSVGA3D_D3D9_CONST_TARGET_PS_FLOAT:
        method = VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_PIXEL_SHADER_CONSTANT_F;
        stage_idx = 1u;
        break;
    case VMSVGA3D_D3D9_CONST_TARGET_PS_INT:
        method = VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_PIXEL_SHADER_CONSTANT_I;
        stage_idx = 1u;
        break;
    case VMSVGA3D_D3D9_CONST_TARGET_PS_BOOL:
        method = VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_PIXEL_SHADER_CONSTANT_B;
        stage_idx = 1u;
        break;
    default:
        return false;
    }

    entry = vmsvga3d_dxvk_vtable_entry(dxvk->d3d9_device, method);
    if (entry == NULL) {
        return false;
    }

    if (target == VMSVGA3D_D3D9_CONST_TARGET_VS_BOOL ||
        target == VMSVGA3D_D3D9_CONST_TARGET_PS_BOOL) {
        VMSVGA3DDxvkSetShaderConstantB set_constant = NULL;
        int32_t packed[16];
        uint32_t i = 0;

        memcpy(&set_constant, &entry, sizeof(set_constant));
        while (i < count) {
            uint32_t reg = start_reg + i;
            int32_t bval = values[i][0] != 0 ? 1 : 0;
            if (use_cache && reg < 16u &&
                dxvk->d3d9_const_b_valid[stage_idx][reg] &&
                dxvk->d3d9_const_b[stage_idx][reg] == bval) {
                dxvk->state_cache_stats.const_hit++;
                i++;
                continue;
            }
            uint32_t run_start = i;
            uint32_t run_len = 0;
            while (i < count && run_len < G_N_ELEMENTS(packed)) {
                uint32_t r = start_reg + i;
                int32_t v = values[i][0] != 0 ? 1 : 0;
                if (use_cache && r < 16u &&
                    dxvk->d3d9_const_b_valid[stage_idx][r] &&
                    dxvk->d3d9_const_b[stage_idx][r] == v) {
                    break;
                }
                packed[run_len++] = v;
                i++;
            }
            dxvk->state_cache_stats.const_miss += run_len;
            dxvk->state_cache_stats.const_batches++;
            if (!vmsvga3d_dxvk_succeeded(
                    set_constant(dxvk->d3d9_device, start_reg + run_start,
                                 packed, run_len))) {
                return false;
            }
            for (uint32_t k = 0; k < run_len; k++) {
                uint32_t r = start_reg + run_start + k;
                if (r < 16u) {
                    dxvk->d3d9_const_b[stage_idx][r] = packed[k];
                    dxvk->d3d9_const_b_valid[stage_idx][r] = true;
                }
            }
        }
        return true;
    } else if (target == VMSVGA3D_D3D9_CONST_TARGET_VS_INT ||
               target == VMSVGA3D_D3D9_CONST_TARGET_PS_INT) {
        VMSVGA3DDxvkSetShaderConstantI set_constant = NULL;
        int32_t packed[16 * 4];
        uint32_t i = 0;

        memcpy(&set_constant, &entry, sizeof(set_constant));
        while (i < count) {
            uint32_t reg = start_reg + i;
            if (use_cache && reg < 16u &&
                dxvk->d3d9_const_i_valid[stage_idx][reg] &&
                memcmp(dxvk->d3d9_const_i[stage_idx][reg], values[i], 16u) == 0) {
                dxvk->state_cache_stats.const_hit++;
                i++;
                continue;
            }
            uint32_t run_start = i;
            uint32_t run_len = 0;
            while (i < count && run_len < 16u) {
                uint32_t r = start_reg + i;
                if (use_cache && r < 16u &&
                    dxvk->d3d9_const_i_valid[stage_idx][r] &&
                    memcmp(dxvk->d3d9_const_i[stage_idx][r], values[i], 16u) == 0) {
                    break;
                }
                memcpy(&packed[run_len * 4u], values[i], 16u);
                run_len++;
                i++;
            }
            dxvk->state_cache_stats.const_miss += run_len;
            dxvk->state_cache_stats.const_batches++;
            if (!vmsvga3d_dxvk_succeeded(
                    set_constant(dxvk->d3d9_device, start_reg + run_start,
                                 packed, run_len))) {
                return false;
            }
            for (uint32_t k = 0; k < run_len; k++) {
                uint32_t r = start_reg + run_start + k;
                if (r < 16u) {
                    memcpy(dxvk->d3d9_const_i[stage_idx][r],
                           values[run_start + k], 16u);
                    dxvk->d3d9_const_i_valid[stage_idx][r] = true;
                }
            }
        }
        return true;
    } else {
        VMSVGA3DDxvkSetShaderConstantF set_constant = NULL;
        float packed[64 * 4];
        uint32_t i = 0;

        memcpy(&set_constant, &entry, sizeof(set_constant));
        while (i < count) {
            uint32_t reg = start_reg + i;
            if (use_cache && reg < 256u &&
                dxvk->d3d9_const_f_valid[stage_idx][reg] &&
                memcmp(dxvk->d3d9_const_f[stage_idx][reg], values[i], 16u) == 0) {
                dxvk->state_cache_stats.const_hit++;
                i++;
                continue;
            }
            uint32_t run_start = i;
            uint32_t run_len = 0;
            while (i < count && run_len < 64u) {
                uint32_t r = start_reg + i;
                if (use_cache && r < 256u &&
                    dxvk->d3d9_const_f_valid[stage_idx][r] &&
                    memcmp(dxvk->d3d9_const_f[stage_idx][r], values[i], 16u) == 0) {
                    break;
                }
                memcpy(&packed[run_len * 4u], values[i], 16u);
                run_len++;
                i++;
            }
            dxvk->state_cache_stats.const_miss += run_len;
            dxvk->state_cache_stats.const_batches++;
            if (!vmsvga3d_dxvk_succeeded(
                    set_constant(dxvk->d3d9_device, start_reg + run_start,
                                 packed, run_len))) {
                return false;
            }
            for (uint32_t k = 0; k < run_len; k++) {
                uint32_t r = start_reg + run_start + k;
                if (r < 256u) {
                    memcpy(dxvk->d3d9_const_f[stage_idx][r],
                           values[run_start + k], 16u);
                    dxvk->d3d9_const_f_valid[stage_idx][r] = true;
                }
            }
        }
        return true;
    }
#else
    (void)dxvk; (void)target; (void)start_reg; (void)count; (void)values;
    return false;
#endif
}

bool vmsvga3d_dxvk_shader_constant(VMSVGA3DDxvk *dxvk, uint32_t target,
                                   uint32_t reg, const uint32_t values[4])
{
    if (values == NULL) {
        return false;
    }
    return vmsvga3d_dxvk_shader_constants_range(
        dxvk, target, reg, 1u, (const uint32_t (*)[4])values);
}

static bool vmsvga3d_dxvk_vertex_declaration_key(
    const VMSVGA3DD3D9VertexElement *elements,
    VMSVGA3DDxvkD3D9VertexDeclarationKey *key)
{
    uint32_t i;

    if (elements == NULL || key == NULL) {
        return false;
    }

    memset(key, 0, sizeof(*key));
    for (i = 0; i <= SVGA3D_MAX_VERTEX_ARRAYS; i++) {
        key->elements[i] = elements[i];
        if (elements[i].stream == VMSVGA3D_D3D9_DECL_END_STREAM) {
            key->element_count = i + 1;
            return true;
        }
    }

    return false;
}

static guint vmsvga3d_dxvk_vertex_declaration_hash(gconstpointer data)
{
    const VMSVGA3DDxvkD3D9VertexDeclarationKey *key = data;
    const uint8_t *bytes = (const uint8_t *)key->elements;
    uint32_t byte_count = key->element_count * sizeof(key->elements[0]);
    guint hash = UINT32_C(2166136261) ^ key->element_count;
    uint32_t i;

    for (i = 0; i < byte_count; i++) {
        hash ^= bytes[i];
        hash *= UINT32_C(16777619);
    }

    return hash;
}

static gboolean vmsvga3d_dxvk_vertex_declaration_equal(gconstpointer a,
                                                         gconstpointer b)
{
    const VMSVGA3DDxvkD3D9VertexDeclarationKey *key_a = a;
    const VMSVGA3DDxvkD3D9VertexDeclarationKey *key_b = b;

    return key_a->element_count == key_b->element_count &&
           memcmp(key_a->elements, key_b->elements,
                  key_a->element_count * sizeof(key_a->elements[0])) == 0;
}

static void vmsvga3d_dxvk_vertex_declaration_cache_value_destroy(
    gpointer declaration)
{
    vmsvga3d_dxvk_vertex_declaration_destroy(declaration);
}

void *vmsvga3d_dxvk_vertex_declaration_create(
    VMSVGA3DDxvk *dxvk,
    const struct vmsvga3d_d3d9_vertex_element_s *elements)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkCreateVertexDeclaration create_declaration = NULL;
    void *declaration = NULL;
    int32_t result;

    QEMU_BUILD_BUG_ON(sizeof(VMSVGA3DD3D9VertexElement) != 8);
    if (!vmsvga3d_dxvk_ready(dxvk) || elements == NULL ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_CREATE_VERTEX_DECLARATION,
            &create_declaration, sizeof(create_declaration))) {
        return NULL;
    }

    result = create_declaration(dxvk->d3d9_device, elements, &declaration);

    return vmsvga3d_dxvk_succeeded(result) ? declaration : NULL;
#else
    (void)dxvk;
    (void)elements;
    return NULL;
#endif
}

void *vmsvga3d_dxvk_vertex_declaration_get_cached(
    VMSVGA3DDxvk *dxvk,
    const struct vmsvga3d_d3d9_vertex_element_s *elements)
{
    VMSVGA3DDxvkD3D9VertexDeclarationKey lookup_key;
    VMSVGA3DDxvkD3D9VertexDeclarationKey *stored_key;
    void *declaration;

    if (!vmsvga3d_dxvk_ready(dxvk) ||
        !vmsvga3d_dxvk_vertex_declaration_key(elements, &lookup_key)) {
        return NULL;
    }

    if (dxvk->d3d9_vertex_declarations == NULL) {
        dxvk->d3d9_vertex_declarations = g_hash_table_new_full(
            vmsvga3d_dxvk_vertex_declaration_hash,
            vmsvga3d_dxvk_vertex_declaration_equal, g_free,
            vmsvga3d_dxvk_vertex_declaration_cache_value_destroy);
    } else {
        declaration = g_hash_table_lookup(dxvk->d3d9_vertex_declarations,
                                          &lookup_key);
        if (declaration != NULL) {
            return declaration;
        }
    }

    if (g_hash_table_size(dxvk->d3d9_vertex_declarations) >=
        VMSVGA3D_DXVK_D3D9_VERTEX_DECL_CACHE_LIMIT) {
        g_hash_table_remove_all(dxvk->d3d9_vertex_declarations);
    }

    declaration = vmsvga3d_dxvk_vertex_declaration_create(dxvk, elements);
    if (declaration == NULL) {
        return NULL;
    }

    stored_key = g_try_new(VMSVGA3DDxvkD3D9VertexDeclarationKey, 1);
    if (stored_key == NULL) {
        vmsvga3d_dxvk_vertex_declaration_destroy(declaration);
        return NULL;
    }
    *stored_key = lookup_key;
    g_hash_table_insert(dxvk->d3d9_vertex_declarations, stored_key, declaration);

    return declaration;
}

void vmsvga3d_dxvk_vertex_declaration_destroy(void *declaration)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    vmsvga3d_dxvk_release(declaration,
                          VMSVGA3D_DXVK_IDIRECT3DDEVICE9_RELEASE);
#else
    (void)declaration;
#endif
}

bool vmsvga3d_dxvk_vertex_declaration_bind(VMSVGA3DDxvk *dxvk,
                                           void *declaration)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetVertexDeclaration set_declaration = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return false;
    }
    if (dxvk->d3d9_bound_vertex_declaration_valid &&
        dxvk->d3d9_bound_vertex_declaration == declaration) {
        return true;
    }
    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_VERTEX_DECLARATION,
            &set_declaration, sizeof(set_declaration))) {
        return false;
    }

    result = set_declaration(dxvk->d3d9_device, declaration);
    if (vmsvga3d_dxvk_succeeded(result)) {
        dxvk->d3d9_bound_vertex_declaration = declaration;
        dxvk->d3d9_bound_vertex_declaration_valid = true;
        return true;
    }

    dxvk->d3d9_bound_vertex_declaration = NULL;
    dxvk->d3d9_bound_vertex_declaration_valid = false;
    return false;
#else
    (void)dxvk;
    (void)declaration;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_stream_source(VMSVGA3DDxvk *dxvk, uint32_t stream,
                                     VMSVGA3DDxvkSurface *surface,
                                     uint32_t offset, uint32_t stride)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetStreamSource set_stream = NULL;
    void *buffer = NULL;
    bool cacheable;
    bool success;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return false;
    }

    if (surface != NULL) {
        if (!surface->d3d9_resident || surface->d3d9_resource == NULL ||
            surface->d3d9_resource_type !=
                VMSVGA3D_D3D9_HOST_RESOURCE_VERTEX_BUFFER) {
            return false;
        }
        buffer = surface->d3d9_resource;
    }

    cacheable = stream < G_N_ELEMENTS(dxvk->d3d9_bound_stream_sources);
    if (cacheable && dxvk->d3d9_bound_stream_source_valid[stream] &&
        dxvk->d3d9_bound_stream_sources[stream] == buffer &&
        dxvk->d3d9_bound_stream_offsets[stream] == offset &&
        dxvk->d3d9_bound_stream_strides[stream] == stride) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_STREAM_SOURCE,
            &set_stream, sizeof(set_stream))) {
        return false;
    }

    result = set_stream(dxvk->d3d9_device, stream, buffer, offset, stride);
    success = vmsvga3d_dxvk_succeeded(result);

    if (cacheable) {
        if (success) {
            dxvk->d3d9_bound_stream_sources[stream] = buffer;
            dxvk->d3d9_bound_stream_offsets[stream] = offset;
            dxvk->d3d9_bound_stream_strides[stream] = stride;
            dxvk->d3d9_bound_stream_source_valid[stream] = true;
        } else {
            dxvk->d3d9_bound_stream_source_valid[stream] = false;
        }
    }

    return success;
#else
    (void)dxvk;
    (void)stream;
    (void)surface;
    (void)offset;
    (void)stride;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_stream_frequency(VMSVGA3DDxvk *dxvk,
                                        uint32_t stream,
                                        uint32_t frequency)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetStreamSourceFreq set_frequency = NULL;
    bool cacheable;
    bool success;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return false;
    }

    cacheable = stream < G_N_ELEMENTS(dxvk->d3d9_bound_stream_frequencies);
    if (cacheable && dxvk->d3d9_bound_stream_frequency_valid[stream] &&
        dxvk->d3d9_bound_stream_frequencies[stream] == frequency) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_STREAM_SOURCE_FREQ,
            &set_frequency, sizeof(set_frequency))) {
        return false;
    }

    result = set_frequency(dxvk->d3d9_device, stream, frequency);
    success = vmsvga3d_dxvk_succeeded(result);

    if (cacheable) {
        if (success) {
            dxvk->d3d9_bound_stream_frequencies[stream] = frequency;
            dxvk->d3d9_bound_stream_frequency_valid[stream] = true;
        } else {
            dxvk->d3d9_bound_stream_frequency_valid[stream] = false;
        }
    }

    return success;
#else
    (void)dxvk;
    (void)stream;
    (void)frequency;
    return false;
#endif
}

bool vmsvga3d_dxvk_set_indices(VMSVGA3DDxvk *dxvk,
                               VMSVGA3DDxvkSurface *surface)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkSetIndices set_indices = NULL;
    void *buffer = NULL;
    bool success;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk)) {
        return false;
    }

    if (surface != NULL) {
        if (!surface->d3d9_resident || surface->d3d9_resource == NULL ||
            surface->d3d9_resource_type !=
                VMSVGA3D_D3D9_HOST_RESOURCE_INDEX_BUFFER) {
            return false;
        }
        buffer = surface->d3d9_resource;
    }

    if (dxvk->d3d9_bound_index_buffer_valid &&
        dxvk->d3d9_bound_index_buffer == buffer) {
        return true;
    }

    if (!vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_SET_INDICES,
            &set_indices, sizeof(set_indices))) {
        return false;
    }

    result = set_indices(dxvk->d3d9_device, buffer);
    success = vmsvga3d_dxvk_succeeded(result);

    if (success) {
        dxvk->d3d9_bound_index_buffer = buffer;
        dxvk->d3d9_bound_index_buffer_valid = true;
    } else {
        dxvk->d3d9_bound_index_buffer_valid = false;
    }

    return success;
#else
    (void)dxvk;
    (void)surface;
    return false;
#endif
}

bool vmsvga3d_dxvk_begin_scene(VMSVGA3DDxvk *dxvk)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkBeginScene begin_scene = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_BEGIN_SCENE,
            &begin_scene, sizeof(begin_scene))) {
        return false;
    }

    result = begin_scene(dxvk->d3d9_device);

    return vmsvga3d_dxvk_succeeded(result);
#else
    (void)dxvk;
    return false;
#endif
}

bool vmsvga3d_dxvk_end_scene(VMSVGA3DDxvk *dxvk)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkEndScene end_scene = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_END_SCENE,
            &end_scene, sizeof(end_scene))) {
        return false;
    }

    result = end_scene(dxvk->d3d9_device);

    return vmsvga3d_dxvk_succeeded(result);
#else
    (void)dxvk;
    return false;
#endif
}

bool vmsvga3d_dxvk_draw_primitive(VMSVGA3DDxvk *dxvk,
                                  uint32_t primitive_type,
                                  uint32_t start_vertex,
                                  uint32_t primitive_count)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkDrawPrimitive draw = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device, VMSVGA3D_DXVK_IDIRECT3DDEVICE9_DRAW_PRIMITIVE,
            &draw, sizeof(draw))) {
        return false;
    }

    vmsvga3d_dxvk_d3d9_sync_bound_before_draw(dxvk);
    result = draw(dxvk->d3d9_device, primitive_type, start_vertex, primitive_count);

    if (vmsvga3d_dxvk_succeeded(result)) {
        vmsvga3d_dxvk_d3d9_mark_bound_targets_dirty(dxvk);
        return true;
    }
    return false;
#else
    (void)dxvk;
    (void)primitive_type;
    (void)start_vertex;
    (void)primitive_count;
    return false;
#endif
}

bool vmsvga3d_dxvk_draw_indexed_primitive(
    VMSVGA3DDxvk *dxvk, uint32_t primitive_type, int32_t base_vertex_index,
    uint32_t min_vertex_index, uint32_t num_vertices, uint32_t start_index,
    uint32_t primitive_count)
{
#if (defined(CONFIG_LINUX) && defined(__ELF__)) || defined(__APPLE__)
    VMSVGA3DDxvkDrawIndexedPrimitive draw = NULL;
    int32_t result;

    if (!vmsvga3d_dxvk_ready(dxvk) ||
        !vmsvga3d_dxvk_get_method(
            dxvk->d3d9_device,
            VMSVGA3D_DXVK_IDIRECT3DDEVICE9_DRAW_INDEXED_PRIMITIVE,
            &draw, sizeof(draw))) {
        return false;
    }

    vmsvga3d_dxvk_d3d9_sync_bound_before_draw(dxvk);
    result = draw(dxvk->d3d9_device, primitive_type, base_vertex_index,
                  min_vertex_index, num_vertices, start_index,
                  primitive_count);

    if (vmsvga3d_dxvk_succeeded(result)) {
        vmsvga3d_dxvk_d3d9_mark_bound_targets_dirty(dxvk);
        return true;
    }
    return false;
#else
    (void)dxvk;
    (void)primitive_type;
    (void)base_vertex_index;
    (void)min_vertex_index;
    (void)num_vertices;
    (void)start_index;
    (void)primitive_count;
    return false;
#endif
}
