#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdint.h>
#include <string.h>

static id<MTLDevice> g_aegis_device = nil;
static id<MTLCommandQueue> g_aegis_queue = nil;
static id<MTLLibrary> g_aegis_library = nil;
static id<MTLComputePipelineState> g_ppr_dangling_pso = nil;
static id<MTLComputePipelineState> g_ppr_warp16_pso = nil;

static int aegis_metal_ensure_initialized(const char* msl_source) {
    @synchronized ([NSObject class]) {
        if (g_ppr_warp16_pso != nil && g_ppr_dangling_pso != nil && g_aegis_queue != nil) {
            return 0;
        }
        if (msl_source == NULL) {
            return -1;
        }
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (device == nil) {
            return -2;
        }
        id<MTLCommandQueue> queue = [device newCommandQueue];
        if (queue == nil) {
            return -3;
        }
        NSString* src = [NSString stringWithUTF8String:msl_source];
        if (src == nil) {
            return -4;
        }
        MTLCompileOptions* opts = [[MTLCompileOptions alloc] init];
        NSError* err = nil;
        id<MTLLibrary> lib = [device newLibraryWithSource:src options:opts error:&err];
        if (lib == nil) {
            return -5;
        }
        id<MTLFunction> fn_dangling = [lib newFunctionWithName:@"csr_ppr_dangling_sum"];
        id<MTLFunction> fn_warp16 = [lib newFunctionWithName:@"csr_ppr_warp16"];
        if (fn_dangling == nil || fn_warp16 == nil) {
            return -6;
        }
        id<MTLComputePipelineState> pso_dangling =
            [device newComputePipelineStateWithFunction:fn_dangling error:&err];
        id<MTLComputePipelineState> pso_warp16 =
            [device newComputePipelineStateWithFunction:fn_warp16 error:&err];
        if (pso_dangling == nil || pso_warp16 == nil) {
            return -7;
        }
        g_aegis_device = device;
        g_aegis_queue = queue;
        g_aegis_library = lib;
        g_ppr_dangling_pso = pso_dangling;
        g_ppr_warp16_pso = pso_warp16;
        return 0;
    }
}

int32_t aegis_metal_is_available(const char* msl_source) {
    @autoreleasepool {
        return aegis_metal_ensure_initialized(msl_source) == 0 ? 1 : 0;
    }
}

int32_t aegis_metal_csr_ppr_20iters(
    uint32_t num_nodes,
    uint32_t nnz,
    const uint32_t* row_offsets,
    const uint32_t* col_indices,
    const float* norm_weights,
    const uint8_t* dangling_mask,
    const float* seed_mass,
    float alpha,
    float* out_scores,
    const char* msl_source
) {
    if (num_nodes == 0u || num_nodes == UINT32_MAX || row_offsets == NULL ||
        dangling_mask == NULL || seed_mass == NULL || out_scores == NULL || msl_source == NULL) {
        return -10;
    }
    if (nnz > 0u && (col_indices == NULL || norm_weights == NULL)) {
        return -11;
    }
    @autoreleasepool {
        int init_rc = aegis_metal_ensure_initialized(msl_source);
        if (init_rc != 0) {
            return init_rc;
        }

        const uint64_t tg_size = 256ull;
        const uint64_t rows_per_tg = 16ull;
        uint64_t num_dangle_tgs_u64 = ((uint64_t)num_nodes + tg_size - 1ull) / tg_size;
        if (num_dangle_tgs_u64 == 0ull) {
            num_dangle_tgs_u64 = 1ull;
        }
        if (num_dangle_tgs_u64 > (uint64_t)UINT32_MAX) {
            return -12;
        }
        uint32_t num_dangle_tgs = (uint32_t)num_dangle_tgs_u64;
        uint64_t num_warp_tgs_u64 = ((uint64_t)num_nodes + rows_per_tg - 1ull) / rows_per_tg;
        if (num_warp_tgs_u64 == 0ull) {
            num_warp_tgs_u64 = 1ull;
        }

        const MTLResourceOptions shared = MTLResourceStorageModeShared;
        NSUInteger row_off_bytes = ((NSUInteger)num_nodes + 1u) * sizeof(uint32_t);
        NSUInteger edge_idx_bytes = (NSUInteger)(nnz > 0u ? (uint64_t)nnz : 1ull) * sizeof(uint32_t);
        NSUInteger edge_w_bytes = (NSUInteger)(nnz > 0u ? (uint64_t)nnz : 1ull) * sizeof(float);
        NSUInteger node_f32_bytes = (NSUInteger)num_nodes * sizeof(float);
        NSUInteger node_u8_bytes = (NSUInteger)num_nodes * sizeof(uint8_t);
        NSUInteger partial_bytes = (NSUInteger)num_dangle_tgs_u64 * sizeof(float);

        uint32_t dummy_u32 = 0u;
        float dummy_f32 = 0.0f;

        id<MTLBuffer> buf_row_off = [g_aegis_device newBufferWithBytes:row_offsets length:row_off_bytes options:shared];
        id<MTLBuffer> buf_col_idx = [g_aegis_device newBufferWithBytes:(nnz > 0 ? col_indices : &dummy_u32) length:edge_idx_bytes options:shared];
        id<MTLBuffer> buf_weights = [g_aegis_device newBufferWithBytes:(nnz > 0 ? norm_weights : &dummy_f32) length:edge_w_bytes options:shared];
        id<MTLBuffer> buf_dangle_mask = [g_aegis_device newBufferWithBytes:dangling_mask length:node_u8_bytes options:shared];
        id<MTLBuffer> buf_seed = [g_aegis_device newBufferWithBytes:seed_mass length:node_f32_bytes options:shared];
        id<MTLBuffer> buf_partial = [g_aegis_device newBufferWithLength:partial_bytes options:shared];
        id<MTLBuffer> buf_rank_a = [g_aegis_device newBufferWithBytes:seed_mass length:node_f32_bytes options:shared];
        id<MTLBuffer> buf_rank_b = [g_aegis_device newBufferWithLength:node_f32_bytes options:shared];

        if (!buf_row_off || !buf_col_idx || !buf_weights || !buf_dangle_mask ||
            !buf_seed || !buf_partial || !buf_rank_a || !buf_rank_b) {
            return -12;
        }

        // Single batched command buffer encoding all 20 PageRank iterations so
        // command-buffer commit overhead (~188 us) is paid only once.
        id<MTLCommandBuffer> cmd = [g_aegis_queue commandBuffer];
        if (cmd == nil) {
            return -13;
        }

        MTLSize tg_dims = MTLSizeMake((NSUInteger)tg_size, 1, 1);
        MTLSize dangle_grid = MTLSizeMake((NSUInteger)num_dangle_tgs_u64, 1, 1);
        MTLSize warp_grid = MTLSizeMake((NSUInteger)num_warp_tgs_u64, 1, 1);

        id<MTLBuffer> rank_in = buf_rank_a;
        id<MTLBuffer> rank_out = buf_rank_b;

        for (uint32_t iter = 0u; iter < 20u; ++iter) {
            id<MTLComputeCommandEncoder> enc_dangle = [cmd computeCommandEncoder];
            if (enc_dangle == nil) {
                return -14;
            }
            [enc_dangle setComputePipelineState:g_ppr_dangling_pso];
            [enc_dangle setBuffer:rank_in offset:0 atIndex:0];
            [enc_dangle setBuffer:buf_dangle_mask offset:0 atIndex:1];
            [enc_dangle setBuffer:buf_partial offset:0 atIndex:2];
            [enc_dangle setBytes:&num_nodes length:sizeof(uint32_t) atIndex:3];
            [enc_dangle dispatchThreadgroups:dangle_grid threadsPerThreadgroup:tg_dims];
            [enc_dangle endEncoding];

            id<MTLComputeCommandEncoder> enc_warp = [cmd computeCommandEncoder];
            if (enc_warp == nil) {
                return -15;
            }
            [enc_warp setComputePipelineState:g_ppr_warp16_pso];
            [enc_warp setBuffer:buf_row_off offset:0 atIndex:0];
            [enc_warp setBuffer:buf_col_idx offset:0 atIndex:1];
            [enc_warp setBuffer:buf_weights offset:0 atIndex:2];
            [enc_warp setBuffer:rank_in offset:0 atIndex:3];
            [enc_warp setBuffer:buf_seed offset:0 atIndex:4];
            [enc_warp setBuffer:buf_partial offset:0 atIndex:5];
            [enc_warp setBuffer:rank_out offset:0 atIndex:6];
            [enc_warp setBytes:&num_nodes length:sizeof(uint32_t) atIndex:7];
            [enc_warp setBytes:&num_dangle_tgs length:sizeof(uint32_t) atIndex:8];
            [enc_warp setBytes:&alpha length:sizeof(float) atIndex:9];
            [enc_warp dispatchThreadgroups:warp_grid threadsPerThreadgroup:tg_dims];
            [enc_warp endEncoding];

            id<MTLBuffer> tmp = rank_in;
            rank_in = rank_out;
            rank_out = tmp;
        }

        [cmd commit];
        [cmd waitUntilCompleted];
        if ([cmd status] != MTLCommandBufferStatusCompleted) {
            return -16;
        }

        // After 20 swaps, `rank_in` holds the output of iteration 19 (`buf_rank_a`).
        const void* result_ptr = [rank_in contents];
        if (result_ptr == NULL) {
            return -17;
        }
        memcpy(out_scores, result_ptr, node_f32_bytes);
        return 0;
    }
}
