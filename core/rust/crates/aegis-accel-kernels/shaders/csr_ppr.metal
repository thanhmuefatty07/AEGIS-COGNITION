#include <metal_stdlib>
using namespace metal;

constant uint PPR_TG_SIZE = 256u;
constant uint PPR_WARP_LANES = 16u;

// Reduce dangling probability mass across all nodes with zero outgoing edges.
// Emits one partial float per threadgroup into `partial_dangling` so no
// cross-threadgroup float atomics are required and rounding order is deterministic.
kernel void csr_ppr_dangling_sum(
    device const float* rank          [[buffer(0)]],
    device const uchar* dangling_mask [[buffer(1)]],
    device float* partial_dangling    [[buffer(2)]],
    constant uint& num_nodes          [[buffer(3)]],
    uint gid                          [[thread_position_in_grid]],
    uint tid                          [[thread_position_in_threadgroup]],
    uint tg_id                        [[threadgroup_position_in_grid]])
{
    threadgroup float tg_scratch[PPR_TG_SIZE];
    float local_sum = 0.0f;
    uint grid_stride = PPR_TG_SIZE * ((num_nodes + PPR_TG_SIZE - 1u) / PPR_TG_SIZE);
    for (uint idx = gid; idx < num_nodes; idx += max(grid_stride, 1u)) {
        if (dangling_mask[idx] != 0) {
            local_sum += rank[idx];
        }
    }
    tg_scratch[tid] = local_sum;
    threadgroup_barrier(mem_flags::mem_threadgroup);

    for (uint offset = PPR_TG_SIZE / 2u; offset > 0u; offset >>= 1u) {
        if (tid < offset) {
            tg_scratch[tid] += tg_scratch[tid + offset];
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    if (tid == 0u) {
        partial_dangling[tg_id] = tg_scratch[0];
    }
}

// Coalesced 16-lane sub-warp-per-row Personalized PageRank pull kernel.
// Threadgroup size is 256 threads = 16 rows per threadgroup (2 sub-warps per 32-wide SIMD).
// Sub-warp shuffle XOR with masks {8, 4, 2, 1} keeps reductions isolated within
// each 16-lane row team.
kernel void csr_ppr_warp16(
    device const uint* row_offsets     [[buffer(0)]],
    device const uint* col_indices     [[buffer(1)]],
    device const float* norm_weights   [[buffer(2)]],
    device const float* rank_in        [[buffer(3)]],
    device const float* seed_mass      [[buffer(4)]],
    device const float* partial_dangle [[buffer(5)]],
    device float* rank_out             [[buffer(6)]],
    constant uint& num_nodes           [[buffer(7)]],
    constant uint& num_dangle_groups   [[buffer(8)]],
    constant float& alpha              [[buffer(9)]],
    uint tid                           [[thread_position_in_threadgroup]],
    uint tg_id                         [[threadgroup_position_in_grid]])
{
    threadgroup float tg_dangling;
    if (tid == 0u) {
        float d = 0.0f;
        for (uint i = 0u; i < num_dangle_groups; ++i) {
            d += partial_dangle[i];
        }
        tg_dangling = d;
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);

    uint row = tg_id * (PPR_TG_SIZE / PPR_WARP_LANES) + (tid / PPR_WARP_LANES);
    uint lane = tid & (PPR_WARP_LANES - 1u);

    float accum = 0.0f;
    if (row < num_nodes) {
        uint start = row_offsets[row];
        uint end = row_offsets[row + 1u];
        for (uint edge = start + lane; edge < end; edge += PPR_WARP_LANES) {
            uint src = col_indices[edge];
            accum = fma(rank_in[src], norm_weights[edge], accum);
        }
    }

    // Intra-half-simdgroup 16-lane tree reduction using XOR masks 8, 4, 2, 1.
    accum += simd_shuffle_xor(accum, 8u);
    accum += simd_shuffle_xor(accum, 4u);
    accum += simd_shuffle_xor(accum, 2u);
    accum += simd_shuffle_xor(accum, 1u);

    if (row < num_nodes && lane == 0u) {
        float teleport = (1.0f - alpha) + alpha * tg_dangling;
        rank_out[row] = fma(alpha, accum, teleport * seed_mass[row]);
    }
}
