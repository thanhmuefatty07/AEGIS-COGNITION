#include <cuda_runtime.h>
#include <stdint.h>

static constexpr uint32_t AEGIS_CUDA_BLOCK_SIZE = 256u;
static constexpr uint32_t AEGIS_CUDA_SUBWARP = 16u;

__global__ void csr_ppr_dangling_sum_cu(
    const float* __restrict__ rank,
    const uint8_t* __restrict__ dangling_mask,
    float* __restrict__ partial_dangling,
    uint32_t num_nodes
) {
    __shared__ float smem[AEGIS_CUDA_BLOCK_SIZE];
    uint32_t tid = threadIdx.x;
    uint32_t gid = blockIdx.x * blockDim.x + tid;
    uint32_t stride = gridDim.x * blockDim.x;
    float local_sum = 0.0f;
    for (uint32_t idx = gid; idx < num_nodes; idx += stride) {
        if (dangling_mask[idx] != 0) {
            local_sum += rank[idx];
        }
    }
    smem[tid] = local_sum;
    __syncthreads();
    for (uint32_t offset = AEGIS_CUDA_BLOCK_SIZE / 2u; offset > 0u; offset >>= 1u) {
        if (tid < offset) {
            smem[tid] += smem[tid + offset];
        }
        __syncthreads();
    }
    if (tid == 0u) {
        partial_dangling[blockIdx.x] = smem[0];
    }
}

__global__ void csr_ppr_warp16_cu(
    const uint32_t* __restrict__ row_offsets,
    const uint32_t* __restrict__ col_indices,
    const float* __restrict__ norm_weights,
    const float* __restrict__ rank_in,
    const float* __restrict__ seed_mass,
    const float* __restrict__ partial_dangling,
    float* __restrict__ rank_out,
    uint32_t num_nodes,
    uint32_t num_dangle_blocks,
    float alpha
) {
    __shared__ float s_dangling;
    uint32_t tid = threadIdx.x;
    if (tid == 0u) {
        float d = 0.0f;
        for (uint32_t i = 0u; i < num_dangle_blocks; ++i) {
            d += partial_dangling[i];
        }
        s_dangling = d;
    }
    __syncthreads();

    uint32_t row = blockIdx.x * (AEGIS_CUDA_BLOCK_SIZE / AEGIS_CUDA_SUBWARP) + (tid / AEGIS_CUDA_SUBWARP);
    uint32_t lane = tid & (AEGIS_CUDA_SUBWARP - 1u);
    uint32_t warp_lane = tid & 31u;
    uint32_t subwarp_mask = (warp_lane < 16u) ? 0x0000FFFFu : 0xFFFF0000u;

    float accum = 0.0f;
    if (row < num_nodes) {
        uint32_t start = row_offsets[row];
        uint32_t end = row_offsets[row + 1u];
        for (uint32_t edge = start + lane; edge < end; edge += AEGIS_CUDA_SUBWARP) {
            uint32_t src = col_indices[edge];
            accum = fmaf(rank_in[src], norm_weights[edge], accum);
        }
    }

    accum += __shfl_xor_sync(subwarp_mask, accum, 8u, 16);
    accum += __shfl_xor_sync(subwarp_mask, accum, 4u, 16);
    accum += __shfl_xor_sync(subwarp_mask, accum, 2u, 16);
    accum += __shfl_xor_sync(subwarp_mask, accum, 1u, 16);

    if (row < num_nodes && lane == 0u) {
        float teleport = (1.0f - alpha) + alpha * s_dangling;
        rank_out[row] = fmaf(alpha, accum, teleport * seed_mass[row]);
    }
}

extern "C" int32_t aegis_cuda_csr_ppr_20iters(
    uint32_t num_nodes,
    uint32_t nnz,
    const uint32_t* row_offsets,
    const uint32_t* col_indices,
    const float* norm_weights,
    const uint8_t* dangling_mask,
    const float* seed_mass,
    float alpha,
    float* out_scores
) {
    if (num_nodes == 0u || num_nodes == UINT32_MAX || row_offsets == nullptr ||
        dangling_mask == nullptr || seed_mass == nullptr || out_scores == nullptr) {
        return -10;
    }
    if (nnz > 0u && (col_indices == nullptr || norm_weights == nullptr)) {
        return -11;
    }

    int device_count = 0;
    if (cudaGetDeviceCount(&device_count) != cudaSuccess || device_count <= 0) {
        return -2;
    }

    uint64_t dangle_blocks_u64 = ((uint64_t)num_nodes + (uint64_t)AEGIS_CUDA_BLOCK_SIZE - 1ull) /
        (uint64_t)AEGIS_CUDA_BLOCK_SIZE;
    if (dangle_blocks_u64 == 0ull) {
        dangle_blocks_u64 = 1ull;
    }
    uint64_t warp_blocks_u64 = ((uint64_t)num_nodes + 15ull) / 16ull;
    if (warp_blocks_u64 == 0ull) {
        warp_blocks_u64 = 1ull;
    }
    if (dangle_blocks_u64 > (uint64_t)UINT32_MAX || warp_blocks_u64 > (uint64_t)UINT32_MAX) {
        return -12;
    }
    uint32_t dangle_blocks = (uint32_t)dangle_blocks_u64;
    uint32_t warp_blocks = (uint32_t)warp_blocks_u64;

    size_t row_off_bytes = ((size_t)num_nodes + 1u) * sizeof(uint32_t);
    size_t edge_idx_bytes = (size_t)(nnz > 0u ? (uint64_t)nnz : 1ull) * sizeof(uint32_t);
    size_t edge_w_bytes = (size_t)(nnz > 0u ? (uint64_t)nnz : 1ull) * sizeof(float);
    size_t node_f32_bytes = (size_t)num_nodes * sizeof(float);
    size_t node_u8_bytes = (size_t)num_nodes * sizeof(uint8_t);
    size_t partial_bytes = (size_t)dangle_blocks_u64 * sizeof(float);

    uint32_t *d_row_off = nullptr, *d_col_idx = nullptr;
    float *d_weights = nullptr, *d_seed = nullptr, *d_partial = nullptr;
    float *d_rank_a = nullptr, *d_rank_b = nullptr;
    uint8_t* d_dangle_mask = nullptr;
    int32_t status = -20;

    if (cudaMalloc(&d_row_off, row_off_bytes) != cudaSuccess ||
        cudaMalloc(&d_col_idx, edge_idx_bytes) != cudaSuccess ||
        cudaMalloc(&d_weights, edge_w_bytes) != cudaSuccess ||
        cudaMalloc(&d_dangle_mask, node_u8_bytes) != cudaSuccess ||
        cudaMalloc(&d_seed, node_f32_bytes) != cudaSuccess ||
        cudaMalloc(&d_partial, partial_bytes) != cudaSuccess ||
        cudaMalloc(&d_rank_a, node_f32_bytes) != cudaSuccess ||
        cudaMalloc(&d_rank_b, node_f32_bytes) != cudaSuccess) {
        goto cleanup;
    }

    if (cudaMemcpy(d_row_off, row_offsets, row_off_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
        (nnz > 0 && cudaMemcpy(d_col_idx, col_indices, (size_t)nnz * sizeof(uint32_t), cudaMemcpyHostToDevice) != cudaSuccess) ||
        (nnz > 0 && cudaMemcpy(d_weights, norm_weights, (size_t)nnz * sizeof(float), cudaMemcpyHostToDevice) != cudaSuccess) ||
        cudaMemcpy(d_dangle_mask, dangling_mask, node_u8_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
        cudaMemcpy(d_seed, seed_mass, node_f32_bytes, cudaMemcpyHostToDevice) != cudaSuccess ||
        cudaMemcpy(d_rank_a, seed_mass, node_f32_bytes, cudaMemcpyHostToDevice) != cudaSuccess) {
        goto cleanup;
    }

    {
        float* rank_in = d_rank_a;
        float* rank_out = d_rank_b;
        for (uint32_t iter = 0u; iter < 20u; ++iter) {
            csr_ppr_dangling_sum_cu<<<dangle_blocks, AEGIS_CUDA_BLOCK_SIZE>>>(
                rank_in, d_dangle_mask, d_partial, num_nodes);
            csr_ppr_warp16_cu<<<warp_blocks, AEGIS_CUDA_BLOCK_SIZE>>>(
                d_row_off, d_col_idx, d_weights, rank_in, d_seed, d_partial, rank_out,
                num_nodes, dangle_blocks, alpha);
            float* tmp = rank_in;
            rank_in = rank_out;
            rank_out = tmp;
        }
        if (cudaDeviceSynchronize() == cudaSuccess &&
            cudaMemcpy(out_scores, rank_in, node_f32_bytes, cudaMemcpyDeviceToHost) == cudaSuccess) {
            status = 0;
        }
    }

cleanup:
    if (d_row_off) cudaFree(d_row_off);
    if (d_col_idx) cudaFree(d_col_idx);
    if (d_weights) cudaFree(d_weights);
    if (d_dangle_mask) cudaFree(d_dangle_mask);
    if (d_seed) cudaFree(d_seed);
    if (d_partial) cudaFree(d_partial);
    if (d_rank_a) cudaFree(d_rank_a);
    if (d_rank_b) cudaFree(d_rank_b);
    return status;
}
