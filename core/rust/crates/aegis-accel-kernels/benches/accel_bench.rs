use aegis_accel_kernels::{
    BATCH_QUERY_TILE, CsrGraph, CsrPprScratch, Int8EmbeddingSlab, Int8KernelBackend,
};
use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};
use std::time::Duration;

fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn deterministic_i8_vec(seed: u64, len: usize) -> Vec<i8> {
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let v = splitmix64_next(&mut s);
        out.push(((v >> 56) as u8) as i8);
    }
    out
}

/// Deterministic Holme-Kim preferential-attachment scale-free power-law graph generator
/// with triangle clustering (`p_triangle = 0.35`) and ~7% dangling leaf sinks.
/// Replaces uniform degree-8 regular graphs with realistic hub-skewed code/knowledge topologies.
fn generate_scale_free_power_law_edges(
    n: usize,
    m_links: usize,
    seed: u64,
) -> Vec<(usize, usize, f32)> {
    let mut rng = seed ^ 0xA361_5C41_E000_0001;
    let m = m_links.max(2).min(n.saturating_sub(1).max(1));
    let mut edges = Vec::with_capacity(n * m + m * m);
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut pref_pool: Vec<usize> = Vec::with_capacity(n * m * 2 + 64);

    // Seed core clique on nodes 0..m
    for (u, neighbors) in adj.iter_mut().enumerate().take(m) {
        for v in 0..m {
            if u != v {
                edges.push((u, v, 1.0f32));
                neighbors.push(v);
                pref_pool.push(u);
                pref_pool.push(v);
            }
        }
    }

    for u in m..n {
        // ~7% dangling leaf sinks (incoming edges possible later, zero outgoing)
        if (splitmix64_next(&mut rng) % 100) < 7 {
            pref_pool.push(u);
            continue;
        }
        let mut chosen: Vec<usize> = Vec::with_capacity(m);
        let mut last_target: Option<usize> = None;
        for link in 0..m {
            let mut target = if link > 0
                && let Some(prev) = last_target
                && !adj[prev].is_empty()
                && (splitmix64_next(&mut rng) % 100) < 35
            {
                let nbrs = &adj[prev];
                nbrs[(splitmix64_next(&mut rng) as usize) % nbrs.len()]
            } else {
                pref_pool[(splitmix64_next(&mut rng) as usize) % pref_pool.len()]
            };

            let mut guard = 0usize;
            while (target == u || chosen.contains(&target)) && guard < 16 {
                target = pref_pool[(splitmix64_next(&mut rng) as usize) % pref_pool.len()];
                guard += 1;
            }
            if target == u || chosen.contains(&target) {
                target = (u.wrapping_sub(link + 1)) % u;
            }
            chosen.push(target);
            last_target = Some(target);

            let w = 0.25 + ((splitmix64_next(&mut rng) & 0xFF) as f32) / 255.0;
            edges.push((u, target, w));
            adj[u].push(target);
            pref_pool.push(u);
            pref_pool.push(target);
        }
    }
    edges
}

fn bench_int8_batched_q32(c: &mut Criterion) {
    let mut group = c.benchmark_group("int8_batched_q32_dot");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(2));
    group.sample_size(100);

    let detected_backend = Int8KernelBackend::detect();
    for &(rows, dim) in &[(4096usize, 64usize), (8192, 256)] {
        let owned_rows: Vec<Vec<i8>> = (0..rows)
            .map(|r| deterministic_i8_vec(0xA11CE + r as u64, dim))
            .collect();
        let row_refs: Vec<&[i8]> = owned_rows.iter().map(|v| v.as_slice()).collect();
        let row_ids: Vec<u64> = (0..rows as u64).collect();
        let slab = Int8EmbeddingSlab::from_rows(&row_refs, &row_ids).expect("slab");

        let owned_queries: Vec<Vec<i8>> = (0..BATCH_QUERY_TILE)
            .map(|q| deterministic_i8_vec(0xB0B + q as u64, dim))
            .collect();
        let query_refs: Vec<&[i8]> = owned_queries.iter().map(|v| v.as_slice()).collect();
        let packed = slab.pack_queries(&query_refs).expect("pack queries");
        let mut out_scores = vec![0i32; BATCH_QUERY_TILE * rows];

        group.throughput(Throughput::Bytes((BATCH_QUERY_TILE * rows * dim) as u64));

        // Scalar oracle arm
        group.bench_with_input(
            BenchmarkId::new(Int8KernelBackend::Scalar.as_str(), format!("{rows}x{dim}")),
            &rows,
            |b, _| {
                b.iter(|| {
                    slab.batch_dot_prepacked_into(
                        black_box(&packed),
                        black_box(&mut out_scores),
                        Int8KernelBackend::Scalar,
                    )
                    .expect("batch dot scalar");
                    black_box(&out_scores);
                });
            },
        );

        // Detected hardware SIMD arm (NEON dotprod / AVX2 / AVX-512 VNNI)
        if detected_backend != Int8KernelBackend::Scalar {
            group.bench_with_input(
                BenchmarkId::new(detected_backend.as_str(), format!("{rows}x{dim}")),
                &rows,
                |b, _| {
                    b.iter(|| {
                        slab.batch_dot_prepacked_into(
                            black_box(&packed),
                            black_box(&mut out_scores),
                            detected_backend,
                        )
                        .expect("batch dot simd");
                        black_box(&out_scores);
                    });
                },
            );
        }
    }
    group.finish();
}

fn bench_csr_ppr_20iters(c: &mut Criterion) {
    let mut group = c.benchmark_group("csr_ppr_20iters_scale_free");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));
    group.sample_size(100);

    // Realistic Holme-Kim power-law scale-free graphs at 2k, 10k, and 100k nodes
    for &n in &[2_048usize, 10_000, 100_000] {
        let edges = generate_scale_free_power_law_edges(n, 6, 0x5CA1_EFEE ^ (n as u64));
        let graph = CsrGraph::from_directed_edges(n, &edges).expect("csr scale-free graph");
        let mut seed = vec![0.0f32; n];
        seed[0] = 0.5;
        seed[1] = 0.25;
        seed[n / 3] = 0.25;
        let mut out_scores = vec![0.0f32; n];
        let mut scratch = CsrPprScratch::with_nodes(n);

        group.throughput(Throughput::Elements((graph.nnz() * 20) as u64));

        // 1. Single-threaded scalar oracle baseline
        group.bench_with_input(BenchmarkId::new("scalar_oracle", n), &n, |b, _| {
            b.iter(|| {
                graph
                    .csr_ppr_20iters_scalar_oracle(
                        black_box(&seed),
                        0.85,
                        black_box(&mut out_scores),
                        &mut scratch,
                    )
                    .expect("csr ppr scalar oracle");
                black_box(&out_scores);
            });
        });

        // 2. Multi-threaded Rayon + CPU SIMD (NEON FMA / AVX2+FMA)
        group.bench_with_input(BenchmarkId::new("cpu_rayon_simd", n), &n, |b, _| {
            b.iter(|| {
                let used = graph
                    .csr_ppr_20iters_cpu_into(
                        black_box(&seed),
                        0.85,
                        black_box(&mut out_scores),
                        &mut scratch,
                    )
                    .expect("csr ppr cpu rayon+simd");
                black_box((used, &out_scores));
            });
        });

        // 3. Apple Metal 4 GPU compute path on macOS (warp-per-row batched 20-iter dispatch)
        #[cfg(target_os = "macos")]
        if n >= aegis_accel_kernels::METAL_CSR_PPR_MIN_NODES
            && aegis_accel_kernels::metal_backend::is_metal_available()
        {
            group.bench_with_input(BenchmarkId::new("metal_gpu", n), &n, |b, _| {
                b.iter(|| {
                    let used = graph
                        .csr_ppr_20iters_into(
                            black_box(&seed),
                            0.85,
                            black_box(&mut out_scores),
                            &mut scratch,
                        )
                        .expect("csr ppr metal gpu");
                    black_box((used, &out_scores));
                });
            });
        }
    }
    group.finish();
}

criterion_group!(benches, bench_int8_batched_q32, bench_csr_ppr_20iters);
criterion_main!(benches);
