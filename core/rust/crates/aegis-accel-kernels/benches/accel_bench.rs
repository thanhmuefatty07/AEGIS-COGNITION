use aegis_accel_kernels::{
    BATCH_QUERY_TILE, CsrGraph, CsrPprScratch, Int8EmbeddingSlab, Int8KernelBackend,
};
use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};
use std::time::Duration;

fn deterministic_i8_vec(seed: u64, len: usize) -> Vec<i8> {
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        out.push(((s >> 56) as u8) as i8);
    }
    out
}

fn bench_int8_batched_q32(c: &mut Criterion) {
    let mut group = c.benchmark_group("int8_batched_q32_dot");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(2));
    group.sample_size(100);

    let backend = Int8KernelBackend::detect();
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
        group.bench_with_input(
            BenchmarkId::new(backend.as_str(), format!("{rows}x{dim}")),
            &rows,
            |b, _| {
                b.iter(|| {
                    slab.batch_dot_prepacked_into(
                        black_box(&packed),
                        black_box(&mut out_scores),
                        backend,
                    )
                    .expect("batch dot");
                    black_box(&out_scores);
                });
            },
        );
    }
    group.finish();
}

fn bench_csr_ppr_20iters(c: &mut Criterion) {
    let mut group = c.benchmark_group("csr_ppr_20iters");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(2));
    group.sample_size(100);

    for &n in &[2_048usize, 8_192] {
        let mut edges = Vec::with_capacity(n * 8);
        for u in 0..n {
            for k in 1..=8 {
                let v = (u * 131 + k * 17 + 3) % n;
                edges.push((u, v, 1.0f32));
            }
        }
        let graph = CsrGraph::from_directed_edges(n, &edges).expect("csr graph");
        let mut seed = vec![0.0f32; n];
        seed[0] = 0.7;
        seed[n / 3] = 0.3;
        let mut out_scores = vec![0.0f32; n];
        let mut scratch = CsrPprScratch::with_nodes(n);

        group.throughput(Throughput::Elements((graph.nnz() * 20) as u64));
        group.bench_with_input(BenchmarkId::new("nodes", n), &n, |b, _| {
            b.iter(|| {
                let used = graph
                    .csr_ppr_20iters_into(
                        black_box(&seed),
                        0.85,
                        black_box(&mut out_scores),
                        &mut scratch,
                    )
                    .expect("csr ppr");
                black_box((used, &out_scores));
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_int8_batched_q32, bench_csr_ppr_20iters);
criterion_main!(benches);
