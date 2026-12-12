// Copyright (c) 2022 Espresso Systems (espressosys.com)
// This file is part of the Jellyfish library.

// You should have received a copy of the MIT License
// along with the Jellyfish library. If not, see <https://mit-license.org/>.

//! Benchmarks for the Rescue S-boxes and permutation.

use ark_std::test_rng;
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use jf_rescue::{Permutation, RescueParameter, RescueVector, PRP};

fn bench_field<F: RescueParameter>(c: &mut Criterion, name: &str) {
    let mut rng = test_rng();
    let x = F::rand(&mut rng);
    let input = RescueVector::from(&[
        F::rand(&mut rng),
        F::rand(&mut rng),
        F::rand(&mut rng),
        F::rand(&mut rng),
    ]);
    let key = RescueVector::from(&[
        F::rand(&mut rng),
        F::rand(&mut rng),
        F::rand(&mut rng),
        F::rand(&mut rng),
    ]);
    let perm = Permutation::<F>::default();
    let prp = PRP::<F>::default();

    let mut group = c.benchmark_group(name);
    group.bench_function("pow_alpha", |b| b.iter(|| black_box(x).pow([F::A])));
    group.bench_function("pow_alpha_inv", |b| b.iter(|| black_box(x).pow_a_inv()));
    group.bench_function("permutation", |b| b.iter(|| perm.eval(black_box(&input))));
    group.bench_function("prp", |b| b.iter(|| prp.prp(black_box(&key), black_box(&input))));
    group.finish();
}

fn bench_rescue(c: &mut Criterion) {
    bench_field::<ark_ed_on_bn254::Fq>(c, "ed_on_bn254::Fq");
    bench_field::<ark_ed_on_bls12_381::Fq>(c, "ed_on_bls12_381::Fq");
}

criterion_group!(benches, bench_rescue);
criterion_main!(benches);
