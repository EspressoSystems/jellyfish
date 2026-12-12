// Copyright (c) 2022 Espresso Systems (espressosys.com)
// This file is part of the Jellyfish library.

// You should have received a copy of the MIT License
// along with the Jellyfish library. If not, see <https://mit-license.org/>.

mod bls12_377_base;
mod bls12_381_base;
mod bn254_base;
mod bw6_761_base;
mod ed_on_bls12_377_base;
mod ed_on_bls12_381_base;
mod ed_on_bn254_base;

use ark_ff::Field;

/// Returns `a^(2^n) * b`, one step of a fixed addition chain.
#[inline(always)]
fn square_n_mul<F: Field>(mut a: F, n: usize, b: &F) -> F {
    for _ in 0..n {
        a.square_in_place();
    }
    a * b
}
