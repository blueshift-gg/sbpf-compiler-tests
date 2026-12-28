//! `scheduler-repros` contains the batch sum, weighted scores, shared update, and two-pass
//! stencil.

#![cfg_attr(any(target_arch = "bpf", target_os = "solana"), no_std)]

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod program {
    use core::panic::PanicInfo;

    #[panic_handler]
    fn panic(_: &PanicInfo<'_>) -> ! {
        loop {}
    }

    // Load all inputs before the reduction to expose the scheduling choice.
    #[inline(never)]
    fn batch_sum(src: &[u64; 12]) -> u64 {
        let x0 = src[0];
        let x1 = src[1];
        let x2 = src[2];
        let x3 = src[3];
        let x4 = src[4];
        let x5 = src[5];
        let x6 = src[6];
        let x7 = src[7];
        let x8 = src[8];
        let x9 = src[9];
        let x10 = src[10];
        let x11 = src[11];
        let s1 = x0.wrapping_add(x1);
        let s2 = s1.wrapping_add(x2);
        let s3 = s2.wrapping_add(x3);
        let s4 = s3.wrapping_add(x4);
        let s5 = s4.wrapping_add(x5);
        let s6 = s5.wrapping_add(x6);
        let s7 = s6.wrapping_add(x7);
        let s8 = s7.wrapping_add(x8);
        let s9 = s8.wrapping_add(x9);
        let s10 = s9.wrapping_add(x10);
        let s11 = s10.wrapping_add(x11);
        s11
    }

    // Interleave the input loads with the scores that consume them.
    #[inline(never)]
    fn weighted_scores(src: &[u64; 12], dst: &mut [u64; 8]) {
        let a0 = src[0];
        let a5 = src[5];
        let b0 = a0.wrapping_mul(3);
        let c0 = b0.wrapping_add(a5);
        let a2 = src[2];
        let b5 = a5.wrapping_mul(13);
        let c5 = b5.wrapping_add(a2);
        let x0 = c0.wrapping_mul(c5);
        let d0 = x0.wrapping_add(a2);
        dst[0] = d0;
        let a1 = src[1];
        let a6 = src[6];
        let b1 = a1.wrapping_mul(5);
        let c1 = b1.wrapping_add(a6);
        let a3 = src[3];
        let b6 = a6.wrapping_mul(15);
        let c6 = b6.wrapping_add(a3);
        let x1 = c1.wrapping_mul(c6);
        let d1 = x1.wrapping_add(a3);
        dst[1] = d1;
        let a7 = src[7];
        let b2 = a2.wrapping_mul(7);
        let c2 = b2.wrapping_add(a7);
        let a4 = src[4];
        let b7 = a7.wrapping_mul(17);
        let c7 = b7.wrapping_add(a4);
        let x2 = c2.wrapping_mul(c7);
        let d2 = x2.wrapping_add(a4);
        dst[2] = d2;
        let b3 = a3.wrapping_mul(9);
        let c3 = b3.wrapping_add(a0);
        let x3 = c3.wrapping_mul(c0);
        let d3 = x3.wrapping_add(a5);
        dst[3] = d3;
        let b4 = a4.wrapping_mul(11);
        let c4 = b4.wrapping_add(a1);
        let x4 = c4.wrapping_mul(c1);
        let d4 = x4.wrapping_add(a6);
        dst[4] = d4;
        let x5 = c5.wrapping_mul(c2);
        let d5 = x5.wrapping_add(a7);
        dst[5] = d5;
        let x6 = c6.wrapping_mul(c3);
        let d6 = x6.wrapping_add(a0);
        dst[6] = d6;
        let x7 = c7.wrapping_mul(c4);
        let d7 = x7.wrapping_add(a1);
        dst[7] = d7;
    }

    // Three passes over four words, with shared operands in each pass.
    #[inline(never)]
    fn shared_update(src: &[u64; 12], dst: &mut [u64; 8]) {
        let x0 = src[0];
        let x1 = src[1];
        let x2 = src[2];
        let x3 = src[3];
        let a0_0 = x0.wrapping_mul(7);
        let b0_0 = a0_0.wrapping_mul(3);
        let c0_0 = b0_0.wrapping_add(x3);
        let a0_1 = x1.wrapping_mul(7);
        let b0_1 = a0_1.wrapping_mul(5);
        let c0_1 = b0_1.wrapping_add(x0);
        let a0_2 = x2.wrapping_mul(7);
        let b0_2 = a0_2.wrapping_mul(7);
        let c0_2 = b0_2.wrapping_add(x1);
        let a0_3 = x3.wrapping_mul(7);
        let b0_3 = a0_3.wrapping_mul(9);
        let c0_3 = b0_3.wrapping_add(x2);
        let a1_0 = c0_0.wrapping_mul(7);
        let b1_0 = a1_0.wrapping_mul(3);
        let c1_0 = b1_0.wrapping_add(c0_3);
        let a1_1 = c0_1.wrapping_mul(7);
        let b1_1 = a1_1.wrapping_mul(5);
        let c1_1 = b1_1.wrapping_add(c0_0);
        let a1_2 = c0_2.wrapping_mul(7);
        let b1_2 = a1_2.wrapping_mul(7);
        let c1_2 = b1_2.wrapping_add(c0_1);
        let a1_3 = c0_3.wrapping_mul(7);
        let b1_3 = a1_3.wrapping_mul(9);
        let c1_3 = b1_3.wrapping_add(c0_2);
        let a2_0 = c1_0.wrapping_mul(7);
        let b2_0 = a2_0.wrapping_mul(3);
        let c2_0 = b2_0.wrapping_add(c1_3);
        dst[0] = c2_0;
        let a2_1 = c1_1.wrapping_mul(7);
        let b2_1 = a2_1.wrapping_mul(5);
        let c2_1 = b2_1.wrapping_add(c1_0);
        dst[1] = c2_1;
        let a2_2 = c1_2.wrapping_mul(7);
        let b2_2 = a2_2.wrapping_mul(7);
        let c2_2 = b2_2.wrapping_add(c1_1);
        dst[2] = c2_2;
        let a2_3 = c1_3.wrapping_mul(7);
        let b2_3 = a2_3.wrapping_mul(9);
        let c2_3 = b2_3.wrapping_add(c1_2);
        dst[3] = c2_3;
    }

    // Each output combines a weighted adjacent sum with a third word.
    #[inline(never)]
    fn two_pass_stencil(src: &[u64; 12], dst: &mut [u64; 8]) {
        let x0 = src[0];
        let x1 = src[1];
        let x2 = src[2];
        let x3 = src[3];
        let x4 = src[4];
        let x5 = src[5];
        let a0_0 = x0.wrapping_add(x1);
        let b0_0 = a0_0.wrapping_mul(3);
        let c0_0 = b0_0.wrapping_add(x3);
        let a0_1 = x1.wrapping_add(x2);
        let b0_1 = a0_1.wrapping_mul(5);
        let c0_1 = b0_1.wrapping_add(x4);
        let a0_2 = x2.wrapping_add(x3);
        let b0_2 = a0_2.wrapping_mul(7);
        let c0_2 = b0_2.wrapping_add(x5);
        let a0_3 = x3.wrapping_add(x4);
        let b0_3 = a0_3.wrapping_mul(9);
        let c0_3 = b0_3.wrapping_add(x0);
        let a0_4 = x4.wrapping_add(x5);
        let b0_4 = a0_4.wrapping_mul(11);
        let c0_4 = b0_4.wrapping_add(x1);
        let a0_5 = x5.wrapping_add(x0);
        let b0_5 = a0_5.wrapping_mul(13);
        let c0_5 = b0_5.wrapping_add(x2);
        let a1_0 = c0_0.wrapping_add(c0_1);
        let b1_0 = a1_0.wrapping_mul(3);
        let c1_0 = b1_0.wrapping_add(c0_3);
        dst[0] = c1_0;
        let a1_1 = c0_1.wrapping_add(c0_2);
        let b1_1 = a1_1.wrapping_mul(5);
        let c1_1 = b1_1.wrapping_add(c0_4);
        dst[1] = c1_1;
        let a1_2 = c0_2.wrapping_add(c0_3);
        let b1_2 = a1_2.wrapping_mul(7);
        let c1_2 = b1_2.wrapping_add(c0_5);
        dst[2] = c1_2;
        let a1_3 = c0_3.wrapping_add(c0_4);
        let b1_3 = a1_3.wrapping_mul(9);
        let c1_3 = b1_3.wrapping_add(c0_0);
        dst[3] = c1_3;
        let a1_4 = c0_4.wrapping_add(c0_5);
        let b1_4 = a1_4.wrapping_mul(11);
        let c1_4 = b1_4.wrapping_add(c0_1);
        dst[4] = c1_4;
        let a1_5 = c0_5.wrapping_add(c0_0);
        let b1_5 = a1_5.wrapping_mul(13);
        let c1_5 = b1_5.wrapping_add(c0_2);
        dst[5] = c1_5;
    }

    #[unsafe(no_mangle)]
    extern "C" fn entrypoint(input: *mut u8) -> u64 {
        if unsafe { input.cast::<u64>().read_unaligned() } != 0 {
            return 2;
        }
        // With no accounts, the instruction length follows the account count.
        let len = unsafe { input.add(8).cast::<u64>().read_unaligned() };
        if len != (1 + 12 + 8) * 8 {
            return 2;
        }
        let data = unsafe { input.add(16) };
        let selector = unsafe { data.cast::<u64>().read_unaligned() };
        let source = unsafe { data.add(8).cast::<[u64; 12]>().read_unaligned() };
        let expected = unsafe { data.add(13 * 8).cast::<[u64; 8]>().read_unaligned() };
        let mut actual = [0; 8];
        match selector {
            0 => actual[0] = batch_sum(&source),
            1 => weighted_scores(&source, &mut actual),
            2 => shared_update(&source, &mut actual),
            3 => two_pass_stencil(&source, &mut actual),
            _ => return 2,
        }
        u64::from(actual != expected)
    }
}

#[cfg(not(any(target_arch = "bpf", target_os = "solana")))]
mod fixtures {
    use harness::{Instruction, Pubkey};

    pub const NAMES: [&str; 4] = [
        "bench-batch-sum",
        "bench-weighted-scores",
        "bench-shared-update",
        "bench-two-pass-stencil",
    ];
    const INPUTS: [[u64; 12]; 2] = [
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        [
            0xffffffffffffffff,
            0,
            17,
            0xfffffffffffffffc,
            5,
            0x8000000000000000,
            23,
            31,
            0,
            0xfffffffffffffff4,
            77,
            9,
        ],
    ];
    const EXPECTED: [[[u64; 8]; 2]; 4] = [
        [
            [78, 0, 0, 0, 0, 0, 0, 0],
            [0x8000000000000091, 0, 0, 0, 0, 0, 0, 0],
        ],
        [
            [732, 1857, 4094, 339, 976, 2357, 4034, 8039],
            [
                0xffffffffffffffde,
                7839,
                79805,
                111,
                1288,
                2581,
                0xffffffffffffceb6,
                29260,
            ],
        ],
        [
            [32594, 88630, 363738, 1028854, 0, 0, 0, 0],
            [
                0xffffffffffff8b14,
                0xfffffffffffff4d4,
                1999924,
                0xfffffffffff33104,
                0,
                0,
                0,
                0,
            ],
        ],
        [
            [211, 548, 1053, 1858, 2417, 1446, 0, 0],
            [257, 960, 697, 0x8000000000000230, 739, 52, 0, 0],
        ],
    ];

    pub fn instruction(program_id: Pubkey, case: usize, input: usize) -> Instruction {
        let data = std::iter::once(case as u64)
            .chain(INPUTS[input])
            .chain(EXPECTED[case][input])
            .flat_map(u64::to_le_bytes)
            .collect();
        Instruction {
            program_id,
            accounts: vec![],
            data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::instruction;
    use harness::{Check, Mollusk, Pubkey};

    fn check_case(case: usize) {
        let program_id = Pubkey::new_unique();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());
        for input in 0..2 {
            mollusk.process_and_validate_instruction(
                &instruction(program_id, case, input),
                &[],
                &[Check::success()],
            );
        }
    }

    #[test]
    fn batch_sum() {
        check_case(0);
    }

    #[test]
    fn weighted_scores() {
        check_case(1);
    }

    #[test]
    fn shared_update() {
        check_case(2);
    }

    #[test]
    fn two_pass_stencil() {
        check_case(3);
    }
}

#[cfg(not(any(target_arch = "bpf", target_os = "solana")))]
pub mod benchmark {
    use super::fixtures::{instruction, NAMES};
    use harness::{Benchmark, BenchmarkError, BenchmarkResult, Mollusk, Pubkey};

    pub fn run(
        mollusk: &Mollusk,
        program_id: Pubkey,
    ) -> Result<Vec<BenchmarkResult>, BenchmarkError> {
        NAMES
            .iter()
            .enumerate()
            .map(|(case, name)| {
                Benchmark::new(*name).run(mollusk, &instruction(program_id, case, 0), &[])
            })
            .collect()
    }
}
