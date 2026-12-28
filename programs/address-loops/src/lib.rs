//! `address-loops` has a small copied-buffer loop for loop strength reduction and a larger
//! in-place loop for linker SLP. Both use four explicit updates per iteration.

#![cfg_attr(any(target_arch = "bpf", target_os = "solana"), no_std)]

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod program {
    use core::panic::PanicInfo;

    #[panic_handler]
    fn panic(_: &PanicInfo<'_>) -> ! {
        loop {}
    }

    const SMALL: usize = 512;
    const LARGE: usize = 8192;

    const fn make_table<const N: usize>(seed: u32) -> [u32; N] {
        let mut table = [0; N];
        let mut i = 0;
        while i < N {
            table[i] = (i as u32 * seed).rotate_left(7) ^ (i as u32 * 17);
            i += 1;
        }
        table
    }

    static SMALL_SCALE: [u32; SMALL] = make_table(19);
    static SMALL_OFFSET: [u32; SMALL] = make_table(47);
    static LARGE_SCALE: [u32; LARGE] = make_table(19);
    static LARGE_OFFSET: [u32; LARGE] = make_table(47);

    #[inline(always)]
    fn step<const N: usize>(
        samples: &mut [u32; N],
        weights: &[u16; N],
        scale: &[u32; N],
        offset: &[u32; N],
        i: usize,
    ) {
        let j = 2 * i;
        let scale = u64::from(scale[N / 2 + i]);
        let offset = u64::from(offset[N / 2 + i]);
        let a = u64::from(samples[j]);
        let b = u64::from(samples[j + 1]) * scale;
        let left = a.wrapping_add(b).wrapping_mul(u64::from(weights[j])) % 1009;
        let right = (a.wrapping_sub(b) >> 17) * u64::from(weights[j + 1]) % 1009;
        samples[j] = (left + right) as u32;
        samples[j + 1] = ((left + 1009 - right) * offset % 1009) as u32;
    }

    #[inline(always)]
    fn update<const N: usize>(
        samples: &mut [u32; N],
        weights: &[u16; N],
        scale: &[u32; N],
        offset: &[u32; N],
    ) {
        let mut i = 0;
        while i < N / 2 {
            step(samples, weights, scale, offset, i);
            step(samples, weights, scale, offset, i + 1);
            step(samples, weights, scale, offset, i + 2);
            step(samples, weights, scale, offset, i + 3);
            i += 4;
        }
    }

    #[inline(never)]
    fn update_small(samples: &mut [u32; SMALL], weights: &[u16; SMALL]) {
        let mut scratch = *samples;
        update(&mut scratch, weights, &SMALL_SCALE, &SMALL_OFFSET);
        *samples = scratch;
    }

    #[inline(never)]
    fn update_large(samples: &mut [u32; LARGE], weights: &[u16; LARGE]) {
        update(samples, weights, &LARGE_SCALE, &LARGE_OFFSET);
    }

    const fn data_len(n: usize) -> usize {
        n * 6 + 6 * 4
    }

    fn check<const N: usize>(data: *mut u8, update: fn(&mut [u32; N], &[u16; N])) -> u64 {
        if !data.cast::<u32>().is_aligned() {
            return 2;
        }
        // The entrypoint checked the payload length. The sample and weight ranges
        // are aligned, disjoint, and followed by the expected output words.
        let samples = unsafe { &mut *data.cast::<[u32; N]>() };
        let weights = unsafe { &*data.add(N * 4).cast::<[u16; N]>() };
        let expected = unsafe { data.add(N * 6).cast::<[u32; 6]>().read_unaligned() };
        update(samples, weights);
        let actual = [
            samples[0],
            samples[1],
            samples[N / 2],
            samples[N / 2 + 1],
            samples[N - 2],
            samples[N - 1],
        ];
        u64::from(actual != expected)
    }

    #[unsafe(no_mangle)]
    extern "C" fn entrypoint(input: *mut u8) -> u64 {
        if unsafe { input.cast::<u64>().read_unaligned() } != 0 {
            return 2;
        }
        let len = unsafe { input.add(8).cast::<u64>().read_unaligned() } as usize;
        let data = unsafe { input.add(16) };
        if len == data_len(SMALL) {
            check(data, update_small)
        } else if len == data_len(LARGE) {
            check(data, update_large)
        } else {
            2
        }
    }
}

#[cfg(not(any(target_arch = "bpf", target_os = "solana")))]
mod fixtures {
    use harness::{Instruction, Pubkey};

    pub const NAMES: [&str; 2] = ["bench-address-loop-small", "bench-address-loop-large"];
    const LENGTHS: [usize; 2] = [512, 8192];
    const SEEDS: [u32; 2] = [3, 251];
    const EXPECTED: [[[u32; 6]; 2]; 2] = [
        [
            [402, 783, 1168, 599, 1024, 124],
            [930, 252, 470, 802, 1034, 587],
        ],
        [
            [653, 615, 1327, 757, 1633, 516],
            [906, 387, 1467, 82, 830, 449],
        ],
    ];

    pub fn instruction(program_id: Pubkey, case: usize, input: usize) -> Instruction {
        let n = LENGTHS[case] as u32;
        let seed = SEEDS[input];
        let mut data = Vec::with_capacity(n as usize * 6 + 24);
        for i in 0..n {
            data.extend_from_slice(&(i * 65_599 + seed).to_le_bytes());
        }
        for i in 0..n {
            data.extend_from_slice(&(((i * 17 + seed * 13) % 65_521 + 1) as u16).to_le_bytes());
        }
        for word in EXPECTED[case][input] {
            data.extend_from_slice(&word.to_le_bytes());
        }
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
    fn small_loop() {
        check_case(0);
    }

    #[test]
    fn large_loop() {
        check_case(1);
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
