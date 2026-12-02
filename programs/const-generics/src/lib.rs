#![cfg_attr(any(target_arch = "bpf", target_os = "solana"), no_std)]
#[cfg(any(target_arch = "bpf", target_os = "solana"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod program {
    #[inline(never)]
    fn read_array<const N: usize>(payload: *const u8) -> [u8; N] {
        let mut array = [0u8; N];
        let mut i = 0;
        while i < N {
            array[i] = unsafe { core::ptr::read_volatile(payload.add(i)) };
            i += 1;
        }
        array
    }

    fn byte_at(payload: *const u8, index: usize) -> u64 {
        unsafe { core::ptr::read_volatile(payload.add(index)) as u64 }
    }

    fn read_u64(payload: *const u8) -> u64 {
        unsafe { core::ptr::read_unaligned(payload.cast::<u64>()) }
    }

    #[inline(never)]
    fn sum_bytes<const N: usize>(array: &[u8; N]) -> u64 {
        let mut total = 0u64;
        let mut i = 0;
        while i < N {
            total = total.wrapping_add(array[i] as u64);
            i += 1;
        }
        total
    }

    fn sum_slice(array: &[u8]) -> u64 {
        array.iter().fold(0u64, |total, &byte| total + byte as u64)
    }

    struct Ring<const N: usize> {
        data: [u8; N],
        head: usize,
        length: usize,
    }

    impl<const N: usize> Ring<N> {
        fn new() -> Self {
            Ring {
                data: [0; N],
                head: 0,
                length: 0,
            }
        }

        #[inline(never)]
        fn push(&mut self, value: u8) {
            let index = (self.head + self.length) % N;
            self.data[index] = value;
            if self.length < N {
                self.length += 1;
            } else {
                self.head = (self.head + 1) % N;
            }
        }

        #[inline(never)]
        fn sum(&self) -> u64 {
            let mut total = 0u64;
            let mut i = 0;
            while i < self.length {
                total = total.wrapping_add(self.data[(self.head + i) % N] as u64);
                i += 1;
            }
            total
        }
    }

    #[inline(never)]
    fn ring_path(payload: *const u8) -> u64 {
        let mut ring = Ring::<8>::new();
        let mut i = 0;
        while i < 12 {
            ring.push(unsafe { core::ptr::read_volatile(payload.add(i)) });
            i += 1;
        }
        ring.sum()
    }

    #[inline(never)]
    fn ring_expected(payload: *const u8) -> u64 {
        let mut total = 0u64;
        let mut i = 4;
        while i < 12 {
            total = total.wrapping_add(byte_at(payload, i));
            i += 1;
        }
        total
    }

    #[inline(never)]
    fn dot<const R: usize, const C: usize>(matrix: &[[u8; C]; R], vector: &[u8; C]) -> u64 {
        let mut total = 0u64;
        let mut r = 0;
        while r < R {
            let mut c = 0;
            while c < C {
                total = total.wrapping_add((matrix[r][c] as u64).wrapping_mul(vector[c] as u64));
                c += 1;
            }
            r += 1;
        }
        total
    }

    #[inline(never)]
    fn dot_path(payload: *const u8) -> u64 {
        let mut matrix = [[0u8; 4]; 3];
        let mut vector = [0u8; 4];
        let mut i = 0;
        while i < 16 {
            let byte = unsafe { core::ptr::read_volatile(payload.add(i)) };
            if i < 12 {
                matrix[i / 4][i % 4] = byte;
            } else {
                vector[i - 12] = byte;
            }
            i += 1;
        }
        dot::<3, 4>(&matrix, &vector)
    }

    #[inline(never)]
    fn dot_expected(payload: *const u8) -> u64 {
        byte_at(payload, 0) * byte_at(payload, 12)
            + byte_at(payload, 1) * byte_at(payload, 13)
            + byte_at(payload, 2) * byte_at(payload, 14)
            + byte_at(payload, 3) * byte_at(payload, 15)
            + byte_at(payload, 4) * byte_at(payload, 12)
            + byte_at(payload, 5) * byte_at(payload, 13)
            + byte_at(payload, 6) * byte_at(payload, 14)
            + byte_at(payload, 7) * byte_at(payload, 15)
            + byte_at(payload, 8) * byte_at(payload, 12)
            + byte_at(payload, 9) * byte_at(payload, 13)
            + byte_at(payload, 10) * byte_at(payload, 14)
            + byte_at(payload, 11) * byte_at(payload, 15)
    }

    trait Blend {
        fn blend(&self, k: u64) -> u64;
    }

    impl<const N: usize> Blend for [u8; N] {
        #[inline(never)]
        fn blend(&self, k: u64) -> u64 {
            let mut acc = k;
            let mut i = 0;
            while i < N {
                acc = acc.wrapping_mul(31).wrapping_add(self[i] as u64);
                i += 1;
            }
            acc
        }
    }

    fn blend_n(array: &[u8], k: u64) -> u64 {
        let mut acc = k;
        for &byte in array.iter() {
            acc = acc.wrapping_mul(31).wrapping_add(byte as u64);
        }
        acc
    }

    #[inline(never)]
    fn blend_path(payload: *const u8) -> (u64, u64) {
        let k = read_u64(payload);
        let base = unsafe { payload.add(9) };
        if byte_at(payload, 8) % 2 == 0 {
            let array = read_array::<5>(base);
            (array.blend(k), blend_n(&array, k))
        } else {
            let array = read_array::<9>(base);
            (array.blend(k), blend_n(&array, k))
        }
    }

    trait Pow2 {}

    impl Pow2 for [(); 4] {}
    impl Pow2 for [(); 8] {}

    #[inline(never)]
    fn scaled_pow2<const N: usize>(v: u64) -> u64
    where
        [(); N]: Pow2,
    {
        v.wrapping_mul(N as u64).wrapping_add(N as u64 * 3)
    }

    #[inline(never)]
    fn pow2_path(payload: *const u8) -> (u64, u64) {
        let v = read_u64(payload);
        if byte_at(payload, 8) % 2 == 0 {
            (scaled_pow2::<4>(v), v.wrapping_mul(4).wrapping_add(12))
        } else {
            (scaled_pow2::<8>(v), v.wrapping_mul(8).wrapping_add(24))
        }
    }

    #[unsafe(no_mangle)]
    extern "C" fn entrypoint(input: *mut u8) -> u64 {
        let selector = unsafe { core::ptr::read_volatile(input.add(16)) };
        let payload = unsafe { input.add(17) };

        let (result, expected) = match selector {
            0 => {
                let array = read_array::<4>(payload);
                (sum_bytes::<4>(&array), sum_slice(&array))
            }
            1 => {
                let array = read_array::<16>(payload);
                (sum_bytes::<16>(&array), sum_slice(&array))
            }
            2 => {
                let array = read_array::<64>(payload);
                (sum_bytes::<64>(&array), sum_slice(&array))
            }
            3 => (ring_path(payload), ring_expected(payload)),
            4 => (dot_path(payload), dot_expected(payload)),
            5 => blend_path(payload),
            6 => pow2_path(payload),
            _ => return 2,
        };

        if result == expected {
            0x0
        } else {
            0x1
        }
    }
}

#[cfg(test)]
mod tests {
    use harness::{Check, Instruction, Mollusk, Pubkey};

    fn pattern_data(selector: u8, seed: u8) -> Vec<u8> {
        let mut data = vec![selector];
        for i in 1..=64u16 {
            data.push((i * seed as u16 % 256) as u8);
        }
        data
    }

    #[test]
    fn test_const_generics_all_paths() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for selector in 0..=6u8 {
            for seed in [1u8, 2, 7, 131] {
                mollusk.process_and_validate_instruction(
                    &Instruction {
                        program_id,
                        accounts: vec![],
                        data: pattern_data(selector, seed),
                    },
                    &[],
                    &[Check::success()],
                );
            }
        }
    }
}

#[cfg(not(any(target_arch = "bpf", target_os = "solana")))]
pub mod benchmark {
    use harness::{Benchmark, BenchmarkError, BenchmarkResult, Instruction, Mollusk, Pubkey};

    fn pattern_data(selector: u8, seed: u8) -> Vec<u8> {
        let mut data = vec![selector];
        for i in 1..=64u16 {
            data.push((i * seed as u16 % 256) as u8);
        }
        data
    }

    fn run_case(
        mollusk: &Mollusk,
        program_id: Pubkey,
        name: &str,
        data: Vec<u8>,
    ) -> Result<BenchmarkResult, BenchmarkError> {
        Benchmark::new(name).run(
            mollusk,
            &Instruction {
                program_id,
                accounts: vec![],
                data,
            },
            &[],
        )
    }

    pub fn run(
        mollusk: &Mollusk,
        program_id: Pubkey,
    ) -> Result<Vec<BenchmarkResult>, BenchmarkError> {
        Ok(vec![
            run_case(
                mollusk,
                program_id,
                "bench-const-generics-n16",
                pattern_data(1, 7),
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-const-generics-n64",
                pattern_data(2, 7),
            )?,
        ])
    }
}
