//! `shake-codegen` exercises the same `solana-shake` implementation used by Falcon.
//! It checks empty and multiblock messages against fixed 32-byte digests.

#![cfg_attr(any(target_arch = "bpf", target_os = "solana"), no_std)]

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod program {
    use core::panic::PanicInfo;

    #[panic_handler]
    fn panic(_: &PanicInfo<'_>) -> ! {
        loop {}
    }

    use solana_shake::Shake256;

    #[unsafe(no_mangle)]
    extern "C" fn entrypoint(input: *mut u8) -> u64 {
        if unsafe { input.cast::<u64>().read_unaligned() } != 0 {
            return 2;
        }
        let len = unsafe { input.add(8).cast::<u64>().read_unaligned() } as usize;
        if !(32..=1024).contains(&len) {
            return 2;
        }
        let data = unsafe { core::slice::from_raw_parts(input.add(16), len) };
        let (expected, message) = data.split_at(32);
        let mut shake = Shake256::new();
        shake.absorb(message);
        let mut actual = [0; 32];
        shake.finalize().squeeze(&mut actual);
        u64::from(actual.as_slice() != expected)
    }
}

#[cfg(not(any(target_arch = "bpf", target_os = "solana")))]
mod fixtures {
    use harness::{Instruction, Pubkey};

    pub const NAMES: [&str; 2] = ["bench-shake256-empty", "bench-shake256-multiblock"];
    const LENGTHS: [usize; 2] = [0, 279];
    // Reference 32-byte digests for the empty message and the 279-byte pattern.
    const EXPECTED: [[u8; 32]; 2] = [
        [
            0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e,
            0xeb, 0x24, 0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82, 0xb5, 0x0c, 0x27, 0x64,
            0x6e, 0xd5, 0x76, 0x2f,
        ],
        [
            0x4c, 0x7f, 0x74, 0xd1, 0x25, 0x5e, 0xd9, 0x0b, 0xd8, 0xf0, 0xa7, 0x0d, 0x6b, 0x55,
            0x53, 0xb3, 0x42, 0x7b, 0x90, 0xb6, 0x3a, 0x8c, 0x9a, 0x29, 0x54, 0xe1, 0x48, 0x47,
            0xbb, 0xac, 0xfd, 0x86,
        ],
    ];

    pub fn instruction(program_id: Pubkey, case: usize, _input: usize) -> Instruction {
        let mut data = EXPECTED[case].to_vec();
        data.extend((0..LENGTHS[case]).map(|i| (i % 251) as u8));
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
        mollusk.process_and_validate_instruction(
            &instruction(program_id, case, 0),
            &[],
            &[Check::success()],
        );
    }

    #[test]
    fn shake256_empty() {
        check_case(0);
    }

    #[test]
    fn shake256_multiblock() {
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
