#![cfg_attr(any(target_arch = "bpf", target_os = "solana"), no_std)]
#[cfg(any(target_arch = "bpf", target_os = "solana"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod program {
    use core::cell::{Cell, RefCell, UnsafeCell};

    #[inline(never)]
    fn u64_cell(x: u64) -> u64 {
        let cell = Cell::new(x);
        cell.set(cell.get().wrapping_add(5));
        let replaced = cell.replace(x / 3);
        let taken = cell.take();
        replaced.wrapping_add(taken).wrapping_add(cell.get())
    }

    #[inline(never)]
    fn bool_cell(x: u64) -> u64 {
        let left = Cell::new(x & 1 == 1);
        let right = Cell::new(x & 2 == 2);
        let mut highs = 0u64;
        let mut i = 0;
        while i < 16 {
            left.set(!left.get());
            if left.get() {
                highs += 1;
            }
            i += 1;
        }
        left.swap(&right);
        highs.wrapping_add(u64::from(left.get())).wrapping_add(u64::from(right.get()) * 2)
    }

    #[inline(never)]
    fn array_cell(payload: *const u8) -> u64 {
        let mut initial = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            initial[i] = unsafe { core::ptr::read_volatile(payload.add(i)) };
            i += 1;
        }
        let cell = Cell::new(initial);
        let mut updated = cell.get();
        updated[15] = updated[15].wrapping_add(1);
        cell.set(updated);
        let current = cell.get();
        let mut acc = 0u64;
        let mut j = 0;
        while j < 16 {
            acc = acc.wrapping_add(current[j] as u64).wrapping_mul(3);
            j += 1;
        }
        acc.wrapping_add(cell.replace([0u8; 16])[0] as u64)
    }

    fn array_cell_expected(payload: *const u8) -> u64 {
        let mut bytes = [0u8; 16];
        for i in 0..16 {
            bytes[i] = unsafe { core::ptr::read_volatile(payload.add(i)) };
        }
        bytes[15] = bytes[15].wrapping_add(1);
        let mut acc = 0u64;
        for &byte in bytes.iter() {
            acc = acc.wrapping_add(byte as u64).wrapping_mul(3);
        }
        acc.wrapping_add(bytes[0] as u64)
    }

    #[inline(never)]
    fn option_cell(x: u64) -> u64 {
        let cell = Cell::new(Some(x));
        let first = cell.take();
        let second = cell.take();
        cell.replace(Some(x.wrapping_mul(2)));
        let third = cell.replace(None);
        first
            .unwrap_or(0)
            .wrapping_add(u64::from(second.is_some()))
            .wrapping_add(third.unwrap_or(0))
    }

    struct Stats {
        hits: Cell<u64>,
        misses: Cell<u64>,
    }

    impl Stats {
        #[inline(never)]
        fn record(&self, hit: bool) {
            if hit {
                self.hits.set(self.hits.get().wrapping_add(1));
            } else {
                self.misses.set(self.misses.get().wrapping_add(1));
            }
        }

        #[inline(never)]
        fn score(&self) -> u64 {
            self.hits
                .get()
                .wrapping_mul(100)
                .wrapping_add(self.misses.get())
        }
    }

    #[inline(never)]
    fn shared_mutation(x: u64) -> u64 {
        let stats = Stats {
            hits: Cell::new(0),
            misses: Cell::new(0),
        };
        let mut i = 0u64;
        while i < 24 {
            stats.record((i.wrapping_add(x)) % 3 == 0);
            i += 1;
        }
        stats.score()
    }

    fn shared_mutation_expected(x: u64) -> u64 {
        let mut hits = 0u64;
        let mut misses = 0u64;
        for i in 0..24u64 {
            if (i.wrapping_add(x)) % 3 == 0 {
                hits += 1;
            } else {
                misses += 1;
            }
        }
        hits * 100 + misses
    }

    #[inline(never)]
    fn cell_pointer(x: u64) -> u64 {
        let cell = Cell::new(x);
        let ptr = cell.as_ptr();
        unsafe {
            ptr.write_volatile(x.wrapping_mul(7));
            ptr.read_volatile()
        }
    }

    #[inline(never)]
    fn refcell(x: u64) -> u64 {
        let cell = RefCell::new(x);
        let mut acc = 0u64;
        {
            let shared = cell.borrow();
            acc = acc.wrapping_add(*shared);
            let blocked = cell.try_borrow_mut();
            acc = acc.wrapping_add(u64::from(blocked.is_err()));
        }
        {
            let mut exclusive = cell.borrow_mut();
            *exclusive = (*exclusive).wrapping_add(5);
        }
        let final_value = *cell.borrow();
        acc.wrapping_add(final_value)
    }

    #[inline(never)]
    fn unsafe_cell(x: u64) -> u64 {
        let cell = UnsafeCell::new(x);
        let ptr = cell.get();
        unsafe {
            ptr.write_volatile(x ^ 0xAAAA_AAAA);
            ptr.read_volatile()
        }
    }

    #[unsafe(no_mangle)]
    extern "C" fn entrypoint(input: *mut u8) -> u64 {
        let selector = unsafe { core::ptr::read_volatile(input.add(16)) };
        let x = unsafe { core::ptr::read_unaligned(input.add(17).cast::<u64>()) };
        let payload = unsafe { input.add(17) };

        let (result, expected) = match selector {
            0 => (u64_cell(x), x.wrapping_add(5).wrapping_add(x / 3)),
            1 => {
                let left = x & 1 == 1;
                let right = x & 2 == 2;
                (bool_cell(x), 8 + u64::from(right) + u64::from(left) * 2)
            }
            2 => (array_cell(payload), array_cell_expected(payload)),
            3 => (option_cell(x), x.wrapping_mul(3)),
            4 => (shared_mutation(x), shared_mutation_expected(x)),
            5 => (cell_pointer(x), x.wrapping_mul(7)),
            6 => (refcell(x), x.wrapping_add(x).wrapping_add(6)),
            7 => (unsafe_cell(x), x ^ 0xAAAA_AAAA),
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

    fn data(selector: u8, x: u64) -> Vec<u8> {
        let mut data = vec![selector];
        data.extend_from_slice(&x.to_le_bytes());
        data.extend([7u8; 8]);
        data
    }

    #[test]
    fn test_cell_all_paths() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for selector in 0..=7u8 {
            for x in [0u64, 1, 2, 3, 42, u64::MAX] {
                mollusk.process_and_validate_instruction(
                    &Instruction {
                        program_id,
                        accounts: vec![],
                        data: data(selector, x),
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

    fn data(selector: u8, x: u64) -> Vec<u8> {
        let mut data = vec![selector];
        data.extend_from_slice(&x.to_le_bytes());
        data.extend([7u8; 8]);
        data
    }

    pub fn run(
        mollusk: &Mollusk,
        program_id: Pubkey,
    ) -> Result<Vec<BenchmarkResult>, BenchmarkError> {
        let result = Benchmark::new("bench-cell-loop").run(
            mollusk,
            &Instruction {
                program_id,
                accounts: vec![],
                data: data(4, 100),
            },
            &[],
        )?;
        Ok(vec![result])
    }
}
