#![cfg_attr(any(target_arch = "bpf", target_os = "solana"), no_std)]
#[cfg(any(target_arch = "bpf", target_os = "solana"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod program {
    // closures: selectors 0-7
    #[inline(never)]
    fn by_ref(x: u64) -> u64 {
        let factor = x / 100 + 2;
        let add_factor = |v: u64| v.wrapping_mul(factor).wrapping_add(1);
        let mut total = 0u64;
        for _ in 0..8 {
            total = total.wrapping_add(add_factor(x));
        }
        total
    }

    #[inline(never)]
    fn by_move(x: u64) -> u64 {
        let parts = [x, x.wrapping_mul(3), x.wrapping_mul(5)];
        let add_parts = move |v: u64| {
            parts[0]
                .wrapping_add(parts[1])
                .wrapping_add(parts[2])
                .wrapping_add(v)
        };
        let mut total = 0u64;
        for _ in 0..8 {
            total = total.wrapping_add(add_parts(x));
        }
        total
    }

    #[inline(never)]
    fn mutable_state(x: u64) -> u64 {
        let step = x % 7 + 1;
        let mut counter = 0u64;
        let mut advance = |inc: u64| {
            counter = counter.wrapping_add(step).wrapping_add(inc);
            counter
        };
        let mut last = 0;
        for _ in 0..32 {
            last = advance(x);
        }
        last
    }

    fn make_adder(k: u64) -> impl Fn(u64) -> u64 {
        move |v| v.wrapping_add(k)
    }

    #[inline(never)]
    fn returned(x: u64) -> u64 {
        let add = make_adder(x);
        add(x.wrapping_mul(2)).wrapping_add(add(0))
    }

    #[inline(never)]
    fn mul3_add1(v: u64) -> u64 {
        v.wrapping_mul(3).wrapping_add(1)
    }

    #[inline(never)]
    fn mul5_sub2(v: u64) -> u64 {
        v.wrapping_mul(5).wrapping_sub(2)
    }

    #[inline(never)]
    fn call_indirect(f: fn(u64) -> u64, v: u64) -> u64 {
        let f = core::hint::black_box(f);
        f(v)
    }

    #[inline(never)]
    fn fn_pointer(x: u64) -> u64 {
        let targets: [fn(u64) -> u64; 2] = [mul3_add1, mul5_sub2];
        call_indirect(targets[(x & 1) as usize], x)
            .wrapping_add(call_indirect(targets[((x >> 1) & 1) as usize], x / 2))
    }

    #[inline(never)]
    fn consume(f: impl FnOnce(u64) -> u64, v: u64) -> u64 {
        f(v)
    }

    #[inline(never)]
    fn fn_once(x: u64) -> u64 {
        let k = x.wrapping_mul(9);
        consume(move |v| v.wrapping_sub(k), x)
    }

    #[inline(never)]
    fn apply(f: impl Fn(u64) -> u64, v: u64) -> u64 {
        f(v).wrapping_add(f(v.wrapping_add(1)))
    }

    #[inline(never)]
    fn generic_argument(x: u64) -> u64 {
        let k = x % 5;
        apply(move |v| v.wrapping_mul(k).wrapping_add(7), x)
    }

    #[inline(never)]
    fn nested(x: u64) -> u64 {
        let outer = |a: u64| {
            let inner = move |b: u64| b.wrapping_mul(a).wrapping_add(a);
            inner(x).wrapping_add(inner(x.wrapping_add(1)))
        };
        outer(x % 11)
    }

    // iterators: selectors 8-15
    #[inline(never)]
    fn map_filter_fold(a: &[u8; 64]) -> u64 {
        a.iter()
            .map(|&b| b as u64)
            .filter(|v| *v % 3 == 0)
            .fold(0u64, |acc, v| acc.wrapping_add(v))
    }

    fn map_filter_fold_expected(a: &[u8; 64]) -> u64 {
        let mut acc = 0u64;
        for &b in a.iter() {
            if b as u64 % 3 == 0 {
                acc = acc.wrapping_add(b as u64);
            }
        }
        acc
    }

    #[inline(never)]
    fn zip_enumerate(a: &[u8; 64]) -> u64 {
        a.iter()
            .zip(a.iter().rev())
            .enumerate()
            .map(|(i, (x, y))| (i as u64).wrapping_add((*x as u64).wrapping_mul(*y as u64)))
            .fold(0u64, |acc, v| acc.wrapping_add(v))
    }

    fn zip_enumerate_expected(a: &[u8; 64]) -> u64 {
        let mut acc = 0u64;
        let mut i = 0usize;
        while i < 64 {
            acc = acc
                .wrapping_add(i as u64)
                .wrapping_add((a[i] as u64).wrapping_mul(a[63 - i] as u64));
            i += 1;
        }
        acc
    }

    #[inline(never)]
    fn rev_step_take(a: &[u8; 64]) -> u64 {
        a.iter()
            .rev()
            .step_by(2)
            .take(12)
            .fold(0u64, |acc, &b| acc.wrapping_add((b as u64).wrapping_mul(2)))
    }

    fn rev_step_take_expected(a: &[u8; 64]) -> u64 {
        let mut acc = 0u64;
        let mut idx = 63usize;
        let mut count = 0;
        while count < 12 {
            acc = acc.wrapping_add((a[idx] as u64).wrapping_mul(2));
            idx -= 2;
            count += 1;
        }
        acc
    }

    #[inline(never)]
    fn chunks_windows(a: &[u8; 64]) -> u64 {
        let chunk_sums = a
            .chunks(7)
            .map(|c| c.iter().fold(0u64, |acc, &b| acc.wrapping_add(b as u64)))
            .fold(0u64, u64::wrapping_add);
        let rising = a.windows(4).filter(|w| w[0] < w[3]).count() as u64;
        chunk_sums.wrapping_add(rising.wrapping_mul(1000))
    }

    fn chunks_windows_expected(a: &[u8; 64]) -> u64 {
        let mut total = 0u64;
        for &b in a.iter() {
            total = total.wrapping_add(b as u64);
        }
        let mut rising = 0u64;
        let mut i = 0usize;
        while i + 4 <= 64 {
            if a[i] < a[i + 3] {
                rising += 1;
            }
            i += 1;
        }
        total.wrapping_add(rising.wrapping_mul(1000))
    }

    #[inline(never)]
    fn flat_filter_scan(a: &[u8; 64]) -> u64 {
        a.chunks(8)
            .flat_map(|c| c.iter())
            .filter_map(|&b| if b % 2 == 0 { Some(b as u64) } else { None })
            .scan(0u64, |state, v| {
                *state = state.wrapping_add(v);
                Some(*state)
            })
            .fold(0u64, |acc, v| acc ^ v)
    }

    fn flat_filter_scan_expected(a: &[u8; 64]) -> u64 {
        let mut state = 0u64;
        let mut acc = 0u64;
        for &b in a.iter() {
            if b % 2 == 0 {
                state = state.wrapping_add(b as u64);
                acc ^= state;
            }
        }
        acc
    }

    #[inline(never)]
    fn predicates(a: &[u8; 64], target: u8) -> u64 {
        let position = a
            .iter()
            .position(|&b| b == target)
            .map_or(999, |i| i as u64);
        let all_small = u64::from(a.iter().all(|&b| b < 200));
        let any_target = u64::from(a.iter().any(|&b| b == target));
        let keyed_max = a
            .iter()
            .copied()
            .max_by_key(|b| b.wrapping_mul(37))
            .unwrap_or(0) as u64;
        position
            .wrapping_add(all_small.wrapping_mul(10))
            .wrapping_add(any_target.wrapping_mul(100))
            .wrapping_add(keyed_max.wrapping_mul(7))
    }

    fn predicates_expected(a: &[u8; 64], target: u8) -> u64 {
        let mut position = 999u64;
        let mut i = 0usize;
        while i < 64 {
            if a[i] == target {
                position = i as u64;
                break;
            }
            i += 1;
        }
        let mut all_small = 1u64;
        let mut any_target = 0u64;
        let mut keyed_max = 0u8;
        for &b in a.iter() {
            if b >= 200 {
                all_small = 0;
            }
            if b == target {
                any_target = 1;
            }
            if b.wrapping_mul(37) > keyed_max.wrapping_mul(37) {
                keyed_max = b;
            }
        }
        position
            .wrapping_add(all_small.wrapping_mul(10))
            .wrapping_add(any_target.wrapping_mul(100))
            .wrapping_add((keyed_max as u64).wrapping_mul(7))
    }

    struct Counter {
        current: u64,
        step: u64,
        remaining: u32,
    }

    impl Counter {
        fn new(start: u64, step: u64, remaining: u32) -> Self {
            Counter {
                current: start,
                step,
                remaining,
            }
        }
    }

    impl Iterator for Counter {
        type Item = u64;

        #[inline(never)]
        fn next(&mut self) -> Option<u64> {
            if self.remaining == 0 {
                return None;
            }
            self.remaining -= 1;
            let value = self.current;
            self.current = self.current.wrapping_add(self.step);
            Some(value)
        }
    }

    #[inline(never)]
    fn counter_fold(a: &[u8; 64]) -> u64 {
        let start = u64::from(a[0]) | (u64::from(a[1]) << 8);
        let step = u64::from(a[2]) % 9 + 1;
        Counter::new(start, step, 40).fold(0u64, |acc, v| acc.wrapping_add(v.wrapping_mul(3)))
    }

    fn counter_fold_expected(a: &[u8; 64]) -> u64 {
        let start = u64::from(a[0]) | (u64::from(a[1]) << 8);
        let step = u64::from(a[2]) % 9 + 1;
        let mut acc = 0u64;
        let mut k = 0u64;
        while k < 40 {
            acc = acc.wrapping_add(start.wrapping_add(k.wrapping_mul(step)).wrapping_mul(3));
            k += 1;
        }
        acc
    }

    #[inline(never)]
    fn dynamic_dispatch(a: &[u8; 64]) -> u64 {
        let start = u64::from(a[3]) | (u64::from(a[4]) << 8);
        let step = u64::from(a[5]) % 7 + 1;
        let mut counter = Counter::new(start, step, 24);
        let iter: &mut dyn Iterator<Item = u64> =
            core::hint::black_box(&mut counter as &mut dyn Iterator<Item = u64>);
        let mut acc = 0u64;
        while let Some(v) = iter.next() {
            acc = acc.wrapping_add(v.wrapping_mul(5));
        }
        acc
    }

    fn dynamic_dispatch_expected(a: &[u8; 64]) -> u64 {
        let start = u64::from(a[3]) | (u64::from(a[4]) << 8);
        let step = u64::from(a[5]) % 7 + 1;
        let mut acc = 0u64;
        let mut k = 0u64;
        while k < 24 {
            acc = acc.wrapping_add(start.wrapping_add(k.wrapping_mul(step)).wrapping_mul(5));
            k += 1;
        }
        acc
    }

    #[unsafe(no_mangle)]
    extern "C" fn entrypoint(input: *mut u8) -> u64 {
        let selector = unsafe { core::ptr::read_volatile(input.add(16)) };

        let (result, expected) = match selector {
            0..=7 => {
                let x = unsafe { core::ptr::read_unaligned(input.add(17).cast::<u64>()) };
                match selector {
                    0 => (
                        by_ref(x),
                        x.wrapping_mul(x / 100 + 2).wrapping_add(1).wrapping_mul(8),
                    ),
                    1 => (
                        by_move(x),
                        x.wrapping_add(x.wrapping_mul(3))
                            .wrapping_add(x.wrapping_mul(5))
                            .wrapping_add(x)
                            .wrapping_mul(8),
                    ),
                    2 => (
                        mutable_state(x),
                        (x % 7 + 1).wrapping_add(x).wrapping_mul(32),
                    ),
                    3 => (returned(x), x.wrapping_mul(4)),
                    4 => {
                        // bit 0 of `x` selects the first target, bit 1 selects the second.
                        let first = if x & 1 == 0 {
                            x.wrapping_mul(3).wrapping_add(1)
                        } else {
                            x.wrapping_mul(5).wrapping_sub(2)
                        };
                        let second = if (x >> 1) & 1 == 0 {
                            (x / 2).wrapping_mul(3).wrapping_add(1)
                        } else {
                            (x / 2).wrapping_mul(5).wrapping_sub(2)
                        };
                        (fn_pointer(x), first.wrapping_add(second))
                    }
                    5 => (fn_once(x), x.wrapping_sub(x.wrapping_mul(9))),
                    6 => (
                        generic_argument(x),
                        (x % 5)
                            .wrapping_mul(x)
                            .wrapping_add(7)
                            .wrapping_add((x % 5).wrapping_mul(x.wrapping_add(1)).wrapping_add(7)),
                    ),
                    7 => {
                        let a = x % 11;
                        (
                            nested(x),
                            a.wrapping_mul(x)
                                .wrapping_add(a)
                                .wrapping_add(a.wrapping_mul(x.wrapping_add(1)).wrapping_add(a)),
                        )
                    }
                    _ => return 2,
                }
            }
            8..=15 => {
                let mut a = [0u8; 64];
                let mut i = 0;
                while i < 64 {
                    a[i] = unsafe { core::ptr::read_volatile(input.add(17 + i)) };
                    i += 1;
                }
                let target = unsafe { core::ptr::read_volatile(input.add(17 + 64)) };
                match selector {
                    8 => (map_filter_fold(&a), map_filter_fold_expected(&a)),
                    9 => (zip_enumerate(&a), zip_enumerate_expected(&a)),
                    10 => (rev_step_take(&a), rev_step_take_expected(&a)),
                    11 => (chunks_windows(&a), chunks_windows_expected(&a)),
                    12 => (flat_filter_scan(&a), flat_filter_scan_expected(&a)),
                    13 => (predicates(&a, target), predicates_expected(&a, target)),
                    14 => (counter_fold(&a), counter_fold_expected(&a)),
                    15 => (dynamic_dispatch(&a), dynamic_dispatch_expected(&a)),
                    _ => return 2,
                }
            }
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
        data
    }

    fn pattern_data(selector: u8, seed: u8, target: u8) -> Vec<u8> {
        let mut data = vec![selector];
        for i in 1..=64u16 {
            data.push((i * seed as u16 % 256) as u8);
        }
        data.push(target);
        data
    }

    #[test]
    fn test_closures_all_paths() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for selector in 0..=7u8 {
            for x in [0u64, 1, 42, 100, 987_654_321, u64::MAX] {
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

    #[test]
    fn test_iterators_all_paths() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for selector in 0..=7u8 {
            for seed in [1u8, 2, 7] {
                let target = (6 * seed as u16 % 256) as u8;
                mollusk.process_and_validate_instruction(
                    &Instruction {
                        program_id,
                        accounts: vec![],
                        data: pattern_data(selector + 8, seed, target),
                    },
                    &[],
                    &[Check::success()],
                );
            }
        }
    }

    #[test]
    fn test_iterators_absent_target_and_empty_filter() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        let mut ones = vec![8u8, 1];
        ones.extend([1u8; 64]);
        ones.push(1);
        mollusk.process_and_validate_instruction(
            &Instruction {
                program_id,
                accounts: vec![],
                data: ones,
            },
            &[],
            &[Check::success()],
        );

        for seed in [1u8, 2, 7] {
            mollusk.process_and_validate_instruction(
                &Instruction {
                    program_id,
                    accounts: vec![],
                    data: pattern_data(13, seed, 255),
                },
                &[],
                &[Check::success()],
            );
        }
    }

    #[test]
    fn test_indirect_calls_present() {
        // The ELF must contain indirect calls for the two `call_indirect` invocations
        // inside `fn_pointer` and the `dynamic_dispatch` iterator loop.

        let mut path = std::path::PathBuf::from(harness::program_elf());
        path.set_extension("so");
        let elf = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("failed to read ELF at {}: {error}", path.display()));

        const PT_LOAD: u32 = 1;
        const PF_X: u32 = 1;

        fn bytes<const N: usize>(elf: &[u8], range: std::ops::Range<usize>) -> Option<[u8; N]> {
            elf.get(range)?.try_into().ok()
        }

        assert!(
            elf.len() >= 0x40 && elf[0..4] == [0x7f, b'E', b'L', b'F'] && elf[4] == 2,
            "{} is not a 64-bit little-endian ELF",
            path.display()
        );
        let phoff = u64::from_le_bytes(bytes::<8>(&elf, 0x20..0x28).unwrap()) as usize;
        let phentsize = usize::from(u16::from_le_bytes(bytes::<2>(&elf, 0x36..0x38).unwrap()));
        let phnum = usize::from(u16::from_le_bytes(bytes::<2>(&elf, 0x38..0x3a).unwrap()));

        let executable = (0..phnum)
            .filter_map(|index| {
                let at = phoff + index * phentsize;
                let header = bytes::<40>(&elf, at..at + 40).unwrap();
                if u32::from_le_bytes(header[0..4].try_into().unwrap()) != PT_LOAD
                    || u32::from_le_bytes(header[4..8].try_into().unwrap()) & PF_X == 0
                {
                    return None;
                }
                let start = u64::from_le_bytes(header[8..16].try_into().unwrap()) as usize;
                let end = u64::from_le_bytes(header[32..40].try_into().unwrap()) as usize;
                elf.get(start..end)
            })
            .next()
            .unwrap_or_else(|| panic!("{} has no executable segment", path.display()));

        let callx = executable
            .chunks_exact(8)
            .filter(|instruction| instruction[0] == 0x8d && instruction[4..8] == [0; 4])
            .count();
        assert!(
            callx >= 3,
            "expected at least 3 `callx` in {}, found {callx}",
            path.display()
        );
    }
}

#[cfg(not(any(target_arch = "bpf", target_os = "solana")))]
pub mod benchmark {
    use harness::{Benchmark, BenchmarkError, BenchmarkResult, Instruction, Mollusk, Pubkey};

    fn data(selector: u8, x: u64) -> Vec<u8> {
        let mut data = vec![selector];
        data.extend_from_slice(&x.to_le_bytes());
        data
    }

    fn pattern_data(selector: u8, seed: u8) -> Vec<u8> {
        let mut data = vec![selector];
        for i in 1..=64u16 {
            data.push((i * seed as u16 % 256) as u8);
        }
        data.push(0);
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
            run_case(mollusk, program_id, "bench-closures-fnmut", data(2, 12345))?,
            run_case(
                mollusk,
                program_id,
                "bench-closures-returned",
                data(3, 12345),
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-iterators-chain",
                pattern_data(8, 7),
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-iterators-dyn",
                pattern_data(15, 7),
            )?,
        ])
    }
}
