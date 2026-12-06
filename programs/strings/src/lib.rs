#![cfg_attr(any(target_arch = "bpf", target_os = "solana"), no_std)]
#[cfg(any(target_arch = "bpf", target_os = "solana"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod program {
    use core::fmt::{Result as FmtResult, Write};

    // string table: selectors 0-5
    static TABLE: [&str; 8] = [
        "a",
        "bb",
        "ccc",
        "ddddd",
        "eeeeeee",
        "fffffffffffff",
        "ggggggggggggggggggggggggggggggg",
        "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh",
    ];

    static PREFIXES: [&str; 4] = ["a", "bb", "ccc", "dddd"];
    static SUFFIXES: [&str; 4] = ["a", "b", "c", "d"];

    struct Entry {
        name: &'static str,
        value: u64,
        tag: u8,
    }

    static ENTRIES: [Entry; 6] = [
        Entry {
            name: "a",
            value: 11,
            tag: 1,
        },
        Entry {
            name: "ccc",
            value: 22,
            tag: 2,
        },
        Entry {
            name: "eeeeeee",
            value: 33,
            tag: 3,
        },
        Entry {
            name: "fffffffffffff",
            value: 44,
            tag: 4,
        },
        Entry {
            name: "ggggggggggggggggggggggggggggggg",
            value: 55,
            tag: 5,
        },
        Entry {
            name: "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh",
            value: 66,
            tag: 6,
        },
    ];

    fn load_u64(input: *mut u8, offset: usize) -> u64 {
        unsafe { core::ptr::read_unaligned(input.add(offset).cast::<u64>()) }
    }

    #[inline(never)]
    fn affix_checks(x: u8) -> u64 {
        let idx = (x % 4) as usize;
        let text = TABLE[idx];
        let starts = u64::from(text.starts_with(PREFIXES[idx]));
        let ends = u64::from(text.ends_with(SUFFIXES[idx]));
        starts
            .wrapping_mul(2)
            .wrapping_add(ends)
            .wrapping_add(text.len() as u64)
    }

    #[inline(never)]
    fn slice_copy(x: u8, expected: *const u8) -> u64 {
        let text = TABLE[(x % 8) as usize];
        let start = ((x % 8) as usize).min(text.len() - 1);
        let end = (start + 1 + (x % 16) as usize).min(text.len());
        let slice = &text[start..end];
        let mut buffer = [0u8; 64];
        let mut i = 0;
        while i < slice.len() {
            buffer[i] = slice.as_bytes()[i];
            i += 1;
        }
        let mut mismatches = 0u64;
        let mut j = 0;
        while j < slice.len() {
            if buffer[j] != unsafe { core::ptr::read_volatile(expected.add(j)) } {
                mismatches += 1;
            }
            j += 1;
        }
        mismatches
    }

    #[inline(never)]
    fn stack_copy(x: u8, expected: *const u8) -> u64 {
        let text = TABLE[(x % 8) as usize];
        let bytes = text.as_bytes();
        let mut buffer = [0u8; 64];
        let mut i = 0;
        while i < bytes.len() {
            buffer[i] = bytes[i];
            i += 1;
        }
        let mut mismatches = 0u64;
        let mut j = 0;
        while j < bytes.len() {
            if buffer[j] != unsafe { core::ptr::read_volatile(expected.add(j)) } {
                mismatches += 1;
            }
            j += 1;
        }
        mismatches
    }

    #[inline(never)]
    fn search_entries(want_tag: u8, want_name: &str) -> Option<u64> {
        let mut found = None;
        let mut i = 0;
        while i < ENTRIES.len() {
            let entry = &ENTRIES[i];
            if entry.tag == want_tag && entry.name == want_name {
                found = Some(entry.value);
            }
            i += 1;
        }
        found
    }

    // fmt: selectors 6-13
    const BUF_LEN: usize = 128;

    struct StackBuf {
        buf: [u8; BUF_LEN],
        len: usize,
    }

    impl StackBuf {
        fn new() -> Self {
            StackBuf {
                buf: [0; BUF_LEN],
                len: 0,
            }
        }
    }

    impl Write for StackBuf {
        fn write_str(&mut self, text: &str) -> FmtResult {
            for &byte in text.as_bytes() {
                if self.len == BUF_LEN {
                    return Err(core::fmt::Error);
                }
                self.buf[self.len] = byte;
                self.len += 1;
            }
            Ok(())
        }
    }

    const VALUES: [u64; 5] = [0, 1, 42, 255, u64::MAX];

    const DISPLAY: [&str; 5] = ["0", "1", "42", "255", "18446744073709551615"];
    const HEX_PADDED: [&str; 5] = [
        "0x00000000",
        "0x00000001",
        "0x0000002a",
        "0x000000ff",
        "0xffffffffffffffff",
    ];
    const RIGHT_PADDED: [&str; 5] = [
        "       0",
        "       1",
        "      42",
        "     255",
        "18446744073709551615",
    ];
    const MULTI: [&str; 5] = [
        "a=0, b=0x2a!",
        "a=1, b=0xff!",
        "a=42, b=0xffffffffffffffff!",
        "a=255, b=0x0!",
        "a=18446744073709551615, b=0x1!",
    ];
    const SEQUENTIAL: [&str; 5] = [
        "0-0x0",
        "1-0x1",
        "42-0x2a",
        "255-0xff",
        "18446744073709551615-0xffffffffffffffff",
    ];
    const TAGGED: [&str; 5] = [
        "tag=0",
        "tag=1",
        "tag=42",
        "tag=255",
        "tag=18446744073709551615",
    ];
    const DIRECT: [&str; 5] = ["0\n", "1\n", "42\n", "255\n", "18446744073709551615\n"];

    #[inline(never)]
    fn format_display(buf: &mut StackBuf, value: u64) -> FmtResult {
        core::write!(buf, "{}", value)
    }

    #[inline(never)]
    fn format_hex(buf: &mut StackBuf, value: u64) -> FmtResult {
        core::write!(buf, "{:#010x}", value)
    }

    #[inline(never)]
    fn format_width(buf: &mut StackBuf, value: u64) -> FmtResult {
        core::write!(buf, "{:>8}", value)
    }

    #[inline(never)]
    fn format_multi(buf: &mut StackBuf, a: u64, b: u64) -> FmtResult {
        core::write!(buf, "a={}, b={:#x}!", a, b)
    }

    #[inline(never)]
    fn format_sequential(buf: &mut StackBuf, value: u64) -> FmtResult {
        core::write!(buf, "{}", value)?;
        core::write!(buf, "-{:#x}", value)
    }

    struct Tagged(u64);

    impl core::fmt::Display for Tagged {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> FmtResult {
            f.write_str("tag")?;
            f.write_char('=')?;
            core::write!(f, "{}", self.0)
        }
    }

    #[inline(never)]
    fn format_custom(buf: &mut StackBuf, value: u64) -> FmtResult {
        core::write!(buf, "{}", Tagged(value))
    }

    #[inline(never)]
    fn direct_write(buf: &mut StackBuf, text: &str) -> FmtResult {
        buf.write_str(text)?;
        buf.write_char('\n')
    }

    #[inline(never)]
    fn format_overflow(buf: &mut StackBuf) -> FmtResult {
        core::write!(buf, "{:0130}", 0u8)
    }

    #[unsafe(no_mangle)]
    extern "C" fn entrypoint(input: *mut u8) -> u64 {
        let selector = unsafe { core::ptr::read_volatile(input.add(16)) };

        match selector {
            0..=5 => {
                let x = unsafe { core::ptr::read_volatile(input.add(17)) };
                let (result, expected) = match selector {
                    0 => (TABLE[(x % 8) as usize].len() as u64, load_u64(input, 18)),
                    1 => {
                        let idx = (x % 8) as usize;
                        let len = unsafe { core::ptr::read_volatile(input.add(18)) } as usize;
                        let data_len =
                            unsafe { core::ptr::read_unaligned(input.add(8).cast::<u64>()) }
                                as usize;
                        if 3 + len > data_len {
                            // The payload cannot fit in the instruction data.
                            return 2;
                        }
                        let bytes = unsafe { core::slice::from_raw_parts(input.add(19), len) };
                        let Ok(input_str) = core::str::from_utf8(bytes) else {
                            // Invalid UTF-8 cannot equal any table entry.
                            return 2;
                        };
                        (u64::from(TABLE[idx] != input_str), 0)
                    }
                    2 => (affix_checks(x), load_u64(input, 18)),
                    3 => (slice_copy(x, unsafe { input.add(18) }), 0),
                    4 => (stack_copy(x, unsafe { input.add(18) }), 0),
                    5 => {
                        let want_idx =
                            unsafe { core::ptr::read_volatile(input.add(18)) } as usize % 8;
                        let found = search_entries(x, TABLE[want_idx]);
                        (found.unwrap_or(0), load_u64(input, 19))
                    }
                    _ => return 2,
                };

                if result == expected {
                    0x0
                } else {
                    0x1
                }
            }
            6..=13 => {
                let raw = unsafe { core::ptr::read_unaligned(input.add(17).cast::<u64>()) };
                let idx = (raw % 5) as usize;
                let value = VALUES[idx];

                let mut buf = StackBuf::new();
                let expected = match selector {
                    6 => format_display(&mut buf, value).map(|_| DISPLAY[idx]),
                    7 => format_hex(&mut buf, value).map(|_| HEX_PADDED[idx]),
                    8 => format_width(&mut buf, value).map(|_| RIGHT_PADDED[idx]),
                    9 => format_multi(&mut buf, value, VALUES[(idx + 2) % 5]).map(|_| MULTI[idx]),
                    10 => format_sequential(&mut buf, value).map(|_| SEQUENTIAL[idx]),
                    11 => format_custom(&mut buf, value).map(|_| TAGGED[idx]),
                    12 => direct_write(&mut buf, DISPLAY[idx]).map(|_| DIRECT[idx]),
                    13 => {
                        if format_overflow(&mut buf).is_err() {
                            return 3;
                        }
                        Ok("")
                    }
                    _ => return 2,
                };

                match expected {
                    Ok(text) if &buf.buf[..buf.len] == text.as_bytes() => 0x0,
                    _ => 0x1,
                }
            }
            _ => return 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use harness::{Check, Instruction, InstructionError, Mollusk, Pubkey};

    const TABLE: [&str; 8] = [
        "a",
        "bb",
        "ccc",
        "ddddd",
        "eeeeeee",
        "fffffffffffff",
        "ggggggggggggggggggggggggggggggg",
        "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh",
    ];

    const PREFIXES: [&str; 4] = ["a", "bb", "ccc", "dddd"];
    const SUFFIXES: [&str; 4] = ["a", "b", "c", "d"];

    fn instruction(program_id: Pubkey, data: Vec<u8>) -> Instruction {
        Instruction {
            program_id,
            accounts: vec![],
            data,
        }
    }

    fn check_success(mollusk: &Mollusk, program_id: Pubkey, data: Vec<u8>) {
        mollusk.process_and_validate_instruction(
            &instruction(program_id, data),
            &[],
            &[Check::success()],
        );
    }

    #[test]
    fn test_string_table_lookup_len() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for x in 0..=12u8 {
            let mut data = vec![0u8, x];
            data.extend_from_slice(&(TABLE[(x % 8) as usize].len() as u64).to_le_bytes());
            check_success(&mollusk, program_id, data);
        }
    }

    #[test]
    fn test_string_table_equality() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for x in 0..=12u8 {
            let text = TABLE[(x % 8) as usize];
            let mut data = vec![1u8, x, text.len() as u8];
            data.extend(text.as_bytes().iter().copied());
            check_success(&mollusk, program_id, data);
        }
    }

    #[test]
    fn test_string_equality_malformed_payload_reports_error() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        // Declared length exceeds the instruction data: rejected.
        let text = TABLE[2];
        let mut truncated = vec![1u8, 2, text.len() as u8 + 1];
        truncated.extend(text.as_bytes().iter().copied());
        let result = mollusk.process_instruction(&instruction(program_id, truncated), &[]);
        assert_eq!(result.raw_result, Err(InstructionError::Custom(2)));

        // Length that fits but invalid UTF-8: rejected.
        let invalid_utf8 = vec![1u8, 2, 2, 0xff, 0xfe];
        let result = mollusk.process_instruction(&instruction(program_id, invalid_utf8), &[]);
        assert_eq!(result.raw_result, Err(InstructionError::Custom(2)));
    }

    #[test]
    fn test_string_table_affix_checks() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for x in 0..=10u8 {
            let idx = (x % 4) as usize;
            let text = TABLE[idx];
            let expected = u64::from(text.starts_with(PREFIXES[idx])) * 2
                + u64::from(text.ends_with(SUFFIXES[idx]))
                + text.len() as u64;

            let mut data = vec![2u8, x];
            data.extend_from_slice(&expected.to_le_bytes());
            check_success(&mollusk, program_id, data);
        }
    }

    #[test]
    fn test_string_table_slice_content() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for x in 0..=20u8 {
            let text = TABLE[(x % 8) as usize];
            let start = ((x % 8) as usize).min(text.len() - 1);
            let end = (start + 1 + (x % 16) as usize).min(text.len());

            let mut data = vec![3u8, x];
            data.extend(text[start..end].as_bytes().iter().copied());
            check_success(&mollusk, program_id, data);
        }
    }

    #[test]
    fn test_string_table_stack_copy() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for x in 0..=10u8 {
            let text = TABLE[(x % 8) as usize];
            let mut data = vec![4u8, x];
            data.extend(text.as_bytes().iter().copied());
            check_success(&mollusk, program_id, data);
        }
    }

    #[test]
    fn test_string_table_entry_search() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for (tag, idx, value) in [
            (1u8, 0u8, 11u64),
            (2, 2, 22),
            (3, 4, 33),
            (4, 5, 44),
            (5, 6, 55),
            (6, 7, 66),
        ] {
            let mut data = vec![5u8, tag, idx];
            data.extend_from_slice(&value.to_le_bytes());
            check_success(&mollusk, program_id, data);
        }
    }

    #[test]
    fn test_string_table_failures() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        // Unknown tag: no entry matches.
        let mut missing = vec![5u8, 9, 0];
        missing.extend_from_slice(&12345u64.to_le_bytes());
        let result = mollusk.process_instruction(&instruction(program_id, missing), &[]);
        assert_eq!(result.raw_result, Err(InstructionError::Custom(1)));

        // Matching entry with a wrong value.
        let mut wrong = vec![5u8, 2, 2];
        wrong.extend_from_slice(&999u64.to_le_bytes());
        let result = mollusk.process_instruction(&instruction(program_id, wrong), &[]);
        assert_eq!(result.raw_result, Err(InstructionError::Custom(1)));

        // Wrong length for the looked-up entry.
        let mut wrong_len = vec![0u8, 3];
        wrong_len.extend_from_slice(&999u64.to_le_bytes());
        let result = mollusk.process_instruction(&instruction(program_id, wrong_len), &[]);
        assert_eq!(result.raw_result, Err(InstructionError::Custom(1)));

        // Looked-up entry with corrupted content.
        let text = TABLE[3];
        let mut corrupted = vec![1u8, 3, text.len() as u8];
        corrupted.extend(text.as_bytes().iter().copied());
        corrupted[3] ^= 1;
        let result = mollusk.process_instruction(&instruction(program_id, corrupted), &[]);
        assert_eq!(result.raw_result, Err(InstructionError::Custom(1)));
    }

    #[test]
    fn test_fmt_all_paths() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for selector in 6..=12u8 {
            for raw in [0u64, 1, 2, 3, 4, 5, 1234] {
                let mut data = vec![selector];
                data.extend_from_slice(&raw.to_le_bytes());
                mollusk.process_and_validate_instruction(
                    &Instruction {
                        program_id,
                        accounts: vec![],
                        data,
                    },
                    &[],
                    &[Check::success()],
                );
            }
        }
    }

    #[test]
    fn test_fmt_overflow_reports_error() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        for raw in [0u64, 1234] {
            let mut data = vec![13u8];
            data.extend_from_slice(&raw.to_le_bytes());
            let instruction = Instruction {
                program_id,
                accounts: vec![],
                data,
            };
            let result = mollusk.process_instruction(&instruction, &[]);
            assert_eq!(result.raw_result, Err(InstructionError::Custom(3)));
        }
    }
}

#[cfg(not(any(target_arch = "bpf", target_os = "solana")))]
pub mod benchmark {
    use harness::{Benchmark, BenchmarkError, BenchmarkResult, Instruction, Mollusk, Pubkey};

    fn fmt_data(selector: u8, raw: u64) -> Vec<u8> {
        let mut data = vec![selector];
        data.extend_from_slice(&raw.to_le_bytes());
        data
    }

    pub fn run(
        mollusk: &Mollusk,
        program_id: Pubkey,
    ) -> Result<Vec<BenchmarkResult>, BenchmarkError> {
        let fmt_int = Benchmark::new("bench-fmt-write-int").run(
            mollusk,
            &Instruction {
                program_id,
                accounts: vec![],
                data: fmt_data(6, 42),
            },
            &[],
        )?;
        let fmt_multi = Benchmark::new("bench-fmt-write-multi").run(
            mollusk,
            &Instruction {
                program_id,
                accounts: vec![],
                data: fmt_data(9, 42),
            },
            &[],
        )?;

        let mut lookup = vec![1u8, 3, 5];
        lookup.extend(b"ddddd");
        let lookup = Benchmark::new("bench-string-lookup").run(
            mollusk,
            &Instruction {
                program_id,
                accounts: vec![],
                data: lookup,
            },
            &[],
        )?;

        let mut search = vec![5u8, 3, 4];
        search.extend_from_slice(&33u64.to_le_bytes());
        let search = Benchmark::new("bench-string-search").run(
            mollusk,
            &Instruction {
                program_id,
                accounts: vec![],
                data: search,
            },
            &[],
        )?;

        Ok(vec![fmt_int, fmt_multi, lookup, search])
    }
}
