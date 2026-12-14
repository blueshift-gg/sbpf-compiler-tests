#![cfg_attr(any(target_arch = "bpf", target_os = "solana"), no_std)]
#![cfg_attr(
    any(target_arch = "bpf", target_os = "solana"),
    feature(asm_experimental_arch)
)]

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod program {
    const SBPF_SYNTAX_MESSAGE: &str = "inline-asm-sbpf";
    const BPF_SYNTAX_MESSAGE: &str = "inline-asm-bpf";

    /// Logs SBPF_SYNTAX_MESSAGE and exits with `code`, using sbpf assembly syntax.
    #[inline(never)]
    unsafe extern "C" fn log_and_exit_sbpf(code: u64) -> u64 {
        let exit_code;
        unsafe {
            core::arch::asm!(
                "mov64 r1, {}",
                "mov64 r2, {}",
                "call sol_log_",
                "mov64 r0, r6",
                in(reg) SBPF_SYNTAX_MESSAGE.as_ptr(),
                in(reg) SBPF_SYNTAX_MESSAGE.len(),
                in("r6") code,
                lateout("r0") exit_code,
                out("r1") _,
                out("r2") _,
            );
        }
        exit_code
    }

    /// Logs BPF_SYNTAX_MESSAGE and exits with `code`, using LLVM BPF syntax.
    #[inline(never)]
    unsafe extern "C" fn log_and_exit_bpf(code: u64) -> u64 {
        let exit_code;
        unsafe {
            core::arch::asm!(
                "r1 = {}",
                "r2 = {}",
                "call sol_log_",
                "r0 = r6",
                in(reg) BPF_SYNTAX_MESSAGE.as_ptr(),
                in(reg) BPF_SYNTAX_MESSAGE.len(),
                in("r6") code,
                lateout("r0") exit_code,
                out("r1") _,
                out("r2") _,
            );
        }
        exit_code
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn entrypoint(input: *mut u8) -> u64 {
        let len = input.add(8).cast::<u64>().read_unaligned() as usize;
        let instruction_data = core::slice::from_raw_parts(input.add(16), len);
        let (selector, code) = if instruction_data.len() >= 9 {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&instruction_data[1..9]);
            (instruction_data[0], u64::from_le_bytes(bytes))
        } else {
            (0, 0)
        };

        match selector {
            0 => log_and_exit_sbpf(code),
            _ => log_and_exit_bpf(code),
        }
    }
}

#[cfg(test)]
mod tests {
    use harness::{Instruction, InstructionError, Mollusk, Pubkey};
    use solana_svm_log_collector::LogCollector;

    fn mollusk() -> (Mollusk, Pubkey) {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());
        (mollusk, program_id)
    }

    fn instruction(program_id: Pubkey, selector: u8, code: u64) -> Instruction {
        let mut data = vec![selector];
        data.extend_from_slice(&code.to_le_bytes());
        Instruction {
            program_id,
            accounts: vec![],
            data,
        }
    }

    #[test]
    fn test_inline_asm_exit_code_zero_succeeds() {
        let (mollusk, program_id) = mollusk();
        for selector in 0..=1u8 {
            let result = mollusk.process_instruction(&instruction(program_id, selector, 0), &[]);
            assert_eq!(result.raw_result, Ok(()), "selector: {selector}");
        }
    }

    #[test]
    fn test_inline_asm_non_zero_exit_code_fails() {
        let (mollusk, program_id) = mollusk();
        for selector in 0..=1u8 {
            for (code, expected) in [
                (1u64, InstructionError::Custom(1)),
                (2, InstructionError::Custom(2)),
                (7, InstructionError::Custom(7)),
            ] {
                let result =
                    mollusk.process_instruction(&instruction(program_id, selector, code), &[]);
                assert_eq!(
                    result.raw_result,
                    Err(expected),
                    "selector: {selector}, code: {code:#x}"
                );
            }
        }
    }

    #[test]
    fn test_inline_asm_logs_message() {
        let (mut mollusk, program_id) = mollusk();
        let logger = LogCollector::new_ref();
        mollusk.logger = Some(logger.clone());

        for (selector, message) in [(0u8, "inline-asm-sbpf"), (1u8, "inline-asm-bpf")] {
            let result = mollusk.process_instruction(&instruction(program_id, selector, 0), &[]);
            assert_eq!(result.raw_result, Ok(()), "selector: {selector}");
            let logs = logger.borrow().get_recorded_content().to_vec();
            assert!(
                logs.iter().any(|log| log.contains(message)),
                "selector: {selector}, logs: {logs:?}"
            );
        }
    }
}
