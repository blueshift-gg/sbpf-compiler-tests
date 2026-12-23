#![cfg_attr(any(target_arch = "bpf", target_os = "solana"), no_std)]
#[cfg(any(target_arch = "bpf", target_os = "solana"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod program {
    // END points just after BYTES' last byte, so the linker has to resolve
    // a relocation to the one-past-the-end address of a rodata object.

    #[used]
    pub static BYTES: [u8; 8] = [7; 8];

    pub static END: &[u8] = BYTES.split_at(8).1;

    #[unsafe(no_mangle)]
    pub extern "C" fn entrypoint(_: *mut u8) -> u64 {
        let end = core::hint::black_box(&END);
        let bytes = core::hint::black_box(core::ptr::addr_of!(BYTES)) as usize;

        if end.len() != 0 {
            return 1;
        }
        // The slice's data pointer must be resolved to exactly one past
        // BYTES' last byte.
        if end.as_ptr() as usize != bytes + BYTES.len() {
            return 2;
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use harness::{Check, Instruction, Mollusk, Pubkey};

    #[test]
    fn pointer_resolves_one_past_bytes() {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());

        mollusk.process_and_validate_instruction(
            &Instruction {
                program_id,
                accounts: vec![],
                data: vec![],
            },
            &[],
            &[Check::success()],
        );
    }
}
