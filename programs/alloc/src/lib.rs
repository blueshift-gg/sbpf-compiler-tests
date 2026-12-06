#![cfg_attr(any(target_arch = "bpf", target_os = "solana"), no_std)]
#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod program {
    extern crate alloc;

    use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
    use core::{
        alloc::{GlobalAlloc, Layout},
        hint::black_box,
        mem::align_of,
    };
    use pinocchio::{
        entrypoint::{BumpAllocator, HEAP_START_ADDRESS, MAX_HEAP_LENGTH},
        error::ProgramError,
        AccountView, Address, ProgramResult,
    };

    pinocchio::program_entrypoint!(process_instruction);
    pinocchio::default_allocator!();
    pinocchio::nostd_panic_handler!();

    /// Allocation whose layout requires alignment of 64 bytes.
    #[repr(C, align(64))]
    struct Align64(u64, [u8; 56]);

    fn process_instruction(
        _program_id: &Address,
        _accounts: &mut [AccountView],
        data: &[u8],
    ) -> ProgramResult {
        match data.split_first() {
            // A single boxed scalar.
            Some((&0, payload)) => box_scalar(payload),
            // Vector growth and reallocation.
            Some((&1, payload)) => vec_growth(payload),
            // String building and formatting.
            Some((&2, payload)) => string_ops(payload),
            // Boxed slices.
            Some((&3, payload)) => boxed_slices(payload),
            // Multiple live allocations with different alignment requirements.
            Some((&4, payload)) => aligned_allocations(payload),
            // Allocation failure reported as a null pointer.
            Some((&5, _)) => heap_allocation_failure(),
            // Bump allocator boundary behavior over a small heap window.
            Some((&6, _)) => allocator_boundary(),
            // Heap exhaustion through a `Vec`, which panics.
            Some((&7, _)) => heap_exhaustion(),
            // Zeroed allocation through the `alloc_zeroed` path.
            Some((&8, _)) => zeroed_allocation(),
            _ => Err(ProgramError::InvalidInstructionData),
        }
    }

    #[inline(never)]
    fn box_scalar(payload: &[u8]) -> ProgramResult {
        let boxed = Box::new(payload.len());
        let value = **black_box(&boxed);
        if value == payload.len() {
            Ok(())
        } else {
            Err(ProgramError::Custom(1))
        }
    }

    #[inline(never)]
    fn expected_element(byte: u8, index: usize) -> u64 {
        (byte as u64) | ((index as u64) << 32)
    }

    /// Grows a vector past its capacity several times so it has to
    /// reallocate, verifying that every reallocation copies the elements.
    #[inline(never)]
    fn vec_growth(payload: &[u8]) -> ProgramResult {
        let mut vector: Vec<u64> = Vec::with_capacity(1);
        let mut capacity = vector.capacity();
        let mut reallocations = 0usize;

        for (index, byte) in payload.iter().enumerate() {
            vector.push(expected_element(*byte, index));
            if vector.capacity() > capacity {
                capacity = vector.capacity();
                reallocations += 1;
                // A reallocation must have copied every element so far.
                for (position, element) in vector.iter().enumerate() {
                    if *element != expected_element(payload[position], position) {
                        return Err(ProgramError::Custom(2));
                    }
                }
            }
        }

        if reallocations < 2 {
            // The payload is too small to have forced any reallocation.
            return Err(ProgramError::Custom(1));
        }
        if vector.len() != payload.len() {
            return Err(ProgramError::Custom(3));
        }
        for (index, element) in vector.iter().enumerate() {
            if *element != expected_element(payload[index], index) {
                return Err(ProgramError::Custom(4));
            }
        }
        if vector.pop()
            != Some(expected_element(
                payload[payload.len() - 1],
                payload.len() - 1,
            ))
        {
            return Err(ProgramError::Custom(5));
        }
        Ok(())
    }

    #[inline(never)]
    fn hex_digit(digit: u8) -> u8 {
        if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        }
    }

    /// Builds a `String` incrementally with `push_str` and `push`, forcing
    /// its buffer to reallocate, then formats into another `String` and
    /// verifies the exact bytes.
    #[inline(never)]
    fn string_ops(payload: &[u8]) -> ProgramResult {
        let tag = payload.first().copied().unwrap_or(b'!');

        let mut string = String::from("sbpf");
        string.push_str("-alloc");
        string.push(tag as char);

        if string.len() != 11 {
            return Err(ProgramError::Custom(1));
        }
        // Growing the string must have reallocated and copied the bytes.
        let expected = [
            b's', b'b', b'p', b'f', b'-', b'a', b'l', b'l', b'o', b'c', tag,
        ];
        if string.as_bytes() != expected.as_slice() {
            return Err(ProgramError::Custom(2));
        }

        // `format!` writes through the global allocator.
        let formatted = format!("{string}-{tag:02x}");
        let mut expected_formatted = Vec::with_capacity(14);
        expected_formatted.extend_from_slice(&expected);
        expected_formatted.push(b'-');
        expected_formatted.push(hex_digit(tag >> 4));
        expected_formatted.push(hex_digit(tag & 0x0f));
        if formatted.as_bytes() != expected_formatted.as_slice() || formatted.len() != 14 {
            return Err(ProgramError::Custom(3));
        }
        Ok(())
    }

    /// Converts a vector into a boxed slice sized to its exact length and
    /// checks a boxed slice of words for alignment.
    #[inline(never)]
    fn boxed_slices(payload: &[u8]) -> ProgramResult {
        let vector = payload.to_vec();
        let boxed: Box<[u8]> = vector.into_boxed_slice();
        if boxed.len() != payload.len() {
            return Err(ProgramError::Custom(1));
        }
        for (index, byte) in boxed.iter().enumerate() {
            if *byte != payload[index] {
                return Err(ProgramError::Custom(2));
            }
        }

        let words: Box<[u64]> = vec![0x0102_0304_0506_0708u64; 3].into_boxed_slice();
        if black_box(words.as_ptr()) as usize % align_of::<u64>() != 0 {
            return Err(ProgramError::Custom(3));
        }
        if words[0] != 0x0102_0304_0506_0708 || words[2] != 0x0102_0304_0506_0708 {
            return Err(ProgramError::Custom(4));
        }
        Ok(())
    }

    /// Keeps several allocations with different size and alignment
    /// requirements live at the same time.
    #[inline(never)]
    fn aligned_allocations(payload: &[u8]) -> ProgramResult {
        let first = payload.first().copied().unwrap_or(0);
        let word_value = 0x0102_0304_0506_0708u64 | ((first as u64) << 56);
        let quad_value = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f00u128 | (first as u128);
        let quad_element = 0x1100u128 | ((first as u128) << 8);

        let byte = Box::new(first);
        let word = Box::new(word_value);
        let quad = Box::new(quad_value);
        let aligned = Box::new(Align64(first as u64, [first; 56]));
        let mut quads: Vec<u128> = Vec::with_capacity(2);
        quads.push(quad_element);
        quads.push(!quad_element);

        let pointers = [
            (black_box(&*byte) as *const u8 as usize, align_of::<u8>()),
            (black_box(&*word) as *const u64 as usize, align_of::<u64>()),
            (
                black_box(&*quad) as *const u128 as usize,
                align_of::<u128>(),
            ),
            (
                black_box(&*aligned) as *const Align64 as usize,
                align_of::<Align64>(),
            ),
            (black_box(quads.as_ptr()) as usize, align_of::<u128>()),
        ];
        for (pointer, alignment) in pointers {
            if pointer % alignment != 0 {
                return Err(ProgramError::Custom(1));
            }
        }

        // The values must be intact in their new locations.
        if *black_box(&*byte) != first {
            return Err(ProgramError::Custom(2));
        }
        if *black_box(&*word) != word_value {
            return Err(ProgramError::Custom(3));
        }
        if *black_box(&*quad) != quad_value {
            return Err(ProgramError::Custom(4));
        }
        let aligned_ref: &Align64 = black_box(&*aligned);
        if aligned_ref.0 != first as u64 || aligned_ref.1 != [first; 56] {
            return Err(ProgramError::Custom(5));
        }
        if quads.len() != 2 || quads[0] != quad_element || quads[1] != !quad_element {
            return Err(ProgramError::Custom(6));
        }
        Ok(())
    }

    /// Fills the mapped heap to its exact boundary so the exact fit must
    /// succeed with its final byte writable, and the next one byte
    /// allocation must return null.
    #[inline(never)]
    fn heap_allocation_failure() -> ProgramResult {
        // Mollusk maps the default 32 KiB heap per instruction.
        const MAPPED_HEAP_LENGTH: usize = 32 * 1024;

        let allocator = unsafe {
            BumpAllocator::new_unchecked(HEAP_START_ADDRESS as usize, MAPPED_HEAP_LENGTH)
        };

        // The first 16 bytes go to the position word and alignment padding.
        let size = MAPPED_HEAP_LENGTH - 16;
        let layout = Layout::from_size_align(size, 16).unwrap();
        let pointer = unsafe { allocator.alloc(layout) };
        if pointer.is_null() {
            return Err(ProgramError::Custom(1));
        }
        // The final byte of the mapped heap must be writable.
        let last = unsafe { pointer.add(size - 1) };
        unsafe {
            last.write_volatile(0x5a);
            if last.read_volatile() != 0x5a {
                return Err(ProgramError::Custom(2));
            }
        }

        // The heap is full so the next one byte allocation must fail.
        let layout = Layout::from_size_align(1, 1).unwrap();
        if !unsafe { allocator.alloc(layout) }.is_null() {
            return Err(ProgramError::Custom(3));
        }

        // Requests beyond the maximum heap length must fail with null.
        let size = black_box(MAX_HEAP_LENGTH as usize + 1);
        let layout = Layout::from_size_align(size, 1).unwrap();
        let pointer = unsafe { alloc::alloc::alloc(layout) };
        if !black_box(pointer).is_null() {
            return Err(ProgramError::Custom(4));
        }
        Ok(())
    }

    /// Requests more memory than the heap allows through `Vec::with_capacity`:
    /// the null failure goes back to `Vec`'s code, which panics, so the
    /// runtime reports `ProgramFailedToComplete`.
    #[inline(never)]
    fn heap_exhaustion() -> ProgramResult {
        let oversized: Vec<u8> = Vec::with_capacity(MAX_HEAP_LENGTH as usize + 1);
        black_box(oversized);
        Err(ProgramError::Custom(1))
    }

    /// Allocates within a small window of the heap so the window must fill
    /// exactly, and the next one byte allocation must return null.
    #[inline(never)]
    fn allocator_boundary() -> ProgramResult {
        const WINDOW_START_OFFSET: usize = 0x2000;
        const WINDOW_LEN: usize = 0x400;
        // The first allocation is aligned to 16 and takes 0x100 bytes, so
        // the position lands at 0x110.
        const FIRST_ALLOCATION_END: usize = 0x110;

        let window_start = HEAP_START_ADDRESS as usize + WINDOW_START_OFFSET;
        let allocator = unsafe { BumpAllocator::new_unchecked(window_start, WINDOW_LEN) };

        unsafe {
            let fits = Layout::from_size_align(0x100, 16).unwrap();
            let pointer = allocator.alloc(fits);
            if pointer.is_null() {
                return Err(ProgramError::Custom(1));
            }
            if pointer as usize % 16 != 0 {
                return Err(ProgramError::Custom(2));
            }
            pointer.write_volatile(0x5a);
            if pointer.read_volatile() != 0x5a {
                return Err(ProgramError::Custom(3));
            }

            // Fill the window to its exact end.
            let remaining = WINDOW_LEN - FIRST_ALLOCATION_END;
            let exact = Layout::from_size_align(remaining, 16).unwrap();
            let pointer = allocator.alloc(exact);
            if pointer.is_null() {
                return Err(ProgramError::Custom(4));
            }
            let last = pointer.add(remaining - 1);
            last.write_volatile(0x5a);
            if last.read_volatile() != 0x5a {
                return Err(ProgramError::Custom(5));
            }

            // The window is full so the next one byte allocation must fail.
            let one_byte = Layout::from_size_align(1, 1).unwrap();
            if !allocator.alloc(one_byte).is_null() {
                return Err(ProgramError::Custom(6));
            }
        }
        Ok(())
    }

    /// Allocates a zeroed vector through the `alloc_zeroed` path of the
    /// allocator: the bytes must read back as zero.
    #[inline(never)]
    fn zeroed_allocation() -> ProgramResult {
        let zeros: Vec<u8> = vec![0u8; 64];
        if zeros.len() != 64 {
            return Err(ProgramError::Custom(1));
        }
        for (_, byte) in black_box(&zeros).iter().enumerate() {
            if *byte != 0 {
                return Err(ProgramError::Custom(2));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use harness::{Check, Instruction, InstructionError, Mollusk};

    fn process(data: Vec<u8>) -> Result<(), InstructionError> {
        let mollusk = Mollusk::new(&[2u8; 32].into(), &harness::program_elf());
        let instruction = Instruction::new_with_bytes([2u8; 32].into(), &data, vec![]);
        mollusk.process_instruction(&instruction, &[]).raw_result
    }

    #[test]
    pub fn test_alloc() {
        let mollusk = Mollusk::new(&[2u8; 32].into(), &harness::program_elf());
        mollusk.process_and_validate_instruction(
            &Instruction {
                program_id: [2u8; 32].into(),
                accounts: vec![],
                // Selector 0: box a single scalar.
                data: vec![0, 0xaa, 0xbb, 0xcc],
            },
            &vec![],
            &[Check::success()],
        );
    }

    #[test]
    pub fn test_vec_growth_reallocates_and_preserves_contents() {
        // Payloads too small to trigger a reallocation report an error.
        assert_eq!(process(vec![1]), Err(InstructionError::Custom(1)));
        assert_eq!(
            process(vec![1, 0x01, 0x02]),
            Err(InstructionError::Custom(1))
        );

        // 16 pushes force four reallocations (capacity 1, 2, 4, 8, 16).
        let mut data = vec![1u8];
        data.extend((0..16u8).map(|index| 0xa0 + index));
        assert_eq!(process(data), Ok(()));
    }

    #[test]
    pub fn test_string_build_and_format() {
        assert_eq!(process(vec![2, b'A']), Ok(()));
    }

    #[test]
    pub fn test_boxed_slice() {
        assert_eq!(process(vec![3, 1, 2, 3, 4, 5]), Ok(()));
    }

    #[test]
    pub fn test_multiple_aligned_allocations() {
        assert_eq!(process(vec![4, 0x5a]), Ok(()));
    }

    #[test]
    pub fn test_allocation_failure_reports_null() {
        assert_eq!(process(vec![5]), Ok(()));
    }

    #[test]
    pub fn test_allocator_boundary() {
        assert_eq!(process(vec![6]), Ok(()));
    }

    #[test]
    pub fn test_heap_exhaustion() {
        assert_eq!(
            process(vec![7]),
            Err(InstructionError::ProgramFailedToComplete)
        );
    }

    #[test]
    pub fn test_zeroed_allocation() {
        assert_eq!(process(vec![8]), Ok(()));
    }
}

#[cfg(not(any(target_arch = "bpf", target_os = "solana")))]
pub mod benchmark {
    use harness::{Benchmark, BenchmarkError, BenchmarkResult, Instruction, Mollusk, Pubkey};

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
        // Selector 0: a single boxed scalar.
        let box_alloc = run_case(
            mollusk,
            program_id,
            "bench-alloc-box",
            vec![0, 0xaa, 0xbb, 0xcc],
        )?;

        // Selector 1: 16 pushes forcing four reallocations.
        let mut growth_data = vec![1u8];
        growth_data.extend((0..16u8).map(|index| 0xa0 + index));
        let vec_growth = run_case(mollusk, program_id, "bench-alloc-vec-growth", growth_data)?;

        // Selector 2: String building and formatting.
        let string = run_case(mollusk, program_id, "bench-alloc-string", vec![2, b'A'])?;

        // Selector 3: boxed slices.
        let boxed_slice = run_case(
            mollusk,
            program_id,
            "bench-alloc-boxed-slice",
            vec![3, 1, 2, 3, 4, 5],
        )?;

        // Selector 4: multiple aligned allocations.
        let aligned = run_case(mollusk, program_id, "bench-alloc-aligned", vec![4, 0x5a])?;

        // Selector 5: allocation failure reported as null.
        let allocation_failure = run_case(
            mollusk,
            program_id,
            "bench-alloc-allocation-failure",
            vec![5],
        )?;

        // Selector 6: bump allocator boundary behavior.
        let boundary = run_case(mollusk, program_id, "bench-alloc-boundary", vec![6])?;

        // Selector 7: heap exhaustion, which panics.
        let exhaustion = run_case(mollusk, program_id, "bench-alloc-exhaustion", vec![7])?;

        // Selector 8: zeroed allocation.
        let zeroed = run_case(mollusk, program_id, "bench-alloc-zeroed", vec![8])?;

        Ok(vec![
            box_alloc,
            vec_growth,
            string,
            boxed_slice,
            aligned,
            allocation_failure,
            boundary,
            exhaustion,
            zeroed,
        ])
    }
}
