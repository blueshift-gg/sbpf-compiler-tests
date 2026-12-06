#![cfg_attr(any(target_arch = "bpf", target_os = "solana"), no_std)]

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

pub const OP_SIX_ARGS: u64 = 0;
pub const OP_EIGHT_ARGS: u64 = 1;
pub const OP_MIXED_WIDTHS: u64 = 2;
pub const OP_AGGREGATE_ARGS: u64 = 3;
pub const OP_STRUCT_RETURN: u64 = 4;
pub const OP_TUPLE_RETURN: u64 = 5;
pub const OP_NESTED: u64 = 6;
pub const OP_SMALL_RET: u64 = 7;
pub const OP_U128_RET: u64 = 8;
pub const OP_U128_STACK: u64 = 9;
pub const OP_SMALL_AGG: u64 = 10;
pub const OP_TWO_AGGS: u64 = 11;
pub const OP_FLOAT_ARGS: u64 = 12;
pub const OP_ENUM_ARGS: u64 = 13;
pub const OP_INDIRECT_STACK: u64 = 14;

#[cfg(any(target_arch = "bpf", target_os = "solana"))]
mod program {
    use {
        super::*,
        core::ptr::{read_unaligned, read_volatile},
    };

    /// Six u64 arguments: the last one is stack-passed.
    #[inline(never)]
    extern "C" fn add_six(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> u64 {
        a.wrapping_add(b.wrapping_mul(2))
            .wrapping_add(c.wrapping_mul(3))
            .wrapping_add(d.wrapping_mul(4))
            .wrapping_add(e.wrapping_mul(5))
            .wrapping_add(f.wrapping_mul(6))
    }

    /// Eight u64 arguments: the last three are stack-passed.
    #[inline(never)]
    extern "C" fn add_eight(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64) -> u64 {
        a.wrapping_add(b.wrapping_mul(2))
            .wrapping_add(c.wrapping_mul(3))
            .wrapping_add(d.wrapping_mul(4))
            .wrapping_add(e.wrapping_mul(5))
            .wrapping_add(f.wrapping_mul(6))
            .wrapping_add(g.wrapping_mul(7))
            .wrapping_add(h.wrapping_mul(8))
    }

    /// One argument of every integer width, signed and unsigned.
    #[inline(never)]
    extern "C" fn mixed_widths(
        a: u8,
        b: u16,
        c: u32,
        d: u64,
        e: i8,
        f: i16,
        g: i32,
        h: i64,
    ) -> u64 {
        (a as u64)
            .wrapping_add((b as u64).wrapping_mul(2))
            .wrapping_add((c as u64).wrapping_mul(3))
            .wrapping_add(d.wrapping_mul(4))
            .wrapping_add((e as i64 as u64).wrapping_mul(5))
            .wrapping_add((f as i64 as u64).wrapping_mul(6))
            .wrapping_add((g as i64 as u64).wrapping_mul(7))
            .wrapping_add((h as u64).wrapping_mul(8))
    }

    /// An aggregate (six u64 fields and a u128) passed by value, plus three
    /// scalar arguments.
    #[derive(Clone, Copy)]
    struct Big {
        w0: u64,
        w1: u64,
        w2: u64,
        w3: u64,
        w4: u64,
        w5: u64,
        wide: u128,
    }

    #[inline(never)]
    fn sum_big(b: Big, x: u64, y: u64, z: u64) -> u64 {
        b.w0.wrapping_add(b.w1.wrapping_mul(2))
            .wrapping_add(b.w2.wrapping_mul(3))
            .wrapping_add(b.w3.wrapping_mul(4))
            .wrapping_add(b.w4.wrapping_mul(5))
            .wrapping_add(b.w5.wrapping_mul(6))
            .wrapping_add((b.wide as u64).wrapping_mul(7))
            .wrapping_add(((b.wide >> 64) as u64).wrapping_mul(8))
            .wrapping_add(x.wrapping_mul(9))
            .wrapping_add(y.wrapping_mul(10))
            .wrapping_add(z.wrapping_mul(11))
    }

    /// Eight stack-crossing arguments, returning a 48-byte struct by value.
    #[repr(C)]
    struct Six {
        w0: u64,
        w1: u64,
        w2: u64,
        w3: u64,
        w4: u64,
        w5: u64,
    }

    #[inline(never)]
    extern "C" fn pack_six(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64) -> Six {
        Six {
            w0: a,
            w1: b,
            w2: c,
            w3: d,
            w4: e,
            w5: f.wrapping_add(g).wrapping_add(h),
        }
    }

    /// Six arguments, returning a 48-byte tuple by value.
    #[inline(never)]
    fn make_tuple(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
    ) -> (u64, u64, u64, u64, u64, u64) {
        (a, b, c, d, e, f)
    }

    /// Callee of the nested operation.
    #[inline(never)]
    fn nested_inner(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64) -> u64 {
        a.wrapping_add(b.wrapping_mul(2))
            .wrapping_add(c.wrapping_mul(3))
            .wrapping_add(d.wrapping_mul(4))
            .wrapping_add(e.wrapping_mul(5))
            .wrapping_add(f.wrapping_mul(6))
            .wrapping_add(g.wrapping_mul(7))
            .wrapping_add(h.wrapping_mul(8))
    }

    /// Passes eight stack-crossing arguments of its own and keeps sixteen
    /// locals live across the inner call. The volatile reads cannot be sunk
    /// past the call, so the locals must survive it in the frame.
    #[inline(never)]
    fn nested_outer(
        a: u64,
        b: u64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
        g: u64,
        h: u64,
        more: *const u64,
    ) -> u64 {
        let mut locals = [0u64; 16];
        for (i, slot) in locals.iter_mut().enumerate() {
            *slot = unsafe { read_volatile(more.add(i)) };
        }
        let mut acc = nested_inner(
            locals[0], locals[1], locals[2], locals[3], locals[4], locals[5], locals[6], locals[7],
        );
        for (i, &x) in locals.iter().enumerate() {
            acc = acc.wrapping_add(x.wrapping_mul(i as u64 + 1));
        }
        acc.wrapping_add(a)
            .wrapping_add(b.wrapping_mul(2))
            .wrapping_add(c.wrapping_mul(3))
            .wrapping_add(d.wrapping_mul(4))
            .wrapping_add(e.wrapping_mul(5))
            .wrapping_add(f.wrapping_mul(6))
            .wrapping_add(g.wrapping_mul(7))
            .wrapping_add(h.wrapping_mul(8))
    }

    /// Return-size boundary: 8, 16 and 24-byte structs.
    #[repr(C)]
    struct One {
        w0: u64,
    }

    #[repr(C)]
    struct Two {
        w0: u64,
        w1: u64,
    }

    #[repr(C)]
    struct Three {
        w0: u64,
        w1: u64,
        w2: u64,
    }

    /// 8 bytes: returns in a single register: the smallest struct return.
    #[inline(never)]
    extern "C" fn ret_one(a: u64) -> One {
        One {
            w0: core::hint::black_box(a),
        }
    }

    /// 16 bytes: returns in a register pair: the largest that fits.
    #[inline(never)]
    extern "C" fn ret_two(a: u64, b: u64) -> Two {
        Two {
            w0: core::hint::black_box(a),
            w1: core::hint::black_box(b),
        }
    }

    /// 24 bytes: too large for the return registers: the caller passes a
    /// return-area pointer and this writes the fields into the caller's
    /// frame.
    #[inline(never)]
    extern "C" fn ret_three(a: u64, b: u64, c: u64) -> Three {
        Three {
            w0: a,
            w1: b,
            w2: c,
        }
    }

    /// Direct u128 return through two registers.
    #[inline(never)]
    fn id_u128(a: u128) -> u128 {
        core::hint::black_box(a)
    }

    /// Three u128 arguments: their halves overflow into the outgoing area.
    /// The fold mixes both halves, so a corrupted stack-passed half is caught.
    #[inline(never)]
    fn u128_stack(a: u128, b: u128, c: u128) -> u64 {
        let f = a ^ b.wrapping_mul(3) ^ c.wrapping_mul(5);
        (f as u64) ^ ((f >> 64) as u64).rotate_left(1)
    }

    /// A 16-byte aggregate by value, delivered in registers.
    #[derive(Clone, Copy)]
    #[repr(C)]
    struct Small {
        w0: u64,
        w1: u64,
    }

    #[inline(never)]
    extern "C" fn sum_small(s: Small, x: u64) -> u64 {
        s.w0.wrapping_add(s.w1.wrapping_mul(2))
            .wrapping_add(x.wrapping_mul(3))
    }

    /// Two 24-byte aggregates by value in one call.
    #[derive(Clone, Copy)]
    #[repr(C)]
    struct Pair {
        p0: u64,
        p1: u64,
        p2: u64,
    }

    #[inline(never)]
    extern "C" fn sum_two(a: Pair, b: Pair, x: u64) -> u64 {
        a.p0.wrapping_add(a.p1.wrapping_mul(2))
            .wrapping_add(a.p2.wrapping_mul(3))
            .wrapping_add(b.p0.wrapping_mul(4))
            .wrapping_add(b.p1.wrapping_mul(5))
            .wrapping_add(b.p2.wrapping_mul(6))
            .wrapping_add(x.wrapping_mul(7))
    }

    /// Floats classified alongside integers in one argument list.
    #[inline(never)]
    extern "C" fn f64_mix(a: u64, f: f64, b: i32, g: f64) -> u64 {
        a ^ f.to_bits() ^ (b as i64 as u64).wrapping_mul(3) ^ g.to_bits().rotate_left(7)
    }

    #[inline(never)]
    extern "C" fn f32_mix(a: u32, f: f32) -> u32 {
        a ^ f.to_bits()
    }

    /// Enums passed by value: a 16-byte Option and an 8-byte Result.
    #[inline(never)]
    fn enum_mix(o: Option<u64>, r: Result<u32, u8>) -> u64 {
        (match o {
            Some(v) => v,
            None => 0,
        })
        .wrapping_add(match r {
            Ok(v) => v as u64,
            Err(e) => e as u64,
        })
    }

    /// An indirect call whose target takes eight arguments, three of them
    /// stack-passed.
    #[inline(never)]
    extern "C" fn wide_a(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64) -> u64 {
        a.wrapping_add(b.wrapping_mul(2))
            .wrapping_add(c.wrapping_mul(3))
            .wrapping_add(d.wrapping_mul(4))
            .wrapping_add(e.wrapping_mul(5))
            .wrapping_add(f.wrapping_mul(6))
            .wrapping_add(g.wrapping_mul(7))
            .wrapping_add(h.wrapping_mul(8))
    }

    #[inline(never)]
    extern "C" fn wide_b(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64) -> u64 {
        h.wrapping_add(g.wrapping_mul(2))
            .wrapping_add(f.wrapping_mul(3))
            .wrapping_add(e.wrapping_mul(4))
            .wrapping_add(d.wrapping_mul(5))
            .wrapping_add(c.wrapping_mul(6))
            .wrapping_add(b.wrapping_mul(7))
            .wrapping_add(a.wrapping_mul(8))
    }

    type Wide = extern "C" fn(u64, u64, u64, u64, u64, u64, u64, u64) -> u64;

    const WIDE_TABLE: [Wide; 2] = [wide_a, wide_b];

    #[unsafe(no_mangle)]
    extern "C" fn entrypoint(input: *mut u8) -> u64 {
        let op = unsafe { input.add(16).cast::<u64>().read_unaligned() };
        let words = unsafe { input.add(24) } as *const u64;
        let word = |i: usize| unsafe { read_unaligned(words.add(i)) };

        let (result, expected) = match op {
            OP_SIX_ARGS => {
                let (a, b, c, d, e, f) = (word(0), word(1), word(2), word(3), word(4), word(5));
                (
                    add_six(a, b, c, d, e, f),
                    a.wrapping_add(b.wrapping_mul(2))
                        .wrapping_add(c.wrapping_mul(3))
                        .wrapping_add(d.wrapping_mul(4))
                        .wrapping_add(e.wrapping_mul(5))
                        .wrapping_add(f.wrapping_mul(6)),
                )
            }
            OP_EIGHT_ARGS => {
                let w: [u64; 8] = core::array::from_fn(word);
                (
                    add_eight(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]),
                    w[0].wrapping_add(w[1].wrapping_mul(2))
                        .wrapping_add(w[2].wrapping_mul(3))
                        .wrapping_add(w[3].wrapping_mul(4))
                        .wrapping_add(w[4].wrapping_mul(5))
                        .wrapping_add(w[5].wrapping_mul(6))
                        .wrapping_add(w[6].wrapping_mul(7))
                        .wrapping_add(w[7].wrapping_mul(8)),
                )
            }
            OP_MIXED_WIDTHS => {
                let (a, b, c, d) = (word(0) as u8, word(1) as u16, word(2) as u32, word(3));
                let (e, f, g, h) = (
                    word(4) as i8,
                    word(5) as i16,
                    word(6) as i32,
                    word(7) as i64,
                );
                (
                    mixed_widths(a, b, c, d, e, f, g, h),
                    (a as u64)
                        .wrapping_add((b as u64).wrapping_mul(2))
                        .wrapping_add((c as u64).wrapping_mul(3))
                        .wrapping_add(d.wrapping_mul(4))
                        .wrapping_add((e as i64 as u64).wrapping_mul(5))
                        .wrapping_add((f as i64 as u64).wrapping_mul(6))
                        .wrapping_add((g as i64 as u64).wrapping_mul(7))
                        .wrapping_add((h as u64).wrapping_mul(8)),
                )
            }
            OP_AGGREGATE_ARGS => {
                let big = Big {
                    w0: word(0),
                    w1: word(1),
                    w2: word(2),
                    w3: word(3),
                    w4: word(4),
                    w5: word(5),
                    wide: (word(6) as u128) | ((word(7) as u128) << 64),
                };
                let (x, y, z) = (word(8), word(9), word(10));
                (
                    sum_big(big, x, y, z),
                    big.w0
                        .wrapping_add(big.w1.wrapping_mul(2))
                        .wrapping_add(big.w2.wrapping_mul(3))
                        .wrapping_add(big.w3.wrapping_mul(4))
                        .wrapping_add(big.w4.wrapping_mul(5))
                        .wrapping_add(big.w5.wrapping_mul(6))
                        .wrapping_add((big.wide as u64).wrapping_mul(7))
                        .wrapping_add(((big.wide >> 64) as u64).wrapping_mul(8))
                        .wrapping_add(x.wrapping_mul(9))
                        .wrapping_add(y.wrapping_mul(10))
                        .wrapping_add(z.wrapping_mul(11)),
                )
            }
            OP_STRUCT_RETURN => {
                let w: [u64; 8] = core::array::from_fn(word);
                let s = pack_six(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
                (
                    s.w0.wrapping_add(s.w1.wrapping_mul(2))
                        .wrapping_add(s.w2.wrapping_mul(3))
                        .wrapping_add(s.w3.wrapping_mul(4))
                        .wrapping_add(s.w4.wrapping_mul(5))
                        .wrapping_add(s.w5.wrapping_mul(6)),
                    w[0].wrapping_add(w[1].wrapping_mul(2))
                        .wrapping_add(w[2].wrapping_mul(3))
                        .wrapping_add(w[3].wrapping_mul(4))
                        .wrapping_add(w[4].wrapping_mul(5))
                        .wrapping_add(w[5].wrapping_add(w[6]).wrapping_add(w[7]).wrapping_mul(6)),
                )
            }
            OP_TUPLE_RETURN => {
                let w: [u64; 6] = core::array::from_fn(word);
                let t = make_tuple(w[0], w[1], w[2], w[3], w[4], w[5]);
                (
                    t.0.wrapping_add(t.1.wrapping_mul(2))
                        .wrapping_add(t.2.wrapping_mul(3))
                        .wrapping_add(t.3.wrapping_mul(4))
                        .wrapping_add(t.4.wrapping_mul(5))
                        .wrapping_add(t.5.wrapping_mul(6)),
                    w[0].wrapping_add(w[1].wrapping_mul(2))
                        .wrapping_add(w[2].wrapping_mul(3))
                        .wrapping_add(w[3].wrapping_mul(4))
                        .wrapping_add(w[4].wrapping_mul(5))
                        .wrapping_add(w[5].wrapping_mul(6)),
                )
            }
            OP_NESTED => {
                let (a, b, c, d, e, f, g, h) = (
                    word(0),
                    word(1),
                    word(2),
                    word(3),
                    word(4),
                    word(5),
                    word(6),
                    word(7),
                );
                let m: [u64; 16] = core::array::from_fn(|i| word(8 + i));
                let result = nested_outer(a, b, c, d, e, f, g, h, unsafe { words.add(8) });

                let outer = a
                    .wrapping_add(b.wrapping_mul(2))
                    .wrapping_add(c.wrapping_mul(3))
                    .wrapping_add(d.wrapping_mul(4))
                    .wrapping_add(e.wrapping_mul(5))
                    .wrapping_add(f.wrapping_mul(6))
                    .wrapping_add(g.wrapping_mul(7))
                    .wrapping_add(h.wrapping_mul(8));
                let locals: u64 = m
                    .iter()
                    .enumerate()
                    .map(|(i, &x)| x.wrapping_mul(i as u64 + 1))
                    .fold(0u64, |acc, x| acc.wrapping_add(x));
                let inner = m[0]
                    .wrapping_add(m[1].wrapping_mul(2))
                    .wrapping_add(m[2].wrapping_mul(3))
                    .wrapping_add(m[3].wrapping_mul(4))
                    .wrapping_add(m[4].wrapping_mul(5))
                    .wrapping_add(m[5].wrapping_mul(6))
                    .wrapping_add(m[6].wrapping_mul(7))
                    .wrapping_add(m[7].wrapping_mul(8));
                (result, outer.wrapping_add(locals).wrapping_add(inner))
            }
            OP_SMALL_RET => {
                let (a, b, c) = (word(0), word(1), word(2));
                let one = ret_one(a);
                let two = ret_two(a, b);
                let three = ret_three(a, b, c);
                (
                    one.w0
                        .wrapping_add(two.w0.wrapping_mul(2))
                        .wrapping_add(two.w1.wrapping_mul(3))
                        .wrapping_add(three.w0.wrapping_mul(4))
                        .wrapping_add(three.w1.wrapping_mul(5))
                        .wrapping_add(three.w2.wrapping_mul(6)),
                    a.wrapping_add(a.wrapping_mul(2))
                        .wrapping_add(b.wrapping_mul(3))
                        .wrapping_add(a.wrapping_mul(4))
                        .wrapping_add(b.wrapping_mul(5))
                        .wrapping_add(c.wrapping_mul(6)),
                )
            }
            OP_U128_RET => {
                let a = (word(0) as u128) | ((word(1) as u128) << 64);
                let r = id_u128(a);
                (
                    (r as u64).wrapping_mul(3) ^ ((r >> 64) as u64).wrapping_mul(5),
                    (a as u64).wrapping_mul(3) ^ ((a >> 64) as u64).wrapping_mul(5),
                )
            }
            OP_U128_STACK => {
                let a = (word(0) as u128) | ((word(1) as u128) << 64);
                let b = (word(2) as u128) | ((word(3) as u128) << 64);
                let c = (word(4) as u128) | ((word(5) as u128) << 64);
                let f = a ^ b.wrapping_mul(3) ^ c.wrapping_mul(5);
                (
                    u128_stack(a, b, c),
                    (f as u64) ^ ((f >> 64) as u64).rotate_left(1),
                )
            }
            OP_SMALL_AGG => {
                let s = Small {
                    w0: word(0),
                    w1: word(1),
                };
                let x = word(2);
                (
                    sum_small(s, x),
                    s.w0.wrapping_add(s.w1.wrapping_mul(2))
                        .wrapping_add(x.wrapping_mul(3)),
                )
            }
            OP_TWO_AGGS => {
                let a = Pair {
                    p0: word(0),
                    p1: word(1),
                    p2: word(2),
                };
                let b = Pair {
                    p0: word(3),
                    p1: word(4),
                    p2: word(5),
                };
                let x = word(6);
                (
                    sum_two(a, b, x),
                    a.p0.wrapping_add(a.p1.wrapping_mul(2))
                        .wrapping_add(a.p2.wrapping_mul(3))
                        .wrapping_add(b.p0.wrapping_mul(4))
                        .wrapping_add(b.p1.wrapping_mul(5))
                        .wrapping_add(b.p2.wrapping_mul(6))
                        .wrapping_add(x.wrapping_mul(7)),
                )
            }
            OP_FLOAT_ARGS => {
                let a = word(0);
                let f = f64::from_bits(word(1));
                let b = word(2) as i32;
                let g = f64::from_bits(word(3));
                (
                    (f32_mix(word(4) as u32, f32::from_bits(word(5) as u32)) as u64)
                        .wrapping_add(f64_mix(a, f, b, g)),
                    ((word(4) as u32 ^ f32::from_bits(word(5) as u32).to_bits()) as u64)
                        .wrapping_add(
                            a ^ f.to_bits()
                                ^ (b as i64 as u64).wrapping_mul(3)
                                ^ g.to_bits().rotate_left(7),
                        ),
                )
            }
            OP_ENUM_ARGS => {
                let o = if word(0) & 1 == 0 {
                    Some(word(1))
                } else {
                    None
                };
                let r = if word(2) & 1 == 0 {
                    Ok(word(2) as u32)
                } else {
                    Err(word(2) as u8)
                };
                (
                    enum_mix(o, r),
                    match o {
                        Some(v) => v,
                        None => 0u64,
                    }
                    .wrapping_add(match r {
                        Ok(v) => v as u64,
                        Err(e) => e as u64,
                    }),
                )
            }
            OP_INDIRECT_STACK => {
                let w: [u64; 8] = core::array::from_fn(word);
                let pick = (word(8) & 1) as usize;
                let wide = core::hint::black_box(WIDE_TABLE[pick]);
                (
                    wide(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]),
                    if pick == 0 {
                        w[0].wrapping_add(w[1].wrapping_mul(2))
                            .wrapping_add(w[2].wrapping_mul(3))
                            .wrapping_add(w[3].wrapping_mul(4))
                            .wrapping_add(w[4].wrapping_mul(5))
                            .wrapping_add(w[5].wrapping_mul(6))
                            .wrapping_add(w[6].wrapping_mul(7))
                            .wrapping_add(w[7].wrapping_mul(8))
                    } else {
                        w[7].wrapping_add(w[6].wrapping_mul(2))
                            .wrapping_add(w[5].wrapping_mul(3))
                            .wrapping_add(w[4].wrapping_mul(4))
                            .wrapping_add(w[3].wrapping_mul(5))
                            .wrapping_add(w[2].wrapping_mul(6))
                            .wrapping_add(w[1].wrapping_mul(7))
                            .wrapping_add(w[0].wrapping_mul(8))
                    },
                )
            }
            _ => return 1,
        };

        if result == expected {
            0
        } else {
            1
        }
    }
}

#[cfg(test)]
pub mod tests {
    use {
        super::*,
        harness::{Instruction, Mollusk, Pubkey},
    };

    /// Operand words: zero, small values, a mixed-bit value, the sign bit in
    /// the high and low bytes, and all-ones.
    const WORDS: [u64; 7] = [
        0,
        1,
        3,
        0x1234_5678,
        0x8000_0000_0000_0000,
        0xffff_ffff_ffff_ff80,
        u64::MAX,
    ];

    /// Number of operand words each operation reads.
    fn word_count(op: u64) -> usize {
        match op {
            OP_SMALL_RET | OP_SMALL_AGG | OP_ENUM_ARGS => 3,
            OP_U128_RET => 2,
            OP_EIGHT_ARGS | OP_MIXED_WIDTHS | OP_STRUCT_RETURN => 8,
            OP_TUPLE_RETURN | OP_SIX_ARGS | OP_U128_STACK | OP_FLOAT_ARGS => 6,
            OP_AGGREGATE_ARGS => 11,
            OP_NESTED => 24,
            OP_TWO_AGGS => 7,
            OP_INDIRECT_STACK => 9,
            _ => panic!("unknown op"),
        }
    }

    /// Rotates `WORDS` through every argument position and asserts success.
    fn run(op: u64) {
        let program_id: Pubkey = [2u8; 32].into();
        let mollusk = Mollusk::new(&program_id, &harness::program_elf());
        let count = word_count(op);
        for start in 0..WORDS.len() {
            let mut data = op.to_le_bytes().to_vec();
            for i in 0..count {
                data.extend_from_slice(&WORDS[(start + i) % WORDS.len()].to_le_bytes());
            }
            let result = mollusk.process_instruction(
                &Instruction {
                    program_id,
                    accounts: vec![],
                    data,
                },
                &[],
            );
            assert_eq!(result.raw_result, Ok(()), "op {op} start {start}");
        }
    }

    #[test]
    fn test_six_args() {
        run(OP_SIX_ARGS);
    }

    #[test]
    fn test_eight_args() {
        run(OP_EIGHT_ARGS);
    }

    #[test]
    fn test_mixed_widths() {
        run(OP_MIXED_WIDTHS);
    }

    #[test]
    fn test_aggregate_args() {
        run(OP_AGGREGATE_ARGS);
    }

    #[test]
    fn test_struct_return() {
        run(OP_STRUCT_RETURN);
    }

    #[test]
    fn test_tuple_return() {
        run(OP_TUPLE_RETURN);
    }

    #[test]
    fn test_nested_stack_locals() {
        run(OP_NESTED);
    }

    #[test]
    fn test_small_ret() {
        run(OP_SMALL_RET);
    }

    #[test]
    fn test_u128_ret() {
        run(OP_U128_RET);
    }

    #[test]
    fn test_u128_stack() {
        run(OP_U128_STACK);
    }

    #[test]
    fn test_small_agg() {
        run(OP_SMALL_AGG);
    }

    #[test]
    fn test_two_aggs() {
        run(OP_TWO_AGGS);
    }

    #[test]
    fn test_float_args() {
        run(OP_FLOAT_ARGS);
    }

    #[test]
    fn test_enum_args() {
        run(OP_ENUM_ARGS);
    }

    #[test]
    fn test_indirect_stack() {
        run(OP_INDIRECT_STACK);
    }
}

#[cfg(not(any(target_arch = "bpf", target_os = "solana")))]
pub mod benchmark {
    use {
        super::*,
        harness::{Benchmark, BenchmarkError, BenchmarkResult, Instruction, Mollusk, Pubkey},
    };

    fn data(op: u64, words: &[u64]) -> Vec<u8> {
        let mut data = op.to_le_bytes().to_vec();
        for word in words {
            data.extend_from_slice(&word.to_le_bytes());
        }
        data
    }

    fn run_case(
        mollusk: &Mollusk,
        program_id: Pubkey,
        name: &str,
        op: u64,
        words: &[u64],
    ) -> Result<BenchmarkResult, BenchmarkError> {
        Benchmark::new(name).run(
            mollusk,
            &Instruction {
                program_id,
                accounts: vec![],
                data: data(op, words),
            },
            &[],
        )
    }

    pub fn run(
        mollusk: &Mollusk,
        program_id: Pubkey,
    ) -> Result<Vec<BenchmarkResult>, BenchmarkError> {
        let eight = [1, 2, 3, 4, 5, 6, 7, 8];
        let aggregate = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
        let nested: Vec<u64> = (1..=24).collect();
        Ok(vec![
            run_case(
                mollusk,
                program_id,
                "bench-stack-args-six",
                OP_SIX_ARGS,
                &[1, 2, 3, 4, 5, 6],
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-stack-args-eight",
                OP_EIGHT_ARGS,
                &eight,
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-mixed-width-args",
                OP_MIXED_WIDTHS,
                &[
                    0xff,
                    0xffff,
                    0xffff_ffff,
                    0x1234_5678_9abc_def0,
                    0x80,
                    0x8000,
                    0x8000_0000,
                    0x8000_0000_0000_0000,
                ],
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-aggregate-args",
                OP_AGGREGATE_ARGS,
                &aggregate,
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-struct-return",
                OP_STRUCT_RETURN,
                &eight,
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-tuple-return",
                OP_TUPLE_RETURN,
                &[1, 2, 3, 4, 5, 6],
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-nested-stack-locals",
                OP_NESTED,
                &nested,
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-small-ret",
                OP_SMALL_RET,
                &[1, 2, 3],
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-u128-ret",
                OP_U128_RET,
                &[0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210],
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-u128-stack",
                OP_U128_STACK,
                &[1, 2, 3, 4, 5, 6],
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-small-agg",
                OP_SMALL_AGG,
                &[1, 2, 3],
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-two-aggs",
                OP_TWO_AGGS,
                &[1, 2, 3, 4, 5, 6, 7],
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-float-args",
                OP_FLOAT_ARGS,
                &[
                    0x3ff0_0000_0000_0000,
                    2,
                    3,
                    0x4000_0000_0000_0000,
                    5,
                    0x3f80_0000,
                ],
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-enum-args",
                OP_ENUM_ARGS,
                &[0, 42, 2],
            )?,
            run_case(
                mollusk,
                program_id,
                "bench-indirect-stack",
                OP_INDIRECT_STACK,
                &[1, 2, 3, 4, 5, 6, 7, 8, 0],
            )?,
        ])
    }
}
