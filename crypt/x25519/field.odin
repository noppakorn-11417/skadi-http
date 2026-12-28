package skadi_x25519

import "base:intrinsics"

Fe :: [4]u64
ZERO, ONE :: Fe{0, 0, 0, 0}, Fe{1, 0, 0, 0}

@(private) adc :: #force_inline proc "contextless" (a, b, c: u64) -> (u64, u64) { x, o1 := intrinsics.overflow_add(a, b); y, o2 := intrinsics.overflow_add(x, c); return y, u64(o1) | u64(o2) }
@(private) sbb :: #force_inline proc "contextless" (a, b, c: u64) -> (u64, u64) { x, o1 := intrinsics.overflow_sub(a, b); y, o2 := intrinsics.overflow_sub(x, c); return y, u64(o1) | u64(o2) }
@(private) wide :: #force_inline proc "contextless" (a, b: u64) -> (lo, hi: u64) { r := u128(a) * u128(b); return u64(r), u64(r >> 64) }

// fold takes eight words to four: 2^256 = 38.
@(private)
fold :: #force_inline proc "contextless" (r0, r1, r2, r3, r4, r5, r6, r7: u64) -> Fe {
	l0, h0 := wide(r4, 38); l1, h1 := wide(r5, 38); l2, h2 := wide(r6, 38); l3, h3 := wide(r7, 38)
	a, b, c, d, e, k: u64
	a, k = adc(r0, l0, 0); b, k = adc(r1, l1, k); c, k = adc(r2, l2, k); d, k = adc(r3, l3, k); e = k
	b, k = adc(b, h0, 0); c, k = adc(c, h1, k); d, k = adc(d, h2, k); e = e + h3 + k
	a, k = adc(a, e * 38, 0); b, k = adc(b, 0, k); c, k = adc(c, 0, k); d, k = adc(d, 0, k)
	// After a carry here `a` is tiny, so this cannot run over once more.
	return {a + (38 & (0 - k)), b, c, d}
}

// In a program that is delivered these stand wherever they are needed. Without optimization they are calls, and then the program is built in a tenth of
// the time. With a sanitizer too: it looks at every word, and the compiler would need gigabytes for it.
when ODIN_SANITIZER_FLAGS == {} && ODIN_OPTIMIZATION_MODE >= .Size {
	mul :: mul_here
	sqr :: sqr_here
	add :: add_here
	sub :: sub_here
} else {
	mul :: #force_no_inline proc "contextless" (x, y: Fe) -> Fe { return mul_here(x, y) }
	sqr :: #force_no_inline proc "contextless" (x: Fe) -> Fe { return sqr_here(x) }
	add :: #force_no_inline proc "contextless" (x, y: Fe) -> Fe { return add_here(x, y) }
	sub :: #force_no_inline proc "contextless" (x, y: Fe) -> Fe { return sub_here(x, y) }
}

mul_here :: #force_inline proc "contextless" (x, y: Fe) -> Fe {
	k: u64
	l0, h0 := wide(x[0], y[0]); l1, h1 := wide(x[0], y[1]); l2, h2 := wide(x[0], y[2]); l3, h3 := wide(x[0], y[3])
	r0 := l0
	r1, r2, r3, r4: u64
	r1, k = adc(l1, h0, 0); r2, k = adc(l2, h1, k); r3, k = adc(l3, h2, k); r4 = h3 + k

	l0, h0 = wide(x[1], y[0]); l1, h1 = wide(x[1], y[1]); l2, h2 = wide(x[1], y[2]); l3, h3 = wide(x[1], y[3])
	r5: u64
	r1, k = adc(r1, l0, 0); r2, k = adc(r2, l1, k); r3, k = adc(r3, l2, k); r4, k = adc(r4, l3, k); r5 = k
	r2, k = adc(r2, h0, 0); r3, k = adc(r3, h1, k); r4, k = adc(r4, h2, k); r5 = r5 + h3 + k

	l0, h0 = wide(x[2], y[0]); l1, h1 = wide(x[2], y[1]); l2, h2 = wide(x[2], y[2]); l3, h3 = wide(x[2], y[3])
	r6: u64
	r2, k = adc(r2, l0, 0); r3, k = adc(r3, l1, k); r4, k = adc(r4, l2, k); r5, k = adc(r5, l3, k); r6 = k
	r3, k = adc(r3, h0, 0); r4, k = adc(r4, h1, k); r5, k = adc(r5, h2, k); r6 = r6 + h3 + k

	l0, h0 = wide(x[3], y[0]); l1, h1 = wide(x[3], y[1]); l2, h2 = wide(x[3], y[2]); l3, h3 = wide(x[3], y[3])
	r7: u64
	r3, k = adc(r3, l0, 0); r4, k = adc(r4, l1, k); r5, k = adc(r5, l2, k); r6, k = adc(r6, l3, k); r7 = k
	r4, k = adc(r4, h0, 0); r5, k = adc(r5, h1, k); r6, k = adc(r6, h2, k); r7 = r7 + h3 + k
	return fold(r0, r1, r2, r3, r4, r5, r6, r7)
}

sqr_here :: #force_inline proc "contextless" (x: Fe) -> Fe {
	k: u64
	// The six products of two different words, which count twice.
	r1, r2 := wide(x[0], x[1])
	l1, h1 := wide(x[0], x[2])
	l2, h2 := wide(x[0], x[3])
	r3, r4, r5, r6, r7: u64
	r2, k = adc(r2, l1, 0); r3, k = adc(h1, l2, k); r4 = h2 + k
	l1, h1 = wide(x[1], x[2])
	l2, h2 = wide(x[1], x[3])
	r3, k = adc(r3, l1, 0); r4, k = adc(r4, h1, k); r5 = k
	r4, k = adc(r4, l2, 0); r5 = r5 + h2 + k
	l1, h1 = wide(x[2], x[3])
	r5, k = adc(r5, l1, 0); r6 = h1 + k
	r7 = r6 >> 63
	r6 = r6 << 1 | r5 >> 63; r5 = r5 << 1 | r4 >> 63; r4 = r4 << 1 | r3 >> 63; r3 = r3 << 1 | r2 >> 63; r2 = r2 << 1 | r1 >> 63; r1 <<= 1
	// And the four squares.
	r0, s0 := wide(x[0], x[0]); s1, s2 := wide(x[1], x[1]); s3, s4 := wide(x[2], x[2]); s5, s6 := wide(x[3], x[3])
	r1, k = adc(r1, s0, 0); r2, k = adc(r2, s1, k); r3, k = adc(r3, s2, k); r4, k = adc(r4, s3, k); r5, k = adc(r5, s4, k); r6, k = adc(r6, s5, k); r7 = r7 + s6 + k
	return fold(r0, r1, r2, r3, r4, r5, r6, r7)
}

add_here :: #force_inline proc "contextless" (x, y: Fe) -> Fe {
	a, b, c, d, k: u64
	a, k = adc(x[0], y[0], 0); b, k = adc(x[1], y[1], k); c, k = adc(x[2], y[2], k); d, k = adc(x[3], y[3], k)
	a, k = adc(a, 38 & (0 - k), 0); b, k = adc(b, 0, k); c, k = adc(c, 0, k); d, k = adc(d, 0, k)
	return {a + (38 & (0 - k)), b, c, d}
}

sub_here :: #force_inline proc "contextless" (x, y: Fe) -> Fe {
	a, b, c, d, k: u64
	a, k = sbb(x[0], y[0], 0); b, k = sbb(x[1], y[1], k); c, k = sbb(x[2], y[2], k); d, k = sbb(x[3], y[3], k)
	a, k = sbb(a, 38 & (0 - k), 0); b, k = sbb(b, 0, k); c, k = sbb(c, 0, k); d, k = sbb(d, 0, k)
	return {a - (38 & (0 - k)), b, c, d}
}

// times_a24 multiplies with 121665, and adds y.
@(private)
times_a24_and :: #force_inline proc "contextless" (x, y: Fe) -> Fe {
	A24 :: 121665
	l0, h0 := wide(x[0], A24); l1, h1 := wide(x[1], A24); l2, h2 := wide(x[2], A24); l3, h3 := wide(x[3], A24)
	a, b, c, d, e, k: u64
	a, k = adc(l0, y[0], 0); b, k = adc(l1, y[1], k); c, k = adc(l2, y[2], k); d, k = adc(l3, y[3], k); e = k
	b, k = adc(b, h0, 0); c, k = adc(c, h1, k); d, k = adc(d, h2, k); e = e + h3 + k
	a, k = adc(a, e * 38, 0); b, k = adc(b, 0, k); c, k = adc(c, 0, k); d, k = adc(d, 0, k)
	return {a + (38 & (0 - k)), b, c, d}
}

@(private)
sqr_n :: #force_inline proc "contextless" (x: Fe, n: int) -> Fe { r := x; for _ in 0 ..< n { r = sqr(r) }; return r }

// invert is x^(p - 2): 254 squares and 11 products.
invert :: proc "contextless" (x: Fe) -> Fe {
	x2 := sqr(x)
	x9 := mul(sqr_n(x2, 2), x)
	x11 := mul(x9, x2)
	a5 := mul(sqr(x11), x9)              // 2^5 - 1
	a10 := mul(sqr_n(a5, 5), a5)
	a20 := mul(sqr_n(a10, 10), a10)
	a40 := mul(sqr_n(a20, 20), a20)
	a50 := mul(sqr_n(a40, 10), a10)
	a100 := mul(sqr_n(a50, 50), a50)
	a200 := mul(sqr_n(a100, 100), a100)
	a250 := mul(sqr_n(a200, 50), a50)
	return mul(sqr_n(a250, 5), x11)
}

load :: proc "contextless" (b: ^[32]u8) -> (x: Fe) { for i in 0 ..< 4 { x[i] = u64(intrinsics.unaligned_load((^u64le)(&b[8 * i]))) }; return }

// store writes the one form that is below p.
store :: proc "contextless" (x: Fe, b: ^[32]u8) {
	// First the highest bit goes: 2^255 = 19. Then p goes once more if what is left has it.
	a, k := x, u64(0)
	top := a[3] >> 63
	a[3] &= 1 << 63 - 1
	a[0], k = adc(a[0], 19 * top, 0); a[1], k = adc(a[1], 0, k); a[2], k = adc(a[2], 0, k); a[3] += k
	t: Fe
	t[0], k = adc(a[0], 19, 0); t[1], k = adc(a[1], 0, k); t[2], k = adc(a[2], 0, k); t[3] = a[3] + k
	keep := 0 - (t[3] >> 63)             // it was p or more
	t[3] &= 1 << 63 - 1
	for i in 0 ..< 4 { intrinsics.unaligned_store((^u64le)(&b[8 * i]), u64le((t[i] & keep) | (a[i] &~ keep))) }
}

@(private)
swap_if :: #force_inline proc "contextless" (a, b: ^Fe, yes: u64) {
	m := 0 - yes
	for i in 0 ..< 4 { t := (a[i] ~ b[i]) & m; a[i] ~= t; b[i] ~= t }
}
