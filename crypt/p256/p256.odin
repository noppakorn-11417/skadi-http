// package skadi_p256 signs with P-256 and agrees on a key with it. Three things are different from core:crypto:
//
//   - the product uses the shape of the prime: p = 2^256 - 2^224 + 2^192 + 2^96 - 1, so that a step of Montgomery's reduction is shifts and one
//     multiplication, and the number to multiply with is the lowest word itself;
//   - which entry of a table is read is hidden by vectors, 64 bytes of a point at a time;
//   - points are in Jacobian form, and an addition takes 11 products. That formula fails when both points are the same. It cannot happen with
//     the base point: what was added until step i is below 16^i times it, and what comes is not.
//
// Nothing here takes a time that depends on a secret: no branch, no place in memory and no division.
package skadi_p256

import "base:intrinsics"
import "core:simd"

Fe :: [4]u64
P0, P1, P2, P3 :: u64(0xffffffffffffffff), u64(0x00000000ffffffff), u64(0), u64(0xffffffff00000001)

adc :: #force_inline proc "contextless" (a, b, c: u64) -> (u64, u64) { x, o1 := intrinsics.overflow_add(a, b); y, o2 := intrinsics.overflow_add(x, c); return y, u64(o1) | u64(o2) }
sbb :: #force_inline proc "contextless" (a, b, c: u64) -> (u64, u64) { x, o1 := intrinsics.overflow_sub(a, b); y, o2 := intrinsics.overflow_sub(x, c); return y, u64(o1) | u64(o2) }
wide :: #force_inline proc "contextless" (a, b: u64) -> (lo, hi: u64) { r := u128(a) * u128(b); return u64(r), u64(r >> 64) }

// once takes p away when what is there is not below it.
@(private)
once :: #force_inline proc "contextless" (t0, t1, t2, t3, top: u64) -> Fe {
	c: u64
	r: Fe
	r[0], c = sbb(t0, P0, 0); r[1], c = sbb(t1, P1, c); r[2], c = sbb(t2, P2, c); r[3], c = sbb(t3, P3, c)
	_, c = sbb(top, 0, c)
	keep := 0 - c
	return {(t0 & keep) | (r[0] &~ keep), (t1 & keep) | (r[1] &~ keep), (t2 & keep) | (r[2] &~ keep), (t3 & keep) | (r[3] &~ keep)}
}

// One step: the lowest word goes, and p times it is added. q * p = q * 2^256 - q * 2^224 + q * 2^192 + q * 2^96 - q.
@(private)
step :: #force_inline proc "contextless" (t0, t1, t2, t3, t4: u64) -> (u64, u64, u64, u64, u64) {
	c: u64
	lo, hi := wide(t0, P3)
	a, b, d, e := t1, t2, t3, t4
	a, c = adc(a, t0 << 32, 0)
	b, c = adc(b, t0 >> 32, c)
	d, c = adc(d, lo, c)
	e, c = adc(e, hi, c)
	return a, b, d, e, c
}

// In a program that is delivered these stand wherever they are needed. Without optimization they are calls, and then the program is built in a tenth of
// the time. With a sanitizer too: it looks at every word, and the compiler would need gigabytes for it.
when ODIN_SANITIZER_FLAGS == {} && ODIN_OPTIMIZATION_MODE >= .Size {
	mul    :: mul_here
	square :: square_here
	sub    :: sub_here
	plus   :: plus_here
	mul_n  :: mul_n_here
} else {
	mul    :: #force_no_inline proc "contextless" (a, b: Fe) -> Fe { return mul_here(a, b) }
	square :: #force_no_inline proc "contextless" (a: Fe) -> Fe { return square_here(a) }
	sub    :: #force_no_inline proc "contextless" (a, b: Fe) -> Fe { return sub_here(a, b) }
	plus   :: #force_no_inline proc "contextless" (a, b: Fe) -> Fe { return plus_here(a, b) }
	mul_n  :: #force_no_inline proc "contextless" (a, b: Fe) -> Fe { return mul_n_here(a, b) }
}

mul_here :: #force_inline proc "contextless" (a, b: Fe) -> Fe {
	t0, t1, t2, t3, t4, t5, c: u64
	{
		l0, h0 := wide(a[0], b[0]); l1, h1 := wide(a[1], b[0]); l2, h2 := wide(a[2], b[0]); l3, h3 := wide(a[3], b[0])
		t0 = l0
		t1, c = adc(l1, h0, 0); t2, c = adc(l2, h1, c); t3, c = adc(l3, h2, c); t4 = h3 + c
	}
	t0, t1, t2, t3, t4 = step(t0, t1, t2, t3, t4)
	#unroll for i in 1 ..< 4 {
		l0, h0 := wide(a[0], b[i]); l1, h1 := wide(a[1], b[i]); l2, h2 := wide(a[2], b[i]); l3, h3 := wide(a[3], b[i])
		t0, c = adc(t0, l0, 0); t1, c = adc(t1, l1, c); t2, c = adc(t2, l2, c); t3, c = adc(t3, l3, c); t4, t5 = adc(t4, 0, c)
		t1, c = adc(t1, h0, 0); t2, c = adc(t2, h1, c); t3, c = adc(t3, h2, c); t4, c = adc(t4, h3, c); t5 += c
		more: u64
		t0, t1, t2, t3, more = step(t0, t1, t2, t3, t4)
		t4 = t5 + more
	}
	return once(t0, t1, t2, t3, t4)
}

square_here :: #force_inline proc "contextless" (a: Fe) -> Fe {
	c: u64
	// The products of different words, once, then doubled, then the squares.
	l01, h01 := wide(a[0], a[1]); l02, h02 := wide(a[0], a[2]); l03, h03 := wide(a[0], a[3])
	l12, h12 := wide(a[1], a[2]); l13, h13 := wide(a[1], a[3]); l23, h23 := wide(a[2], a[3])
	r1, r2, r3, r4, r5, r6, r7: u64
	r1 = l01
	r2, c = adc(l02, h01, 0); r3, c = adc(l03, h02, c); r4, c = adc(h03, 0, c)
	r3, c = adc(r3, l12, 0); r4, c = adc(r4, h12, c); r5, c = adc(h13, 0, c)
	r4, c = adc(r4, l13, 0); r5, c = adc(r5, l23, c); r6, c = adc(h23, 0, c)
	r7 = r6 >> 63
	r6 = r6 << 1 | r5 >> 63; r5 = r5 << 1 | r4 >> 63; r4 = r4 << 1 | r3 >> 63; r3 = r3 << 1 | r2 >> 63; r2 = r2 << 1 | r1 >> 63; r1 <<= 1
	l0, h0 := wide(a[0], a[0]); l1, h1 := wide(a[1], a[1]); l2, h2 := wide(a[2], a[2]); l3, h3 := wide(a[3], a[3])
	r0 := l0
	r1, c = adc(r1, h0, 0); r2, c = adc(r2, l1, c); r3, c = adc(r3, h1, c); r4, c = adc(r4, l2, c); r5, c = adc(r5, h2, c); r6, c = adc(r6, l3, c); r7, c = adc(r7, h3, c)
	// Four steps on the lower half, and the upper half is added at the end.
	s: [4]u64 = {r0, r1, r2, r3}
	#unroll for _ in 0 ..< 4 {
		lo, hi := wide(s[0], P3)
		a1, a2, a3: u64
		a1, c = adc(s[1], s[0] << 32, 0); a2, c = adc(s[2], s[0] >> 32, c); a3, c = adc(s[3], lo, c)
		s = {a1, a2, a3, hi + c}
	}
	t0, t1, t2, t3: u64
	t0, c = adc(s[0], r4, 0); t1, c = adc(s[1], r5, c); t2, c = adc(s[2], r6, c); t3, c = adc(s[3], r7, c)
	return once(t0, t1, t2, t3, c)
}

sub_here :: #force_inline proc "contextless" (a, b: Fe) -> Fe {
	c: u64
	r: Fe
	r[0], c = sbb(a[0], b[0], 0); r[1], c = sbb(a[1], b[1], c); r[2], c = sbb(a[2], b[2], c); r[3], c = sbb(a[3], b[3], c)
	m := 0 - c
	r[0], c = adc(r[0], P0 & m, 0); r[1], c = adc(r[1], P1 & m, c); r[2], c = adc(r[2], P2 & m, c); r[3], _ = adc(r[3], P3 & m, c)
	return r
}

times :: proc "contextless" (a: Fe, n: int) -> Fe { x := a; for _ in 0 ..< n { x = square(x) }; return x }

// One over a, as a to the power of p - 2. The chain is that of core:crypto: 255 squares and 11 products.
inverse :: proc "contextless" (a: Fe) -> Fe {
	x3 := mul(a, square(mul(a, square(a))))
	x6 := mul(x3, times(x3, 3))
	x12 := mul(x6, times(x6, 6))
	x15 := mul(x3, times(x12, 3))
	x16 := mul(a, square(x15))
	x32 := mul(x16, times(x16, 16))
	i53 := times(x32, 15)
	x47 := mul(x15, i53)
	i := mul(a, times(i53, 17))
	i = mul(x47, times(i, 143))
	i = times(i, 47)
	return mul(a, times(mul(x47, i), 2))
}

ONE :: Fe{0x0000000000000001, 0xffffffff00000000, 0xffffffffffffffff, 0x00000000fffffffe}
SQUARE_OF_R :: Fe{0x0000000000000003, 0xfffffffbffffffff, 0xfffffffffffffffe, 0x00000004fffffffd}

from_bytes :: proc "contextless" (b: []u8) -> Fe { r: Fe; for i in 0 ..< 4 { r[3 - i] = u64(intrinsics.unaligned_load((^u64be)(&b[8 * i]))) }; return mul(r, SQUARE_OF_R) }
to_bytes :: proc "contextless" (b: []u8, a: Fe) { r := mul(a, Fe{1, 0, 0, 0}); for i in 0 ..< 4 { intrinsics.unaligned_store((^u64be)(&b[8 * i]), u64be(r[3 - i])) } }

Affine   :: struct #align(64) { x, y: Fe }
Jacobian :: struct { x, y, z: Fe }

@(private) table: [64][15]Affine      // j * 16^i times the base point: 61 KB

@(rodata, private)
BASE := Affine{         // the point of FIPS 186-5, in Montgomery's form
	{0x79e730d418a9143c, 0x75ba95fc5fedb601, 0x79fb732b77622510, 0x18905f76a53755c6},
	{0xddf25357ce95560a, 0x8b4ab8e4ba19e45c, 0xd2e88688dd21f325, 0x8571ff1825885d85},
}

// It takes a fifth of a millisecond when the program starts. All 960 points are divided by their z at once: one division, and three products for
// each.
@(init, private)
table_make :: proc "contextless" () {
	points: [64][15]Jacobian = ---
	before: [64][15]Fe = ---
	base := Jacobian{BASE.x, BASE.y, ONE}
	all := ONE
	for i in 0 ..< 64 {
		for j in 0 ..< 15 {
			points[i][j] = base if j == 0 else double(base) if j == 1 else add_any(points[i][j - 1], base)
			before[i][j] = all
			all = mul(all, points[i][j].z)
		}
		base = double(points[i][7])
	}
	all = inverse(all)
	for i := 63; i >= 0; i -= 1 { for j := 14; j >= 0; j -= 1 {
		p := points[i][j]
		z := mul(all, before[i][j])
		all = mul(all, p.z)
		zz := square(z)
		table[i][j] = {mul(p.x, zz), mul(p.y, mul(zz, z))}
	} }
}

V :: simd.u64x2

// pick reads all 15 points and keeps one, or nothing for 0.
@(private)
pick :: #force_inline proc "contextless" (row: ^[15]Affine, digit: u64) -> Affine #no_bounds_check {
	sum: [4]V
	want := V(digit)
	is := V(1)
	for j in 0 ..< 15 {
		mask := simd.lanes_eq(is, want)
		p := (^[4]V)(&row[j])
		#unroll for k in 0 ..< 4 { sum[k] |= p[k] & mask }
		is += V(1)
	}
	return transmute(Affine)sum
}

choose :: #force_inline proc "contextless" (a, b: Fe, take_b: u64) -> Fe { m := 0 - take_b; return {(a[0] &~ m) | (b[0] & m), (a[1] &~ m) | (b[1] & m), (a[2] &~ m) | (b[2] & m), (a[3] &~ m) | (b[3] & m)} }

@(private)
add :: #force_inline proc "contextless" (p: Jacobian, q: Affine) -> Jacobian {
	zz := square(p.z)
	h := sub(mul(q.x, zz), p.x)
	r := sub(mul(mul(q.y, p.z), zz), p.y)
	hh := square(h)
	hhh := mul(h, hh)
	v := mul(p.x, hh)
	x := sub(sub(sub(square(r), hhh), v), v)
	return {x, sub(mul(r, sub(v, x)), mul(p.y, hhh)), mul(p.z, h)}
}

// times_base is k times the base point, for k from 1 to n - 1, with its 32 bytes from the highest to the lowest.
@(private)
times_base :: proc "contextless" (k: ^[32]u8) -> (p: Jacobian) #no_bounds_check {
	nothing := u64(1)       // whether p is still the point that adds nothing
	for i in 0 ..< 64 {
		digit := u64(k[31 - i / 2] >> uint(i % 2 * 4) & 15)
		q := pick(&table[i], digit)
		sum := add(p, q)
		none := (digit - 1) >> 63       // 1 for the digit 0
		p.x = choose(choose(sum.x, q.x, nothing), p.x, none)
		p.y = choose(choose(sum.y, q.y, nothing), p.y, none)
		p.z = choose(choose(sum.z, ONE, nothing), p.z, none)
		nothing &= none
	}
	return
}

// The x of a point, which is all that a signature needs.
@(private)
x_of :: proc "contextless" (p: Jacobian) -> (b: [32]u8) { i := inverse(p.z); to_bytes(b[:], mul(p.x, square(i))); return }
