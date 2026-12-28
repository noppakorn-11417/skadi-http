// package skadi_x25519 is X25519 (RFC 7748) for 64-bit processors, and of that what a handshake needs. Three things are different from
// core:crypto:
//
//   - a number below 2^256 is four words and not five, so a product takes 16 multiplications and not 25. What is above 2^256 is folded back with
//     2^256 = 38 mod p, and nobody asks for the smallest form before the end;
//   - a new key does not walk up a ladder. It adds up points out of a table, on the Edwards curve that is the same curve;
//   - which entry of the table is read is hidden by vectors, 96 bytes of a point at a time.
//
// Nothing here takes a time that depends on a secret: no branch, no place in memory and no division.
package skadi_x25519

import "core:crypto"
import "core:simd"

// both does the two things that a handshake needs, with one secret: its public half, and the number that both sides share.
//
// The two divisions at the end are one: 1/a and 1/b come out of 1/(ab) with three products. And the additions out of the table stand between the
// steps of the ladder, where the processor waits for products anyway. It says false for a point of small order, which gives nothing but zeros.
@(require_results)
both :: proc "contextless" (public, shared, secret, theirs: ^[32]u8) -> bool #no_bounds_check {
	k := secret^
	digits: [64]i8 = ---
	defer { crypto.zero_explicit(&k, size_of(k)); crypto.zero_explicit(&digits, size_of(digits)) }
	k[0] &= 248; k[31] = k[31] & 127 | 64
	digits_of(&k, &digits)
	b := theirs^
	b[31] &= 127
	x1 := load(&b)
	x2, z2, x3, z3 := ONE, ZERO, x1, ONE
	p := Point{ZERO, ONE, ONE, ZERO}
	last: u64
	for i := 254; i >= 0; i -= 1 {
		bit := u64(k[i >> 3] >> uint(i & 7)) & 1
		swap_if(&x2, &x3, last ~ bit)
		swap_if(&z2, &z3, last ~ bit)
		last = bit
		a, c := add(x2, z2), sub(x2, z2)
		d, e := add(x3, z3), sub(x3, z3)
		aa, cc := sqr(a), sqr(c)
		da, cb := mul(e, a), mul(d, c)
		x3 = sqr(add(da, cb))
		z3 = mul(x1, sqr(sub(da, cb)))
		x2 = mul(aa, cc)
		f := sub(aa, cc)
		z2 = mul(f, times_a24_and(f, aa))
		// 64 additions, the odd digits first, and between the two halves four doublings.
		if i & 3 == 2 {
			n := (254 - i) >> 2
			at := 2 * n + 1 if n < 32 else 2 * (n - 32)
			if n == 32 { p = double(double(double(double(p)))) }
			p = add_entry(p, pick(&table[at / 2], digits[at]))
		}
	}
	swap_if(&x2, &x3, last)
	swap_if(&z2, &z3, last)
	below := sub(p.z, p.y)
	i := invert(mul(z2, below))
	store(mul(add(p.z, p.y), mul(i, z2)), public)
	store(mul(x2, mul(i, below)), shared)
	sum: u8
	for x in shared { sum |= x }
	return sum != 0
}

// The same curve in the form of Edwards, -x^2 + y^2 = 1 + d x^2 y^2, on which points are added with one formula.
@(private) Point :: struct { x, y, z, t: Fe }
@(private) Entry :: struct #align(16) { sum, diff, xy2d: Fe }      // y + x, y - x, 2dxy

@(private) D2 :: Fe{0xebd69b9426b2f159, 0x00e0149a8283b156, 0x198e80f2eef3d130, 0x2406d9dc56dffce7}
@(private) BASE_X :: Fe{0xc9562d608f25d51a, 0x692cc7609525a7b2, 0xc0a4e231fdd6dc5c, 0x216936d3cd6e53fe}
@(private) BASE_Y :: Fe{0x6666666666666658, 0x6666666666666666, 0x6666666666666666, 0x6666666666666666}

@(private) table: [32][8]Entry       // j * 256^i times the base point, for j from 1 to 8

@(private)
add_entry :: #force_inline proc "contextless" (p: Point, q: Entry) -> Point {
	a := mul(sub(p.y, p.x), q.diff)
	b := mul(add(p.y, p.x), q.sum)
	c := mul(p.t, q.xy2d)
	d := add(p.z, p.z)
	e, f, g, h := sub(b, a), sub(d, c), add(d, c), add(b, a)
	return {mul(e, f), mul(g, h), mul(f, g), mul(e, h)}
}

@(private)
double :: #force_inline proc "contextless" (p: Point) -> Point {
	a, b := sqr(p.x), sqr(p.y)
	c := sqr(p.z)
	c = add(c, c)
	h := add(a, b)
	e := sub(h, sqr(add(p.x, p.y)))
	g := sub(a, b)
	f := add(c, g)
	return {mul(e, f), mul(g, h), mul(f, g), mul(e, h)}
}

// pick reads all eight entries and keeps one of them, or its negative, or the point zero.
@(private)
pick :: #force_inline proc "contextless" (row: ^[8]Entry, digit: i8) -> Entry {
	V :: simd.u64x2
	negative := u64(u8(digit) >> 7)
	which := u64(u8((digit ~ (digit >> 7)) - (digit >> 7)))
	r: [6]V
	ones := V{1, 0}
	zero := (V)(((which | (0 - which)) >> 63) - 1)         // all bits when the digit is 0
	r[0], r[2] = simd.bit_and(ones, zero), simd.bit_and(ones, zero)
	from := ([^]V)(row)
	for j in 0 ..< 8 {
		x := u64(j + 1) ~ which
		m := (V)(((x | (0 - x)) >> 63) - 1)
		for i in 0 ..< 6 { r[i] = simd.bit_or(r[i], simd.bit_and(from[6 * j + i], m)) }
	}
	e := transmute(Entry)r
	swap_if(&e.sum, &e.diff, negative)
	n := sub(ZERO, e.xy2d)
	m := 0 - negative
	for i in 0 ..< 4 { e.xy2d[i] = (n[i] & m) | (e.xy2d[i] &~ m) }
	return e
}

// digits_of cuts a number into 64 digits from -8 to 8.
@(private)
digits_of :: #force_inline proc "contextless" (k: ^[32]u8, digits: ^[64]i8) #no_bounds_check {
	carry: i8
	for i in 0 ..< 32 {
		for half in 0 ..< 2 {
			d := i8(k[i] >> uint(4 * half) & 15) + carry
			carry = (d + 8) >> 4
			digits[2 * i + half] = d - carry << 4
		}
	}
	digits[63] += carry << 4           // the highest one is at most 8, so there is no carry out of it
}

// It takes less than a tenth of a millisecond when the program starts.
@(init, private)
table_make :: proc "contextless" () {
	// settle divides many points by their z at once: one division, and three products for each.
	settle :: proc "contextless" (points: []Point, to: []Entry) {
		smallest :: proc "contextless" (x: Fe) -> Fe { b: [32]u8 = ---; store(x, &b); return load(&b) }
		before: [256]Fe = ---
		all := ONE
		for p, i in points { before[i] = all; all = mul(all, p.z) }
		all = invert(all)
		#reverse for p, i in points {
			z := mul(all, before[i])
			all = mul(all, p.z)
			x, y := mul(p.x, z), mul(p.y, z)
			to[i] = {smallest(add(y, x)), smallest(sub(y, x)), smallest(mul(mul(x, y), D2))}
		}
	}
	rows: [32]Point = ---
	first: [32]Entry = ---
	points: [32][8]Point = ---
	rows[0] = {BASE_X, BASE_Y, ONE, mul(BASE_X, BASE_Y)}
	for i in 1 ..< 32 { rows[i] = rows[i - 1]; for _ in 0 ..< 8 { rows[i] = double(rows[i]) } }
	settle(rows[:], first[:])
	for i in 0 ..< 32 {
		points[i][0] = rows[i]
		for j in 1 ..< 8 { points[i][j] = add_entry(points[i][j - 1], first[i]) }
	}
	settle(([^]Point)(&points)[:256], ([^]Entry)(&table)[:256])
}
