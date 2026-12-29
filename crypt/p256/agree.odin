package skadi_p256

import "base:intrinsics"
import "core:crypto"
import "core:simd"

// A key agreement with P-256: any point times a secret number. Five bits at a time, with digits from -16 to 16, so that a table of 16 multiples is
// enough. The point has the order n, and until the last step everything is below n, so no addition meets the two cases in which its formula fails. The
// last one can begin at n + 15, and would meet them for the numbers n and n + 30, which are no keys. The only thing that has to be known is whether
// there is anything yet to add to.

@(private) CURVE_B :: Fe{0x3bce3c3e27d2604b, 0x651d06b0cc53b0f6, 0xb3ebbd55769886bc, 0x5ac635d8aa3a93e7}

plus_here :: #force_inline proc "contextless" (a, b: Fe) -> Fe {
	c, t0, t1, t2, t3: u64
	t0, c = adc(a[0], b[0], 0); t1, c = adc(a[1], b[1], c); t2, c = adc(a[2], b[2], c); t3, c = adc(a[3], b[3], c)
	return once(t0, t1, t2, t3, c)
}

// double takes 3 products and 5 squares, because the curve has a = -3.
@(private)
double :: #force_inline proc "contextless" (p: Jacobian) -> Jacobian {
	delta, gamma := square(p.z), square(p.y)
	beta := mul(p.x, gamma)
	alpha := mul(sub(p.x, delta), plus(p.x, delta))
	alpha = plus(plus(alpha, alpha), alpha)
	beta2 := plus(beta, beta)
	beta4 := plus(beta2, beta2)
	x := sub(sub(square(alpha), beta4), beta4)
	z := sub(sub(square(plus(p.y, p.z)), gamma), delta)
	g2 := square(gamma)
	g2 = plus(g2, g2); g2 = plus(g2, g2); g2 = plus(g2, g2)
	return {x, sub(mul(alpha, sub(beta4, x)), g2), z}
}

@(private)
add_any :: #force_inline proc "contextless" (p, q: Jacobian) -> Jacobian {
	z1, z2 := square(p.z), square(q.z)
	u1, u2 := mul(p.x, z2), mul(q.x, z1)
	s1, s2 := mul(mul(p.y, q.z), z2), mul(mul(q.y, p.z), z1)
	h, r := sub(u2, u1), sub(s2, s1)
	hh := square(h)
	hhh, v := mul(h, hh), mul(u1, hh)
	x := sub(sub(sub(square(r), hhh), v), v)
	return {x, sub(mul(r, sub(v, x)), mul(s1, hhh)), mul(mul(p.z, q.z), h)}
}

@(private)
pick_any :: #force_inline proc "contextless" (row: ^[16]Jacobian, digit: u64) -> Jacobian #no_bounds_check {
	sum: [6]V
	want := V(digit)
	is := V(1)
	for j in 0 ..< 16 {
		mask := simd.lanes_eq(is, want)
		p := (^[6]V)(&row[j])
		#unroll for k in 0 ..< 6 { sum[k] |= intrinsics.unaligned_load(&p[k]) & mask }
		is += V(1)
	}
	return transmute(Jacobian)sum
}

// on_the_curve reads a point as it is sent, 4 and then x and y, and says whether it is one.
@(private)
on_the_curve :: proc "contextless" (b: []u8) -> (p: Jacobian, ok: bool) {
	if len(b) != 65 || b[0] != 4 { return }
	for at in ([2]int{1, 33}) {
		// Both have to be below p.
		w: Fe
		for i in 0 ..< 4 { w[3 - i] = u64(intrinsics.unaligned_load((^u64be)(&b[at + 8 * i]))) }
		c: u64
		_, c = sbb(w[0], P0, 0); _, c = sbb(w[1], P1, c); _, c = sbb(w[2], P2, c); _, c = sbb(w[3], P3, c)
		if c == 0 { return }
	}
	p = {from_bytes(b[1:33]), from_bytes(b[33:65]), ONE}
	x3 := mul(square(p.x), p.x)
	right := plus(sub(x3, plus(plus(p.x, p.x), p.x)), mul(CURVE_B, SQUARE_OF_R))
	return p, square(p.y) == right
}

// agree gives the x of k times a point of somebody else, for k from 1 to n - 1 with its 32 bytes from the highest down.
@(require_results)
agree :: proc "contextless" (out: ^[32]u8, k: ^[32]u8, theirs: []u8) -> bool #no_bounds_check {
	q, ok := on_the_curve(theirs)
	if !ok { return false }
	multiples: [16]Jacobian = ---
	words: [5]u64
	defer crypto.zero_explicit(&words, size_of(words))
	multiples[0] = q
	multiples[1] = double(q)
	for i in 2 ..< 16 { multiples[i] = double(multiples[i / 2]) if i & 1 == 1 else add_any(multiples[i - 1], q) }
	// Twice the number, so that each window sees the highest bit of the one below.
	last: u64
	for i in 0 ..< 4 { w := u64(intrinsics.unaligned_load((^u64be)(&k[24 - 8 * i]))); words[i] = w << 1 | last; last = w >> 63 }
	words[4] = last

	p: Jacobian
	nothing := u64(1)
	for i := 51; i >= 0; i -= 1 {
		if i < 51 { p = double(double(double(double(double(p))))) }
		at := uint(5 * i)
		bits := words[at >> 6] >> (at & 63)
		if at & 63 > 58 { bits |= words[at >> 6 + 1] << (64 - at & 63) }
		bits &= 63
		negative := bits >> 5
		digit := (bits ~ (0 - negative)) & 63          // 63 - bits when it is negative
		digit = digit >> 1 + digit & 1
		n := pick_any(&multiples, digit)
		n.y = choose(n.y, sub({}, n.y), negative)
		sum := add_any(p, n)
		none := (digit - 1) >> 63
		p.x = choose(choose(sum.x, n.x, nothing), p.x, none)
		p.y = choose(choose(sum.y, n.y, nothing), p.y, none)
		p.z = choose(choose(sum.z, n.z, nothing), p.z, none)
		nothing &= none
	}
	out^ = x_of(p)
	return true
}

// key gives the public half of a secret, as it is sent.
key :: proc "contextless" (out: ^[65]u8, k: ^[32]u8) {
	p := times_base(k)
	i := inverse(p.z)
	ii := square(i)
	out[0] = 4
	to_bytes(out[1:33], mul(p.x, ii))
	to_bytes(out[33:65], mul(p.y, mul(ii, i)))
}

// is_key says whether 32 bytes are a number from 1 to n - 1.
is_key :: proc "contextless" (k: ^[32]u8) -> bool {
	w: Fe
	for i in 0 ..< 4 { w[3 - i] = u64(intrinsics.unaligned_load((^u64be)(&k[8 * i]))) }
	c: u64
	_, c = sbb(w[0], N0, 0); _, c = sbb(w[1], N1, c); _, c = sbb(w[2], N2, c); _, c = sbb(w[3], N3, c)
	any := w[0] | w[1] | w[2] | w[3]
	return c == 1 && any != 0
}
