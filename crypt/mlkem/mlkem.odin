// package skadi_mlkem is the half of ML-KEM-768 (FIPS 203) that a server needs: a client has sent a key, and gets a secret that is hidden in a
// text of 1,088 bytes. The other half, making a key and finding the secret in the text, is work for clients, and core:crypto has it.
//
// All of it is arithmetic with 256 numbers below q = 3329, eight at a time. The numbers are kept a little above and below zero, and next to
// every step stands how large they can be there: with 16 bits there is room for 9.8 q.
//
// The two processors only differ in what stands in mlkem_arm64.odin and mlkem_amd64.odin.
#+build arm64, amd64
package skadi_mlkem

import "base:intrinsics"
import "core:crypto"
import "core:simd"

KEY    :: 1184
TEXT   :: 1088
SECRET :: 32

@(private) Q    :: 3329
@(private) I8   :: simd.i16x8
@(private) B16  :: simd.u8x16
@(private) Poly :: [32]I8

// A factor that is known before, and how often q goes into it, times 2^15. (Becker, Hwang, Kannwischer, Yang, Yang: Neon NTT, 2021.)
@(private) Factor :: struct { by, high: I8 }

@(private) forth, back: [32]Factor           // for the layers with 1, 2, 4, 8 and 16 blocks: one factor for all of a vector
@(private) forth_4, forth_2, back_4, back_2, pairs: [16]Factor
@(private) halves, last: Factor              // the way back ends with a division by 128, and the products still have to be multiplied by 2^16
@(private) keep: [256][16]u8                 // which of eight numbers stay, as a shuffle that moves them to the front

@(init, private)
tables :: proc "contextless" () {
	centred :: proc "contextless" (x: int) -> i16 { y := x % Q; return i16(y - Q if y > Q / 2 else y) }
	factor :: proc "contextless" (b: [8]i16) -> Factor {
		h: [8]i16
		for x, i in b { t := int(x) << 16; h[i] = i16((t + (Q if t >= 0 else -Q)) / (2 * Q)) }      // round(2^15 x / q)
		return {transmute(I8)b, transmute(I8)h}
	}
	all :: proc "contextless" (x: i16) -> [8]i16 { return {0 ..< 8 = x} }
	// 17 is a root of one of order 256, and the table goes through its powers with the seven bits of the number turned around.
	zeta: [128]i16
	power := 1
	for i in 0 ..< 128 {
		r := 0
		for b in uint(0) ..< 7 { r |= (i >> b & 1) << (6 - b) }
		zeta[r] = centred(power)
		power = power * 17 % Q
	}
	for count := 1; count <= 16; count *= 2 { for i in 0 ..< count {
		forth[count + i] = factor(all(zeta[count + i]))
		back[count + i] = factor(all(zeta[2 * count - 1 - i]))
	} }
	for v in 0 ..< 16 {
		a, b, c, d, e: [8]i16
		for i in 0 ..< 8 {
			a[i], c[i] = zeta[32 + 2 * v + i / 4], zeta[63 - 2 * v - i / 4]
			b[i], d[i] = zeta[64 + 4 * v + i / 2], zeta[127 - 4 * v - i / 2]
			e[i] = b[i] if i % 2 == 0 else -b[i]
		}
		forth_4[v], forth_2[v], back_4[v], back_2[v], pairs[v] = factor(a), factor(b), factor(c), factor(d), factor(e)
	}
	halves, last = factor(all(512)), factor(all(centred((int(zeta[1]) + Q) * 512)))      // 2^16 / 128
	for &row, mask in keep {
		n := 0
		for i in 0 ..< 8 { if mask >> uint(i) & 1 != 0 { row[n], row[n + 1] = u8(2 * i), u8(2 * i + 1); n += 2 } }
	}
}

// times gives something within q (1/2 + |a| / 2^16), so never more than q.
@(private, enable_target_feature = FEATURES)
times :: #force_inline proc "contextless" (a: I8, f: Factor) -> I8 { return a * f.by - high(a, f.high) * I8(Q) }

// near brings a number within 0.66 q, and one below 6.2 q within 0.6 q.
@(private, enable_target_feature = FEATURES)
near :: #force_inline proc "contextless" (a: I8) -> I8 { return a - high(a, I8(10)) * I8(Q) }

// It goes in below 3 and comes out below 7 q + 3: every layer adds at most q. Whoever goes through it exactly finds that it is never above 12,952.
@(private, enable_target_feature = FEATURES)
ntt :: proc "contextless" (r: ^Poly) #no_bounds_check {
	#unroll for i in 0 ..< 8 {
		a, b, c, d := r[i], r[i + 8], r[i + 16], r[i + 24]
		c, d = times(c, forth[1]), times(d, forth[1])
		a, c = a + c, a - c
		b, d = b + d, b - d
		b, d = times(b, forth[2]), times(d, forth[3])
		r[i], r[i + 8], r[i + 16], r[i + 24] = a + b, a - b, c + d, c - d
	}
	for block in 0 ..< 4 { #unroll for i in 0 ..< 2 {
		s := 8 * block + i
		a, b, c, d := r[s], r[s + 2], r[s + 4], r[s + 6]
		c, d = times(c, forth[4 + block]), times(d, forth[4 + block])
		a, c = a + c, a - c
		b, d = b + d, b - d
		b, d = times(b, forth[8 + 2 * block]), times(d, forth[9 + 2 * block])
		r[s], r[s + 2], r[s + 4], r[s + 6] = a + b, a - b, c + d, c - d
	} }
	for v in 0 ..< 16 {
		a, b := r[2 * v], times(r[2 * v + 1], forth[16 + v])
		a, b = a + b, a - b
		// Four and four, then two and two.
		x := simd.shuffle(a, b, 0, 1, 2, 3, 8, 9, 10, 11)
		y := times(simd.shuffle(a, b, 4, 5, 6, 7, 12, 13, 14, 15), forth_4[v])
		x, y = x + y, x - y
		p := simd.shuffle(x, y, 0, 1, 8, 9, 4, 5, 12, 13)
		q := times(simd.shuffle(x, y, 2, 3, 10, 11, 6, 7, 14, 15), forth_2[v])
		p, q = p + q, p - q
		r[2 * v] = simd.shuffle(p, q, 0, 1, 8, 9, 2, 3, 10, 11)
		r[2 * v + 1] = simd.shuffle(p, q, 4, 5, 12, 13, 6, 7, 14, 15)
	}
}

// The way back. It goes in below 0.66 q. Every layer doubles what was only added, so twice that is brought near again, before it could get
// above 6.2 q. It comes out below 0.6 q.
@(private, enable_target_feature = FEATURES)
ntt_back :: proc "contextless" (r: ^Poly) #no_bounds_check {
	for v in 0 ..< 16 {
		a, b := r[2 * v], r[2 * v + 1]
		p := simd.shuffle(a, b, 0, 1, 4, 5, 8, 9, 12, 13)
		q := simd.shuffle(a, b, 2, 3, 6, 7, 10, 11, 14, 15)
		p, q = p + q, times(q - p, back_2[v])                     // 1.4 q
		x := simd.shuffle(p, q, 0, 1, 8, 9, 4, 5, 12, 13)
		y := simd.shuffle(p, q, 2, 3, 10, 11, 6, 7, 14, 15)
		x, y = x + y, times(y - x, back_4[v])                     // 2.7 q
		a = simd.shuffle(x, y, 0, 1, 2, 3, 8, 9, 10, 11)
		b = simd.shuffle(x, y, 4, 5, 6, 7, 12, 13, 14, 15)
		r[2 * v], r[2 * v + 1] = near(a + b), times(b - a, back[16 + v])      // 5.3 q, and near again 0.6 q, but 0.77 q in the other half
	}
	for block in 0 ..< 4 { #unroll for i in 0 ..< 2 {
		s := 8 * block + i
		a, b, c, d := r[s], r[s + 2], r[s + 4], r[s + 6]
		a, b = a + b, times(b - a, back[8 + 2 * block])                 // 1.6 q
		c, d = c + d, times(d - c, back[9 + 2 * block])
		r[s], r[s + 4] = a + c, times(c - a, back[4 + block])           // 3.1 q
		r[s + 2], r[s + 6] = b + d, times(d - b, back[4 + block])
	} }
	#unroll for i in 0 ..< 8 {
		a, b, c, d := r[i], r[i + 8], r[i + 16], r[i + 24]
		a, b = near(a + b), times(b - a, back[2])                       // 6.2 q, and near again
		c, d = near(c + d), times(d - c, back[3])
		r[i], r[i + 16] = times(a + c, halves), times(c - a, last)
		r[i + 8], r[i + 24] = times(b + d, halves), times(d - b, last)
	}
}

// product multiplies three polynomials with three others and adds that up. `a` is below q and `b` below 7 q + 3, so one product is below 0.86 q.
@(private, enable_target_feature = FEATURES)
product :: proc "contextless" (r: ^Poly, a, b: ^[3]Poly) #no_bounds_check {
	for v in 0 ..< 16 {
		even, turned, odd: I8
		#unroll for j in 0 ..< 3 {
			p, q, s, t := a[j][2 * v], a[j][2 * v + 1], b[j][2 * v], b[j][2 * v + 1]
			a0, a1 := simd.shuffle(p, q, 0, 2, 4, 6, 8, 10, 12, 14), simd.shuffle(p, q, 1, 3, 5, 7, 9, 11, 13, 15)
			b0, b1 := simd.shuffle(s, t, 0, 2, 4, 6, 8, 10, 12, 14), simd.shuffle(s, t, 1, 3, 5, 7, 9, 11, 13, 15)
			even += montgomery(a0, b0)
			turned += montgomery(a1, b1)
			odd += montgomery(a0, b1) + montgomery(a1, b0)              // 5.2 q in the end
		}
		even, odd = near(even + times(turned, pairs[v])), near(odd)
		r[2 * v], r[2 * v + 1] = simd.shuffle(even, odd, 0, 8, 1, 9, 2, 10, 3, 11), simd.shuffle(even, odd, 4, 12, 5, 13, 6, 14, 7, 15)
	}
}

// twelve takes eight numbers of 12 bits out of 12 bytes. It reads 16.
@(private, enable_target_feature = FEATURES)
twelve :: #force_inline proc "contextless" (p: [^]u8) -> I8 {
	v := intrinsics.unaligned_load((^B16)(p))
	w := transmute(simd.u16x8)simd.shuffle(v, v, 0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11)
	return transmute(I8)((w & {0xfff, 0, 0xfff, 0, 0xfff, 0, 0xfff, 0}) | (simd.shr(w, 4) & {0, 0xfff, 0, 0xfff, 0, 0xfff, 0, 0xfff}))
}

// read_key says false when a number is q or more.
@(private, enable_target_feature = FEATURES)
read_key :: proc "contextless" (r: ^[3]Poly, key: ^[KEY]u8) -> bool #no_bounds_check {
	bad: simd.u16x8
	for i in 0 ..< 96 {
		x := twelve(raw_data(key[12 * i:]))
		r[i / 32][i % 32] = x
		bad |= simd.lanes_ge(x, I8(Q))
	}
	return simd.reduce_or(bad) == 0
}

RATE_128, RATE_256, RATE_512 :: 168, 136, 72         // bytes for each run of Keccak, for SHAKE128, SHAKE256 and SHA3-256, and SHA3-512

// Two texts of 32 bytes and a few more, and what SHAKE wants behind them.
@(private)
start_two :: proc "contextless" (s: ^Two, seed: ^[32]u8, more: [2][2]u8, length, rate: int) {
	one: [2][25]u64
	for m, i in more {
		b := ([^]u8)(&one[i])
		copy(b[:32], seed[:])
		b[32] = m[0]
		if length == 2 { b[33] = m[1] }
		b[32 + length] = 0x1f
		b[rate - 1] ~= 0x80
	}
	for i in 0 ..< 25 { s[i] = {one[0][i], one[1][i]} }
	crypto.zero_explicit(&one, size_of(one))
}

// give writes what the two have to say, the first of them to `a` and the second to `b`.
@(private, enable_target_feature = FEATURES)
give :: #force_inline proc "contextless" (s: ^Two, a, b: [^]u8, words: int) #no_bounds_check {
	for i := 0; i < words; i += 2 {
		x, y := s[i], s[i + 1] if i + 1 < words else Pair(0)
		first, second := simd.shuffle(x, y, 0, 2), simd.shuffle(x, y, 1, 3)
		if i + 1 < words {
			intrinsics.unaligned_store((^Pair)(a[8 * i:]), first)
			intrinsics.unaligned_store((^Pair)(b[8 * i:]), second)
		} else {
			intrinsics.unaligned_store((^u64)(a[8 * i:]), simd.extract(first, 0))
			intrinsics.unaligned_store((^u64)(b[8 * i:]), simd.extract(second, 0))
		}
	}
}

// below_q takes numbers of 12 bits, and only those below q stay. It says how many there are now. What it looks at is no secret: it comes from
// the key that was sent.
@(private, enable_target_feature = FEATURES)
below_q :: proc "contextless" (r: ^Poly, have: int, b: []u8) -> int #no_bounds_check {
	numbers := ([^]i16)(r)
	n, at := have, 0
	for ; n + 8 <= 256 && at + 16 <= len(b); at += 12 {
		x := twelve(raw_data(b[at:]))
		mask := simd.reduce_or(simd.lanes_lt(x, I8(Q)) & simd.u16x8{1, 2, 4, 8, 16, 32, 64, 128})
		intrinsics.unaligned_store((^B16)(numbers[n:]), shuffled(transmute(B16)x, transmute(B16)keep[mask]))
		n += int(intrinsics.count_ones(mask))
	}
	for ; n < 256 && at + 3 <= len(b); at += 3 {
		x, y := i16(b[at]) | i16(b[at + 1] & 15) << 8, i16(b[at + 1] >> 4) | i16(b[at + 2]) << 4
		if x < Q { numbers[n] = x; n += 1 }
		if y < Q && n < 256 { numbers[n] = y; n += 1 }
	}
	return n
}

// matrix makes the nine polynomials that belong to the key, two at a time. Three runs of Keccak are nearly always enough.
@(private, enable_target_feature = FEATURES)
matrix_of :: proc "contextless" (a: ^[3][3]Poly, seed: ^[32]u8) #no_bounds_check {
	for n := 0; n < 9; n += 2 {
		m := min(n + 1, 8)
		places := [2][2]u8{{u8(n / 3), u8(n % 3)}, {u8(m / 3), u8(m % 3)}}
		s: Two = ---
		start_two(&s, seed, places, 2, RATE_128)
		b: [2][3 * RATE_128]u8 = ---
		for i in 0 ..< 3 { keccak_two(&s); give(&s, raw_data(b[0][i * RATE_128:]), raw_data(b[1][i * RATE_128:]), RATE_128 / 8) }
		x, y := &a[places[0][0]][places[0][1]], &a[places[1][0]][places[1][1]]
		have := [2]int{below_q(x, 0, b[0][:]), below_q(y, 0, b[1][:])}
		for have[0] < 256 || have[1] < 256 {
			keccak_two(&s)
			give(&s, raw_data(b[0][:]), raw_data(b[1][:]), RATE_128 / 8)
			have = {below_q(x, have[0], b[0][:RATE_128]), below_q(y, have[1], b[1][:RATE_128])}
		}
	}
}

// noise makes 256 numbers between -2 and 2 out of 1,024 bits: two bits added up, less the next two.
@(private, enable_target_feature = FEATURES)
noise :: proc "contextless" (r: ^Poly, b: ^[128]u8) #no_bounds_check {
	for i in 0 ..< 8 {
		x := intrinsics.unaligned_load((^B16)(&b[16 * i]))
		x = (x & 0x55) + (simd.shr(x, 1) & 0x55)                             // four times 0, 1 or 2 in each byte
		low, high := (x & 3) - (simd.shr(x, 2) & 3), (simd.shr(x, 4) & 3) - simd.shr(x, 6)
		p, q := simd.shuffle(low, high, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23), simd.shuffle(low, high, 8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31)
		none := B16(0)
		r[4 * i]     = simd.shr(transmute(I8)simd.shuffle(none, p, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23), 8)
		r[4 * i + 1] = simd.shr(transmute(I8)simd.shuffle(none, p, 8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31), 8)
		r[4 * i + 2] = simd.shr(transmute(I8)simd.shuffle(none, q, 0, 16, 1, 17, 2, 18, 3, 19, 4, 20, 5, 21, 6, 22, 7, 23), 8)
		r[4 * i + 3] = simd.shr(transmute(I8)simd.shuffle(none, q, 8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31), 8)
	}
}

// step_of says which of 2^D steps around the circle of q each number is nearest to. It has to be within (-q, q). The first guess is wrong by one
// at most, and what is left then says so.
@(private, enable_target_feature = FEATURES)
step_of :: #force_inline proc "contextless" (x: I8, $D: uint) -> I8 {
	GUESS :: (1 << (16 + D) + Q) / (2 * Q)
	n := high(x, I8(GUESS))
	left := simd.shl(x, simd.u16x8(D)) - n * I8(Q)
	n -= transmute(I8)simd.lanes_gt(left, I8(Q / 2))
	n += transmute(I8)simd.lanes_lt(left, I8(-(Q / 2)))
	return n & I8(1 << D - 1)
}

// write_ten writes the numbers of three polynomials with 10 bits each. It writes 6 bytes more than there are, and what comes there is written
// after it.
@(private, enable_target_feature = FEATURES)
write_ten :: proc "contextless" (text: ^[TEXT]u8, u: ^[3]Poly) #no_bounds_check {
	for i in 0 ..< 96 {
		x := transmute(simd.u32x4)step_of(u[i / 32][i % 32], 10)
		y := transmute(Pair)((x & 0x3ff) | (simd.shr(x, 6) & 0xffc00))
		z := transmute(B16)((y & 0xfffff) | (simd.shr(y, 12) & 0xfffff00000))
		intrinsics.unaligned_store((^B16)(&text[10 * i]), simd.shuffle(z, z, 0, 1, 2, 3, 4, 8, 9, 10, 11, 12, 5, 5, 5, 5, 5, 5))
	}
}

@(private, enable_target_feature = FEATURES)
write_four :: proc "contextless" (text: ^[128]u8, v: ^Poly) #no_bounds_check {
	for i in 0 ..< 8 {
		w: [4]simd.u16x8 = ---
		#unroll for j in 0 ..< 4 { x := transmute(simd.u32x4)step_of(v[4 * i + j], 4); w[j] = transmute(simd.u16x8)(x | simd.shr(x, 12)) }      // two of them in every fourth byte
		a := simd.shuffle(transmute(B16)w[0], transmute(B16)w[1], 0, 4, 8, 12, 16, 20, 24, 28, 0, 0, 0, 0, 0, 0, 0, 0)
		b := simd.shuffle(transmute(B16)w[2], transmute(B16)w[3], 0, 4, 8, 12, 16, 20, 24, 28, 0, 0, 0, 0, 0, 0, 0, 0)
		intrinsics.unaligned_store((^B16)(&text[16 * i]), simd.shuffle(a, b, 0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23))
	}
}

// encapsulate says false when the key is none (FIPS 203, 7.2). `chance` are 32 random bytes that nobody else may ever see.
@(require_results, enable_target_feature = FEATURES)
encapsulate :: proc "contextless" (key: ^[KEY]u8, chance: ^[32]u8, text: ^[TEXT]u8, secret: ^[SECRET]u8) -> bool #no_bounds_check {
	Work :: struct {
		lattice:  [3][3]Poly,
		their, y: [3]Poly,
		u:        [3]Poly,
		e:        [3]Poly,
		v, e2:    Poly,
		none:     Poly,
		random:   [2][RATE_256]u8,
		both:     [64]u8,            // the secret, and what all the noise is made of
	}
	w: Work = ---
	if !read_key(&w.their, key) { return false }
	defer crypto.zero_explicit(&w, size_of(w))

	hashed: [64]u8 = ---
	(^[32]u8)(&hashed)^ = chance^
	sha3(key[:], RATE_256, hashed[32:])
	sha3(hashed[:], RATE_512, w.both[:])
	crypto.zero_explicit(&hashed, size_of(hashed))
	noise_from := (^[32]u8)(&w.both[32])

	seven := [8]^Poly{&w.y[0], &w.y[1], &w.y[2], &w.e[0], &w.e[1], &w.e[2], &w.e2, &w.none}
	for n := 0; n < 8; n += 2 {
		s: Two = ---
		start_two(&s, noise_from, {{u8(n), 0}, {u8(n + 1), 0}}, 1, RATE_256)
		keccak_two(&s)
		give(&s, raw_data(w.random[0][:]), raw_data(w.random[1][:]), 16)
		crypto.zero_explicit(&s, size_of(s))
		noise(seven[n], (^[128]u8)(&w.random[0]))
		noise(seven[n + 1], (^[128]u8)(&w.random[1]))
	}

	matrix_of(&w.lattice, (^[32]u8)(&key[1152]))
	for &p in w.y { ntt(&p) }
	for i in 0 ..< 3 {
		product(&w.u[i], &w.lattice[i], &w.y)
		ntt_back(&w.u[i])
		for j in 0 ..< 32 { w.u[i][j] += w.e[i][j] }
	}
	product(&w.v, &w.their, &w.y)
	ntt_back(&w.v)
	// The random bytes themselves, each bit as nothing or half of q.
	for j in 0 ..< 32 {
		bits := I8(i16(chance[j])) & {1, 2, 4, 8, 16, 32, 64, 128}
		half := transmute(I8)simd.lanes_ne(bits, I8(0)) & I8((Q + 1) / 2)
		w.v[j] = near(w.v[j] + w.e2[j] + half)
	}
	write_ten(text, &w.u)
	write_four((^[128]u8)(&text[960]), &w.v)
	secret^ = (^[32]u8)(&w.both)^
	return true
}
