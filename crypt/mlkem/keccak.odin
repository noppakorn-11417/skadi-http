#+build arm64, amd64
#+private
package skadi_mlkem

import "base:intrinsics"
import "core:crypto"
import "core:math/bits"
import "core:simd"

Pair :: simd.u64x2
Two  :: [25]Pair          // two states of Keccak, next to each other

@(rodata)
ROUND := [24]u64 {
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a, 0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

turn :: proc{turn_one, turn_two}
turn_one :: #force_inline proc "contextless" (v: u64, $N: uint) -> u64 { return bits.rotate_left64(v, int(N)) }
turn_two :: #force_inline proc "contextless" (v: Pair, $N: u64) -> Pair { return simd.shl(v, Pair(N)) | simd.shr(v, Pair(64 - N)) }

// Keccak-f[1600] with a name for each of its 25 words, for one state or for two.
keccak :: #force_inline proc "contextless" (s: ^[25]$T) #no_bounds_check {
	a0, a1, a2, a3, a4 := s[0], s[1], s[2], s[3], s[4]
	a5, a6, a7, a8, a9 := s[5], s[6], s[7], s[8], s[9]
	a10, a11, a12, a13, a14 := s[10], s[11], s[12], s[13], s[14]
	a15, a16, a17, a18, a19 := s[15], s[16], s[17], s[18], s[19]
	a20, a21, a22, a23, a24 := s[20], s[21], s[22], s[23], s[24]
	for r in 0 ..< 24 {
		c0, c1, c2 := a0 ~ a5 ~ a10 ~ a15 ~ a20, a1 ~ a6 ~ a11 ~ a16 ~ a21, a2 ~ a7 ~ a12 ~ a17 ~ a22
		c3, c4 := a3 ~ a8 ~ a13 ~ a18 ~ a23, a4 ~ a9 ~ a14 ~ a19 ~ a24
		d0, d1, d2, d3, d4 := c4 ~ turn(c1, 1), c0 ~ turn(c2, 1), c1 ~ turn(c3, 1), c2 ~ turn(c4, 1), c3 ~ turn(c0, 1)
		b0, b16, b7, b23, b14 := a0 ~ d0, turn(a5 ~ d0, 36), turn(a10 ~ d0, 3), turn(a15 ~ d0, 41), turn(a20 ~ d0, 18)
		b10, b1, b17, b8, b24 := turn(a1 ~ d1, 1), turn(a6 ~ d1, 44), turn(a11 ~ d1, 10), turn(a16 ~ d1, 45), turn(a21 ~ d1, 2)
		b20, b11, b2, b18, b9 := turn(a2 ~ d2, 62), turn(a7 ~ d2, 6), turn(a12 ~ d2, 43), turn(a17 ~ d2, 15), turn(a22 ~ d2, 61)
		b5, b21, b12, b3, b19 := turn(a3 ~ d3, 28), turn(a8 ~ d3, 55), turn(a13 ~ d3, 25), turn(a18 ~ d3, 21), turn(a23 ~ d3, 56)
		b15, b6, b22, b13, b4 := turn(a4 ~ d4, 27), turn(a9 ~ d4, 20), turn(a14 ~ d4, 39), turn(a19 ~ d4, 8), turn(a24 ~ d4, 14)
		a0, a1, a2, a3, a4 = b0 ~ (b2 &~ b1), b1 ~ (b3 &~ b2), b2 ~ (b4 &~ b3), b3 ~ (b0 &~ b4), b4 ~ (b1 &~ b0)
		a5, a6, a7, a8, a9 = b5 ~ (b7 &~ b6), b6 ~ (b8 &~ b7), b7 ~ (b9 &~ b8), b8 ~ (b5 &~ b9), b9 ~ (b6 &~ b5)
		a10, a11, a12, a13, a14 = b10 ~ (b12 &~ b11), b11 ~ (b13 &~ b12), b12 ~ (b14 &~ b13), b13 ~ (b10 &~ b14), b14 ~ (b11 &~ b10)
		a15, a16, a17, a18, a19 = b15 ~ (b17 &~ b16), b16 ~ (b18 &~ b17), b17 ~ (b19 &~ b18), b18 ~ (b15 &~ b19), b19 ~ (b16 &~ b15)
		a20, a21, a22, a23, a24 = b20 ~ (b22 &~ b21), b21 ~ (b23 &~ b22), b22 ~ (b24 &~ b23), b23 ~ (b20 &~ b24), b24 ~ (b21 &~ b20)
		a0 ~= T(ROUND[r])
	}
	s[0], s[1], s[2], s[3], s[4] = a0, a1, a2, a3, a4
	s[5], s[6], s[7], s[8], s[9] = a5, a6, a7, a8, a9
	s[10], s[11], s[12], s[13], s[14] = a10, a11, a12, a13, a14
	s[15], s[16], s[17], s[18], s[19] = a15, a16, a17, a18, a19
	s[20], s[21], s[22], s[23], s[24] = a20, a21, a22, a23, a24
}

keccak_one :: proc "contextless" (s: ^[25]u64) { keccak(s) }

// sha3 is SHA3-256 for 32 bytes, and SHA3-512 for 64.
sha3 :: proc "contextless" (data: []u8, rate: int, to: []u8) #no_bounds_check {
	s: [25]u64
	b, rest := ([^]u8)(&s), data
	for ; len(rest) >= rate; rest = rest[rate:] {
		for i in 0 ..< rate / 8 { s[i] ~= intrinsics.unaligned_load((^u64)(&rest[8 * i])) }
		keccak_one(&s)
	}
	for c, i in rest { b[i] ~= c }
	b[len(rest)] ~= 0x06
	b[rate - 1] ~= 0x80
	keccak_one(&s)
	copy(to, b[:len(to)])
	crypto.zero_explicit(&s, size_of(s))
}
