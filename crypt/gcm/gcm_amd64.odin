package skadi_gcm

import "core:simd"
import "core:simd/x86"
import "core:sys/info"

@(private) FEATURES :: "sse2,ssse3,sse4.1,aes,pclmul"

is_there :: proc "contextless" () -> bool { return info.cpu_features() >= {.ssse3, .sse41, .aes, .pclmulqdq} }

@(private, enable_target_feature = FEATURES)
aesenc     :: #force_inline proc "contextless" (a, k: W) -> W { return transmute(W)x86._mm_aesenc_si128(transmute(x86.__m128i)a, transmute(x86.__m128i)k) }
@(private, enable_target_feature = FEATURES)
aesenclast :: #force_inline proc "contextless" (a, k: W) -> W { return transmute(W)x86._mm_aesenclast_si128(transmute(x86.__m128i)a, transmute(x86.__m128i)k) }
@(private, enable_target_feature = FEATURES)
low_halves :: #force_inline proc "contextless" (a, b: W) -> W { return transmute(W)x86._mm_clmulepi64_si128(transmute(x86.__m128i)a, transmute(x86.__m128i)b, 0) }

@(private, enable_target_feature = FEATURES)
times :: #force_inline proc "contextless" (a, b: u64) -> W { return low_halves(W{a, 0}, W{b, 0}) }

// aesenclast with a key of nothing puts every byte through the S-box; with four equal words the rows are where they were.
@(private, enable_target_feature = FEATURES)
s_box :: #force_inline proc "contextless" (x: u32) -> u32 { return simd.extract(transmute(simd.u32x4)aesenclast(transmute(W)simd.u32x4(x), W(0)), 0) }

// blocks encrypts N blocks next to each other.
@(private, enable_target_feature = FEATURES)
blocks :: #force_inline proc "contextless" (k: ^Key, b: ^[$N]V) #no_bounds_check {
	x := transmute([N]W)b^
	first := transmute(W)k.round[0]
	#unroll for i in 0 ..< N { x[i] ~= first }
	#unroll for r in 1 ..< 10 {
		key := transmute(W)k.round[r]
		#unroll for i in 0 ..< N { x[i] = aesenc(x[i], key) }
	}
	if k.last == 14 {
		#unroll for r in 10 ..< 14 {
			key := transmute(W)k.round[r]
			#unroll for i in 0 ..< N { x[i] = aesenc(x[i], key) }
		}
	}
	z := transmute(W)k.round[k.last]
	#unroll for i in 0 ..< N { x[i] = aesenclast(x[i], z) }
	b^ = transmute([N]V)x
}

// A block is a polynomial whose first bit is the highest one of the first byte, so with the bytes turned around it is a number that is written
// from the wrong end. The product of two of those is the product, also from the wrong end, but one place too low. And `reduce` divides by y^128
// besides, where only y^127 should go, so both are put right when the powers are times y: that is what first_power does, and every power that
// comes out of it has it as well.
@(private, enable_target_feature = FEATURES)
number :: #force_inline proc "contextless" (b: V) -> W { return transmute(W)simd.shuffle(b, b, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0) }
@(private, enable_target_feature = FEATURES)
bytes :: #force_inline proc "contextless" (x: W) -> V { b := transmute(V)x; return simd.shuffle(b, b, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0) }

@(private) P :: u64(0xc200000000000000)     // y^128 = P y^64 + 1, from the wrong end

@(private, enable_target_feature = FEATURES)
first_power :: #force_inline proc "contextless" (h: V) -> W {
	x := number(h)
	lo, hi := simd.extract(x, 0), simd.extract(x, 1)
	over := 0 - (hi >> 63)
	return {lo << 1 ~ (over & 1), hi << 1 ~ lo >> 63 ~ (over & P)}
}

@(private, enable_target_feature = FEATURES)
reduce :: #force_inline proc "contextless" (s: Sum) -> W {
	mid := s.mid ~ s.lo ~ s.hi
	lo := s.lo ~ simd.shuffle(W(0), mid, 0, 2)
	hi := s.hi ~ simd.shuffle(mid, W(0), 1, 2)
	// The lowest 64 bits go when P times them is added, twice.
	lo = simd.shuffle(lo, lo, 1, 0) ~ low_halves(lo, W{P, 0})
	lo = simd.shuffle(lo, lo, 1, 0) ~ low_halves(lo, W{P, 0})
	return lo ~ hi
}
