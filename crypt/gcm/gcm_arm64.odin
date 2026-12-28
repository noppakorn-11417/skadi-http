package skadi_gcm

import "core:simd"
import "core:simd/arm"
import "core:sys/info"

@(private) FEATURES :: "neon,aes"

is_there :: proc "contextless" () -> bool { return info.cpu_features() >= {.asimd, .aes, .pmull} }

@(private, enable_target_feature = FEATURES)
aese  :: #force_inline proc "contextless" (a, k: V) -> V { return arm.vaeseq_u8(a, k) }
@(private, enable_target_feature = FEATURES)
aesmc :: #force_inline proc "contextless" (a: V) -> V { return arm.vaesmcq_u8(a) }

@(private, enable_target_feature = FEATURES)
times :: #force_inline proc "contextless" (a, b: u64) -> W { return transmute(W)arm.vmull_p64(a, b) }

// aese with a key of nothing puts every byte through the S-box; with four equal words the rows are where they were.
@(private, enable_target_feature = FEATURES)
s_box :: #force_inline proc "contextless" (x: u32) -> u32 { return simd.extract(transmute(simd.u32x4)aese(transmute(V)simd.u32x4(x), V(0)), 0) }

// blocks encrypts N blocks next to each other.
@(private, enable_target_feature = FEATURES)
blocks :: #force_inline proc "contextless" (k: ^Key, b: ^[$N]V) #no_bounds_check {
	x := b^
	#unroll for r in 0 ..< 9 {
		key := k.round[r]
		#unroll for i in 0 ..< N { x[i] = aesmc(aese(x[i], key)) }
	}
	if k.last == 14 {
		#unroll for r in 9 ..< 13 {
			key := k.round[r]
			#unroll for i in 0 ..< N { x[i] = aesmc(aese(x[i], key)) }
		}
	}
	a, z := k.round[k.last - 1], k.round[k.last]
	#unroll for i in 0 ..< N { x[i] = aese(x[i], a) ~ z }
	b^ = x
}

// A block is a polynomial whose first bit is the highest one of the first byte. With the bits of every byte turned around it is a number as this
// processor has them.
@(private, enable_target_feature = FEATURES)
number      :: #force_inline proc "contextless" (b: V) -> W { return transmute(W)arm.vrbitq_u8(b) }
@(private, enable_target_feature = FEATURES)
bytes       :: #force_inline proc "contextless" (x: W) -> V { return arm.vrbitq_u8(transmute(V)x) }
@(private, enable_target_feature = FEATURES)
first_power :: #force_inline proc "contextless" (h: V) -> W { return number(h) }

@(private, enable_target_feature = FEATURES)
reduce :: #force_inline proc "contextless" (s: Sum) -> W {
	P :: 0x87
	mid := s.mid ~ s.lo ~ s.hi
	lo := s.lo ~ simd.shuffle(W(0), mid, 0, 2)
	hi := s.hi ~ simd.shuffle(mid, W(0), 1, 2)
	t := times(simd.extract(hi, 1), P)
	lo ~= simd.shuffle(W(0), t, 0, 2)
	hi ~= simd.shuffle(t, W(0), 1, 2)
	return lo ~ times(simd.extract(hi, 0), P)
}
