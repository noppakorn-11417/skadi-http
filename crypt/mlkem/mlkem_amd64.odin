package skadi_mlkem

import "core:simd/x86"
import "core:sys/info"

@(private) FEATURES :: "sse2,ssse3,sse4.1"

is_there :: proc "contextless" () -> bool { return info.cpu_features() >= {.ssse3, .sse41} }

@(private) W :: x86.__m128i

@(private, enable_target_feature = FEATURES)
high     :: #force_inline proc "contextless" (a, b: I8) -> I8 { return transmute(I8)x86._mm_mulhrs_epi16(transmute(W)a, transmute(W)b) }           // (2ab + 2^15) >> 16
@(private, enable_target_feature = FEATURES)
upper    :: #force_inline proc "contextless" (a, b: I8) -> I8 { return transmute(I8)x86._mm_mulhi_epi16(transmute(W)a, transmute(W)b) }            // ab >> 16
@(private, enable_target_feature = FEATURES)
shuffled :: #force_inline proc "contextless" (v, which: B16) -> B16 { return transmute(B16)x86._mm_shuffle_epi8(transmute(W)v, transmute(W)which) }

// a times b divided by 2^16, mod q, for two numbers that nobody knew before. It is within |ab| / 2^16 + q / 2.
@(private, enable_target_feature = FEATURES)
montgomery :: #force_inline proc "contextless" (a, b: I8) -> I8 { return upper(a, b) - upper(a * b * I8(-3327), I8(Q)) }

// Newer processors turn 64 bits around at once and take three words in one operation, and the compiler finds that by itself.
@(private) has_avx512: bool
@(private, init) look_for_avx512 :: proc "contextless" () { has_avx512 = info.cpu_features() >= {.avx512f, .avx512vl} }

@(private, enable_target_feature = "avx512f,avx512vl")
keccak_two_avx512 :: proc "contextless" (s: ^Two) { keccak(s) }
@(private)
keccak_two_sse :: proc "contextless" (s: ^Two) { keccak(s) }

@(private)
keccak_two :: proc "contextless" (s: ^Two) { if has_avx512 { keccak_two_avx512(s) } else { keccak_two_sse(s) } }
