package skadi_mlkem

import "core:simd/arm"
import "core:sys/info"

@(private) FEATURES :: "neon"

is_there :: proc "contextless" () -> bool { return info.cpu_features() >= {.asimd} }

@(default_calling_convention = "none", private)
foreign _ {
	@(link_name = "llvm.aarch64.neon.sqrdmulh.v8i16") high    :: proc(a, b: I8) -> I8 ---            // (2ab + 2^15) >> 16
	@(link_name = "llvm.aarch64.neon.sqdmulh.v8i16")  sqdmulh :: proc(a, b: I8) -> I8 ---            // 2ab >> 16
	@(link_name = "llvm.aarch64.neon.shsub.v8i16")    shsub   :: proc(a, b: I8) -> I8 ---            // (a - b) >> 1
}

@(private, enable_target_feature = FEATURES)
shuffled :: #force_inline proc "contextless" (v, which: B16) -> B16 { return arm.vqtbl1q_u8(v, which) }

// a times b divided by 2^16, mod q, for two numbers that nobody knew before. It is within |ab| / 2^16 + q / 2.
@(private, enable_target_feature = FEATURES)
montgomery :: #force_inline proc "contextless" (a, b: I8) -> I8 { return shsub(sqdmulh(a, b), sqdmulh(a * b * I8(-3327), I8(Q))) }

// Newer processors have instructions that were made for Keccak, and the compiler finds them by itself.
@(private) has_sha3: bool
@(private, init) look_for_sha3 :: proc "contextless" () { has_sha3 = .sha3 in info.cpu_features() }

@(private, enable_target_feature = "neon,sha3")
keccak_two_sha3 :: proc "contextless" (s: ^Two) { keccak(s) }
@(private)
keccak_two_neon :: proc "contextless" (s: ^Two) { keccak(s) }

@(private)
keccak_two :: proc "contextless" (s: ^Two) { if has_sha3 { keccak_two_sha3(s) } else { keccak_two_neon(s) } }
