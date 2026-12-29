// package skadi_gcm is AES-GCM for processors that have instructions for it, which is nearly all of them: 64-bit x86 since 2011, and 64-bit ARM
// but for a few old ones. `is_there` says whether this one has them.
//
// It is made for the records of TLS. What can be known from the key alone, the first eight powers of the number that the text is multiplied
// with, is worked out once and belongs to the key, so a record does not pay for it. Eight blocks are taken at a time and reduced once. The last
// few blocks, their length and the additional data go together into the last reduction.
//
// The two processors only differ in what stands in arm64.odin and amd64.odin.
#+build arm64, amd64
package skadi_gcm

import "base:intrinsics"
import "core:crypto"
import "core:simd"
import "../watched"

V :: simd.u8x16
W :: simd.u64x2

Key :: struct {
	round: [15]V,
	h:     [8]W,         // h[n - 1] is the n-th power, in the form that this processor likes
	mid:   [8]u64,       // its two halves added, so that three products are enough and not four
	last:  int,          // 10 or 14
}

// Sum is a product of 256 bits that is not reduced yet, or several of them added up.
@(private)
Sum :: struct { lo, hi, mid: W }

@(private, enable_target_feature = FEATURES)
add :: #force_inline proc "contextless" (s: ^Sum, x: W, k: ^Key, power: int) #no_bounds_check {
	h := k.h[power - 1]
	s.lo ~= times(simd.extract(x, 0), simd.extract(h, 0))
	s.hi ~= times(simd.extract(x, 1), simd.extract(h, 1))
	s.mid ~= times(simd.extract(x, 0) ~ simd.extract(x, 1), k.mid[power - 1])
}

@(rodata, private)
RCON := [10]u32{1, 2, 4, 8, 16, 32, 64, 128, 0x1b, 0x36}

// init takes a key of 16 or 32 bytes.
@(enable_target_feature = FEATURES)
init :: proc "contextless" (k: ^Key, key: []u8) {
	ensure_contextless(len(key) == 16 || len(key) == 32, "a key of 128 or 256 bits")
	words := len(key) / 4
	k.last = words + 6
	w: [60]u32
	for i in 0 ..< words { w[i] = intrinsics.unaligned_load((^u32)(&key[4 * i])) }
	phase, turn := 0, 0      // i % words and i / words, without a division
	for i in words ..< 4 * (k.last + 1) {
		t := w[i - 1]
		switch {
		case phase == 0: t = s_box(t >> 8 | t << 24) ~ RCON[turn]
		case words == 8 && phase == 4: t = s_box(t)
		}
		w[i] = w[i - words] ~ t
		phase += 1
		if phase == words { phase = 0; turn += 1 }
	}
	for r in 0 ..= k.last { k.round[r] = transmute(V)simd.u32x4{w[4 * r], w[4 * r + 1], w[4 * r + 2], w[4 * r + 3]} }
	zero := [1]V{}
	blocks(k, &zero)
	k.h[0] = first_power(zero[0])
	for n in 0 ..< 8 {
		if n > 0 { s: Sum; add(&s, k.h[0], k, n); k.h[n] = reduce(s) }
		k.mid[n] = simd.extract(k.h[n], 0) ~ simd.extract(k.h[n], 1)
	}
	crypto.zero_explicit(&w, size_of(w))
}

@(private, enable_target_feature = FEATURES)
counter :: #force_inline proc "contextless" (nonce: V, n: u32) -> V { return transmute(V)simd.replace(transmute(simd.u32x4)nonce, 3, intrinsics.byte_swap(n)) }

@(private) load  :: #force_inline proc "contextless" (p: [^]u8) -> V { return intrinsics.unaligned_load((^V)(p)) }
@(private) store :: #force_inline proc "contextless" (p: [^]u8, v: V) { intrinsics.unaligned_store((^V)(p), v) }

@(private)
part :: #force_inline proc "contextless" (p: [^]u8, n: int) -> V {
	b: [16]u8
	for i in 0 ..< n { b[i] = p[i] }
	return transmute(V)b
}

@(private)
Way :: enum { Seal, Open }

@(private, enable_target_feature = FEATURES)
run :: #force_inline proc "contextless" (k: ^Key, nonce: ^[12]u8, more: []u8, text, from: []u8, $WAY: Way) -> V #no_bounds_check {
	base: [16]u8
	(^[12]u8)(&base)^ = nonce^
	iv := transmute(V)base
	p, n := raw_data(text), len(text)
	q, whole := p, n
	if len(from) > 0 { q, whole = raw_data(from), len(from) }

	// The additional data: 5 or 13 bytes in TLS, so nearly always one block.
	x: W
	a := raw_data(more)
	for i := 0; i < len(more); i += 16 {
		b := load(a[i:]) if len(more) - i >= 16 else part(a[i:], len(more) - i)
		s: Sum
		add(&s, x ~ number(b), k, 1)
		x = reduce(s)
	}

	count := u32(2)
	at := 0
	for ; whole - at >= 128; at += 128 {
		b: [8]V = ---
		#unroll for i in 0 ..< 8 { b[i] = counter(iv, count + u32(i)) }
		blocks(k, &b)
		s: Sum
		#unroll for i in 0 ..< 8 {
			was := load(q[at + 16 * i:])
			now := was ~ b[i]
			store(p[at + 16 * i:], now)
			y := number(now if WAY == .Seal else was)
			if i == 0 { y ~= x }
			add(&s, y, k, 8 - i)
		}
		x = reduce(s)
		count += 8
	}

	if len(from) > 0 { copy(text[at:], from[at:]) }

	// What is left, at most eight blocks, together with the block that hides the tag. The length is one block more, and everything is reduced
	// once when it fits into eight.
	rest := n - at
	left := (rest + 15) / 16
	b: [8]V = ---
	#unroll for i in 0 ..< 7 { b[i] = counter(iv, count + u32(i)) }
	b[7] = counter(iv, 1)
	mask: V
	if left <= 3 {
		c := [4]V{b[0], b[1], b[2], b[7]}
		blocks(k, &c)
		b[0], b[1], b[2], b[7] = c[0], c[1], c[2], c[3]
	} else if left <= 7 { blocks(k, &b) } else {
		tag := [1]V{b[7]}
		b[7] = counter(iv, count + 7)
		blocks(k, &b)
		blocks(k, &tag)
		mask = tag[0]
	}
	if left <= 7 { mask = b[7] }
	s: Sum
	// Eight blocks and the length do not fit into eight powers: then it takes one reduction more.
	power := left + 1 if left < 8 else 8
	for i in 0 ..< left {
		size := min(16, rest - 16 * i)
		was := load(p[at + 16 * i:]) if size == 16 else part(p[at + 16 * i:], size)
		now := was ~ b[i]
		if size == 16 { store(p[at + 16 * i:], now) } else {
			out := transmute([16]u8)now
			for j in 0 ..< size { p[at + 16 * i + j] = out[j] }
			now = part(raw_data(out[:]), size)
		}
		y := number(now if WAY == .Seal else was)
		if i == 0 { y ~= x }
		add(&s, y, k, power - i)
	}
	if left == 8 { x = reduce(s) }
	if left == 0 || left == 8 { s = {} }
	bits := W{intrinsics.byte_swap(u64(len(more)) * 8), intrinsics.byte_swap(u64(n) * 8)}
	y := number(transmute(V)bits)
	if left == 0 || left == 8 { y ~= x }
	add(&s, y, k, 1)
	return bytes(reduce(s)) ~ mask
}

// seal works in place. With `from` that is where the beginning of the text still is, and it comes to `text` sealed. The end of the text stands in `text`
// already, and may only be so long that at most 128 bytes are left when `from` was taken away in pieces of 128. Both may be the same memory, or
// `from` begins behind `text`, but not the other way round: what is sealed would be written over what is still to come.
@(enable_target_feature = FEATURES)
seal :: proc "contextless" (k: ^Key, nonce: ^[12]u8, more: []u8, text: []u8, tag: ^[16]u8, from: []u8 = nil) {
	if len(from) > 0 {
		ensure_contextless(len(from) <= len(text) && len(text) - len(from) &~ 127 <= 128, "too much stands behind what is still somewhere else, or too little")
		ahead := uintptr(raw_data(text)) - uintptr(raw_data(from))        // a very large number when `text` comes first
		ensure_contextless(ahead == 0 || ahead >= uintptr(len(from)), "the text would be written over before it is sealed")
	}
	tag^ = transmute([16]u8)run(k, nonce, more, text, from, .Seal)
}

// open works in place, and leaves nothing of the text when the tag is wrong.
@(require_results, enable_target_feature = FEATURES)
open :: proc "contextless" (k: ^Key, nonce: ^[12]u8, more: []u8, text: []u8, tag: ^[16]u8) -> bool {
	is := transmute([16]u8)run(k, nonce, more, text, nil, .Open)
	diff := transmute(W)(transmute(V)is ~ transmute(V)tag^)
	if !watched.is_right(simd.extract(diff, 0) | simd.extract(diff, 1) == 0) { crypto.zero_explicit(raw_data(text), len(text)); return false }
	return true
}
