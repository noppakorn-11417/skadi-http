// package skadi_crypt_pretended is cryptography that protects nothing. It has the shapes of the real one, so TLS does not know the difference, and
// it takes next to no time, so a simulation can live through many thousand connections in a second.
//
// It is stricter than the real one, which works just as well when it is used wrongly: it tells `watch` of every seal, so that a nonce that is used
// twice is seen, and it knows every secret, so that somebody can look whether one is left in memory.
package skadi_crypt_pretended

import "base:intrinsics"
import "core:strings"
import "../kinds"
import "../pem"

Watch :: struct {
	data:   rawptr,
	sealed: proc(data: rawptr, key: u64, nonce: u64),   // a record was sealed with this key and this nonce
	secret: proc(data: rawptr, first: u64, what: string),   // these eight bytes are the beginning of a secret
}
@(thread_local) watch: Watch

@(private) A, B, C :: u64(0x9e3779b97f4a7c15), u64(0xd6e8feb86659fd93), u64(0xa0761d6478bd642f)

@(private)
mix :: #force_inline proc "contextless" (h, x: u64) -> u64 {
	z := (h ~ x) * A
	z ~= z >> 32
	z *= B
	return z ~ (z >> 29)
}

@(private)
word :: #force_inline proc "contextless" (b: []u8, at: int) -> (w: u64) {
	if at + 8 <= len(b) { return intrinsics.unaligned_load((^u64)(&b[at])) }
	for i in at ..< len(b) { w |= u64(b[i]) << uint(8 * (i - at)) }
	return
}

@(private)
eat :: proc "contextless" (h: u64, b: []u8) -> u64 {
	x := mix(h, u64(len(b)) ~ C)
	for i := 0; i < len(b); i += 8 { x = mix(x, word(b, i)) }
	return x
}

@(private)
give :: proc "contextless" (h: u64, dst: []u8) {
	h := h
	for i := 0; i < len(dst); i += 8 {
		h = mix(h, A)
		for j in i ..< min(i + 8, len(dst)) { dst[j] = u8(h >> uint(8 * (j - i))) }
	}
}

@(private)
is_secret :: proc(b: []u8, what: string) { if watch.secret != nil && len(b) >= 8 { watch.secret(watch.data, word(b, 0), what) } }

// Script does not care how its bytes are cut.
Script :: struct { h, part, n: u64 }
script_start :: proc(s: ^Script, suite: kinds.Suite) { s^ = {h = u64(kinds.hash_size(suite))} }
script_add :: proc(s: ^Script, b: []u8) {
	for x in b {
		s.part |= u64(x) << (8 * (s.n & 7))
		s.n += 1
		if s.n & 7 == 0 { s.h = mix(s.h, s.part); s.part = 0 }
	}
}
script_now :: proc(s: ^Script, dst: []u8) { give(mix(mix(s.h, s.part), s.n), dst) }
digest :: proc(suite: kinds.Suite, b, dst: []u8) { s: Script; script_start(&s, suite); script_add(&s, b); script_now(&s, dst) }

extract :: proc(suite: kinds.Suite, salt, ikm, dst: []u8) { give(eat(eat(1, salt), ikm), dst); is_secret(dst, "extract") }
expand  :: proc(suite: kinds.Suite, prk, info, dst: []u8) { give(eat(eat(2, prk), info), dst); is_secret(dst, string(info)) }
mac     :: proc(suite: kinds.Suite, key, msg, dst: []u8) { give(eat(eat(3, key), msg), dst) }

Key :: struct { k: u64 }
key_set :: proc(k: ^Key, suite: kinds.Suite, key: []u8) { k.k = eat(u64(suite), key); is_secret(([^]u8)(&k.k)[:8], "the key of the records") }

@(private)
stream :: proc "contextless" (k: ^Key, n: u64, text: []u8) {
	s := mix(k.k, n)
	i := 0
	for ; i + 8 <= len(text); i += 8 {
		s += A
		p := (^u64)(&text[i])
		intrinsics.unaligned_store(p, intrinsics.unaligned_load(p) ~ (s * B))
	}
	s += A
	for j in i ..< len(text) { text[j] ~= u8((s * B) >> uint(8 * (j - i))) }
}

seal :: proc(k: ^Key, iv: ^[12]u8, more, text, tag: []u8, from: []u8 = nil) {
	copy(text, from)
	n := mix(word(iv[:], 0), word(iv[:], 8))
	if watch.sealed != nil { watch.sealed(watch.data, k.k, n) }
	stream(k, n, text)
	give(eat(eat(mix(k.k, n), more), text), tag)
}

open :: proc(k: ^Key, iv: ^[12]u8, more, text, tag: []u8) -> bool {
	n := mix(word(iv[:], 0), word(iv[:], 8))
	right: [16]u8
	give(eat(eat(mix(k.k, n), more), text), right[:])
	if string(right[:]) != string(tag) {
		// Whoever looks at it all the same sees nonsense.
		for &x in text { x = 0xee }
		return false
	}
	stream(k, n, text)
	return true
}

// Keys are agreed on as Diffie and Hellman did it, with numbers below 2^61 - 1. That is small enough to break, and right.
@(private) P :: u64(1 << 61 - 1)
@(private)
mul :: #force_inline proc "contextless" (a, b: u64) -> u64 {
	x := u128(a) * u128(b)
	r := u64(x) & P + u64(x >> 61)
	return r - P if r >= P else r
}
@(private)
power :: proc "contextless" (base, e: u64) -> u64 {
	r, b, e := u64(1), base, e
	for e > 0 { if e & 1 == 1 { r = mul(r, b) }; b = mul(b, b); e >>= 1 }
	return r
}
@(private)
number :: proc(r: kinds.Random) -> u64 { b: [8]u8; random(r, b[:]); return word(b[:], 0) % (P - 2) + 1 }

// A share is the number at its end, and before that bytes that follow from it, so that it is as long as a real one.
@(private)
write_share :: proc(x: u64, dst: []u8) {
	give(x, dst)
	n := len(dst)
	for i in 0 ..< 8 { dst[n - 8 + i] = u8(x >> uint(8 * i)) }
}
@(private)
read_share :: proc(b: []u8, size: int) -> (x: u64, ok: bool) {
	if len(b) != size { return }
	x = word(b, size - 8)
	right: [kinds.MOST_SHARE]u8
	write_share(x, right[:size])
	return x, x > 1 && x < P && string(right[:size]) == string(b)
}
@(private)
secret_size :: proc(g: kinds.Group) -> int { return 64 if g == .X25519MLKEM768 else 32 }

agree :: proc(g: kinds.Group, theirs: []u8, r: kinds.Random, share, secret: []u8) -> (n, m: int, ok: bool) {
	x := read_share(theirs, kinds.share_size(g, false)) or_return
	mine := number(r)
	n, m = kinds.share_size(g, true), secret_size(g)
	write_share(power(5, mine), share[:n])
	give(mix(power(x, mine), u64(g)), secret[:m])
	is_secret(secret[:m], "what both sides agree on")
	return n, m, true
}

Offer :: struct { g: kinds.Group, x: u64 }
offer :: proc(o: ^Offer, g: kinds.Group, r: kinds.Random, share: []u8) -> (n: int, ok: bool) {
	o^ = {g, number(r)}
	n = kinds.share_size(g, false)
	write_share(power(5, o.x), share[:n])
	return n, n > 0
}
secret_of :: proc(o: ^Offer, theirs, secret: []u8) -> (m: int, ok: bool) {
	x := read_share(theirs, kinds.share_size(o.g, true)) or_return
	m = secret_size(o.g)
	give(mix(power(x, o.x), u64(o.g)), secret[:m])
	return m, true
}

// The key and the certificate are the same few bytes here: a letter, which is an R when it is for RSA, then the names with a comma between them,
// and a line feed. What comes behind that is only there to make it long.
Signer :: struct { scheme: kinds.Scheme, key: u64 }
signer_read :: proc(k: ^Signer, key: []u8) -> bool {
	b := key
	if strings.has_prefix(string(key), "-----BEGIN") {
		file := string(key)
		_, data, found := pem.next(&file)
		if found != .Block { return false }
		b = data
	}
	k^ = {.RSA_PSS if len(b) > 0 && b[0] == 'R' else .ECDSA_P256, eat(7, b)}
	return len(b) > 0
}
sign :: proc(k: ^Signer, proof: []u8, r: kinds.Random, signature: []u8) -> (n: int, ok: bool) {
	if k.key == 0 { return }                    // no real one is zero, so a test can have a signature that fails
	give(eat(k.key, proof), signature[:70])
	return 70, true
}
verify :: proc(scheme: kinds.Scheme, certificate, proof, signature: []u8) -> bool {
	right: [70]u8
	give(eat(eat(7, certificate), proof), right[:])
	return scheme == (.RSA_PSS if certificate[0] == 'R' else .ECDSA_P256) && string(right[:]) == string(signature)
}

names_of :: proc(certificate: []u8) -> ([]string, bool) {
	line, _, _ := strings.partition(string(certificate[min(1, len(certificate)):]), "\n")
	return strings.split(line, ",", context.temp_allocator), true
}

// Without a seed there is no pretending: then every run would be another one.
random :: proc(r: kinds.Random, b: []u8) {
	assert(r.fill != nil, "pretended cryptography needs random numbers that come from a seed")
	r.fill(r.data, b)
}
same :: proc(a, b: []u8) -> bool { return string(a) == string(b) }
wipe :: proc(p: rawptr, n: int) { intrinsics.mem_zero_volatile(p, n) }
burn :: proc() {}
aes_is_slow :: proc() -> bool { return false }
