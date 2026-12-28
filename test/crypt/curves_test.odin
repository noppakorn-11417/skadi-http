package skadi_crypt_test

import "core:crypto"
import "core:crypto/ecdh"
import "core:crypto/ecdsa"
import "core:crypto/hash"
import fe "core:crypto/_fiat/field_p256r1"
import secec "core:crypto/_weierstrass"
import "core:encoding/hex"
import "core:math/rand"
import "core:testing"
import "../../crypt/p256"
import "../../crypt/x25519"

@(private)
of_hex :: proc(s: string) -> (b: [32]u8) { x, _ := hex.decode(transmute([]u8)s, context.temp_allocator); copy(b[:], x); return }

@(private)
theirs :: proc(curve: ecdh.Curve, secret, point: []u8, out: ^[32]u8) -> bool {
	k: ecdh.Private_Key
	p: ecdh.Public_Key
	return ecdh.private_key_set_bytes(&k, curve, secret) && ecdh.public_key_set_bytes(&p, curve, point) && ecdh.ecdh(&k, &p, out[:])
}

@(test)
x25519_is_that_of_core :: proc(t: ^testing.T) {
	public, out: [32]u8
	// RFC 7748, 5.2
	a, b := of_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"), of_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
	testing.expect(t, x25519.both(&public, &out, &a, &b) && out == of_hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"), "the first example of RFC 7748")
	a, b = of_hex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"), of_hex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
	testing.expect(t, x25519.both(&public, &out, &a, &b) && out == of_hex("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"), "the second one")
	k, u := [32]u8{0 = 9}, [32]u8{0 = 9}
	for _ in 0 ..< 1000 { _ = x25519.both(&public, &out, &k, &u); u, k = k, out }
	testing.expect(t, k == of_hex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"), "a thousand times")

	// Points at the edges, where a number has to be brought below p, and random ones.
	edges: [dynamic][32]u8
	defer delete(edges)
	for low in ([]u64{0, 1, 2, 9, 18, 19, 20, 0xffffffffffffffda, 0xffffffffffffffec, 0xffffffffffffffed, 0xffffffffffffffee, 0xffffffffffffffff}) { for high in ([]u64{0, 1, 1 << 63 - 1, 1 << 63, max(u64)}) { for mid in ([]u64{0, max(u64)}) {
		x := [4]u64{low, mid, mid, high}
		append(&edges, transmute([32]u8)x)
	} } }
	nine := [32]u8{0 = 9}
	refused := 0
	for i in 0 ..< 6_000 {
		s, p, want, want_public: [32]u8
		crypto.rand_bytes(s[:]); crypto.rand_bytes(p[:])
		if i < len(edges) { p = edges[i] } else if i < 2 * len(edges) { s = edges[i - len(edges)] }
		ok, right := x25519.both(&public, &out, &s, &p), theirs(.X25519, s[:], p[:], &want)
		_ = theirs(.X25519, s[:], nine[:], &want_public)
		if !ok { refused += 1 }
		if !testing.expectf(t, ok == right && (!ok || out == want && public == want_public), "%v with %v is something else in core:crypto", s, p) { return }
	}
	testing.expect(t, refused > 2, "points of small order have to be refused")
}

@(private)
word_of_the_edge :: proc(edge: bool) -> (x: p256.Fe) {
	// Words that are all ones or nothing, now and then: there the carries go wrong first.
	for &w in x { w = rand.uint64(); if edge { switch rand.int_max(4) { case 0: w = 0; case 1: w = max(u64); case 2: w = 1 << uint(rand.int_max(64)) - 1 } } }
	x[3] = min(x[3], 0xffffffff00000000)
	return
}

@(test)
numbers_of_p256_are_those_of_core :: proc(t: ^testing.T) {
	for turn in 0 ..< 600_000 {
		a, b := word_of_the_edge(turn & 1 == 0), word_of_the_edge(turn & 2 == 0)
		x, y := transmute(fe.Montgomery_Domain_Field_Element)a, transmute(fe.Montgomery_Domain_Field_Element)b
		product, square, difference: fe.Montgomery_Domain_Field_Element
		fe.fe_mul(&product, &x, &y); fe.fe_square(&square, &x); fe.fe_sub(&difference, &x, &y)
		if transmute(p256.Fe)product != p256.mul(a, b) || transmute(p256.Fe)square != p256.square(a) || transmute(p256.Fe)difference != p256.sub(a, b) {
			testing.expectf(t, false, "%x and %x: a product, a square or a difference is wrong", a, b)
			return
		}
	}
}

ORDER := [32]u8{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51}

@(test)
keys_of_p256_are_those_of_core :: proc(t: ^testing.T) {
	minus :: proc(n: [32]u8, d: int) -> (r: [32]u8) { r = n; d := d; for i := 31; d != 0; i -= 1 { x := int(r[i]) - d & 0xff; below := x < 0; r[i] = u8(x); d = d >> 8 + int(below) }; return }
	peer: [65]u8
	refused := 0
	for i in 0 ..< 6_000 {
		k, other: [32]u8
		crypto.rand_bytes(k[:]); crypto.rand_bytes(other[:])
		switch {
		case i < 80:  k = {}; k[31] = u8(i + 1)                         // 1, 2, 3 ...
		case i < 160: k = minus(ORDER, i - 79)                          // n - 1, n - 2 ...
		case i < 416: k = {}; b := i - 160; k[31 - b / 8] = 1 << uint(b % 8)
		case i < 500: k = {}; for j in 0 ..< i - 416 { b := j * 3 % 256; k[31 - b / 8] |= 1 << uint(b % 8) }
		case i == 500: k = {}
		case i == 501: k = ORDER
		case i == 502: k = {0 ..< 32 = 0xff}
		}
		mine: ecdh.Private_Key
		is_one := ecdh.private_key_set_bytes(&mine, .SECP256R1, k[:])
		if !testing.expectf(t, is_one == p256.is_key(&k), "%x: is it a key?", k) { return }
		if !is_one { continue }
		a, b: [65]u8
		ecdh.private_key_public_bytes(&mine, a[:])
		p256.key(&b, &k)
		if !testing.expectf(t, a == b, "%x has another public half in core:crypto", k) { return }
		if i % 4 == 0 { peer = a }
		if i % 7 == 0 { peer[1 + int(other[0]) % 64] ~= 1 << (other[1] % 8) }                // no point any more
		x, y: [32]u8
		right, ok := theirs(.SECP256R1, k[:], peer[:], &x), p256.agree(&y, &k, peer[:])
		if !testing.expectf(t, right == ok && (!ok || x == y), "%x with %x is something else in core:crypto", k, peer) { return }
		if !ok { refused += 1 }
	}
	testing.expect(t, refused > 100, "what is no point has to be refused")
	// x or y that are p or more, too short, and packed.
	for at in ([]int{1, 33}) { p := peer; for i in 0 ..< 32 { p[at + i] = 0xff }; y: [32]u8; k := [32]u8{31 = 5}; testing.expect(t, !p256.agree(&y, &k, p[:])) }
	y: [32]u8; k := [32]u8{31 = 5}
	packed := peer; packed[0] = 2
	testing.expect(t, !p256.agree(&y, &k, peer[:64]) && !p256.agree(&y, &k, nil) && !p256.agree(&y, &k, packed[:33]) && !p256.agree(&y, &k, packed[:]))
}

@(test)
core_takes_our_signatures :: proc(t: ^testing.T) {
	for turn in 0 ..< 2_000 {
		key: ecdsa.Private_Key
		if !testing.expect(t, ecdsa.private_key_generate(&key, .SECP256R1)) { return }
		raw: [32]u8
		ecdsa.private_key_bytes(&key, raw[:])
		s: secec.Scalar_p256r1
		_ = secec.sc_set_bytes(&s, raw[:])
		msg: [100]u8
		crypto.rand_bytes(msg[:])
		digest: [32]u8
		hash.hash_bytes_to_buffer(.SHA256, msg[:], digest[:])
		chance: [48]u8
		crypto.rand_bytes(chance[:])
		if turn == 0 { chance = {47 = 1} }
		sig: [64]u8
		if !testing.expect(t, p256.sign(&s, digest[:], &chance, &sig)) { return }
		pub: ecdsa.Public_Key
		ecdsa.public_key_set_priv(&pub, &key)
		if !testing.expect(t, ecdsa.verify_raw(&pub, .SHA256, msg[:], sig[:]), "core:crypto does not take a signature") { return }
		sig[rand.int_max(64)] ~= 1 << uint(rand.int_max(8))
		if !testing.expect(t, !ecdsa.verify_raw(&pub, .SHA256, msg[:], sig[:]), "core:crypto takes a wrong signature") { return }
	}
	s: secec.Scalar_p256r1
	zero, sig := [48]u8{}, [64]u8{}
	digest: [32]u8
	one := [32]u8{31 = 1}
	_ = secec.sc_set_bytes(&s, one[:])
	testing.expect(t, !p256.sign(&s, digest[:], &zero, &sig), "a secret number of zero gives the key away")
}
