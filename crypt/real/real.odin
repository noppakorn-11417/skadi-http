// package skadi_crypt_real is the cryptography that protects something. What a server does for every client and for every record is ours: the two
// curves, ML-KEM-768 and AES-GCM, in ../x25519, ../p256, ../mlkem and ../gcm. Everything else is that of core:crypto: the hashes, HKDF, RSA,
// P-384, Ed25519, ChaCha20-Poly1305, certificates, and what only a client does.
//
// Every random number comes through `random`, so a test can give its own.
package skadi_crypt_real

import "core:crypto"
import "core:crypto/ecdh"
import "core:crypto/hash"
import "core:crypto/hkdf"
import "core:crypto/hmac"
import "core:crypto/mlkem"
import kem "core:crypto/_mlkem"
import our_kem "../mlkem"
import "../kinds"
import "../p256"
import "../x25519"

// -define:SKADI_WATCHED=true tells somebody of every secret, for ../../test/traces, which looks where they are left behind.
WATCHED :: #config(SKADI_WATCHED, false)
watch: proc(b: []u8, what: string)
@(private) told :: #force_inline proc(b: []u8, what: string) { when WATCHED { if watch != nil { watch(b, what) } } }

@(private)
algorithm :: proc(s: kinds.Suite) -> hash.Algorithm { return .SHA384 if s == .AES_256 else .SHA256 }

Script       :: struct { ctx: hash.Context }
script_start :: proc(s: ^Script, suite: kinds.Suite) { hash.init(&s.ctx, algorithm(suite)) }
script_add   :: proc(s: ^Script, b: []u8) { hash.update(&s.ctx, b) }
script_now   :: proc(s: ^Script, dst: []u8) { hash.final(&s.ctx, dst, true) }

digest  :: proc(suite: kinds.Suite, b, dst: []u8) { hash.hash_bytes_to_buffer(algorithm(suite), b, dst) }
extract :: proc(suite: kinds.Suite, salt, ikm, dst: []u8) { hkdf.extract(algorithm(suite), salt, ikm, dst); told(dst, "extract") }
expand  :: proc(suite: kinds.Suite, prk, info, dst: []u8) { hkdf.expand(algorithm(suite), prk, info, dst); told(dst, string(info)) }
mac     :: proc(suite: kinds.Suite, key, msg, dst: []u8) { hmac.sum(algorithm(suite), dst, msg, key) }

random :: proc(r: kinds.Random, b: []u8) { if r.fill != nil { r.fill(r.data, b) } else { crypto.rand_bytes(b) } }
same   :: proc(a, b: []u8) -> bool { return len(a) == len(b) && crypto.compare_constant_time(a, b) == 1 }
wipe   :: proc(p: rawptr, n: int) { crypto.zero_explicit(p, n) }

// burn fills the stack below with zeros. Many procedures of cryptography leave a key behind there, and a compiler puts one there when it runs out
// of registers, which no procedure can prevent. ../../test/traces shows where.
burn :: #force_no_inline proc() { below: [32 << 10]u8 = ---; crypto.zero_explicit(&below, size_of(below)) }

// agree is the server's part: a key of its own, and the secret that both have then.
agree :: proc(g: kinds.Group, theirs: []u8, r: kinds.Random, share, secret: []u8) -> (n, m: int, ok: bool) {
	n = kinds.share_size(g, true)
	if len(theirs) != kinds.share_size(g, false) || n == 0 { return }
	theirs, share, secret := theirs, share, secret
	b: [32]u8 = ---
	defer wipe(&b, size_of(b))
	switch g {
	case .None:
	case .P256:
		// All but one in 2^32 of such numbers are a key.
		for { random(r, b[:]); if p256.is_key(&b) { break } }
		told(b[:], "the secret half of our key")
		defer told(secret[:32], "what P-256 gives")
		p256.key((^[65]u8)(raw_data(share)), &b)
		return n, 32, p256.agree((^[32]u8)(raw_data(secret)), &b, theirs)
	case .X25519MLKEM768:
		random(r, b[:])
		told(b[:], "the random bytes of ML-KEM")
		if !encapsulate(theirs[:1184], &b, share[:1088], secret[:32]) { return }
		told(secret[:32], "what ML-KEM gives")
		theirs, share, secret, m = theirs[1184:], share[1088:], secret[32:], 32
		fallthrough
	case .X25519:
		random(r, b[:])
		told(b[:], "the secret half of our key")
		defer told(secret[:32], "what X25519 gives")
		return n, m + 32, x25519.both((^[32]u8)(raw_data(share)), (^[32]u8)(raw_data(secret)), &b, (^[32]u8)(raw_data(theirs)))
	}
	return
}

@(private)
encapsulate :: proc(key: []u8, chance: ^[32]u8, text, secret: []u8) -> bool {
	if our_kem.is_there() { return our_kem.encapsulate((^[our_kem.KEY]u8)(raw_data(key)), chance, (^[our_kem.TEXT]u8)(raw_data(text)), (^[32]u8)(raw_data(secret))) }
	ek: kem.Encapsulation_Key = ---
	defer wipe(&ek, size_of(ek))
	if !kem.encapsulation_key_set_bytes(&ek, kem.K_768, key) { return false }
	kem.kem_encaps_internal(secret, text, &ek, chance[:])
	return true
}

// Offer is what a client does first: a key of its own. Then the server answers, and there is a secret.
Offer :: struct { g: kinds.Group, key: ecdh.Private_Key, kem: mlkem.Decapsulation_Key }

@(private) curve_of :: proc(g: kinds.Group) -> ecdh.Curve { return .SECP256R1 if g == .P256 else .X25519 }

offer :: proc(o: ^Offer, g: kinds.Group, r: kinds.Random, share: []u8) -> (n: int, ok: bool) {
	o.g = g
	n = kinds.share_size(g, false)
	if n == 0 { return }
	share := share
	if g == .X25519MLKEM768 {
		seed: [mlkem.DECAPSULATION_KEY_SEED_SIZE]u8 = ---
		random(r, seed[:])
		if !mlkem.decapsulation_key_set_bytes(&o.kem, .ML_KEM_768, seed[:]) { return }
		wipe(&seed, size_of(seed))
		mlkem.decapsulation_key_encaps_bytes(&o.kem, share[:1184])
		share = share[1184:]
	}
	b: [32]u8 = ---
	for { random(r, b[:]); if ecdh.private_key_set_bytes(&o.key, curve_of(g), b[:]) { break } }
	wipe(&b, size_of(b))
	ecdh.private_key_public_bytes(&o.key, share[:kinds.share_size(g, false) - (1184 if g == .X25519MLKEM768 else 0)])
	return n, true
}

secret_of :: proc(o: ^Offer, theirs, secret: []u8) -> (m: int, ok: bool) {
	defer { ecdh.private_key_clear(&o.key); if o.g == .X25519MLKEM768 { mlkem.decapsulation_key_clear(&o.kem) } }
	if len(theirs) != kinds.share_size(o.g, true) { return }
	theirs, secret := theirs, secret
	if o.g == .X25519MLKEM768 {
		if !mlkem.decaps(&o.kem, theirs[:1088], secret[:32]) { return }
		theirs, secret, m = theirs[1088:], secret[32:], 32
	}
	peer: ecdh.Public_Key
	if !ecdh.public_key_set_bytes(&peer, curve_of(o.g), theirs) { return m, false }
	return m + 32, ecdh.ecdh(&o.key, &peer, secret[:32])
}
