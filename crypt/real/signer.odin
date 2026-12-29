package skadi_crypt_real

import "core:crypto/ecdsa"
import "core:crypto/ed25519"
import "core:crypto/hash"
import "core:crypto/hmac"
import "core:crypto/rsa"
import "core:crypto/x509"
import secec "core:crypto/_weierstrass"
import "../kinds"
import "../watched"
import "../pem"
import "../p256"

// Signer is the key of a certificate.
Signer :: struct {
	scheme: kinds.Scheme,
	ec:     ecdsa.Private_Key,
	ed:     ed25519.Private_Key,
	rsa:    rsa.Private_Key,
}

// signer_read takes a key as PEM: PKCS #8, or the older forms for elliptic curves and for RSA.
signer_read :: proc(k: ^Signer, key_pem: []u8) -> bool {
	file := string(key_pem)
	for {
		_, data, found := pem.next(&file)
		defer wipe(raw_data(data), len(data))
		if found != .Block { return false }
		b := data
		all, whole := item(&b, 0x30)
		if !whole { continue }
		version := item(&all, 0x02) or_continue
		if len(version) != 1 { continue }
		if kind, new := item(&all, 0x30); new {                  // PKCS #8 says which algorithm it is
			name := item(&kind, 0x06) or_continue
			key := item(&all, 0x04) or_continue
			if string(name) == "\x2b\x65\x70" {
				seed := item(&key, 0x04) or_continue
				k.scheme = .ED25519
				return len(seed) == 32 && ed25519.private_key_set_bytes(&k.ed, seed)
			}
			inner := item(&key, 0x30) or_continue
			item(&inner, 0x02) or_continue
			switch string(name) {
			case "\x2a\x86\x48\xce\x3d\x02\x01":         return read_ec(k, inner)
			case "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01": return read_rsa(k, inner)
			}
			return false
		}
		if version[0] == 1 { return read_ec(k, all) }
		return read_rsa(k, all)
	}
}

@(private)
read_ec :: proc(k: ^Signer, b: []u8) -> bool {
	b := b
	key := item(&b, 0x04) or_return
	switch len(key) {
	case 32: k.scheme = .ECDSA_P256; return ecdsa.private_key_set_bytes(&k.ec, .SECP256R1, key)
	case 48: k.scheme = .ECDSA_P384; return ecdsa.private_key_set_bytes(&k.ec, .SECP384R1, key)
	}
	return false
}

@(private)
read_rsa :: proc(k: ^Signer, b: []u8) -> bool {
	b := b
	k.scheme = .RSA_PSS
	x: [8][]u8
	for &v in x {
		v = item(&b, 0x02) or_return
		for len(v) > 1 && v[0] == 0 { v = v[1:] }
	}
	return len(x[0]) <= kinds.MOST_SIGNATURE && rsa.private_key_set_bytes(&k.rsa, x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7])
}

// item takes one value with this tag from the start of a DER text.
@(private)
item :: proc(b: ^[]u8, tag: u8) -> (value: []u8, ok: bool) {
	if len(b) < 2 || b[0] != tag { return }
	n, at := int(b[1]), 2
	if n >= 0x80 {
		more := n & 0x7f
		if more == 0 || more > 3 || len(b) < 2 + more { return }
		n = 0
		for x in b[2:][:more] { n = n << 8 | int(x) }
		at += more
	}
	if len(b) < at + n { return }
	value = b[at:][:n]
	b^ = b[at + n:]
	return value, true
}

sign :: proc(k: ^Signer, proof: []u8, r: kinds.Random, signature: []u8) -> (n: int, ok: bool) {
	raw: [96]u8
	size := 32
	switch k.scheme {
	case .None: return
	case .RSA_PSS:
		n = rsa.private_key_size(&k.rsa)
		defer watched.known(signature[:n])
		return n, watched.is_right(rsa.sign_pss(&k.rsa, .SHA256, 32, proof, signature[:n]), false)
	case .ED25519:
		ed25519.sign(&k.ed, proof, signature[:64])
		watched.known(signature[:64])
		return 64, true
	case .ECDSA_P384:
		size = 48
		if !watched.is_right(ecdsa.sign_raw(&k.ec, .SHA384, proof, raw[:]), false) { return }
	case .ECDSA_P256:
		key := k.ec._impl.(secec.Scalar_p256r1) or_return
		hashed: [32]u8
		hash.hash_bytes_to_buffer(.SHA256, proof, hashed[:])
		number: [48]u8 = ---
		for { number_for(&key, &hashed, r, &number); if watched.is_right(p256.sign(&key, hashed[:], &number, (^[64]u8)(&raw))) { break } }
		wipe(&number, size_of(number))
		secec.sc_clear(&key)
	}
	watched.known(raw[:])
	// Two numbers, each without zeros in front, but with one when its highest bit is set. Together they stay below 128 bytes.
	n = 2
	for half in 0 ..< 2 {
		x := raw[size * half:][:size]
		for len(x) > 1 && x[0] == 0 { x = x[1:] }
		zero := x[0] >> 7
		signature[n], signature[n + 1], signature[n + 2] = 2, u8(len(x)) + zero, 0
		n += 2 + int(zero)
		n += copy(signature[n:], x)
	}
	signature[0], signature[1] = 0x30, u8(n - 2)
	return n, true
}

// number_for makes the secret number of a signature out of the key, of what is signed and of 32 random bytes. Two signatures with the same number give away
// the key, and random bytes can come a second time: somebody may copy a machine while it runs, and start both. Then the number is still another one,
// unless the same is signed once more, and that gives the same signature. core:crypto does the same for P-384.
@(private)
number_for :: proc(key: ^secec.Scalar_p256r1, hashed: ^[32]u8, r: kinds.Random, number: ^[48]u8) {
	secret: [32]u8 = ---
	b: [16 + 32 + 32]u8
	copy(b[:], "skadi signature ")
	random(r, b[16:][:32])
	copy(b[48:], hashed[:])
	secec.sc_bytes(secret[:], key)
	hmac.sum(.SHA384, number[:], b[:], secret[:])
	watched.told(number[:], "the number of a signature")
	wipe(&secret, size_of(secret))
}

// names_of says for whom a certificate is, and whether it is one. The names lie in memory of `context.temp_allocator`, or in the certificate.
names_of :: proc(certificate: []u8) -> (names: []string, ok: bool) {
	c, err := x509.parse(certificate, context.temp_allocator)
	return c.dns_names[:] if err == nil else nil, err == nil
}

verify :: proc(scheme: kinds.Scheme, certificate, proof, signature: []u8) -> bool {
	c, err := x509.parse(certificate, context.temp_allocator)
	if err != nil { return false }
	switch scheme {
	case .ECDSA_P256:
		key: ecdsa.Public_Key
		return c.public_key_algorithm == .ECDSA_P256 && ecdsa.public_key_set_bytes(&key, .SECP256R1, c.ec_point) && ecdsa.verify_asn1(&key, .SHA256, proof, signature)
	case .ECDSA_P384:
		key: ecdsa.Public_Key
		return c.public_key_algorithm == .ECDSA_P384 && ecdsa.public_key_set_bytes(&key, .SECP384R1, c.ec_point) && ecdsa.verify_asn1(&key, .SHA384, proof, signature)
	case .ED25519:
		key: ed25519.Public_Key
		return c.public_key_algorithm == .Ed25519 && ed25519.public_key_set_bytes(&key, c.ec_point) && ed25519.verify(&key, proof, signature)
	case .RSA_PSS:
		key: rsa.Public_Key
		return len(c.rsa_n) > 0 && rsa.public_key_set_bytes(&key, c.rsa_n, c.rsa_e) && rsa.verify_pss(&key, .SHA256, 32, proof, signature)
	case .None:
	}
	return false
}
