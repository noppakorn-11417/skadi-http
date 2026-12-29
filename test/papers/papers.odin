// package skadi_papers makes certificates for tests, so that none has to lie in this repository with its key. Each one has signed itself.
package skadi_papers

import "core:crypto/ecdsa"
import "core:crypto/ed25519"
import "core:crypto/rsa"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:fmt"
import "core:strings"
import "core:sync"
import "core:time"
import "../../tls"

Kind :: enum { P256, P384, Ed25519, RSA, P256_In_Full }

@(private) count: u8

make_one :: proc(kind: Kind, names: []string, allocator := context.allocator) -> tls.Certificate {
	number := sync.atomic_add(&count, 1) + 1      // some tests make them at the same time
	secret, public: [128]u8
	n, m := 32, 65
	mine: x509.Private_Key
	theirs: x509.Public_Key
	how: x509.Signature_Algorithm
	ec: ecdsa.Private_Key
	ed: ed25519.Private_Key
	old: rsa.Private_Key
	switch kind {
	case .P256, .P384, .P256_In_Full:
		if kind == .P384 { n, m = 48, 97 }
		assert(ecdsa.private_key_generate(&ec, .SECP384R1 if kind == .P384 else .SECP256R1))
		ecdsa.private_key_bytes(&ec, secret[:n])
		ecdsa.private_key_public_bytes(&ec, public[:m])
		mine.algorithm, how = .ECDSA_P384 if kind == .P384 else .ECDSA_P256, .ECDSA_SHA384 if kind == .P384 else .ECDSA_SHA256
	case .Ed25519:
		m = 32
		assert(ed25519.private_key_generate(&ed))
		ed25519.private_key_bytes(&ed, secret[:n])
		ed25519.private_key_public_bytes(&ed, public[:m])
		mine.algorithm, how = .Ed25519, .Ed25519
	case .RSA:
		// Everybody knows this one: it is that of RFC 9500. To find another one takes seconds.
		assert(rsa.private_key_set_insecure_test(&old))
		part :: proc(k: ^rsa.Private_Key, f: proc(k: ^rsa.Private_Key, dst: []u8) -> int) -> []u8 { b := make([]u8, 256, context.temp_allocator); return b[:f(k, b)] }
		mine.rsa_n, mine.rsa_d, mine.rsa_p, mine.rsa_q = part(&old, rsa.private_key_n), part(&old, rsa.private_key_d), part(&old, rsa.private_key_p), part(&old, rsa.private_key_q)
		mine.rsa_dp, mine.rsa_dq, mine.rsa_iq = part(&old, rsa.private_key_dp), part(&old, rsa.private_key_dq), part(&old, rsa.private_key_iq)
		@(static, rodata) e := [3]u8{1, 0, 1}
		mine.rsa_e = e[:]
		mine.algorithm, how = .RSA, .RSA_SHA256
	}
	mine.private, mine.public = secret[:n], public[:m] if kind != .Ed25519 else nil
	theirs = {algorithm = mine.algorithm, rsa_n = mine.rsa_n, rsa_e = mine.rsa_e, ec_point = public[:m]}

	called := []x509.DN_Attribute{{type = .Common_Name, value = fmt.tprintf("skadi test %d", number)}}
	san, bad := x509.marshal_ext_san(names, nil, false, context.temp_allocator)
	assert(bad == .None)
	body, worse := x509.marshal_tbs_certificate({
		serial = {number}, signature_algorithm = how, issuer = called, subject = called, public_key = theirs, extensions = {san},
		not_before = time.time_add(time.now(), -24 * time.Hour), not_after = time.time_add(time.now(), 24 * time.Hour),
	}, context.temp_allocator)
	assert(worse == .None)
	if kind == .P256_In_Full { body = in_full(body) }
	signature: []u8
	ok := true
	switch kind {
	case .P256, .P256_In_Full: signature, ok = ecdsa.sign_asn1(&ec, .SHA256, body, context.temp_allocator)
	case .P384:    signature, ok = ecdsa.sign_asn1(&ec, .SHA384, body, context.temp_allocator)
	case .Ed25519: signature = make([]u8, 64, context.temp_allocator); ed25519.sign(&ed, body, signature)
	case .RSA:     signature = make([]u8, 256, context.temp_allocator); ok = rsa.sign_pkcs1(&old, .SHA256, body, signature)
	}
	assert(ok)
	whole, _ := x509.marshal_certificate(body, how, signature, context.temp_allocator)
	key, _ := x509.marshal_pkcs8(mine, context.temp_allocator)
	c: tls.Certificate
	err: pem.Error
	c.chain, err = pem.encode(pem.LABEL_CERTIFICATE, whole, allocator = allocator)
	assert(err == nil)
	c.key, err = pem.encode(pem.LABEL_PRIVATE_KEY, key, allocator = allocator)
	assert(err == nil)
	return c
}

// in_full writes the numbers of P-256 into a certificate, where the name of the curve belongs. Nobody may do that, and /usr/bin/openssl of macOS does it.
@(private)
in_full :: proc(body: []u8) -> []u8 {
	KEY    :: "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"                       // "this is a key for a curve"
	NAME   :: "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"                   // "and the curve is P-256"
	PRIME  :: "\x06\x07\x2a\x86\x48\xce\x3d\x01\x01"
	P      :: "\xff\xff\xff\xff\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"
	B      :: "\x5a\xc6\x35\xd8\xaa\x3a\x93\xe7\xb3\xeb\xbd\x55\x76\x98\x86\xbc\x65\x1d\x06\xb0\xcc\x53\xb0\xf6\x3b\xce\x3c\x3e\x27\xd2\x60\x4b"
	X      :: "\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96"
	Y      :: "\x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b\x8e\xe7\xeb\x4a\x7c\x0f\x9e\x16\x2b\xce\x33\x57\x6b\x31\x5e\xce\xcb\xb6\x40\x68\x37\xbf\x51\xf5"
	ORDER  :: "\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xbc\xe6\xfa\xad\xa7\x17\x9e\x84\xf3\xb9\xca\xc2\xfc\x63\x25\x51"
	box :: proc(kind: u8, parts: ..string) -> string {
		n := 0
		for p in parts { n += len(p) }
		head := []u8{kind, u8(n)} if n < 128 else []u8{kind, 0x81, u8(n)} if n < 256 else []u8{kind, 0x82, u8(n >> 8), u8(n)}
		return strings.concatenate({string(head), strings.concatenate(parts, context.temp_allocator)}, context.temp_allocator)
	}
	open :: proc(b: string) -> (inside, all: string) {
		n, at := int(b[1]), 2
		if n > 128 { at += n - 128; n = 0; for x in transmute([]u8)b[2:at] { n = n << 8 | int(x) } }
		return b[at:][:n], b[:at + n]
	}
	curve := box(0x30, "\x02\x01\x01", box(0x30, PRIME, box(2, "\x00", P, "\xff")), box(0x30, box(4, P, "\xfc"), box(4, B)), box(4, "\x04", X, Y), box(2, "\x00", ORDER), "\x02\x01\x01")
	parts: [dynamic]string
	parts.allocator = context.temp_allocator
	rest, _ := open(string(body))
	for len(rest) > 0 {
		inside, all := open(rest)
		rest = rest[len(all):]
		if strings.contains(inside, KEY) {
			_, how := open(inside)
			all = box(0x30, box(0x30, KEY, curve), inside[len(how):])
		}
		append(&parts, all)
	}
	assert(strings.contains(string(body), NAME))
	return transmute([]u8)box(0x30, ..parts[:])
}
