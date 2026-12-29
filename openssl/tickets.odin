package skadi_openssl

import "base:intrinsics"
import "base:runtime"
import "core:c"
import "core:crypto/hash"
import "core:crypto/hmac"
import "../tls"

// OpenSSL seals tickets with a key that stays the same for as long as a program runs. Whoever steals it can open every ticket that was ever sent, and
// with TLS 1.2 that is every connection that somebody has written down. So the keys are ours, and they turn, as those of `../tls13` do.
//
// With TLS 1.3 every ticket brings a new one, and OpenSSL lets that go on for ever. Here it ends a week after the client has seen a certificate: each
// ticket says when that was. And it is only good for the same certificates, all of them, which is what a session context of OpenSSL is for.

@(private)
out_of :: proc(from: ^[32]u8, name: string, to: ^[32]u8) {
	next: [32]u8                             // it may be the same place
	hmac.sum(hash.Algorithm.SHA256, next[:], transmute([]u8)name, from[:])
	to^ = next
	tls.wipe(&next, size_of(next))
}

// ticket_key is asked for the keys of a ticket: for a new one, or for one that came back, which has the name of its key.
@(private)
ticket_key :: proc "c" (s: rawptr, name: ^[16]u8, iv: rawptr, cipher, mac: rawptr, seals: c.int) -> c.int {
	context = runtime.default_context()
	r := &(^Conn)(lib.SSL_get_ex_data(s, 0)).here.ratchet
	called, key, proof: [32]u8
	defer { tls.wipe(&key, 32); tls.wipe(&proof, 32) }
	which := 0
	for ; which < 2; which += 1 {
		out_of(&r.keys[which], "skadi name", &called)
		if seals == 1 { copy(name[:], called[:16]); break }
		if string(name[:]) == string(called[:16]) { break }
	}
	if which == 2 { return 0 }                // nobody here has sealed it, or it is too old
	out_of(&r.keys[which], "skadi key", &key)
	out_of(&r.keys[which], "skadi proof", &proof)
	if seals == 1 && lib.RAND_bytes(iv, 16) != 1 { return -1 }
	digest := [7]u8{'S', 'H', 'A', '2', '5', '6', 0}
	params := [3]Param{{"key", 5, &proof, 32, ~uint(0)}, {"digest", 4, &digest, 6, ~uint(0)}, {}}
	init := lib.EVP_EncryptInit_ex if seals == 1 else lib.EVP_DecryptInit_ex
	if init(cipher, lib.EVP_aes_256_cbc(), nil, &key, iv) != 1 || lib.EVP_MAC_CTX_set_params(mac, &params[0]) != 1 { return -1 }
	// 2 means that the client gets a new one: with TLS 1.3 each is good for one time, and with TLS 1.2 when the key is no longer the one of today.
	return 2 if seals == 0 && (which == 1 || lib.SSL_version(s) == VERSION_13) else 1
}

// digest is one for all certificates together.
@(private)
digest :: proc(certificates: []tls.Certificate, to: ^[32]u8) {
	h: hash.Context
	hash.init(&h, .SHA256)
	for c in certificates {
		n := u64le(len(c.chain))
		hash.update(&h, ([^]u8)(&n)[:8])
		hash.update(&h, c.chain)
	}
	hash.final(&h, to[:])
}

@(private) GOOD :: 5                                                  // SSL_TICKET_SUCCESS. What is below was no ticket of ours, and the one above wants a new one
@(private) ANOTHER_ONE, TAKE_IT, TAKE_IT_AND_GIVE_ONE :: 2, 3, 4      // SSL_TICKET_RETURN_IGNORE_RENEW, _USE, _USE_RENEW

// ticket_goes writes the time of now into a session that has none yet. A session out of a ticket has one.
@(private)
ticket_goes :: proc "c" (s, data: rawptr) -> c.int {
	session := lib.SSL_get_session(s)
	b: [^]u8
	n: c.size_t
	if lib.SSL_SESSION_get0_ticket_appdata(session, &b, &n) == 1 && n == 8 { return 1 }
	now := i64le((^Conn)(lib.SSL_get_ex_data(s, 0)).now)
	return lib.SSL_SESSION_set1_ticket_appdata(session, &now, 8)
}

@(private)
ticket_comes :: proc "c" (s, session: rawptr, name: [^]u8, size: c.size_t, status: c.int, data: rawptr) -> c.int {
	if status < GOOD { return ANOTHER_ONE }
	b: [^]u8
	n: c.size_t
	if lib.SSL_SESSION_get0_ticket_appdata(session, &b, &n) != 1 || n != 8 { return ANOTHER_ONE }
	shown := i64(intrinsics.unaligned_load((^i64le)(b)))
	if (^Conn)(lib.SSL_get_ex_data(s, 0)).now - shown > tls.WEEK { return ANOTHER_ONE }
	return TAKE_IT if status == GOOD else TAKE_IT_AND_GIVE_ONE
}
