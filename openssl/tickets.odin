package skadi_openssl

import "base:runtime"
import "core:c"
import "core:crypto/hash"
import "core:crypto/hmac"
import "../tls"

// OpenSSL seals tickets with a key that stays the same for as long as a program runs. Whoever steals it can open every ticket that was ever sent, and
// with TLS 1.2 that is every connection that somebody has written down. So the keys are ours, and they turn, as those of `../tls13` do.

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
