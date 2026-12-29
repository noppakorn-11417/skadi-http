package skadi_tls13

import "../crypt"
import "../tls"

// Handshake is what nobody needs once the connection is open.
Handshake :: struct {
	script:   crypt.Script,                // all messages so far
	secret:   [crypt.MOST_HASH]u8,         // from which the next ones come. At the end it is the master secret
	rx, tx:   [crypt.MOST_HASH]u8,         // for the data
	proof:    [crypt.MOST_HASH]u8,         // what the Finished of the other side has to say
	stays:    [32]u8,                      // a digest of what may not change when a client says hello again
	early:    int,                         // so much data may come that was sent before we could say no
	now:      i64,                         // seconds. For tickets, as the next two
	shown:    i64,                         // when this client has last seen a certificate, and which one that was
	mark:     Mark,
	begun:    bool,                        // the hash is chosen
	ccs:      bool,
	dhe:      bool,                        // the client can come back with a ticket
	mine:     ^Client_Side,
}

@(private)
hand_make :: proc(c: ^Conn, now: i64) -> bool {
	h, err := new(Handshake, c.memory)
	if err != nil || h == nil { return false }
	c.hand = h
	h.now = now
	return true
}

@(private)
forget_handshake :: proc(c: ^Conn) {
	if c.hand == nil { return }
	if m := c.hand.mine; m != nil {
		delete(m.hello)
		delete(m.certificate)
		crypt.wipe(m, size_of(Client_Side))
		free(m, c.memory)
	}
	if !tls.planted(.Secrets_Left_Behind) { crypt.wipe(c.hand, size_of(Handshake)) }
	free(c.hand, c.memory)
	c.hand = nil
}

// label is HKDF-Expand-Label.
@(private)
label :: proc(s: Suite, secret: []u8, name: string, about: []u8, dst: []u8) {
	info: [2 + 1 + 6 + 16 + 1 + crypt.MOST_HASH]u8 = ---
	info[0], info[1], info[2] = 0, u8(len(dst)), u8(6 + len(name))
	n := 3 + copy(info[3:], "tls13 ")
	n += copy(info[n:], name)
	info[n] = u8(len(about))
	n += 1 + copy(info[n + 1:], about)
	crypt.expand(s, secret, info[:n], dst)
}

// secrets_of_the_handshake: both sides have said hello. `shared` is what they agreed on, and `known` what a ticket said.
@(private)
secrets_of_the_handshake :: proc(c: ^Conn, shared, known: []u8) {
	h, s, n := c.hand, c.suite, crypt.hash_size(c.suite)
	zero, none, digest: [crypt.MOST_HASH]u8
	crypt.digest(s, nil, none[:n])
	crypt.extract(s, zero[:n], known if len(known) > 0 else zero[:n], h.secret[:n])
	label(s, h.secret[:n], "derived", none[:n], h.secret[:n])
	crypt.extract(s, h.secret[:n], shared, h.secret[:n])
	crypt.script_now(&h.script, digest[:n])
	client, server := &c.rx, &c.tx
	if c.client { client, server = server, client }
	label(s, h.secret[:n], "c hs traffic", digest[:n], client.secret[:n])
	label(s, h.secret[:n], "s hs traffic", digest[:n], server.secret[:n])
	keys_make(c, &c.rx)
	keys_make(c, &c.tx)
	label(s, h.secret[:n], "derived", none[:n], h.secret[:n])
	crypt.extract(s, h.secret[:n], zero[:n], h.secret[:n])
}

// secrets_of_the_data: the Finished of the server is the last message so far.
@(private)
secrets_of_the_data :: proc(c: ^Conn) {
	h, s, n := c.hand, c.suite, crypt.hash_size(c.suite)
	digest: [crypt.MOST_HASH]u8
	crypt.script_now(&h.script, digest[:n])
	client, server := h.rx[:n], h.tx[:n]
	if c.client { client, server = server, client }
	label(s, h.secret[:n], "c ap traffic", digest[:n], client)
	label(s, h.secret[:n], "s ap traffic", digest[:n], server)
}

// finished is what the Finished of a side says, whose secret this is.
@(private)
finished :: proc(c: ^Conn, secret, dst: []u8) {
	key, digest: [crypt.MOST_HASH]u8
	n := len(secret)
	label(c.suite, secret, "finished", nil, key[:n])
	crypt.script_now(&c.hand.script, digest[:n])
	crypt.mac(c.suite, key[:n], digest[:n], dst)
	crypt.wipe(&key, size_of(key))
}

@(private)
keys_make :: proc(c: ^Conn, k: ^Keys) {
	key: [crypt.MOST_KEY]u8
	n, size := crypt.hash_size(c.suite), crypt.key_size(c.suite)
	label(c.suite, k.secret[:n], "key", nil, key[:size])
	label(c.suite, k.secret[:n], "iv", nil, k.iv[:])
	crypt.key_set(&k.key, c.suite, key[:size])
	k.seq = 0
	crypt.wipe(&key, size_of(key))
}

// keys_next goes on from the secret of now to the next one. Nobody can go back.
@(private)
keys_next :: proc(c: ^Conn, k: ^Keys) {
	n := crypt.hash_size(c.suite)
	label(c.suite, k.secret[:n], "traffic upd", nil, k.secret[:n])
	keys_make(c, k)
}

@(private)
nonce :: proc(k: ^Keys) -> (iv: [12]u8) {
	iv = k.iv
	for i in 0 ..< uint(8) { iv[11 - i] ~= u8(k.seq >> (8 * i)) }
	return
}

// What the server signs, and with which text before it.
@(private)
signed_text :: proc(c: ^Conn, dst: ^[64 + 34 + crypt.MOST_HASH]u8) -> []u8 {
	n := crypt.hash_size(c.suite)
	for &b in dst[:64] { b = ' ' }
	copy(dst[64:], "TLS 1.3, server CertificateVerify\x00")
	crypt.script_now(&c.hand.script, dst[98:][:n])
	return dst[:98 + n]
}
