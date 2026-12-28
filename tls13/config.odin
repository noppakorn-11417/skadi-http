package skadi_tls13

import "../crypt"
import "../crypt/pem"
import "../tls"

// Config is what the connections of one thread share.
Config :: struct {
	certificates: []Certificate,   // the first one is for clients that name nobody, or somebody we do not have
	protocols:    []string,        // what we like best comes first
	groups:       []Group,
	suites:       []Suite,
	random:       crypt.Random,
	ratchet:      ^tls.Ratchet,    // for tickets. Without one there are none
	tickets:      int,             // how many a client gets after a full handshake. After a short one it gets one
	most_hello:   int,             // the longest first message of a client
	most_records: u64,             // with one key. AES-GCM is safe for 2^24.5
	// Only for a client
	shares:       int,             // for so many of the groups it sends a key at once
	trust:        proc(name: string, certificate: []u8) -> bool,   // whether the first certificate is good for this name
}

Certificate :: struct {
	names:   []string,             // "*.a.b" is for every name one level below
	text:    []u8,                 // in which the names lie
	message: []u8,                 // the whole message, made once
	key:     crypt.Signer,
}

config_default :: proc(cfg: ^Config) {
	cfg.groups = GROUPS
	cfg.suites = SUITES if !crypt.aes_is_slow() else SUITES_WITHOUT_AES
	cfg.tickets, cfg.most_hello, cfg.most_records, cfg.shares = 2, 16 << 10, 1 << 24, 1
}

// certificate_make reads a chain and its key and looks whether they belong together. The memory is that of `context.allocator`.
certificate_make :: proc(c: ^Certificate, chain_pem, key_pem: []u8, random: crypt.Random = {}) -> tls.Error {
	ders := make([dynamic][]u8, context.temp_allocator)
	file := string(chain_pem)
	loop: for {
		label, der, found := pem.next(&file)
		switch found {
		case .Block:
			// Some have their key in the same file, and that is nobody's business.
			if label != "CERTIFICATE" && label != "X509 CERTIFICATE" { crypt.wipe(raw_data(der), len(der)); continue }
			if _, err := append(&ders, der); err != nil { return .No_Memory }
		case .Nothing: break loop
		// A file that somebody is writing just now may end in the middle of a certificate. That is no good one, and in a second it will be.
		case .Not_Whole: return .Bad_Certificate
		case .No_Memory: return .No_Memory
		}
	}
	if len(ders) == 0 { return .Bad_Certificate }
	names, known := crypt.names_of(ders[0])
	if !known { return .Bad_Certificate }
	if !keep_the_names(c, names) { return .No_Memory }
	c.message = certificate_message(ders[:])
	if c.message == nil { return .No_Memory }
	if !crypt.signer_read(&c.key, key_pem) { return .Bad_Key }
	// What the key signs, the certificate has to accept.
	signature: [crypt.MOST_SIGNATURE]u8
	text := "does this key belong to this certificate?"
	n, ok := crypt.sign(&c.key, transmute([]u8)text, random, signature[:])
	if !ok { return .Bad_Key }
	return .None if crypt.verify(c.key.scheme, ders[0], transmute([]u8)text, signature[:n]) else .Key_Does_Not_Fit
}

@(private)
keep_the_names :: proc(c: ^Certificate, names: []string) -> bool {
	size := 0
	for n in names { size += len(n) }
	if size == 0 { return true }
	c.names, c.text = make([]string, len(names)), make([]u8, size)
	if c.names == nil || c.text == nil { return false }
	at := 0
	for n, i in names { c.names[i] = string(c.text[at:][:copy(c.text[at:], n)]); at += len(n) }
	return true
}

certificate_delete :: proc(c: ^Certificate) {
	delete(c.names)
	delete(c.text)
	delete(c.message)
	crypt.wipe(c, size_of(Certificate))
}

// certificate_message is the whole message with a chain, or nothing when there is no memory for it.
certificate_message :: proc(ders: [][]u8) -> []u8 {
	size := 0
	for der in ders { size += len(der) + 5 }
	msg := make([]u8, size + 8)
	if msg == nil { return nil }
	put24 :: proc(b: []u8, n: int) { b[0], b[1], b[2] = u8(n >> 16), u8(n >> 8), u8(n) }
	msg[0] = 11
	put24(msg[1:], size + 4)
	put24(msg[5:], size)
	at := 8
	for der in ders {
		put24(msg[at:], len(der))
		copy(msg[at + 3:], der)
		at += len(der) + 5          // no extensions
	}
	return msg
}

// certificate_for finds the one for a name: the name itself, or a star for its first part. A name can have several, for clients that know only one
// kind of signature. When nobody has the name, any one that the client can check.
@(private)
certificate_for :: proc(cfg: ^Config, name: string, schemes: []u8) -> (c: ^Certificate, found: bool) {
	for way in 0 ..< 3 {
		if way < 2 && tls.planted(.First_Certificate_For_All) { continue }
		for &x in cfg.certificates {
			if !has16(schemes, int(x.key.scheme)) { continue }
			if way == 2 { return &x, false }
			for n in x.names { if (way == 1) == (n != "" && n[0] == '*') && tls.fits(n, name) { return &x, true } }
		}
	}
	return nil, false
}

// out_of lets the keys of tickets go on, see `tls.Ratchet`.
out_of :: proc(from: ^[32]u8, name: string, to: ^[32]u8) { label(.AES_128, from[:], name, nil, to[:]) }

// A ticket: the period, 16 random bytes, and sealed with a key out of those: suite, time, and the secret of the client. Every
// ticket has a key of its own, so none needs a nonce.
@(private) SALT :: 16
@(private) IN_TICKET :: 2 + 8 + crypt.MOST_HASH
@(private) MOST_TICKET :: 4 + SALT + IN_TICKET + TAG

@(private)
ticket_key :: proc(r: ^tls.Ratchet, which: int, salt: []u8, k: ^crypt.Key) {
	b: [32]u8
	label(.AES_128, r.keys[which][:], "skadi ticket", salt, b[:])
	crypt.key_set(k, .AES_256, b[:])
	crypt.wipe(&b, size_of(b))
}

// ticket_seal writes the ticket for a secret and gives its length.
@(private)
ticket_seal :: proc(c: ^Conn, secret: []u8, now: i64, dst: ^[MOST_TICKET]u8) -> int {
	r := c.config.ratchet
	tls.ratchet_turn(r, now)
	for i in 0 ..< 4 { dst[i] = u8(r.period >> uint(24 - 8 * i)) }
	salt := dst[4:][:SALT]
	crypt.random(c.config.random, salt)
	text := dst[4 + SALT:][:10 + len(secret)]
	text[0], text[1] = u8(u16(c.suite) >> 8), u8(c.suite)
	for i in 0 ..< 8 { text[2 + i] = u8(now >> uint(56 - 8 * i)) }
	copy(text[10:], secret)
	k: crypt.Key
	iv: [12]u8
	ticket_key(r, 0, salt, &k)
	n := 4 + SALT + len(text)
	crypt.seal(&k, &iv, dst[:4], text, dst[n:][:TAG])
	crypt.wipe(&k, size_of(k))
	return n + TAG
}

// ticket_open says which secret is in a ticket, if it is one of ours and not too old.
@(private)
ticket_open :: proc(c: ^Conn, ticket: []u8, now: i64, secret: ^[crypt.MOST_HASH]u8) -> (suite: Suite, ok: bool) {
	r := c.config.ratchet
	if len(ticket) < 4 + SALT + 10 + 32 + TAG || len(ticket) > MOST_TICKET { return }
	tls.ratchet_turn(r, now)
	period: i64
	for b in ticket[:4] { period = period << 8 | i64(b) }
	which := int(r.period - period)
	if which < 0 || which > (1 if !tls.planted(.Ticket_Of_The_Last_Period_Refused) else 0) { return }
	copy_: [MOST_TICKET]u8
	copy(copy_[:], ticket)
	k: crypt.Key
	iv: [12]u8
	defer { crypt.wipe(&k, size_of(k)); crypt.wipe(&copy_, size_of(copy_)) }
	ticket_key(r, which, ticket[4:][:SALT], &k)
	text := copy_[4 + SALT:len(ticket) - TAG]
	if !crypt.open(&k, &iv, copy_[:4], text, copy_[len(ticket) - TAG:len(ticket)]) { return }
	suite = Suite(u16(text[0]) << 8 | u16(text[1]))
	made: i64
	for b in text[2:10] { made = made << 8 | i64(b) }
	if len(text) != 10 + crypt.hash_size(suite) || now - made > r.seconds && !tls.planted(.Old_Ticket_Taken) { return }
	copy(secret[:], text[10:])
	return suite, true
}
