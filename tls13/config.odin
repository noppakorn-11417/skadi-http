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
	longest:      i64,             // for so many seconds a client can come back, with one ticket out of the other, and then it has to see a certificate again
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
	mark:    Mark,
	key:     crypt.Signer,
}

// Mark tells one certificate from another one: a digest of it.
Mark :: [16]u8

config_default :: proc(cfg: ^Config) {
	cfg.groups = GROUPS
	cfg.suites = SUITES if !crypt.aes_is_slow() else SUITES_WITHOUT_AES
	cfg.tickets, cfg.longest, cfg.most_hello, cfg.most_records, cfg.shares = 2, tls.WEEK, 16 << 10, 1 << 24, 1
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
	c.message, c.mark = certificate_message(ders[:]), mark_of(ders[0])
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

mark_of :: proc(der: []u8) -> (m: Mark) {
	d: [32]u8
	crypt.digest(.AES_128, der, d[:])
	copy(m[:], d[:])
	return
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
// kind of signature. When nobody has the name, any one that the client can check. Whoever has a ticket may say nothing about signatures, and then any
// kind will do.
@(private)
certificate_for :: proc(cfg: ^Config, name: string, schemes: []u8) -> (c: ^Certificate, found: bool) {
	// The list of a client can be long, so it is gone through once and not for every certificate.
	checks :: proc(schemes: []u8, s: Scheme) -> bool { return schemes == nil || has16(schemes, int(s)) }
	p256, p384, rsa, ed25519 := checks(schemes, .ECDSA_P256), checks(schemes, .ECDSA_P384), checks(schemes, .RSA_PSS), checks(schemes, .ED25519)
	for way in 0 ..< 3 {
		if way < 2 && tls.planted(.First_Certificate_For_All) { continue }
		for &x in cfg.certificates {
			switch x.key.scheme {
			case .ECDSA_P256: if !p256 { continue }
			case .ECDSA_P384: if !p384 { continue }
			case .RSA_PSS:    if !rsa { continue }
			case .ED25519:    if !ed25519 { continue }
			case .None:       continue
			}
			if way == 2 { return &x, false }
			for n in x.names { if (way == 1) == (n != "" && n[0] == '*') && tls.fits(n, name) { return &x, true } }
		}
	}
	return nil, false
}

// out_of lets the keys of tickets go on, see `tls.Ratchet`.
out_of :: proc(from: ^[32]u8, name: string, to: ^[32]u8) { label(.AES_128, from[:], name, nil, to[:]) }

// Kept is what a server wants to know when a client comes back. It lies in the ticket, so nothing of it stays here.
Kept :: struct {
	suite:  Suite,
	made:   i64,                     // when the connection began that it comes from
	shown:  i64,                     // when this client has last seen a certificate. A ticket out of a ticket keeps that time
	mark:   Mark,                    // which one that was
	secret: [crypt.MOST_HASH]u8,     // what both sides know
}

// A ticket: the period, 16 bytes of salt, and what is kept, sealed with a key that comes out of those two. So every ticket has a key of its own, and none
// needs a nonce. The salt is random, and depends on the text as well: a machine that was copied while it ran may give the same random bytes twice, and
// even then no key ever seals two texts.
@(private) SALT :: 16
@(private) BEFORE_THE_SECRET :: 2 + 8 + 8 + size_of(Mark)
@(private) MOST_KEPT :: BEFORE_THE_SECRET + crypt.MOST_HASH
@(private) MOST_TICKET :: 4 + SALT + MOST_KEPT + TAG

@(private)
ticket_key :: proc(r: ^tls.Ratchet, which: int, salt: []u8, k: ^crypt.Key) {
	b: [32]u8
	label(.AES_128, r.keys[which][:], "skadi ticket", salt, b[:])
	crypt.key_set(k, .AES_256, b[:])
	crypt.wipe(&b, size_of(b))
}

@(private)
ticket_salt :: proc(cfg: ^Config, text, salt: []u8) {
	b: [10 + 32 + MOST_KEPT]u8
	n := copy(b[:], "skadi salt")
	crypt.random(cfg.random, b[n:][:32])
	n += 32
	n += copy(b[n:], text)
	all: [32]u8
	crypt.mac(.AES_128, cfg.ratchet.keys[0][:], b[:n], all[:])
	copy(salt, all[:])
	crypt.wipe(&b, size_of(b))
}

// ticket_seal writes a ticket and gives its length.
@(private)
ticket_seal :: proc(cfg: ^Config, x: ^Kept, dst: ^[MOST_TICKET]u8) -> int {
	r := cfg.ratchet
	tls.ratchet_turn(r, x.made)
	for i in 0 ..< 4 { dst[i] = u8(r.period >> uint(24 - 8 * i)) }
	size := crypt.hash_size(x.suite)
	text := dst[4 + SALT:][:BEFORE_THE_SECRET + size]
	text[0], text[1] = u8(u16(x.suite) >> 8), u8(x.suite)
	for i in 0 ..< 8 { text[2 + i], text[10 + i] = u8(x.made >> uint(56 - 8 * i)), u8(x.shown >> uint(56 - 8 * i)) }
	copy(text[18:], x.mark[:])
	copy(text[BEFORE_THE_SECRET:], x.secret[:size])
	ticket_salt(cfg, text, dst[4:][:SALT])
	k: crypt.Key
	iv: [12]u8
	ticket_key(r, 0, dst[4:][:SALT], &k)
	n := 4 + SALT + len(text)
	crypt.seal(&k, &iv, dst[:4], text, dst[n:][:TAG])
	crypt.wipe(&k, size_of(k))
	return n + TAG
}

// ticket_open says what is in a ticket, if it is one of ours and not too old.
@(private)
ticket_open :: proc(cfg: ^Config, ticket: []u8, now: i64, x: ^Kept) -> bool {
	r := cfg.ratchet
	if len(ticket) < 4 + SALT + BEFORE_THE_SECRET + 32 + TAG || len(ticket) > MOST_TICKET { return false }
	tls.ratchet_turn(r, now)
	period: i64
	for b in ticket[:4] { period = period << 8 | i64(b) }
	which := int(r.period - period)
	if which < 0 || which > (1 if !tls.planted(.Ticket_Of_The_Last_Period_Refused) else 0) { return false }
	copy_: [MOST_TICKET]u8
	copy(copy_[:], ticket)
	k: crypt.Key
	iv: [12]u8
	defer { crypt.wipe(&k, size_of(k)); crypt.wipe(&copy_, size_of(copy_)) }
	ticket_key(r, which, ticket[4:][:SALT], &k)
	text := copy_[4 + SALT:len(ticket) - TAG]
	if !crypt.open(&k, &iv, copy_[:4], text, copy_[len(ticket) - TAG:len(ticket)]) { return false }
	x^ = {suite = Suite(u16(text[0]) << 8 | u16(text[1]))}
	for i in 0 ..< 8 { x.made, x.shown = x.made << 8 | i64(text[2 + i]), x.shown << 8 | i64(text[10 + i]) }
	copy(x.mark[:], text[18:])
	if len(text) != BEFORE_THE_SECRET + crypt.hash_size(x.suite) { return false }
	if now - x.made > r.seconds && !tls.planted(.Old_Ticket_Taken) || now - x.shown > cfg.longest && !tls.planted(.Tickets_For_Ever) { return false }
	copy(x.secret[:], text[BEFORE_THE_SECRET:])
	return true
}
