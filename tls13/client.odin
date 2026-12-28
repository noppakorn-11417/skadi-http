package skadi_tls13

import "base:runtime"
import "../buf"
import "../crypt"
import "../tls"

// The side of the client. It judges the server, so it is strict: whatever the RFC does not allow ends the connection. It
// checks that the server has the key of its certificate, but not who has signed that certificate.

MOST_OFFERS :: 3

// Ticket is what a client keeps from one connection for the next one.
Ticket :: struct {
	text:   [512]u8,
	size:   int,                   // 0: there is none
	secret: [crypt.MOST_HASH]u8,
	master: [crypt.MOST_HASH]u8,   // of the connection that it is from: the next tickets come out of it
	suite:  Suite,
	add:    u32,
	made:   i64,                   // when the connection began that it is from
	begun:  i64,
	life:   i64,
	count:  int,                   // how many the server has given
}

@(private)
Client_Side :: struct {
	offers:      [MOST_OFFERS]crypt.Offer,
	count:       int,
	random:      [32]u8,
	session:     [32]u8,
	hello:       [dynamic]u8,      // the first message, until we know with which hash it is to be read
	cookie:      [64]u8,
	cookie_size: int,
	name:        string,
	ticket:      Ticket,           // the one that was offered
	certificate: []u8,             // the first one of the server
	lies:        bool,             // for judges: its proof is wrong
	no_session:  bool,             // for judges: its hello was sent without one
	which:       int,              // for judges: the ticket stands behind others
	once:        bool,             // for judges: the second hello says nothing about early data
}

// connect begins a connection on the side of the client. A ticket in `wallet` is used, and new ones go there.
@(require_results)
connect :: proc(c: ^Conn, config: ^Config, name: string, memory: runtime.Allocator, now: i64, wallet: ^Ticket = nil) -> bool {
	c^ = {config = config, memory = memory, alert = .None, state = .Answer, client = true, wallet = wallet}
	if !hand_make(c, now) { return false }
	m, err := new(Client_Side, memory)
	if err != nil || m == nil { return false }
	c.hand.mine = m
	m.name, m.hello.allocator = name, memory
	crypt.random(config.random, m.random[:])
	crypt.random(config.random, m.session[:])
	if wallet != nil && wallet.size > 0 && now - wallet.made < wallet.life { m.ticket = wallet^; wallet.size = 0 }   // each one only once
	for g in config.groups[:clamp(config.shares, 0, min(len(config.groups), MOST_OFFERS))] { m.offers[m.count].g = g; m.count += 1 }
	return say_hello(c)
}

@(private)
put16 :: proc(to: ^[dynamic]u8, v: int) { append(to, u8(v >> 8), u8(v)) }

// fill16 writes how much has come since `at` into the two bytes before it.
@(private)
fill16 :: proc(b: ^[dynamic]u8, at: int) { n := len(b) - at; b[at - 2], b[at - 1] = u8(n >> 8), u8(n) }

@(private)
say_hello :: proc(c: ^Conn) -> bool {
	cfg, m := c.config, c.hand.mine
	b := &m.hello
	clear(b)
	most := 700 + len(m.name) + 2 * len(cfg.suites) + 2 * len(cfg.groups) + m.count * (4 + crypt.MOST_SHARE) + m.ticket.size
	for a in cfg.protocols { most += 1 + len(a) }
	if reserve(b, most) != nil { return false }
	append(b, 1, 0, 0, 0, 3, 3)
	append(b, ..m.random[:])
	append(b, 32)
	append(b, ..m.session[:])
	put16(b, 2 * len(cfg.suites))
	for s in cfg.suites { put16(b, int(s)) }
	append(b, 1, 0, 0, 0)
	extensions := len(b)
	open :: proc(b: ^[dynamic]u8, id: int) -> int { put16(b, id); put16(b, 0); return len(b) }

	if m.name != "" {
		e := open(b, 0)
		put16(b, len(m.name) + 3); append(b, 0); put16(b, len(m.name)); append(b, m.name)
		fill16(b, e)
	}
	e := open(b, 10)
	put16(b, 2 * len(cfg.groups))
	for g in cfg.groups { put16(b, int(g)) }
	fill16(b, e)
	e = open(b, 13)
	put16(b, 8); for x in ([]Scheme{.ECDSA_P256, .RSA_PSS, .ED25519, .ECDSA_P384}) { put16(b, int(x)) }
	fill16(b, e)
	if len(cfg.protocols) > 0 {
		e = open(b, 16)
		put16(b, 0)
		l := len(b)
		for a in cfg.protocols { append(b, u8(len(a))); append(b, a) }
		fill16(b, l)
		fill16(b, e)
	}
	e = open(b, 43); append(b, 2, 3, 4); fill16(b, e)
	e = open(b, 45); append(b, 1, 1); fill16(b, e)
	if m.cookie_size > 0 { e = open(b, 44); put16(b, m.cookie_size); append(b, ..m.cookie[:m.cookie_size]); fill16(b, e) }
	e = open(b, 51)
	put16(b, 0)
	l := len(b)
	for &o in m.offers[:m.count] {
		share: [crypt.MOST_SHARE]u8 = ---
		g := o.g
		n, ok := crypt.offer(&o, g, cfg.random, share[:])
		if !ok { return false }
		put16(b, int(g)); put16(b, n); append(b, ..share[:n])
	}
	fill16(b, l)
	fill16(b, e)
	before := 0
	if m.ticket.size > 0 {
		t := &m.ticket
		n := crypt.hash_size(t.suite)
		e = open(b, 41)
		put16(b, t.size + 6); put16(b, t.size); append(b, ..t.text[:t.size])
		age := u32(c.hand.now - t.made) * 1000 + t.add
		append(b, u8(age >> 24), u8(age >> 16), u8(age >> 8), u8(age))
		before = len(b)
		put16(b, n + 1); append(b, u8(n))
		resize(b, len(b) + n)
		fill16(b, e)
	}
	fill16(b, extensions)
	n := len(b) - 4
	b[1], b[2], b[3] = u8(n >> 16), u8(n >> 8), u8(n)
	if before > 0 {
		t := &m.ticket
		size := crypt.hash_size(t.suite)
		s := c.hand.script
		if !c.hand.begun { crypt.script_start(&s, t.suite) }
		proof_of_a_ticket(t.suite, &s, b[:before], t.secret[:size], b[before + 3:][:size])
	}
	if !room(c, len(b) + HEAD + 6) { return false }
	if c.hand.begun { buf.append(&c.out, {20, 3, 3, 0, 1, 1}); c.hand.ccs = true }
	buf.append(&c.out, {22, 3, 3 if c.hand.begun else 1, u8(len(b) >> 8), u8(len(b))})
	buf.append(&c.out, b[:])
	if c.hand.begun { crypt.script_add(&c.hand.script, b[:]) }
	return true
}

@(private)
server_answer :: proc(c: ^Conn, msg: []u8) -> Alert {
	cfg, hand, m := c.config, c.hand, c.hand.mine
	r := Reader{b = msg[4:]}
	version := number(&r, 2)
	random, session := take(&r, 32), list(&r, 1)
	suite, packing := Suite(number(&r, 2)), number(&r, 1)
	exts := Reader{b = list(&r, 2)}
	if r.bad || len(r.b) != 0 { return .Decode_Error }
	retry := string(random) == string(RETRY[:])
	if version != 0x0303 || packing != 0 || string(session) != string(m.session[:0 if m.no_session else 32]) { return .Illegal_Parameter }
	known := false
	for s in cfg.suites { known |= s == suite }
	if !known || hand.begun && suite != c.suite { return .Illegal_Parameter }
	if retry && hand.begun { return .Unexpected_Message }

	share: []u8
	group, picked := -1, -1
	is13 := false
	for len(exts.b) > 0 {
		id := number(&exts, 2)
		e := Reader{b = list(&exts, 2)}
		switch id {
		case 43: is13 = number(&e, 2) == 0x0304
		case 51:
			group = number(&e, 2)
			if !retry { share = list(&e, 2) }
		case 41:
			if retry { return .Unsupported_Extension }
			picked = number(&e, 2)
		case 44:
			if !retry { return .Unsupported_Extension }
			cookie := list(&e, 2)
			if len(cookie) == 0 || len(cookie) > len(m.cookie) { return .Illegal_Parameter }
			m.cookie_size = copy(m.cookie[:], cookie)
		case: return .Unsupported_Extension
		}
		if exts.bad || e.bad || len(e.b) != 0 { return .Decode_Error }
	}
	if !is13 { return .Protocol_Version }
	c.suite = suite

	if retry {
		begin_again(c, m.hello[:])
		crypt.script_add(&hand.script, msg)
		in_groups := false
		for g in cfg.groups { in_groups |= int(g) == group }
		for o in m.offers[:m.count] { if int(o.g) == group { in_groups = false } }
		if !in_groups { return .Illegal_Parameter }
		if m.ticket.size > 0 && crypt.hash_size(m.ticket.suite) != crypt.hash_size(suite) { m.ticket.size = 0 }
		m.offers[0].g, m.count = Group(group), 1
		return .None if say_hello(c) else .Internal_Error
	}

	if !hand.begun { crypt.script_start(&hand.script, suite); crypt.script_add(&hand.script, m.hello[:]); hand.begun = true }
	crypt.script_add(&hand.script, msg)
	if group < 0 { return .Missing_Extension }
	c.group = Group(group)
	secret: [crypt.MOST_SECRET]u8
	defer crypt.wipe(&secret, size_of(secret))
	size := 0
	for &o in m.offers[:m.count] {
		if int(o.g) != group { continue }
		ok: bool
		if size, ok = crypt.secret_of(&o, share, secret[:]); !ok { return .Illegal_Parameter }
	}
	if size == 0 { return .Illegal_Parameter }
	if picked >= 0 {
		if picked != m.which || m.ticket.size == 0 || crypt.hash_size(m.ticket.suite) != crypt.hash_size(suite) { return .Illegal_Parameter }
		c.resumed = true
	}
	secrets_of_the_handshake(c, secret[:size], m.ticket.secret[:crypt.hash_size(suite)] if c.resumed else nil)
	c.state = .Extensions
	return .None
}

@(private)
server_extensions :: proc(c: ^Conn, msg: []u8) -> Alert {
	crypt.script_add(&c.hand.script, msg)
	exts, ok := all_of(msg[4:], 2)
	if !ok { return .Decode_Error }
	for r := (Reader{b = exts}); len(r.b) > 0; {
		id := number(&r, 2)
		e := list(&r, 2)
		if r.bad { return .Decode_Error }
		switch id {
		case 0:  if len(e) != 0 || c.hand.mine.name == "" { return .Illegal_Parameter }
		case 10:
		case 16:
			names, fine := all_of(e, 2)
			name, alone := all_of(names, 1)
			if !fine || !alone { return .Decode_Error }
			for ours in c.config.protocols { if ours == string(name) { c.protocol = ours } }
			if c.protocol == "" { return .Illegal_Parameter }
		case: return .Unsupported_Extension
		}
	}
	c.state = .End if c.resumed else .Certificate
	return .None
}

@(private)
server_certificate :: proc(c: ^Conn, msg: []u8) -> Alert {
	crypt.script_add(&c.hand.script, msg)
	r := Reader{b = msg[4:]}
	about := list(&r, 1)
	chain := list(&r, 3)
	if r.bad || len(r.b) != 0 || len(about) != 0 { return .Decode_Error }
	if len(chain) == 0 { return .Decode_Error }
	for l := (Reader{b = chain}); len(l.b) > 0; {
		der := list(&l, 3)
		list(&l, 2)
		if l.bad || len(der) == 0 { return .Decode_Error }
		if c.hand.mine.certificate != nil { continue }
		mine, err := make([]u8, len(der), c.memory)
		if err != nil { return .Internal_Error }
		copy(mine, der)
		c.hand.mine.certificate = mine
		if c.config.trust != nil && !c.config.trust(c.hand.mine.name, mine) { return .Bad_Certificate }
	}
	c.state = .Proof
	return .None
}

@(private)
server_proof :: proc(c: ^Conn, msg: []u8) -> Alert {
	r := Reader{b = msg[4:]}
	scheme, signature := Scheme(number(&r, 2)), list(&r, 2)
	if r.bad || len(r.b) != 0 { return .Decode_Error }
	text: [64 + 34 + crypt.MOST_HASH]u8
	if !crypt.verify(scheme, c.hand.mine.certificate, signed_text(c, &text), signature) { return .Decrypt_Error }
	crypt.script_add(&c.hand.script, msg)
	c.state = .End
	return .None
}

@(private)
server_finished :: proc(c: ^Conn, msg: []u8) -> Alert {
	hand, n := c.hand, crypt.hash_size(c.suite)
	proof: [crypt.MOST_HASH]u8
	finished(c, c.rx.secret[:n], proof[:n])
	if !crypt.same(msg[4:], proof[:n]) { return .Decrypt_Error }
	if !room(c, 6 + AROUND + 4 + n) { return .Internal_Error }
	crypt.script_add(&hand.script, msg)
	secrets_of_the_data(c)
	finished(c, c.tx.secret[:n], proof[:n])
	if hand.mine.lies { proof[7] ~= 4 }
	if !hand.ccs { buf.append(&c.out, {20, 3, 3, 0, 1, 1}) }
	start := int(c.out.len)
	buf.append(&c.out, {23, 3, 3, 0, 0, 20, 0, 0, u8(n)})
	buf.append(&c.out, proof[:n])
	crypt.script_add(&hand.script, buf.bytes(c.out)[start + HEAD:])
	seal_long(c, start, 22)
	if c.wallet != nil {
		digest: [crypt.MOST_HASH]u8
		crypt.script_now(&hand.script, digest[:n])
		label(c.suite, hand.secret[:n], "res master", digest[:n], c.wallet.master[:n])
		c.wallet.begun = hand.now
	}
	c.rx.secret, c.tx.secret = hand.rx, hand.tx
	keys_make(c, &c.rx)
	keys_make(c, &c.tx)
	c.state, c.open = .Open, true
	forget_handshake(c)
	return .None
}

@(private)
ticket_take :: proc(c: ^Conn, msg: []u8) -> Alert {
	r := Reader{b = msg[4:]}
	life, add := number(&r, 4), number(&r, 4)
	which, text := list(&r, 1), list(&r, 2)
	list(&r, 2)
	if r.bad || len(r.b) != 0 || len(text) == 0 { return .Decode_Error }
	if life > 604800 { return .Illegal_Parameter }
	t := c.wallet
	if t == nil || len(text) > len(t.text) { return .None }
	n := crypt.hash_size(c.suite)
	t.size = copy(t.text[:], text)
	label(c.suite, t.master[:n], "resumption", which, t.secret[:n])
	t.suite, t.add, t.life, t.count, t.made = c.suite, u32(add), i64(life), t.count + 1, t.begun
	return .None
}

// The rest is for judges, who have to know what happens when somebody does this.

// say_anything seals what nobody has checked.
say_anything :: proc(c: ^Conn, kind: u8, text: []u8) {
	assert(room(c, len(text) + 2 * AROUND))
	seal_record(c, kind, text)
}

// one_record does not cut what is too long for one.
one_record :: proc(c: ^Conn, kind: u8, text: []u8) {
	n := len(text) + 1 + TAG
	head := [HEAD]u8{23, 3, 3, u8(n >> 8), u8(n)}
	assert(room(c, n + HEAD))
	buf.append(&c.out, head[:])
	buf.append(&c.out, text)
	buf.append(&c.out, {kind})
	body := buf.bytes(c.out)[int(c.out.len) - len(text) - 1:]
	tag: [TAG]u8
	iv := nonce(&c.tx)
	c.tx.seq += 1
	crypt.seal(&c.tx.key, &iv, head[:], body, tag[:])
	buf.append(&c.out, tag[:])
}

// padded puts zeros behind the kind of a record.
padded :: proc(c: ^Conn, kind: u8, text: []u8, zeros: int) {
	b := make([]u8, len(text) + 1 + zeros, context.temp_allocator)
	copy(b, text)
	b[len(text)] = kind
	one_record(c, 0, b[:len(b) - 1])
}

// prove signs a hello that somebody has changed, with the ticket of this client.
prove :: proc(c: ^Conn, hello, dst: []u8) {
	t := &c.hand.mine.ticket
	s: crypt.Script
	crypt.script_start(&s, t.suite)
	proof_of_a_ticket(t.suite, &s, hello, t.secret[:crypt.hash_size(t.suite)], dst)
}

// forge makes a ticket as a server would that has these keys, for the secret of the ticket in this wallet.
forge :: proc(keys: [2][32]u8, period, seconds, now: i64, random: crypt.Random, t: ^Ticket) {
	r := tls.Ratchet{period, seconds, keys, out_of}
	cfg := Config{ratchet = &r, random = random}
	c := Conn{config = &cfg, suite = t.suite}
	b: [MOST_TICKET]u8
	t.size = ticket_seal(&c, t.secret[:crypt.hash_size(t.suite)], now, &b)
	copy(t.text[:], b[:t.size])
}

// next_keys goes on to the next keys without a word about it.
next_keys :: proc(c: ^Conn) { keys_next(c, &c.tx) }

// with_its_keys gives a client the keys that the server waits for, before it has read anything.
with_its_keys :: proc(c, server: ^Conn) { c.tx, c.suite = server.rx, server.suite }
