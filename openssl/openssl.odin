// package skadi_openssl is TLS out of the library of that name, behind the words of `../tls`. Many people look at it every day, and it knows
// clients that `../tls13` does not know: those with TLS 1.2. It costs more, above all memory for connections that are idle.
//
// What a server wants that is open to the internet, and nothing to choose:
//
//	TLS 1.2 and 1.3              nobody should speak what is older
//	ECDHE and an AEAD            for TLS 1.2, as in Mozilla's "intermediate". TLS 1.3 has only such ones
//	no renegotiation, no compression
//	tickets                      with keys that turn, and an end, see tickets.odin
//
// OpenSSL never sees a socket. What it reads is the piece that `step` got, and what it writes goes to the end of `out`.
package skadi_openssl

import "base:runtime"
import "core:c"
import "core:strings"
import "core:sync"
import "../buf"
import "../tls"

@(private)
Side :: struct {
	using side: tls.Side,      // has to be the first
	sets:       tls.Shelf(Set),
	wheel:      tls.Wheel,
	memory:     runtime.Allocator,
}

// Set has all certificates. The context has the first one of each kind, for whoever wants nobody, or somebody whom nobody here is. OpenSSL 4 refuses
// some clients at once when there is none.
@(private)
Set :: struct { ctx: rawptr, papers: []Paper, held: int, memory: runtime.Allocator }

// Paper is a certificate as OpenSSL has it. `kind` says what key it has.
@(private)
Paper :: struct { x, key, chain: rawptr, kind: c.int, names: []string, first: bool }

@(private)
Here :: struct {
	set:       tls.Place(Set),
	ratchet:   tls.Ratchet,
	protocols: []string,
	memory:    runtime.Allocator,
	text:      [TEXT + tls.SLACK]u8,     // of the last record. All connections of this thread share it
}

@(private)
Conn :: struct {
	using session: tls.Session,    // has to be the first
	ssl:    rawptr,
	here:   ^Here,
	memory: runtime.Allocator,
	now:    i64,               // when it began
	come:   []u8,              // what is left of the piece that came
	turn:   u32,               // of the shelf, when it began
	idle:   int,               // so many records in a row had nothing for the server, but new keys for example
	front:   int,              // so many of the five bytes in front of a record are there
	missing: int,              // and so many of those behind them are not
	deaf:   bool,
	broken: bool,              // there was no memory for `out`
}

@(private) TEXT      :: 1 << 14    // so much is in one record at most
@(private) FRONT     :: 5
@(private) MOST_IDLE :: 32         // so many records may bring nothing, or a client keeps us busy with them. As in ../tls13

@(private) CIPHERS :: "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"

// The numbers of its macros.
@(private) MODE, NOT_THIS_MODE, SESSION_CACHE, SERVERNAME_CALLBACK, MIN_VERSION, VERSION_12, VERSION_13 :: 33, 78, 44, 53, 123, 0x0303, 0x0304
@(private) NO_COMPRESSION, NO_RENEGOTIATION, NO_TICKET :: u64(1 << 17), u64(1 << 30), u64(1 << 14)
@(private) RELEASE_BUFFERS, READS_ON :: 0x10, 0x04
@(private) WANT_READ, ZERO_RETURN :: 2, 6
@(private) OK, FATAL, NO_ACK :: 0, 2, 3
@(private) READS, RETRY :: 0x01, 0x08
@(private) FLUSH :: 11
@(private) ALTERNATIVE_NAMES, DNS :: 85, 2
@(private) NO_START_LINE :: 108

// server makes what a door wants. All memory of the certificates comes from `context.allocator`, which has to be good for many threads.
@(require_results)
server :: proc(config: tls.Config) -> (side: ^tls.Side, err: tls.Error) {
	sync.once_do(&once, load)
	if ours == nil { return nil, .No_Library }
	s, bad := new(Side)
	if bad != nil { return nil, .No_Memory }
	s.side = {begin = begin, end = end, accept = accept, look = look, step = step, seal = seal, close = close, destroy = destroy, renew = renew, free = free_side}
	s.memory, s.sets.away = context.allocator, let_go
	chance: [32]u8
	if lib.RAND_bytes(&chance, 32) != 1 { free(s); return nil, .No_Library }
	tls.wheel_start(&s.wheel, config, &chance, out_of)
	if err = renew(s, config.certificates); err != .None { free_side(s); return nil, err }
	return s, .None
}

@(private)
free_side :: proc(side: ^tls.Side) {
	s := (^Side)(side)
	tls.put(&s.sets, nil)
	memory := s.memory
	tls.wipe(s, size_of(Side))
	free(s, memory)
}

// ---- certificates

@(private)
renew :: proc(side: ^tls.Side, certificates: []tls.Certificate) -> tls.Error {
	s := (^Side)(side)
	context.allocator = s.memory
	if len(certificates) == 0 { return .No_Certificate }
	set := new(Set)
	if set == nil { return .No_Memory }
	set.memory = s.memory
	all, chance: [32]u8
	digest(certificates, &all)
	err := set_make(set, certificates, &s.wheel, &all)
	if err == .None && lib.RAND_bytes(&chance, 32) != 1 { err = .No_Memory }
	lib.ERR_clear_error()
	if err != .None { let_go(set); return err }
	tls.wheel_is_for(&s.wheel, &all, &chance)
	tls.put(&s.sets, set)
	return .None
}

@(private)
set_make :: proc(set: ^Set, certificates: []tls.Certificate, wheel: ^tls.Wheel, all: ^[32]u8) -> tls.Error {
	set.papers = make([]Paper, len(certificates))
	set.ctx = lib.SSL_CTX_new(lib.TLS_server_method())
	if set.papers == nil || set.ctx == nil { return .No_Memory }
	lib.SSL_CTX_ctrl(set.ctx, MIN_VERSION, VERSION_12, nil)
	lib.SSL_CTX_ctrl(set.ctx, MODE, RELEASE_BUFFERS, nil)
	lib.SSL_CTX_ctrl(set.ctx, NOT_THIS_MODE, READS_ON, nil)   // or it does not come back before there is a text, however many new keys come first
	lib.SSL_CTX_ctrl(set.ctx, SESSION_CACHE, 0, nil)          // the tickets have everything, and a cache has a lock
	lib.SSL_CTX_set_options(set.ctx, NO_COMPRESSION | NO_RENEGOTIATION | (NO_TICKET if !wheel.on else 0))
	if wheel.on { lib.SSL_CTX_set_timeout(set.ctx, c.long(wheel.ratchet.seconds)) } else { lib.SSL_CTX_set_num_tickets(set.ctx, 0) }
	lib.SSL_CTX_set_alpn_select_cb(set.ctx, protocol_for, nil)
	lib.SSL_CTX_set_cert_cb(set.ctx, certificates_for, nil)
	lib.SSL_CTX_callback_ctrl(set.ctx, SERVERNAME_CALLBACK, rawptr(name_is_known))
	if lib.SSL_CTX_set_cipher_list(set.ctx, CIPHERS) != 1 || lib.SSL_CTX_set_tlsext_ticket_key_evp_cb(set.ctx, ticket_key) != 1 { return .No_Memory }
	// A ticket is good for the certificates under which it was given.
	if lib.SSL_CTX_set_session_ticket_cb(set.ctx, ticket_goes, ticket_comes, nil) != 1 || lib.SSL_CTX_set_session_id_context(set.ctx, all, 32) != 1 { return .No_Memory }
	// OpenSSL has its own mind about which certificate is good enough. It is better to know that now than from the first client.
	trial := lib.SSL_new(set.ctx)
	if trial == nil { return .No_Memory }
	defer lib.SSL_free(trial)
	for from, i in certificates {
		p := &set.papers[i]
		read_paper(p, from) or_return
		p.first = true
		for q in set.papers[:i] { p.first &&= p.kind != q.kind }
		good := lib.SSL_CTX_use_cert_and_key(set.ctx, p.x, p.key, p.chain, 1) if p.first else lib.SSL_use_cert_and_key(trial, p.x, p.key, p.chain, 1)
		if good != 1 { return .Bad_Certificate }
	}
	return .None
}

@(private)
let_go :: proc(set: ^Set) {
	context.allocator = set.memory
	// A connection that uses one of these still has it.
	if set.ctx != nil { lib.SSL_CTX_free(set.ctx) }
	for p in set.papers {
		if p.x != nil { lib.X509_free(p.x) }
		if p.key != nil { lib.EVP_PKEY_free(p.key) }
		if p.chain != nil { lib.OPENSSL_sk_pop_free(p.chain, lib.X509_free) }
		for n in p.names { delete(n) }
		delete(p.names)
	}
	delete(set.papers)
	free(set)
}

@(private)
read_paper :: proc(p: ^Paper, from: tls.Certificate) -> tls.Error {
	no_password :: proc "c" (to: [^]u8, n, writes: c.int, data: rawptr) -> c.int { return -1 }     // or it would ask on the terminal
	lib.ERR_clear_error()
	text := lib.BIO_new_mem_buf(raw_data(from.chain), c.int(len(from.chain))) if len(from.chain) > 0 else nil
	if text == nil { return .Bad_Certificate }
	defer lib.BIO_free(text)
	p.x = lib.PEM_read_bio_X509(text, nil, no_password, nil)
	if p.x == nil { return .Bad_Certificate }
	// Its curve has to have a name (RFC 5480). When somebody has written all its numbers down instead, only the clients would say that they refuse it.
	in_full: c.int
	if lib.EVP_PKEY_get_int_param(lib.X509_get0_pubkey(p.x), "decoded-from-explicit", &in_full) == 1 && in_full != 0 { return .Bad_Certificate }
	p.chain = lib.OPENSSL_sk_new_null()
	if p.chain == nil { return .No_Memory }
	for {
		x := lib.PEM_read_bio_X509(text, nil, no_password, nil)
		if x == nil { break }
		if lib.OPENSSL_sk_push(p.chain, x) <= 0 { lib.X509_free(x); return .No_Memory }
	}
	// It ends when no other one begins. When one begins and is not whole, somebody is writing this file just now.
	if lib.ERR_peek_last_error() & 0x7fffff != NO_START_LINE { return .Bad_Certificate }
	lib.ERR_clear_error()

	secret := lib.BIO_new_mem_buf(raw_data(from.key), c.int(len(from.key))) if len(from.key) > 0 else nil
	if secret == nil { return .Bad_Key }
	defer lib.BIO_free(secret)
	p.key = lib.PEM_read_bio_PrivateKey(secret, nil, no_password, nil)
	if p.key == nil { return .Bad_Key }
	if lib.X509_check_private_key(p.x, p.key) != 1 { return .Key_Does_Not_Fit }
	p.kind = lib.EVP_PKEY_get_base_id(p.key)

	list: [dynamic]string
	if names := lib.X509_get_ext_d2i(p.x, ALTERNATIVE_NAMES, nil, nil); names != nil {
		for i in 0 ..< lib.OPENSSL_sk_num(names) {
			name := (^struct { kind: c.int, value: rawptr })(lib.OPENSSL_sk_value(names, i))
			if name.kind != DNS { continue }
			append(&list, strings.clone(string(lib.ASN1_STRING_get0_data(name.value)[:lib.ASN1_STRING_length(name.value)])))
		}
		lib.GENERAL_NAMES_free(names)
	}
	p.names = list[:]
	return .None
}

// ---- threads and connections

@(private)
begin :: proc(side: ^tls.Side, protocols: []string, memory: runtime.Allocator) -> (here: rawptr, ok: bool) {
	h, err := new(Here, memory)
	if err != nil || h == nil { return nil, false }
	h.memory, h.protocols = memory, protocols
	return h, true
}

@(private)
end :: proc(side: ^tls.Side, here: rawptr) {
	h := (^Here)(here)
	if h == nil { return }
	tls.leave(&(^Side)(side).sets, &h.set)
	memory := h.memory
	tls.wipe(h, size_of(Here))
	free(h, memory)
}

@(private)
look :: proc(side: ^tls.Side, here: rawptr, now: i64) {
	s, h := (^Side)(side), (^Here)(here)
	// With other certificates come other keys, also in the middle of a period.
	if tls.newest(&s.sets, &h.set) { h.ratchet.seconds = 0 }
	tls.wheel_turn(&s.wheel, &h.ratchet, now)
}

@(private)
accept :: proc(side: ^tls.Side, here: rawptr, memory: runtime.Allocator, now: i64) -> ^tls.Session {
	look(side, here, now)
	h := (^Here)(here)
	x, err := new(Conn, memory)
	if err != nil || x == nil { return nil }
	x.side, x.here, x.memory, x.now = side, h, memory, now
	x.ssl, x.turn = lib.SSL_new(h.set.mine.ctx), h.set.turn
	b := lib.BIO_new(ours) if x.ssl != nil else nil
	if b == nil || lib.SSL_set_ex_data(x.ssl, 0, x) != 1 {
		if b != nil { lib.BIO_free(b) }
		if x.ssl != nil { lib.SSL_free(x.ssl) }
		lib.ERR_clear_error()
		free(x, memory)
		return nil
	}
	lib.BIO_set_data(b, x)
	lib.BIO_set_init(b, 1)
	lib.SSL_set_bio(x.ssl, b, b)
	lib.SSL_set_accept_state(x.ssl)
	return x
}

@(private)
destroy :: proc(session: ^tls.Session) {
	x := (^Conn)(session)
	lib.SSL_free(x.ssl)
	buf.delete(&x.out, x.memory)
	memory := x.memory
	free(x, memory)
}

@(private)
step :: proc(session: ^tls.Session, data: []u8) -> (used: int, event: tls.Event, text: []u8) {
	x := (^Conn)(session)
	if x.deaf { return len(data), .More, nil }
	x.come = data
	event, text = ask(x)
	used = len(data) - len(x.come)
	x.come = nil
	return
}

// ask lets OpenSSL go on until there is a text, or something else to say.
@(private)
ask :: proc(x: ^Conn) -> (event: tls.Event, text: []u8) {
	// Somebody else on this thread may use OpenSSL too and leave an error behind, which would count as ours.
	lib.ERR_clear_error()
	some, again := len(x.come) > 0, false
	for {
		came := x.come
		n: c.int
		if x.open {
			n = lib.SSL_read(x.ssl, &x.here.text, TEXT)
			follow(x, came[:len(came) - len(x.come)])
			if n > 0 { x.idle = 0; return .Data, x.here.text[:n] }
		} else {
			n = lib.SSL_do_handshake(x.ssl)
			if n == 1 {
				name: [^]u8
				size: c.uint
				lib.SSL_get0_alpn_selected(x.ssl, &name, &size)
				for p in x.here.protocols { if p == string(name[:size]) { x.protocol = p } }
				x.open = true
				return .Next, nil
			}
		}
		why := lib.SSL_get_error(x.ssl, n)
		if why == ZERO_RETURN { x.deaf, x.partial = true, false; return .Closed, nil }
		if why != WANT_READ || x.broken { break }
		if x.idle > MOST_IDLE { close(x); break }
		if len(x.come) == 0 && (x.partial || !x.open || !some) { return .More, nil }
		// It stops behind each record in which there is nothing for the server, and what it has to answer to that comes when it is asked again.
		if len(x.come) == 0 && len(came) > 0 { continue }
		// This time it has only answered. When it takes nothing the next time either, it never will.
		if len(x.come) > 0 && len(x.come) == len(came) { if again { break }; again = true; continue }
		return .Next if len(x.come) > 0 else .More, nil
	}
	x.deaf, x.partial, x.silent = true, false, true
	lib.ERR_clear_error()
	return .Failed, nil
}

// follow goes along with what OpenSSL has taken. It counts the records, and knows whether one is still to be completed. OpenSSL can be asked for that
// too, but it says no when only the five bytes in front of one are there, and yes when it still has to answer something.
@(private)
follow :: proc(x: ^Conn, data: []u8) {
	for rest := data; len(rest) > 0; {
		n := 1
		if x.front < FRONT {
			x.front += 1
			if x.front > FRONT - 2 { x.missing = x.missing << 8 | int(rest[0]) }        // the last two say how long it is
		} else {
			n = min(len(rest), x.missing)
			x.missing -= n
		}
		if x.front == FRONT && x.missing == 0 { x.front = 0; x.idle += 1 }
		rest = rest[n:]
	}
	x.partial = x.front > 0
}

@(private)
seal :: proc(session: ^tls.Session, text: []u8) -> bool {
	x := (^Conn)(session)
	if x.silent || !x.open { return false }
	if !buf.room(&x.out, len(text) + (len(text) + TEXT - 1) / TEXT * 32, x.memory) { return false }
	lib.ERR_clear_error()
	for rest := text; len(rest) > 0; {
		n := lib.SSL_write(x.ssl, raw_data(rest), c.int(min(len(rest), 1 << 30)))
		if n <= 0 || x.broken { lib.ERR_clear_error(); x.silent = true; return false }
		rest = rest[n:]
	}
	return true
}

@(private)
close :: proc(session: ^tls.Session) {
	x := (^Conn)(session)
	if x.silent { return }
	x.silent = true
	lib.ERR_clear_error()
	if lib.SSL_shutdown(x.ssl) < 0 { lib.ERR_clear_error() }
}

// ---- what OpenSSL asks

@(private)
read :: proc "c" (b, to: rawptr, n: c.int) -> c.int {
	x := (^Conn)(lib.BIO_get_data(b))
	lib.BIO_clear_flags(b, READS | RETRY)
	if len(x.come) == 0 { lib.BIO_set_flags(b, READS | RETRY); return -1 }
	m := min(int(n), len(x.come))
	runtime.mem_copy_non_overlapping(to, raw_data(x.come), m)
	x.come = x.come[m:]
	return c.int(m)
}

@(private)
write :: proc "c" (b, from: rawptr, n: c.int) -> c.int {
	x := (^Conn)(lib.BIO_get_data(b))
	context = runtime.default_context()
	if !buf.room(&x.out, int(n), x.memory) { x.broken = true; return -1 }
	buf.append(&x.out, ([^]u8)(from)[:n])
	return n
}

@(private)
control :: proc "c" (b: rawptr, what: c.int, n: c.long, p: rawptr) -> c.long { return c.long(what == FLUSH) }

// certificates_for gives a connection the certificates for the name that the client wants, at most one for each kind of key: the name itself goes before
// one with a star, and when nobody has the name it gets the first ones that there are. Which kind the client can check, OpenSSL knows best.
@(private)
certificates_for :: proc "c" (s, data: rawptr) -> c.int {
	x := (^Conn)(lib.SSL_get_ex_data(s, 0))
	name := string(lib.SSL_get_servername(s, 0))
	all := x.here.set.mine.papers
	mine: [8]int                                // the numbers of the papers
	count := 0
	for way in 0 ..< 3 {
		if way == 2 && count > 0 { break }
		papers: for p, i in all {
			for j in mine[:count] { if all[j].kind == p.kind { continue papers } }
			if count < len(mine) && (way == 2 || has(p, name, way == 1)) { mine[count] = i; count += 1 }
		}
	}
	// Most of them want nothing but what it has already.
	same := x.turn == x.here.set.turn
	firsts := 0
	for p in all { firsts += int(p.first) }
	for i in mine[:count] { same &&= all[i].first }
	if same && count == firsts { return 1 }
	lib.SSL_certs_clear(s)
	for i in mine[:count] { if p := all[i]; lib.SSL_use_cert_and_key(s, p.x, p.key, p.chain, 1) != 1 { return 0 } }
	return 1
}

@(private)
has :: proc "contextless" (p: Paper, name: string, star: bool) -> bool {
	for n in p.names { if star == (len(n) > 0 && n[0] == '*') && tls.fits(n, name) { return true } }
	return false
}

@(private)
name_is_known :: proc "c" (s: rawptr, alert: ^c.int, data: rawptr) -> c.int {
	x := (^Conn)(lib.SSL_get_ex_data(s, 0))
	name := string(lib.SSL_get_servername(s, 0))
	for p in x.here.set.mine.papers { if has(p, name, false) || has(p, name, true) { return OK } }
	return NO_ACK
}

// protocol_for takes the one that this server likes best. When a client says what it speaks, and nobody here does, there is nothing to talk about.
@(private)
protocol_for :: proc "c" (s: rawptr, out: ^[^]u8, size: ^u8, theirs: [^]u8, n: c.uint, data: rawptr) -> c.int {
	x := (^Conn)(lib.SSL_get_ex_data(s, 0))
	if len(x.here.protocols) == 0 { return NO_ACK }
	for p in x.here.protocols {
		for i := 0; i < int(n); i += 1 + int(theirs[i]) {
			l := int(theirs[i])
			if i + 1 + l <= int(n) && string(theirs[i + 1:][:l]) == p { out^, size^ = theirs[i + 1:], u8(l); return OK }
		}
	}
	return FATAL
}
