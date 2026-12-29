// Both sides of TLS against a client of OpenSSL and against our own client, with real cryptography, in one process and without a socket. What our
// server and our client do wrong in the same way, only somebody else can see. Where OpenSSL is not there, its part is left out.
//
//	odin test test/tls
package skadi_tls_test

import "base:runtime"
import "core:c"
import "core:dynlib"
import "core:fmt"
import "core:log"
import "core:strings"
import "core:testing"
import "../../buf"
import "../../openssl"
import "../../tls"
import "../../tls13"
import "../papers"

NOW :: 1_800_000_000

// What a client uses of OpenSSL.
ssl: struct {
	TLS_client_method, TLS_server_method: proc "c" () -> rawptr,
	SSL_CTX_new:                   proc "c" (m: rawptr) -> rawptr,
	SSL_CTX_free:                  proc "c" (ctx: rawptr),
	SSL_CTX_ctrl:                  proc "c" (ctx: rawptr, cmd: c.int, larg: c.long, parg: rawptr) -> c.long,
	SSL_CTX_get_cert_store:        proc "c" (ctx: rawptr) -> rawptr,
	SSL_CTX_set_ciphersuites:      proc "c" (ctx: rawptr, s: cstring) -> c.int,
	SSL_CTX_set_cipher_list:       proc "c" (ctx: rawptr, s: cstring) -> c.int,
	SSL_CTX_set_max_early_data:    proc "c" (ctx: rawptr, n: u32) -> c.int,
	SSL_CTX_use_certificate:       proc "c" (ctx, x: rawptr) -> c.int,
	SSL_CTX_use_PrivateKey:        proc "c" (ctx, key: rawptr) -> c.int,
	SSL_new:                       proc "c" (ctx: rawptr) -> rawptr,
	SSL_free:                      proc "c" (s: rawptr),
	SSL_ctrl:                      proc "c" (s: rawptr, cmd: c.int, larg: c.long, parg: rawptr) -> c.long,
	SSL_set_bio:                   proc "c" (s, r, w: rawptr),
	SSL_set_connect_state, SSL_set_accept_state: proc "c" (s: rawptr),
	SSL_do_handshake:              proc "c" (s: rawptr) -> c.int,
	SSL_write, SSL_read:           proc "c" (s: rawptr, b: rawptr, n: c.int) -> c.int,
	SSL_write_early_data:          proc "c" (s: rawptr, b: rawptr, n: c.size_t, written: ^c.size_t) -> c.int,
	SSL_get1_session:              proc "c" (s: rawptr) -> rawptr,
	SSL_set_session:               proc "c" (s, session: rawptr) -> c.int,
	SSL_SESSION_free:              proc "c" (session: rawptr),
	SSL_session_reused:            proc "c" (s: rawptr) -> c.int,
	SSL_version:                   proc "c" (s: rawptr) -> c.int,
	SSL_shutdown, SSL_get_shutdown: proc "c" (s: rawptr) -> c.int,
	SSL_get_verify_result:         proc "c" (s: rawptr) -> c.long,
	SSL_set1_host:                 proc "c" (s: rawptr, name: cstring) -> c.int,
	SSL_set_alpn_protos:           proc "c" (s: rawptr, p: [^]u8, n: c.uint) -> c.int,
	SSL_get0_alpn_selected:        proc "c" (s: rawptr, p: ^[^]u8, n: ^c.uint),
	SSL_key_update:                proc "c" (s: rawptr, kind: c.int) -> c.int,
	SSL_clear_options:             proc "c" (s: rawptr, o: u64) -> u64,
	SSL_get1_peer_certificate:     proc "c" (s: rawptr) -> rawptr,
	X509_get0_pubkey:              proc "c" (x: rawptr) -> rawptr,
	EVP_PKEY_get_base_id:          proc "c" (key: rawptr) -> c.int,
	X509_STORE_add_cert:           proc "c" (store, x: rawptr) -> c.int,
	X509_free, EVP_PKEY_free:      proc "c" (x: rawptr),
	PEM_read_bio_X509, PEM_read_bio_PrivateKey: proc "c" (b, x, cb, u: rawptr) -> rawptr,
	BIO_s_mem:                     proc "c" () -> rawptr,
	BIO_new:                       proc "c" (m: rawptr) -> rawptr,
	BIO_new_mem_buf:               proc "c" (p: rawptr, n: c.int) -> rawptr,
	BIO_free:                      proc "c" (b: rawptr) -> c.int,
	BIO_read, BIO_write:           proc "c" (b: rawptr, p: rawptr, n: c.int) -> c.int,
	ERR_get_error:                 proc "c" () -> c.ulong,
	ERR_error_string:              proc "c" (e: c.ulong, b: rawptr) -> cstring,
	ERR_clear_error:               proc "c" (),
	__handle:                      dynlib.Library,
}
GROUPS, SNI :: 92, 55
VERSION_11, VERSION_12, VERSION_13 :: 0x0302, 0x0303, 0x0304

// there_is says whether OpenSSL is here. The other side has looked for it.
there_is :: proc(t: ^testing.T, any: tls.Certificate) -> bool {
	side, err := openssl.server({certificates = {any}})
	if err == .No_Library { log.warn("OpenSSL is not here, so nobody asks it"); return false }
	testing.expect_value(t, err, tls.Error.None)
	side.free(side)
	if ssl.SSL_new != nil { return true }
	_, ok := dynlib.initialize_symbols(&ssl, openssl.path)
	for f in ([^]rawptr)(&ssl)[:size_of(ssl) / size_of(rawptr) - 1] { ok &&= f != nil }
	return testing.expectf(t, ok, "%s does not have everything", openssl.path)
}

Half :: struct { ssl, r, w: rawptr }
half :: proc(ctx: rawptr, client: bool) -> (s: Half) {
	s.ssl, s.r, s.w = ssl.SSL_new(ctx), ssl.BIO_new(ssl.BIO_s_mem()), ssl.BIO_new(ssl.BIO_s_mem())
	ssl.SSL_set_bio(s.ssl, s.r, s.w)
	if client { ssl.SSL_set_connect_state(s.ssl) } else { ssl.SSL_set_accept_state(s.ssl) }
	return
}

Wants :: struct {
	groups, suites, ciphers, host: cstring,
	from, to:  c.int,             // versions
	piece:     int,               // what the client has written comes in pieces of so many bytes. 0: all at once
	session:   rawptr,
	early, quiet, updates: bool,
	protocols: string,
	now:       i64,
}
Got :: struct {
	bad:      string,             // why it did not go through, for people. Nothing when it did
	resumed:  bool,
	protocol: string,
	version:  c.int,
	kind:     c.int,              // of the key in the certificate: 6 RSA, 408 elliptic curves, 1087 Ed25519
	session:  rawptr,
	server:   tls13.Alert,        // why ours has failed
}

// talk lives through one connection between a client of OpenSSL and a server, which is one of the two sides.
talk :: proc(side: ^tls.Side, here: rawptr, all: []tls.Certificate, w: Wants, ours: bool) -> (g: Got) {
	fails :: proc(g: ^Got, what: string) { g.bad = fmt.tprintf("%s   %s", what, ssl.ERR_error_string(ssl.ERR_get_error(), nil)); ssl.ERR_clear_error() }
	ctx := ssl.SSL_CTX_new(ssl.TLS_client_method()); defer ssl.SSL_CTX_free(ctx)
	if w.groups != nil { ssl.SSL_CTX_ctrl(ctx, GROUPS, 0, rawptr(w.groups)) }
	if w.suites != nil { ssl.SSL_CTX_set_ciphersuites(ctx, w.suites) }
	if w.ciphers != nil { ssl.SSL_CTX_set_cipher_list(ctx, w.ciphers) }
	if w.from != 0 { ssl.SSL_CTX_ctrl(ctx, 123, c.long(w.from), nil) }
	if w.to != 0 { ssl.SSL_CTX_ctrl(ctx, 124, c.long(w.to), nil) }
	for x in all {
		b := ssl.BIO_new_mem_buf(raw_data(x.chain), c.int(len(x.chain)))
		p := ssl.PEM_read_bio_X509(b, nil, nil, nil)
		ssl.X509_STORE_add_cert(ssl.SSL_CTX_get_cert_store(ctx), p)
		ssl.X509_free(p); ssl.BIO_free(b)
	}
	k := half(ctx, true); defer ssl.SSL_free(k.ssl)
	host := w.host if w.host != nil else "a.test"
	ssl.SSL_ctrl(k.ssl, SNI, 0, rawptr(host))
	ssl.SSL_set1_host(k.ssl, host)
	protocols := w.protocols if w.protocols != "" else "\x02h2\x08http/1.1"
	ssl.SSL_set_alpn_protos(k.ssl, raw_data(protocols), c.uint(len(protocols)))
	if w.quiet { ssl.SSL_clear_options(k.ssl, 1 << 20) }
	if w.session != nil { ssl.SSL_set_session(k.ssl, w.session) }

	s := side.accept(side, here, context.allocator, w.now if w.now != 0 else NOW)
	assert(s != nil)
	defer side.destroy(s)
	got: [dynamic]u8; defer delete(got)
	b := make([]u8, 1 << 17); defer delete(b)
	closed := false
	// Everything that the client has written goes to the server, and the other way round.
	Pass :: struct { side: ^tls.Side, s: ^tls.Session, k: Half, got: ^[dynamic]u8, b: []u8, piece: int, closed: ^bool }
	pass :: proc(p: Pass) -> (ok: bool) {
		ok = true
		n := max(0, int(ssl.BIO_read(p.k.w, raw_data(p.b), c.int(len(p.b)))))
		for at := 0; at < n; at += p.piece {
			for rest := p.b[at:min(at + p.piece, n)]; true; {
				used, event, text := p.side.step(p.s, rest)
				rest = rest[used:]
				if event == .Data { append(p.got, ..text) }
				if event == .Failed { ok = false }
				if event == .Closed { p.closed^ = true }
				if event == .More { assert(len(rest) == 0); break }
			}
		}
		if p.s.out.len > 0 { ssl.BIO_write(p.k.r, p.s.out.data, c.int(p.s.out.len)); p.s.out.len = 0 }
		return
	}
	p := Pass{side, s, k, &got, b, w.piece if w.piece > 0 else 1 << 20, &closed}
	alert :: proc(s: ^tls.Session, ours: bool) -> tls13.Alert { return (^tls13.Conn)(s).alert if ours else .None }
	if w.early {
		x: [5000]u8
		written: c.size_t
		for _ in 0 ..< 3 { ssl.SSL_write_early_data(k.ssl, &x, len(x), &written) }
		if written == 0 { fails(&g, "the client does not send data early"); return }
	}
	for _ in 0 ..< 6 {
		if ssl.SSL_do_handshake(k.ssl) == 1 && s.open { break }
		if !pass(p) { g.server = alert(s, ours); ssl.SSL_do_handshake(k.ssl); fails(&g, fmt.tprint("the server fails", g.server)); return }
	}
	if !s.open { fails(&g, "no handshake"); return }
	if ssl.SSL_get_verify_result(k.ssl) != 0 { fails(&g, "the certificate is not right"); return }
	g.resumed, g.version = ssl.SSL_session_reused(k.ssl) == 1, ssl.SSL_version(k.ssl)
	x := ssl.SSL_get1_peer_certificate(k.ssl)
	if x != nil { g.kind = ssl.EVP_PKEY_get_base_id(ssl.X509_get0_pubkey(x)); ssl.X509_free(x) }
	name: [^]u8; size: c.uint
	ssl.SSL_get0_alpn_selected(k.ssl, &name, &size)
	g.protocol = s.protocol
	if string(name[:size]) != s.protocol { fails(&g, "both have another protocol"); return }
	if len(got) > 0 { fails(&g, "data that came too early was taken"); return }
	if s.partial { fails(&g, "a record is not whole"); return }

	// Data in both directions, more than one record, and with new keys from both sides.
	text := make([]u8, 40_000); defer delete(text)
	for &y, i in text { y = u8(i * 7 + i >> 8) }
	for round in 0 ..< 3 {
		clear(&got)
		if w.updates { ssl.SSL_key_update(k.ssl, c.int(round & 1)) }
		if int(ssl.SSL_write(k.ssl, raw_data(text), c.int(len(text)))) != len(text) { fails(&g, "the client cannot write"); return }
		if !pass(p) || string(got[:]) != string(text) { fails(&g, "the server reads something else"); return }
		if w.updates && round == 1 && ours { assert(tls13.update((^tls13.Conn)(s), true)) }
		assert(side.seal(s, text))
		if !pass(p) { fails(&g, "the server fails"); return }
		n := 0
		for n < len(text) { m := int(ssl.SSL_read(k.ssl, raw_data(b[n:]), c.int(len(b) - n))); if m <= 0 { break }; n += m }
		if string(b[:n]) != string(text) { fails(&g, fmt.tprint("the client reads something else,", n, "bytes")); return }
	}
	g.session = ssl.SSL_get1_session(k.ssl)
	side.close(s)
	if !s.silent || side.seal(s, text) || !pass(p) { fails(&g, "after its goodbye the server says something"); return }
	ssl.SSL_read(k.ssl, raw_data(b), 1)
	if ssl.SSL_get_shutdown(k.ssl) & 2 == 0 { fails(&g, "the client has not heard a goodbye"); return }
	ssl.SSL_shutdown(k.ssl)
	pass(p)
	if !closed { fails(&g, "the server has not heard a goodbye") }
	return
}

// from_somebody_else gives a session of another server of OpenSSL, one that takes data early.
from_somebody_else :: proc(x: tls.Certificate) -> (session: rawptr) {
	server, client := ssl.SSL_CTX_new(ssl.TLS_server_method()), ssl.SSL_CTX_new(ssl.TLS_client_method())
	defer { ssl.SSL_CTX_free(server); ssl.SSL_CTX_free(client) }
	a, b := ssl.BIO_new_mem_buf(raw_data(x.chain), c.int(len(x.chain))), ssl.BIO_new_mem_buf(raw_data(x.key), c.int(len(x.key)))
	p, q := ssl.PEM_read_bio_X509(a, nil, nil, nil), ssl.PEM_read_bio_PrivateKey(b, nil, nil, nil)
	assert(ssl.SSL_CTX_use_certificate(server, p) == 1 && ssl.SSL_CTX_use_PrivateKey(server, q) == 1)
	ssl.X509_free(p); ssl.EVP_PKEY_free(q); ssl.BIO_free(a); ssl.BIO_free(b)
	ssl.SSL_CTX_set_max_early_data(server, 16384)
	k, s := half(client, true), half(server, false)
	defer { ssl.SSL_free(k.ssl); ssl.SSL_free(s.ssl) }
	host: cstring = "a.test"
	ssl.SSL_ctrl(k.ssl, SNI, 0, rawptr(host))
	buffer: [1 << 15]u8
	for _ in 0 ..< 4 {
		ssl.SSL_do_handshake(k.ssl)
		if n := ssl.BIO_read(k.w, &buffer, len(buffer)); n > 0 { ssl.BIO_write(s.r, &buffer, n) }
		ssl.SSL_do_handshake(s.ssl)
		if n := ssl.BIO_read(s.w, &buffer, len(buffer)); n > 0 { ssl.BIO_write(k.r, &buffer, n) }
	}
	ssl.SSL_read(k.ssl, &buffer, 1)
	session = ssl.SSL_get1_session(k.ssl)
	ssl.SSL_shutdown(k.ssl)
	ssl.ERR_clear_error()
	return
}

// Both is one side with one thread.
Both :: struct { side: ^tls.Side, here: rawptr, all: []tls.Certificate, ours: bool }
PROTOCOLS := []string{"http/1.1"}

open_side :: proc(t: ^testing.T, ours: bool, all: []tls.Certificate, tickets: i64 = 0, seed := [32]u8{}) -> (b: Both) {
	err: tls.Error
	config := tls.Config{certificates = all, tickets = tickets, seed = seed}
	if ours { b.side, err = tls13.server(config) } else { b.side, err = openssl.server(config) }
	testing.expect_value(t, err, tls.Error.None)
	if err != .None { return }
	b.here, _ = b.side.begin(b.side, PROTOCOLS, context.allocator)
	b.all, b.ours = all, ours
	return
}
close_side :: proc(b: Both) { b.side.end(b.side, b.here); b.side.free(b.side) }

good :: proc(t: ^testing.T, b: Both, what: string, w: Wants, resumed := false, version: c.int = VERSION_13, protocol := "http/1.1", kind: c.int = 0, loc := #caller_location) -> rawptr {
	g := talk(b.side, b.here, b.all, w, b.ours)
	testing.expectf(t, g.bad == "", "%s, %s, %s: %s", what, w.groups, w.suites, g.bad, loc = loc)
	if g.bad == "" {
		testing.expectf(t, g.resumed == resumed, "%s, %s, %s: it came back with a ticket: %v", what, w.groups, w.suites, g.resumed, loc = loc)
		testing.expectf(t, g.version == version, "%s: version %x", what, g.version, loc = loc)
		testing.expectf(t, g.protocol == protocol, "%s: protocol %q", what, g.protocol, loc = loc)
		if kind != 0 { testing.expectf(t, g.kind == kind, "%s: a certificate of kind %d", what, g.kind, loc = loc) }
	}
	return g.session
}
RSA, EC, ED :: 6, 408, 1087

@(test)
with_openssl_as_the_client :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	all := []tls.Certificate{papers.make_one(.P256, {"a.test", "*.star.test"}), papers.make_one(.RSA, {"c.test", "two.test"}), papers.make_one(.Ed25519, {"d.test"}), papers.make_one(.P384, {"two.test"})}
	defer for x in all { tls.delete_certificate(x) }
	if !there_is(t, all[0]) { return }
	drop :: proc(all: ..rawptr) { for s in all { if s != nil { ssl.SSL_SESSION_free(s) } } }
	for ours in ([]bool{true, false}) {
		b := open_side(t, ours, all)
		defer close_side(b)
		for suite in ([]cstring{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}) {
			for groups in ([]cstring{"X25519", "P-256", "X25519MLKEM768", "X25519:P-256"}) {
				// Before 3.5 it does not know the new one.
				if groups == "X25519MLKEM768" { ctx := ssl.SSL_CTX_new(ssl.TLS_client_method()); knows := ssl.SSL_CTX_ctrl(ctx, GROUPS, 0, rawptr(groups)); ssl.SSL_CTX_free(ctx); ssl.ERR_clear_error(); if knows != 1 { continue } }
				first  := good(t, b, "new", {groups = groups, suites = suite})
				second := good(t, b, "with a ticket", {groups = groups, suites = suite, piece = 100, session = first, updates = true}, resumed = true)
				third  := good(t, b, "with the ticket of a ticket", {groups = groups, suites = suite, piece = 1, session = second}, resumed = true)
				drop(first, second, third)
			}
			drop(good(t, b, "a name with a star", {suites = suite, host = "x.star.test"}, kind = EC))
			drop(good(t, b, "RSA for another name", {suites = suite, host = "c.test"}, kind = RSA))
			drop(good(t, b, "Ed25519", {suites = suite, host = "d.test"}, kind = ED))
			drop(good(t, b, "without the word that means nothing", {suites = suite, quiet = true}))
			// The first key of the client is for a group that nobody here has, so it is asked again. The second time with a ticket.
			first := good(t, b, "asked again", {groups = "P-521:P-256", suites = suite, piece = 7})
			drop(first, good(t, b, "asked again, with a ticket", {groups = "P-521:P-256", suites = suite, session = first}, resumed = true))
		}
		drop(good(t, b, "no protocol in common, but one that is", {protocols = "\x01x\x08http/1.1"}))
		g := talk(b.side, b.here, b.all, {protocols = "\x02h2"}, ours)
		// OpenSSL 3.0 has no words for it yet, only its number.
		testing.expectf(t, strings.contains(g.bad, "no application protocol") || strings.contains(g.bad, "reason(1120)"), "nothing to talk about: %s", g.bad)
		// Data that comes too early, with a ticket of somebody else.
		if ours {
			other := from_somebody_else(all[0])
			drop(other, good(t, b, "data too early", {session = other, early = true}))
			other = from_somebody_else(all[0])
			drop(other, good(t, b, "data too early, asked again", {groups = "P-521:P-256", piece = 50, session = other, early = true}))
		}
		// Hours later the key of the tickets is another one, and after that the ticket is not good any more.
		first := good(t, b, "a ticket for later", {})
		second := good(t, b, "hours later", {session = first, now = NOW + 7200}, resumed = true)
		third := good(t, b, "too late", {session = first, now = NOW + 3 * 7200}, resumed = false)
		drop(first, second, third)
		// New certificates while it runs.
		newer := []tls.Certificate{papers.make_one(.Ed25519, {"a.test"}), all[1]}
		testing.expect_value(t, b.side.renew(b.side, newer), tls.Error.None)
		b.all = newer
		drop(good(t, b, "a new certificate", {}, kind = ED))
		drop(good(t, b, "the other one", {host = "c.test"}, kind = RSA))
		tls.delete_certificate(newer[0])
	}
}

// A ticket ends with its certificate, and a week after the client has seen one. Both sides have to do that, and OpenSSL also with TLS 1.2.
@(test)
the_end_of_tickets :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	all := []tls.Certificate{papers.make_one(.P256, {"a.test"}), papers.make_one(.RSA, {"c.test"}), papers.make_one(.P256, {"a.test"})}
	defer for x in all { tls.delete_certificate(x) }
	if !there_is(t, all[0]) { return }
	drop :: proc(all: ..rawptr) { for s in all { if s != nil { ssl.SSL_SESSION_free(s) } } }
	Way :: struct { ours: bool, version: c.int }
	for way in ([]Way{{true, VERSION_13}, {false, VERSION_13}, {false, VERSION_12}}) {
		v := way.version
		for seed in ([][32]u8{{}, {0 = 1}}) {
			b := open_side(t, way.ours, all[:2], seed = seed)
			defer close_side(b)
			a := good(t, b, "a", {to = v}, version = v)
			c := good(t, b, "c", {to = v, host = "c.test"}, version = v)
			testing.expect_value(t, b.side.renew(b.side, all[:2]), tls.Error.None)
			drop(good(t, b, "the same certificates once more", {to = v, session = a}, version = v, resumed = true))
			newer := []tls.Certificate{all[2], all[1]}
			testing.expect_value(t, b.side.renew(b.side, newer), tls.Error.None)
			b.all = newer
			drop(a, good(t, b, "its certificate is gone", {to = v, session = a}, version = v))
			// That one is still here. But we have other keys now, unless somebody has given them to us. OpenSSL only knows all certificates together.
			drop(c, good(t, b, "the other certificate is gone", {to = v, session = c, host = "c.test"}, version = v, resumed = way.ours && seed != {}))
			// And everything goes on.
			a = good(t, b, "a new ticket", {to = v}, version = v)
			drop(a, good(t, b, "and back with it", {to = v, session = a}, version = v, resumed = true))
		}
		{
			b := open_side(t, way.ours, all[:1])
			defer close_side(b)
			now := i64(NOW)
			last := good(t, b, "the beginning of a week", {to = v, now = now}, version = v)
			for now + 7000 < NOW + tls.WEEK {
				now += 7000
				next := good(t, b, "again and again", {to = v, now = now, session = last}, version = v, resumed = true)
				// With TLS 1.2 there is only a new ticket when the keys are others.
				drop(last)
				last = next
				if testing.failed(t) { return }
			}
			// The last ticket is not old yet, but it comes out of one that comes out of one, and so on.
			drop(good(t, b, "at the end of the week", {to = v, now = NOW + tls.WEEK, session = last}, version = v, resumed = true))
			drop(last, good(t, b, "a second later", {to = v, now = NOW + tls.WEEK + 1, session = last}, version = v))
		}
		b := open_side(t, way.ours, all[:1], tickets = -1)
		defer close_side(b)
		first := good(t, b, "a server without tickets", {to = v}, version = v)
		drop(first, good(t, b, "and nobody comes back", {to = v, session = first}, version = v))
	}
}

@(test)
tls_12 :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	all := []tls.Certificate{papers.make_one(.P256, {"a.test"}), papers.make_one(.RSA, {"c.test", "a.test"})}
	defer for x in all { tls.delete_certificate(x) }
	if !there_is(t, all[0]) { return }
	drop :: proc(all: ..rawptr) { for s in all { if s != nil { ssl.SSL_SESSION_free(s) } } }
	b := open_side(t, false, all)
	defer close_side(b)
	for cipher, i in ([]cstring{"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-AES256-GCM-SHA384"}) {
		// The two kinds of keys have the same name, and the cipher says which one it has to be. The keys of tickets never go back, so each has its day.
		kind := c.int(RSA) if strings.contains(string(cipher), "RSA-AES256") else EC
		now := i64(NOW + i * 86_400)
		first := good(t, b, string(cipher), {ciphers = cipher, to = VERSION_12, piece = 3, now = now}, version = VERSION_12, kind = kind)
		second := good(t, b, "with a ticket", {ciphers = cipher, to = VERSION_12, session = first, now = now + 1}, version = VERSION_12, resumed = true)
		late := good(t, b, "with a ticket of the period before", {ciphers = cipher, to = VERSION_12, session = second, now = now + 7200}, version = VERSION_12, resumed = true)
		newer := good(t, b, "it got a new one then", {ciphers = cipher, to = VERSION_12, session = late, now = now + 2 * 7200}, version = VERSION_12, resumed = true)
		drop(newer, good(t, b, "the first one is too old by now", {ciphers = cipher, to = VERSION_12, session = first, now = now + 2 * 7200}, version = VERSION_12))
		drop(first, second, late)
	}
	for cipher in ([]cstring{"AES128-GCM-SHA256", "ECDHE-ECDSA-AES128-SHA256", "ECDHE-RSA-AES128-SHA"}) {
		g := talk(b.side, b.here, b.all, {ciphers = cipher, to = VERSION_12}, false)
		testing.expectf(t, strings.contains(g.bad, "the server fails"), "%s should be refused: %s", cipher, g.bad)
	}
	g := talk(b.side, b.here, b.all, {ciphers = "DEFAULT@SECLEVEL=0", from = VERSION_11, to = VERSION_11}, false)
	testing.expectf(t, g.bad != "", "TLS 1.1 should be refused")
	// Ours knows only TLS 1.3, and says so.
	mine := open_side(t, true, all)
	defer close_side(mine)
	g = talk(mine.side, mine.here, mine.all, {to = VERSION_12}, true)
	testing.expectf(t, g.server == .Protocol_Version && strings.contains(g.bad, "protocol version"), "ours and TLS 1.2: %v, %s", g.server, g.bad)
}

// The same with our client, which also looks at what OpenSSL as a server does.
@(test)
with_our_client :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	all := []tls.Certificate{papers.make_one(.P256, {"a.test"}), papers.make_one(.RSA, {"c.test"}), papers.make_one(.Ed25519, {"d.test"}), papers.make_one(.P384, {"e.test"})}
	defer for x in all { tls.delete_certificate(x) }
	for ours in ([]bool{true, false}) {
		if !ours && !there_is(t, all[0]) { continue }
		b := open_side(t, ours, all)
		defer close_side(b)
		wallet: tls13.Ticket
		for name, i in ([]string{"a.test", "c.test", "d.test", "e.test"}) { for resumed in ([]bool{false, true}) {
			mine: tls13.Config
			tls13.config_default(&mine)
			mine.protocols = PROTOCOLS
			if i == 1 { mine.shares = 0 }                    // it sends no key, so it is asked
			wallet.life = 1 << 40
			c: tls13.Conn
			testing.expect(t, tls13.connect(&c, &mine, name, context.allocator, NOW, &wallet))
			defer tls13.destroy(&c)
			s := b.side.accept(b.side, b.here, context.allocator, NOW)
			defer b.side.destroy(s)
			heard, answered: int
			for turn in 0 ..< 5 {
				for rest := c.out.data[:c.out.len]; true; { used, event, text := b.side.step(s, rest); rest = rest[used:]; if event == .Data { heard += len(text) }; if event == .More { break } }
				c.out.len = 0
				if s.open && answered == 0 && turn >= 1 { testing.expect(t, b.side.seal(s, make([]u8, 50_000, context.temp_allocator))) }
				for rest := s.out.data[:s.out.len]; true; { used, event, text := tls13.step(&c, rest); rest = rest[used:]; if event == .Data { answered += len(text) }; if event == .More { break } }
				s.out.len = 0
				if c.open && heard == 0 { testing.expect(t, tls13.seal(&c, make([]u8, 30_000, context.temp_allocator))) }
			}
			testing.expectf(t, heard > 0 && heard % 30_000 == 0 && answered == 50_000, "%s, ours: %v: %d and %d bytes, %v", name, ours, heard, answered, c.alert)
			testing.expectf(t, c.resumed == resumed, "%s, ours: %v: with a ticket: %v", name, ours, c.resumed)
			testing.expect_value(t, s.protocol, "http/1.1")
			if resumed { wallet.size = 0 }
		} }
	}
}

// Both sides count the same: 32 records in a row may bring nothing, whatever pieces they come in and whether they want an answer, and one more is too many.
@(test)
so_many_new_keys :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	all := []tls.Certificate{papers.make_one(.P256, {"a.test"})}
	defer for x in all { tls.delete_certificate(x) }
	for ours in ([]bool{true, false}) {
		if !ours && !there_is(t, all[0]) { continue }
		b := open_side(t, ours, all)
		defer close_side(b)
		for wanted in ([]bool{false, true}) { for piece in ([]int{1, 5, 27, 28, 100, 1 << 20}) { for many in ([]int{32, 33}) {
			mine: tls13.Config
			tls13.config_default(&mine)
			c: tls13.Conn
			testing.expect(t, tls13.connect(&c, &mine, "a.test", context.allocator, NOW))
			defer tls13.destroy(&c)
			s := b.side.accept(b.side, b.here, context.allocator, NOW)
			defer b.side.destroy(s)
			heard := 0
			over := false
			give :: proc(b: Both, s: ^tls.Session, c: ^tls13.Conn, piece: int, heard: ^int, over: ^bool) {
				for all := c.out.data[:c.out.len]; len(all) > 0; {
					n := min(piece, len(all))
					for rest := all[:n]; true; { used, event, text := b.side.step(s, rest); rest = rest[used:]; heard^ += len(text); if event == .Failed { over^ = true }; if event == .More { break } }
					all = all[n:]
				}
				c.out.len = 0
			}
			for _ in 0 ..< 3 {
				give(b, s, &c, 1 << 20, &heard, &over)
				for rest := s.out.data[:s.out.len]; true; { used, event, _ := tls13.step(&c, rest); rest = rest[used:]; if event == .More { break } }
				s.out.len = 0
			}
			for _ in 0 ..< 3 {
				for _ in 0 ..< many { testing.expect(t, tls13.update(&c, wanted)) }
				testing.expect(t, tls13.seal(&c, {'x'}))
			}
			give(b, s, &c, piece, &heard, &over)
			testing.expectf(t, over == (many == 33) && heard == (3 if many == 32 else 0), "ours: %v, wants some back: %v, pieces of %d: after %d in a row it is over: %v, and has heard %d bytes", ours, wanted, piece, many, over, heard)
		} } }
	}
}

// What stands in half a record cannot be known yet, and the server has to hear that it waits for the rest: a request has its time from the first byte. New
// keys are no request, and neither is the answer to them that OpenSSL still has in mind.
@(test)
half_a_record :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	all := []tls.Certificate{papers.make_one(.P256, {"a.test"})}
	defer for x in all { tls.delete_certificate(x) }
	for ours in ([]bool{true, false}) {
		if !ours && !there_is(t, all[0]) { continue }
		b := open_side(t, ours, all)
		defer close_side(b)
		mine: tls13.Config
		tls13.config_default(&mine)
		c: tls13.Conn
		testing.expect(t, tls13.connect(&c, &mine, "a.test", context.allocator, NOW))
		defer tls13.destroy(&c)
		s := b.side.accept(b.side, b.here, context.allocator, NOW)
		defer b.side.destroy(s)
		give :: proc(b: Both, s: ^tls.Session, data: []u8) -> (texts, others: int) {
			for rest := data; true; {
				used, event, text := b.side.step(s, rest)
				rest = rest[used:]
				if event == .Data { texts += len(text) } else if event == .Next { others += 1 } else { break }
			}
			return
		}
		for _ in 0 ..< 3 {
			give(b, s, buf.bytes(c.out)); c.out.len = 0
			for rest := buf.bytes(s.out); true; { used, event, _ := tls13.step(&c, rest); rest = rest[used:]; if event == .More { break } }
			s.out.len = 0
		}
		testing.expect(t, s.open && c.open && !s.partial)
		for wanted in ([]bool{false, true}) {
			testing.expect(t, tls13.update(&c, wanted))
			nothing, _ := give(b, s, buf.bytes(c.out)); c.out.len = 0
			testing.expectf(t, nothing == 0 && !s.partial, "ours: %v: new keys, and it waits for more", ours)
			for size in ([]int{1, 100}) {
				testing.expect(t, tls13.seal(&c, make([]u8, size, context.temp_allocator)))
				record := buf.bytes(c.out)
				for i in 0 ..< len(record) - 1 {
					n, more := give(b, s, record[i:][:1])
					testing.expectf(t, n == 0 && more == 0 && s.partial, "ours: %v: byte %d of %d: %d bytes, %d others, and it waits for more: %v", ours, i, len(record), n, more, s.partial)
				}
				texts, others := give(b, s, record[len(record) - 1:])
				testing.expectf(t, texts == size && others == 0 && !s.partial, "ours: %v: the last byte: %d bytes, %d others, and it waits for more: %v", ours, texts, others, s.partial)
				// And the end of one together with the beginning of the next one.
				c.out.len = 0
				testing.expect(t, tls13.seal(&c, {1, 2, 3}) && tls13.seal(&c, {4}))
				both := buf.bytes(c.out)
				texts, others = give(b, s, both[:len(both) - 5])
				testing.expectf(t, texts == 3 && s.partial, "ours: %v: one and a half: %d bytes, and it waits for more: %v", ours, texts, s.partial)
				texts, others = give(b, s, both[len(both) - 5:])
				testing.expectf(t, texts == 1 && !s.partial, "ours: %v: the other half: %d bytes, and it waits for more: %v", ours, texts, s.partial)
				c.out.len = 0
			}
		}
	}
}

// A client may ask for new keys whenever it likes. When it says nothing else, both sides take that for a while, and then it is enough: it costs the
// server more than the client, and OpenSSL answers each time at once. With a byte in between it goes on.
@(test)
new_keys_without_end :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	all := []tls.Certificate{papers.make_one(.P256, {"a.test"})}
	defer for x in all { tls.delete_certificate(x) }
	for ours in ([]bool{true, false}) {
		if !ours && !there_is(t, all[0]) { continue }
		b := open_side(t, ours, all)
		defer close_side(b)
		for wanted in ([]bool{false, true}) { for talks in ([]bool{false, true}) { for together in ([]bool{false, true}) {
			what := fmt.tprintf("ours: %v, wants some back: %v, says something in between: %v, all in one piece: %v", ours, wanted, talks, together)
			mine: tls13.Config
			tls13.config_default(&mine)
			c: tls13.Conn
			testing.expect(t, tls13.connect(&c, &mine, "a.test", context.allocator, NOW))
			defer tls13.destroy(&c)
			s := b.side.accept(b.side, b.here, context.allocator, NOW)
			defer b.side.destroy(s)
			Heard :: struct { bytes, records: int, over: bool }
			hear :: proc(b: Both, s: ^tls.Session, c: ^tls13.Conn) -> (h: Heard) {
				for rest := c.out.data[:c.out.len]; true; {
					used, event, text := b.side.step(s, rest)
					rest = rest[used:]
					h.records += 1
					if event == .Data { h.bytes += len(text) }
					if event == .Failed || event == .Closed { h.over = true }
					if event != .Data && event != .Next { break }
				}
				c.out.len = 0
				return
			}
			// answers gives the client what the server has said.
			answers :: proc(s: ^tls.Session, c: ^tls13.Conn) -> (n: int) {
				for rest := s.out.data[:s.out.len]; true; { used, event, text := tls13.step(c, rest); rest = rest[used:]; if event == .Data { n += len(text) }; if event != .Data && event != .Next { break } }
				s.out.len = 0
				return
			}
			for _ in 0 ..< 3 { hear(b, s, &c); answers(s, &c) }
			testing.expectf(t, s.open && c.open, "%s: no handshake", what)
			total, back, turns: int
			over := false
			most: u32
			for turn in 1 ..= 1000 {
				testing.expect(t, tls13.update(&c, wanted))
				if talks { testing.expect(t, tls13.seal(&c, {u8(turn)})) }
				if together && turn < 1000 { continue }
				h := hear(b, s, &c)
				total += h.bytes
				turns, most = turn, max(most, s.out.len)
				if h.over { over = true; break }
				if talks && !together { testing.expect(t, b.side.seal(s, {1})); back += answers(s, &c) }
			}
			if talks {
				testing.expectf(t, !over && total == 1000 && (together || back == 1000), "%s: it heard %d bytes and said %d, and is over: %v", what, total, back, over)
			} else {
				testing.expectf(t, over && total == 0 && (together || turns == 33) && most < 1500, "%s: over: %v, after %d, with %d bytes in the end", what, over, turns, most)
			}
			// Whoever goes on can still talk with it afterwards. A client gets tired of keys as well, so it hears those that came at once without the count.
			if talks && !together { testing.expect(t, b.side.seal(s, make([]u8, 40_000, context.temp_allocator))); testing.expectf(t, answers(s, &c) == 40_000, "%s: the last answer: %v", what, c.alert) }
		} } }
	}
}

// Files that are no good certificates, and why.
@(test)
papers_that_are_not_good :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a, r, other := papers.make_one(.P256, {"a.test"}), papers.make_one(.RSA, {"b.test"}), papers.make_one(.P256, {"a.test"})
	full := papers.make_one(.P256_In_Full, {"a.test"})
	defer { tls.delete_certificate(a); tls.delete_certificate(r); tls.delete_certificate(other); tls.delete_certificate(full) }
	both :: proc(x, y: []u8) -> []u8 { return transmute([]u8)strings.concatenate({string(x), string(y)}, context.temp_allocator) }
	ENCRYPTED := "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAAAAAAAAAAAAAAAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
	for ours in ([]bool{true, false}) {
		if !ours && !there_is(t, a) { continue }
		is :: proc(t: ^testing.T, ours: bool, what: string, x: tls.Certificate, want: tls.Error, loc := #caller_location) {
			side: ^tls.Side
			err: tls.Error
			if ours { side, err = tls13.server({certificates = {x}}) } else { side, err = openssl.server({certificates = {x}}) }
			testing.expectf(t, err == want, "%s, ours: %v: %v and not %v", what, ours, err, want, loc = loc)
			if side != nil { side.free(side) }
		}
		is(t, ours, "a good one", a, .None)
		is(t, ours, "a chain of two", {both(a.chain, r.chain), a.key}, .None)
		is(t, ours, "words before and behind it", {both(transmute([]u8)string("this is a certificate\n"), both(a.chain, transmute([]u8)string("\nand that was it\n"))), a.key}, .None)
		is(t, ours, "the key in the same file", {both(a.key, a.chain), both(a.chain, a.key)}, .None)
		is(t, ours, "the key of another one", {a.chain, r.key}, .Key_Does_Not_Fit)
		is(t, ours, "of the same kind", {other.chain, a.key}, .Key_Does_Not_Fit)
		is(t, ours, "an empty file", {nil, a.key}, .Bad_Certificate)
		is(t, ours, "words", {transmute([]u8)string("hello"), a.key}, .Bad_Certificate)
		is(t, ours, "half a file", {a.chain[:len(a.chain) / 2], a.key}, .Bad_Certificate)
		is(t, ours, "a chain, and half of the next one", {both(a.chain, r.chain[:len(r.chain) / 2]), a.key}, .Bad_Certificate)
		is(t, ours, "a certificate in which there is something else", {transmute([]u8)string("-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n"), a.key}, .Bad_Certificate)
		is(t, ours, "all the numbers of its curve instead of the name", full, .Bad_Certificate)
		is(t, ours, "no key", {a.chain, nil}, .Bad_Key)
		is(t, ours, "half a key", {a.chain, a.key[:len(a.key) / 2]}, .Bad_Key)
		is(t, ours, "a certificate instead of a key", {a.chain, a.chain}, .Bad_Key)
		is(t, ours, "a key with a password", {a.chain, transmute([]u8)ENCRYPTED}, .Bad_Key)
	}
}
_ :: runtime.nil_allocator
