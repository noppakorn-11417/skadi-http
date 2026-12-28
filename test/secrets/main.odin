// Does the time that a server takes depend on a secret? Every secret is marked as memory that nobody has written yet, and then the memory sanitizer
// says so at the first branch and at the first address that depends on one. It looks at the code after LLVM has done with it what it wants, and
// that is where such mistakes come from. ./run.sh does all of it, on Linux.
//
//	secrets                          says what there is
//	secrets <what> <folder>          a whole connection: the hello, the Finished, a request and its answer. The folder has the certificates
//	secrets <what> <folder> carry    the same after ./carry.pl. Then the key is a secret already in its file, and a mark that gets lost is a mistake
//	secrets !branch                  one of the mistakes that are made here on purpose, to see that they are noticed
package secrets

import "base:runtime"
import "core:c/libc"
import "core:crypto/_weierstrass"
import "core:fmt"
import "core:os"
import "core:strings"
import "../../buf"
import "../../crypt"
import "../../crypt/pem"
import "../../crypt/watched"
import "../../tls"
import "../../tls13"

foreign {
	__msan_poison      :: proc "c" (p: rawptr, n: uint) ---
	__msan_unpoison    :: proc "c" (p: rawptr, n: uint) ---
	__msan_test_shadow :: proc "c" (p: rawptr, n: uint) -> int ---       // where in it the first byte with a mark is, or -1
}
marked :: proc "contextless" (b: []u8) -> bool { return __msan_test_shadow(raw_data(b), uint(len(b))) >= 0 }
unmark :: proc "contextless" (b: []u8) { __msan_unpoison(raw_data(b), uint(len(b))) }
mark   :: proc "contextless" (b: []u8, what: string) {
	if !marked(b) { switch what {
	case "":                                                                                                                // marked here
	case "the secret half of our key", "the random bytes of ML-KEM", "the random number of a signature":                    // random numbers
	case "extract":                              // the first one is made of nothing, or of what was in a ticket, and that counts as known when it is open
	case: lose(what)
	} }
	__msan_poison(raw_data(b), uint(len(b)))
}
// Whatever comes out of a secret has a mark by itself. When it has none, somebody lost it on the way, and finding nothing means nothing.
strict: bool
lost: int
lose :: proc "contextless" (what: string) { if strict { context = runtime.default_context(); fmt.println("the mark got lost on the way to", what); lost += 1 } }

seed: u64
fill :: proc(data: rawptr, b: []u8) { for &x in b { seed = seed * 6364136223846793005 + 1442695040888963407; x = u8(seed >> 33) } }

// Only the server is looked at. A client of Odin's core does the other half, and nobody asks how long it takes.
ours :: proc(yes: bool) { when watched.ON { watched.secret, watched.public = mark if yes else nil, known if yes else nil } }
known :: proc "contextless" (b: []u8, sure: bool) { if sure && !marked(b) { lose("something that everybody may know") }; unmark(b) }

// move brings to the other side what one has to say. What is on the wire everybody can see.
move :: proc(from, to: ^tls13.Conn, server: bool) {
	b := make([]u8, from.out.len + tls.SLACK)
	unmark(buf.bytes(from.out))
	copy(b, buf.bytes(from.out)); from.out.len = 0
	ours(server)
	for rest := b[:len(b) - tls.SLACK]; true; { n, event, _ := tls13.step(to, rest); rest = rest[n:]; if event == .More { break } }
	ours(false)
}

// mark_the_key marks the characters of a file that are nothing but a secret number, four at a time because three bytes come out of four. Where the
// numbers begin and end everybody knows.
mark_the_key :: proc(file: []u8) {
	Part :: struct { tag: u8, from, to: int }
	inside :: proc(der: []u8, p: Part) -> (list: [dynamic]Part) {
		reserve(&list, 16)
		for at := p.from; at < p.to; {
			n, head := int(der[at + 1]), 2
			if n >= 0x80 { more := n & 0x7f; n = 0; for x in der[at + 2:][:more] { n = n << 8 | int(x) }; head += more }
			append(&list, Part{der[at], at + head, at + head + n})
			at += head + n
		}
		return
	}
	text := string(file)
	_, der, _ := pem.next(&text)
	key := inside(der, inside(der, {0, 0, len(der)})[0])[2]           // PKCS #8: a version, the algorithm, and the key in the form of the algorithm
	key = inside(der, key)[0]
	secrets := []Part{key}
	if key.tag == 0x30 { all := inside(der, key); secrets = all[1:2] if len(all) < 9 else all[3:9] }
	found := make([dynamic]int, 0, len(file))
	for s in secrets {
		// How long the numbers of an RSA key are is no secret, and it is counted from their first bytes.
		first, last := (s.from + (2 if len(secrets) > 1 else 0) + 2) / 3 * 4, s.to / 3 * 4
		n := 0
		for at := strings.index_byte(string(file), '\n') + 1; n < last; at += 1 {
			if file[at] == '\n' { continue }
			if n >= first { append(&found, at) }
			n += 1
		}
	}
	for at in found { mark(file[at:][:1], "") }
}

connection :: proc(folder, paper: string, group: crypt.Group, suite: crypt.Suite, ticket, carry: bool) {
	// With libc, because the sanitizer does not see what the kernel writes when somebody calls it without that.
	read :: proc(path: string) -> []u8 { b := make([]u8, 8 << 10); f := libc.fopen(strings.clone_to_cstring(path), "r"); return b[:libc.fread(raw_data(b), 1, len(b), f)] }
	chain, key := read(fmt.tprintf("%s/%s.pem", folder, paper)), read(fmt.tprintf("%s/%s.key", folder, paper))
	certificate: [1]tls13.Certificate
	if carry { mark_the_key(key); ours(true) }
	bad := tls13.certificate_make(&certificate[0], chain, key, {fill = fill})
	ours(false)
	if bad != .None { fmt.println("the certificate is not good:", bad); os.exit(3) }
	bytes :: proc(p: ^$T) -> []u8 { return ([^]u8)(p)[:size_of(T)] }
	k := &certificate[0].key
	if !carry { #partial switch k.scheme {
	case .ECDSA_P256: mark(bytes(&k.ec._impl.(_weierstrass.Scalar_p256r1)), "")
	case .ECDSA_P384: mark(bytes(&k.ec._impl.(_weierstrass.Scalar_p384r1)), "")
	case .ED25519:    mark(k.ed._b[:], ""); mark(bytes(&k.ed._s), ""); mark(k.ed._hdigest2[:], "")
	// How long these numbers are is no secret, and it is counted from their first bytes.
	case .RSA_PSS:    for f in ([]^type_of(k.rsa._p){&k.rsa._p, &k.rsa._q, &k.rsa._dp, &k.rsa._dq, &k.rsa._iq}) { mark(f.v[2:], "") }
	} }
	strict = carry
	wallet: tls13.Ticket
	for again in 0 ..< (2 if ticket else 1) {
		us, them: tls13.Config
		tls13.config_default(&us); tls13.config_default(&them)
		us.random.fill, them.random.fill = fill, fill
		us.certificates, us.groups, us.suites, them.groups, them.suites = certificate[:], {group}, {suite}, {group}, {suite}
		ratchet: tls.Ratchet
		first := [32]u8{0 = 1, 1 = 2, 31 = 3}
		ours(true)
		mark(first[:], "")
		tls.ratchet_start(&ratchet, &first, 1000, 3600, tls13.out_of)
		ours(false)
		us.ratchet = &ratchet
		s, c := new(tls13.Conn), new(tls13.Conn)
		assert(tls13.accept(s, &us, context.allocator, 1000) && tls13.connect(c, &them, "localhost", context.allocator, 1000, &wallet))
		move(c, s, true)
		move(s, c, false)
		move(c, s, true)
		move(s, c, false)
		assert(s.open && c.open && s.resumed == (again == 1))
		// A request and its answer, once with new keys in between.
		text: [1000]u8
		for i in 0 ..< 2 {
			assert(tls13.seal(c, text[:]))
			move(c, s, true)
			ours(true)
			mark(text[:], "")
			assert(tls13.seal(s, text[:]))
			if i == 0 { assert(tls13.update(s, false)) }
			ours(false)
			unmark(text[:])
			move(s, c, false)
		}
		if !marked(bytes(&s.tx)) || !marked(bytes(&s.rx)) || !marked(bytes(&ratchet.keys)) { lose("the keys") }
	}
	if lost > 0 { os.exit(3) }
}

table: [256]u8

main :: proc() {
	when !watched.ON { fmt.eprintln("this needs -define:SKADI_WATCHED=true"); os.exit(2) }
	name := os.args[1] if len(os.args) > 1 else ""
	secret := []u8{u8(len(name)), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	for &x, i in table { x = u8(i * i + len(os.args)) }      // so that LLVM does not know what is in it
	out: u8
	switch name {
	case "!branch": mark(secret, ""); if secret[0] > 7 { fmt.println("more") } else { fmt.println("less") }
	case "!table":  mark(secret, ""); out = table[secret[0]]
	case "!carry":  mark(secret, ""); if (u32(secret[1]) - 1) >> 31 == 1 { fmt.println("zero") } else { fmt.println("not zero") }
	case "!early":  mark(secret, ""); for x, i in secret { if x != table[i] { out = u8(i); break } }        // a tag that is compared in the usual way
	}
	if name != "" && name[0] == '!' { unmark(([^]u8)(&out)[:1]); fmt.println("done", out); return }
	for paper in ([]string{"p256", "p384", "ed25519", "rsa"}) { for group in ([]crypt.Group{.X25519, .P256, .X25519MLKEM768}) { for suite in ([]crypt.Suite{.AES_128, .AES_256, .CHACHA20}) { for ticket in ([]bool{false, true}) {
		if (paper != "p256" || suite == .CHACHA20) && (group != .X25519 || ticket) || paper != "p256" && suite != .AES_128 { continue }
		what := strings.to_lower(fmt.tprintf("%s-%v-%v%s", paper, group, suite, "-ticket" if ticket else ""))
		if name == "" { fmt.println(what) }
		if name == what { connection(os.args[2], paper, group, suite, ticket, len(os.args) > 3); fmt.println("done"); return }
	} } } }
	if name != "" { fmt.println("there is no", name); os.exit(2) }
}
