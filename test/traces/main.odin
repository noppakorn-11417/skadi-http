// What stays on the stack when a server has answered a hello, has read the Finished, has answered a request, and has changed its keys: every word of 8
// bytes that is part of a secret, as it is and as the hashes have it. The connection is lived through with the same random numbers again and again. The
// first time all secrets are written down, then nobody does that, and somebody looks at the stack below. The last time nobody clears the stack, to see
// how deep it was used: what clears it has to reach deeper.
//
//	odin run test/traces -o:speed -define:SKADI_WATCHED=true
package traces

import "base:intrinsics"
import "base:runtime"
import "core:fmt"
import "core:os"
import "../../buf"
import "../../crypt"
import "../../crypt/watched"
import "../../tls"
import "../../tls13"
import "../papers"

seed:  u64
names: map[u64]string
// Whoever clears the stack says where it would do that. Of all these places the one that reaches least deep counts.
leaves: bool
reach:  uintptr
fill :: proc(data: rawptr, b: []u8) { for &x in b { seed = seed * 6364136223846793005 + 1442695040888963407; x = u8(seed >> 33) } }

DEEP :: 24_000      // words of 8 bytes

// all_forms writes a word down as it is, as HMAC has it in its first block, and as SHA-2 has it, in words of 64 bits and of 32 bits.
all_forms :: proc(w: u64, what: string) {
	for pad, i in ([]u64{0, 0x3636363636363636, 0x5c5c5c5c5c5c5c5c}) {
		if i > 0 && w == 0 { continue }
		x := w ~ pad
		turned := intrinsics.byte_swap(x)
		name := fmt.aprintf("%s%q", "in HMAC, " if i > 0 else "", what)
		names[x], names[turned], names[turned << 32 | turned >> 32] = name, name, name
	}
}

overwrite :: #force_no_inline proc() { deep: [DEEP + 200]u64 = ---; for i in 0 ..< len(deep) { intrinsics.volatile_store(&deep[i], 1) } }

look :: #force_no_inline proc(what: string) -> (found: int) {
	deep: [DEEP]u64 = ---
	seen: [16]string
	n := 0
	for i in 0 ..< len(deep) {
		x := intrinsics.volatile_load(&deep[i])
		if x == 0 { continue }
		name, ok := names[x]
		if !ok { continue }
		found += 1
		known := false
		for s in seen[:n] { known |= s == name }
		if known || n == len(seen) { continue }
		seen[n] = name
		n += 1
		fmt.printfln("   %s: %s, %d bytes deep", what, name, (len(deep) - i) * 8)
	}
	return
}

// how_deep says where the deepest place is that somebody has written to since `overwrite`.
how_deep :: #force_no_inline proc() -> uintptr {
	deep: [DEEP]u64 = ---
	for i in 0 ..< len(deep) { if intrinsics.volatile_load(&deep[i]) != 1 { return uintptr(&deep[i]) } }
	return max(uintptr)
}

// forget leaves something there on purpose, to see that it is found.
forget :: #force_no_inline proc(x: u64) { deep: [500]u64 = ---; for i in 0 ..< len(deep) { intrinsics.volatile_store(&deep[i], x if i == 250 else 1) } }

tell :: proc(whom: proc "contextless" (b: []u8, what: string)) {
	when watched.ON {
		watched.secret = whom
		watched.burn = proc "contextless" (below: rawptr, n: int) -> bool { if n == CLEARED { reach = max(reach, uintptr(below)) }; return leaves && n == CLEARED }
	}
}
CLEARED :: 32 << 10

main :: proc() {
	when !watched.ON { fmt.eprintln("this needs -define:SKADI_WATCHED=true"); os.exit(2) }
	names[0x1234567812345678] = "one that was forgotten on purpose"
	overwrite()
	forget(0x1234567812345678)
	if look("a try") != 1 { fmt.println("this program does not find what is there"); os.exit(1) }
	left, told := 0, 0
	deepest, least := 0, max(int)
	for paper in ([]papers.Kind{.P256, .RSA}) { for group in ([]crypt.Group{.X25519, .P256, .X25519MLKEM768}) { for suite in ([]crypt.Suite{.AES_128, .AES_256, .CHACHA20}) { for ticket in ([]bool{false, true}) {
		if (suite != .AES_128 || paper != .P256) && group != .X25519 { continue }
		mine := papers.make_one(paper, {"localhost"})
		certificate: [1]tls13.Certificate
		assert(tls13.certificate_make(&certificate[0], mine.chain, mine.key) == .None)
		fmt.printfln("%v, %v, %v%s", paper, group, suite, ", with a ticket" if ticket else "")
		clear(&names)
		wallet: tls13.Ticket
		for again in 0 ..< 4 {
			// The first round is only there to get a ticket, the second one writes down, the third one looks, and the fourth one measures.
			if again == 0 && !ticket { continue }
			tell(nil)
			if again == 1 { tell(proc "contextless" (b: []u8, what: string) {
				context = runtime.default_context()
				if len(what) > 11 && what[9:11] == "iv" { return }       // that is no secret
				for i := 0; i + 8 <= len(b); i += 8 { all_forms(intrinsics.unaligned_load((^u64)(&b[i])), what) }
			}) }
			leaves, reach = again == 3, 0
			depth :: proc(deepest, least: ^int) {
				if !leaves || reach == 0 { return }
				at := how_deep()
				// `reach` is where the clearing would have ended, and it begins 32 KB above that.
				deepest^, least^ = max(deepest^, int(reach) + CLEARED - int(at)), min(least^, int(at) - int(reach))
				reach = 0
			}
			seed = 1
			ours, theirs: tls13.Config
			tls13.config_default(&ours); tls13.config_default(&theirs)
			ours.random.fill, theirs.random.fill = fill, fill
			ours.certificates, ours.groups, ours.suites, theirs.groups, theirs.suites = certificate[:], {group}, {suite}, {group}, {suite}
			ratchet: tls.Ratchet
			first := [32]u8{0 = 1, 1 = 2, 31 = 3}
			tls.ratchet_start(&ratchet, &first, 1000, 3600, tls13.out_of)
			ours.ratchet = &ratchet
			shown := wallet
			s, c := new(tls13.Conn), new(tls13.Conn)
			assert(tls13.accept(s, &ours, context.allocator, 1000) && tls13.connect(c, &theirs, "localhost", context.allocator, 1000, &shown))
			move :: proc(from, to: ^tls13.Conn) {
				b := make([]u8, from.out.len + tls.SLACK)
				copy(b, buf.bytes(from.out)); from.out.len = 0
				for rest := b[:len(b) - tls.SLACK]; true; { n, event, _ := tls13.step(to, rest); rest = rest[n:]; if event == .More { break } }
			}
			overwrite()
			move(c, s)
			depth(&deepest, &least)
			if again == 2 { left += look("after the hello") }
			move(s, c)
			overwrite()
			move(c, s)
			depth(&deepest, &least)
			if again == 2 { left += look("after the Finished") }
			assert(s.open && c.open)
			// And one request, with its answer.
			text := make([]u8, 1000)
			assert(tls13.seal(c, text))
			overwrite()
			move(c, s)
			assert(tls13.seal(s, text))
			if again == 2 { left += look("after a request") }
			move(s, c)
			// The client asks for new keys, and the server takes them with its next answer.
			assert(tls13.update(c, true))
			overwrite()
			move(c, s)
			depth(&deepest, &least)
			assert(s.owes)
			if again == 2 { left += look("after the client has asked for new keys") }
			overwrite()
			assert(tls13.seal(s, text) && !s.owes)
			depth(&deepest, &least)
			if again == 2 { left += look("after an answer with new keys") }
			move(s, c)
			if again == 0 { wallet = shown }
		}
		told += len(names)
	} } } }
	fmt.printfln("the stack is used %d bytes deep, and the last %d of %d that are cleared are to spare", deepest, least, CLEARED)
	fmt.printfln("%d words of secrets were looked for, and %d are left on the stack", told, left)
	if left > 0 || least < 1024 { os.exit(1) }
}
