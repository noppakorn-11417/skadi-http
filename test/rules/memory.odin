package main

import "base:intrinsics"
import "base:runtime"
import "core:fmt"
import "core:mem"
import "../../crypt/pretended"
import tls "../../tls13"

// Every piece of memory that a server asks for is refused once. Then the connection fails and nothing else does: nothing is
// lost, nothing is given back twice, and no secret is left in what is given back. The secrets that are left on the stack are
// looked for as well.

Purse :: struct { asked, refuse, live: int, sizes: map[rawptr]int, broken: string }
secrets: map[u64]bool

purse_proc :: proc(data: rawptr, mode: runtime.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]u8, runtime.Allocator_Error) {
	p := (^Purse)(data)
	give_back :: proc(p: ^Purse, old: rawptr) {
		if old == nil { return }
		n, known := p.sizes[old]
		if !known { p.broken = "memory is given back that nobody has taken"; return }
		for x in ([^]u64)(old)[:n / 8] { if x != 0 && secrets[x] { p.broken = "memory is given back with a secret in it" } }
		delete_key(&p.sizes, old)
		p.live -= 1
		mem.set(old, 0xdd, n)
		free(old, runtime.heap_allocator())
	}
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		if size == 0 { give_back(p, old); return nil, nil }
		p.asked += 1
		if p.asked == p.refuse { return nil, .Out_Of_Memory }
		b, _ := mem.alloc_bytes(size, 16, runtime.heap_allocator())
		if mode != .Alloc && mode != .Resize { mem.set(raw_data(b), 0xaa, size) }
		p.sizes[raw_data(b)] = size
		p.live += 1
		if old != nil { copy(b, ([^]u8)(old)[:min(size, old_size)]); give_back(p, old) }
		return b, nil
	case .Free: give_back(p, old)
	}
	return nil, nil
}

// one_life is a connection with everything that a server can be asked for. It says whether it went through, and if not,
// whether the server has said so.
one_life :: proc(p: ^Pair, purse: ^Purse, kind: int) -> (ok, said: bool) {
	p.server, p.client = new(tls.Conn), new(tls.Conn)
	server := runtime.Allocator{purse_proc, purse}
	defer { tls.destroy(p.server); tls.destroy(p.client) }
	accepted := tls.accept(p.server, &p.cfg, server, p.now)
	assert(tls.connect(p.client, &p.mine, "a.test", context.allocator, p.now, &p.wallet))
	if !accepted { return false, true }
	if kind == 3 {
		// The hello comes in pieces, so the server has to keep it.
		msg := make([]u8, len(p.client.hand.mine.hello)); copy(msg, p.client.hand.mine.hello[:])
		empty(p.client)
		for i := 0; i < len(msg); i += 50 { to_server(p, record(22, msg[i:min(i + 50, len(msg))])) }
	}
	go_on(p)
	if p.failed || p.server.state != .Open { return false, p.failed }
	big := make([]u8, 40_000); defer delete(big)
	if tls.update(p.client, true) { _ = tls.seal(p.client, big) }
	go_on(p)
	if p.failed || !tls.seal(p.server, big) || !tls.update(p.server, false) || !tls.seal(p.server, big[:3]) { return false, true }
	go_on(p)
	tls.close(p.client)
	go_on(p)
	tls.close(p.server)
	return !p.failed && len(p.heard) == 40_000 && len(p.answers) == 40_003, p.failed
}

memory :: proc() -> (good, total: int) {
	pretended.watch.secret = proc(data: rawptr, first: u64, what: string) { secrets[first] = true }
	for kind in 0 ..< 6 {
		tried := 0
		for refuse := 0; ; refuse += 1 {
			seed = 1
			clear(&secrets)
			p := pair_make()
			switch kind {
			case 1: p.cfg.groups = ONLY_P256                       // asked again
			case 2: first(p); clear(&secrets)                      // with a ticket
			case 3: p.cfg.certificates = certificates[1:]          // more than one record of certificates
			case 4: p.cut = .Anywhere                              // records that are not whole
			case 5: p.cut = .Bytes
			}
			purse := Purse{refuse = refuse}
			ok, said := one_life(p, &purse, kind)
			total += 1
			tried += 1
			switch {
			case purse.broken != "": fmt.printfln("memory, connection %d, refused %d: %s", kind, refuse, purse.broken)
			case purse.live != 0: fmt.printfln("memory, connection %d, refused %d: %d pieces are lost", kind, refuse, purse.live)
			case ok != (refuse == 0 || refuse > purse.asked) && !tickets_only(p, refuse): fmt.printfln("memory, connection %d, refused %d of %d: it went through: %v", kind, refuse, purse.asked, ok)
			case !ok && !said: fmt.printfln("memory, connection %d, refused %d of %d: something is missing, and the server says nothing", kind, refuse, purse.asked)
			case: good += 1
			}
			if refuse > purse.asked { break }
		}
		if tried < 5 { fmt.println("memory: too little was asked for"); total += 1 }
	}
	pretended.watch = {}
	return
}

// A server that has no memory for tickets goes on without them.
tickets_only :: proc(p: ^Pair, refuse: int) -> bool { return p.wallet.count == 0 }

// stack: which secrets stay on the stack when the server has answered a hello, and when it has read the Finished. The same
// connection is lived through twice: once to learn all secrets, and once without anybody who writes them down. The iv of a key
// does not count: it only makes nonces out of numbers, and nobody can read or forge anything with it alone.
stack :: proc() -> (good, total: int) {
	@(static) names: map[u64]string
	for ticket in 0 ..< 2 { for again in 0 ..< 2 {
		pretended.watch.secret = nil
		if again == 0 { clear(&secrets); pretended.watch.secret = proc(data: rawptr, first: u64, what: string) { if len(what) > 11 && what[9:11] == "iv" { return }; secrets[first] = true; names[first] = fmt.aprintf("%q", what) } }
		seed = 1
		p := pair_make()
		if ticket == 1 { first(p) }
		begin(p); send_out(p)
		look :: proc(what: string) -> int {
			deep: [4096]u64 = ---
			n := 0
			for i in 0 ..< len(deep) {
				x := intrinsics.volatile_load(&deep[i])
				if x == 0 || !secrets[x] { continue }
				n += 1
				fmt.printfln("stack: %s, %s lies %d bytes deep", what, names[x], (len(deep) - i) * 8)
			}
			return n
		}
		burn()
		server_reads(p)
		if again == 1 { total += 1; if look("after the hello") == 0 { good += 1 } }
		client_reads(p); send_out(p)
		burn()
		server_reads(p)
		if again == 1 { total += 1; if look("after the Finished") == 0 { good += 1 } }
	} }
	return
}

// burn fills the stack below with ones, so that nothing is found that was there before.
burn :: #force_no_inline proc() { deep: [4200]u64 = ---; for i in 0 ..< len(deep) { intrinsics.volatile_store(&deep[i], 1) } }
