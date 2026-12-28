#+build linux
// Does the way through the machine code depend on a secret? ../secrets looks at the code before LLVM has chosen the instructions, and what LLVM does last
// can still make a jump out of a choice. So here everything that a server does with a secret runs one instruction after the other, seven times with other
// secrets and the same of everything else, and it has to go the same way each time. A division takes longer with other numbers, so these have to be the
// same as well.
//
//	odin run test/steps -o:speed [-- <name>]
//
// When it goes another way, it says behind which address. With -debug, `addr2line -ife <program> <address>` says where that is.
package steps

import "base:intrinsics"
import secec "core:crypto/_weierstrass"
import "core:encoding/base64"
import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sys/linux"
import "../../crypt"
import "../../crypt/p256"
import "../../crypt/pem"

NAMES := []string{"!branch", "!early", "!division", "X25519", "P-256", "X25519MLKEM768", "a signature", "AES-128", "AES-256", "ChaCha20", "SHA-256", "SHA-384", "a tag", "a key file"}

// All that is the same in each run.
theirs: [3][crypt.MOST_SHARE]u8
table:  [256]u8

seed: u64
fill :: proc(data: rawptr, b: []u8) { for &x in b { seed = seed * 6364136223846793005 + 1442695040888963407; x = u8(seed >> 33) } }

// Three mistakes. They read in a way that the compiler has to do as it is written, or it takes them out from between the marks, or away altogether.
read    :: intrinsics.volatile_load
above   :: #force_no_inline proc(secret, other: ^u8) -> u8 { return read(other) * 3 if read(secret) > 127 else 0 }
early   :: #force_no_inline proc(a, b: [^]u8) -> bool { for i in 0 ..< 16 { if read(&a[i]) != read(&b[i]) { return false } }; return true }
divided :: #force_no_inline proc(secret, other: ^u8) -> u8 { return u8((u32(read(secret)) << 9 + 1664) / u32(read(other) | 1)) }      // as in KyberSlash

// run does one of them. Only what is between the two marks counts.
run :: #force_no_inline proc(name: string, secret: u64) {
	out: [2000]u8
	b: [64]u8
	seed = secret; fill(nil, b[:])
	mark :: intrinsics.debug_trap
	tls :: proc(suite: crypt.Suite, b: ^[64]u8, out: ^[2000]u8) {
		k: crypt.Key
		iv: [12]u8
		more: [5]u8
		tag: [16]u8
		mark()
		crypt.key_set(&k, suite, b[:crypt.key_size(suite)])
		for size in ([]int{1, 90, 1000, 1999}) { crypt.seal(&k, &iv, more[:], out[:size], tag[:]); assert(crypt.open(&k, &iv, more[:], out[:size], tag[:])) }
		mark()
	}
	hashes :: proc(suite: crypt.Suite, b: ^[64]u8, out: ^[2000]u8) {
		n := crypt.hash_size(suite)
		mark()
		crypt.extract(suite, b[:n], out[:200], out[:n]); crypt.expand(suite, b[:n], transmute([]u8)string("for whom it is"), out[:n]); crypt.mac(suite, b[:n], out[:100], out[:n])
		mark()
	}
	agree :: proc(g: crypt.Group, theirs: []u8, out: ^[2000]u8) {
		mark()
		n, m, ok := crypt.agree(g, theirs, {fill = fill}, out[:1200], out[1200:])
		mark()
		assert(ok && n > 0 && m > 0)
	}
	switch name {
	case "!branch":   mark(); out[0] = above(&b[0], &table[3]); mark()
	case "!early":    copy(out[:], b[:16]); out[secret % 13 + 1] ~= 1; mark(); same := early(raw_data(b[:]), raw_data(out[:])); mark(); assert(!same)
	case "!division": mark(); out[0] = divided(&b[0], &table[13]); mark()
	case "X25519":         agree(.X25519, theirs[0][:32], &out)
	case "P-256":          agree(.P256, theirs[1][:65], &out)
	case "X25519MLKEM768": agree(.X25519MLKEM768, theirs[2][:1216], &out)
	case "a signature":
		key: secec.Scalar_p256r1
		_ = secec.sc_set_bytes(&key, b[:32])
		chance: [48]u8
		fill(nil, chance[:])
		mark(); ok := p256.sign(&key, table[:32], &chance, (^[64]u8)(&out)); mark()
		assert(ok)
	case "AES-128":  tls(.AES_128, &b, &out)
	case "AES-256":  tls(.AES_256, &b, &out)
	case "ChaCha20": tls(.CHACHA20, &b, &out)
	case "SHA-256":  hashes(.AES_128, &b, &out)
	case "SHA-384":  hashes(.AES_256, &b, &out)
	case "a tag":    copy(out[:], b[:16]); out[secret % 16] ~= 1; mark(); same := crypt.same(b[:16], out[:16]); mark(); assert(!same)
	case "a key file":
		text := strings.concatenate({"-----BEGIN PRIVATE KEY-----\n", base64.encode(b[:]), "\n-----END PRIVATE KEY-----\n"})
		mark(); _, data, found := pem.next(&text); mark()
		assert(found == .Block && len(data) == 64)
	case: fmt.eprintln("there is no", name); os.exit(2)
	}
	table[0] = out[0]
}

where_we_are :: proc(regs: ^linux.User_Regs) -> ^uint { when ODIN_ARCH == .amd64 { return &regs.rip } else { return &regs.pc } }
is_mark      :: proc(at: uint) -> bool { when ODIN_ARCH == .amd64 { return (^u8)(uintptr(at))^ == 0xcc } else { return (^u32)(uintptr(at))^ & 0xffe0001f == 0xd4200000 } }
// divides says whether this is a division, and gives the numbers. On x86 a number that is still in memory is left out.
divides :: proc(at: uint, regs: ^linux.User_Regs) -> (a, b: uint, yes: bool) {
	when ODIN_ARCH == .amd64 {
		code := ([^]u8)(uintptr(at))
		for code[0] == 0x66 || code[0] & 0xf0 == 0x40 { code = code[1:] }
		return regs.rax, regs.rdx, (code[0] == 0xf6 || code[0] == 0xf7) && code[1] >> 3 & 7 >= 6
	} else {
		word := (^u32)(uintptr(at))^
		if word & 0x7fe0f800 != 0x1ac00800 { return }
		n, m := word >> 5 & 31, word >> 16 & 31
		return regs.regs[n] if n < 31 else 0, regs.regs[m] if m < 31 else 0, true
	}
}

// follow goes through one run with a child of this process, where everything lies at the same addresses, and writes the way down, or compares it.
follow :: proc(name: string, secret: u64, way: ^[dynamic]u32, base: uint) -> (steps, divisions, other: int) {
	other = -1
	pid, _ := linux.fork()
	if pid == 0 { linux.ptrace(linux.PTRACE_TRACEME); run(name, secret); linux.exit_group(0) }
	regs: linux.User_Regs
	io := linux.IO_Vec{([^]u8)(&regs), size_of(regs)}
	compare := len(way) > 0
	place := 0                        // before the first mark, between them, behind them
	for {
		status: u32
		linux.waitpid(pid, &status, {}, nil)
		if linux.WIFEXITED(status) || linux.WIFSIGNALED(status) {
			if status != 0 || place != 2 { fmt.println("WRONG ", name, "ends with", status); linux.exit_group(1) }
			break
		}
		if linux.WSTOPSIG(status) != 5 { linux.ptrace(linux.PTRACE_CONT, pid, linux.Signal(linux.WSTOPSIG(status))); continue }
		linux.ptrace(linux.PTRACE_GETREGSET, pid, .NT_PRSTATUS, &io)
		at := where_we_are(&regs)
		if place == 1 && !is_mark(at^) {
			here := u32(at^ - base)
			if a, b, yes := divides(at^, &regs); yes { divisions += 1; here ~= u32((u64(a) * 0x9e3779b97f4a7c15 ~ u64(b)) * 0xff51afd7ed558ccd >> 32) }
			if !compare { append(way, here) } else if other < 0 && (steps >= len(way) || way[steps] != here) { other = steps }
			steps += 1
			linux.ptrace(linux.PTRACE_SINGLESTEP, pid, linux.Signal(0))
			continue
		}
		place += int(place < 2)
		// ARM stops at a mark, and x86 behind it.
		if ODIN_ARCH != .amd64 && is_mark(at^) { at^ += 4; linux.ptrace(linux.PTRACE_SETREGSET, pid, .NT_PRSTATUS, &io) }
		if place == 1 { linux.ptrace(linux.PTRACE_SINGLESTEP, pid, linux.Signal(0)) } else { linux.ptrace(linux.PTRACE_CONT, pid, linux.Signal(0)) }
	}
	if compare && other < 0 && steps != len(way) { other = steps }
	return
}

// stay_here keeps this process and its children on one processor. They wait for each other all the time, and to wake another processor takes longer.
stay_here :: proc(which: int) {
	may, one: [16]u64
	linux.sched_getaffinity(0, size_of(may), &may)
	many := 0
	for w in may { many += int(intrinsics.count_ones(w)) }
	left := which % max(many, 1)
	for i in 0 ..< 1024 { if may[i / 64] >> uint(i % 64) & 1 == 1 { if left == 0 { one[i / 64] = 1 << uint(i % 64); break }; left -= 1 } }
	linux.sched_setaffinity(0, size_of(one), &one)
}

// one looks at one name, and says 0 when it is as it has to be.
one :: proc(name: string, base: uint) -> i32 {
	way: [dynamic]u32
	steps, divisions, _ := follow(name, 101, &way, base)
	others, behind := 0, 0
	for i in 1 ..< 7 { if _, _, other := follow(name, 101 + u64(i), &way, base); other >= 0 { others += 1; behind = other } }
	right := others == 0
	planted := name[0] == '!'
	text := fmt.tprintf("%-6s %-15s %8d instructions, %d of them divisions, and %d of 6 other secrets go another way", "ok" if right != planted else "WRONG", name, steps, divisions, others)
	if others > 0 { text = fmt.tprintf("%s, the last one behind 0x%x", text, way[max(behind - 1, 0)]) }
	fmt.println(text)
	return i32(right == planted)
}

main :: proc() {
	for &t, i in table { t = u8(i * i + len(os.args)) }
	for g, i in ([]crypt.Group{.X25519, .P256, .X25519MLKEM768}) { o: crypt.Offer; seed = 7; if _, ok := crypt.offer(&o, g, {fill = fill}, theirs[i][:]); !ok { fmt.println("no key for", g); os.exit(1) } }
	maps, _ := os.read_entire_file("/proc/self/maps", context.allocator)
	base, _ := strconv.parse_uint(string(maps)[:strings.index_byte(string(maps), '-')], 16)
	pids: [dynamic]linux.Pid
	for name in NAMES {
		if len(os.args) > 1 && os.args[1] != name { continue }
		pid, _ := linux.fork()
		if pid == 0 { stay_here(len(pids)); linux.exit_group(one(name, base)) }
		append(&pids, pid)
	}
	bad: u32
	for pid in pids { status: u32; linux.waitpid(pid, &status, {}, nil); bad |= status }
	fmt.println("every secret goes the same way" if bad == 0 else "something is wrong")
	os.exit(int(bad != 0))
}
