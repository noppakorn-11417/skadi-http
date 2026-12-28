// package skadi_pem finds what is in a PEM file. core:encoding/pem keeps to the strict grammar of RFC 7468, where a line has 64 characters. There are
// files with other lines, and OpenSSL reads them, so we do too. A key is in here as well, so no character of a block decides where we look or what we do
// next, but for the white space.
package skadi_pem

import "base:intrinsics"
import "core:strings"
import "../watched"

Found :: enum u8 {
	Block,
	Nothing,         // no more of them
	Not_Whole,       // the file ends in the middle, or there is something in it that does not belong there
	No_Memory,
}

// next gives the next block of a file, and lets the file go on behind it. What stands between the blocks does not matter. The data lies in memory of
// `allocator`, and whoever has read a key there wipes it.
next :: proc(file: ^string, allocator := context.temp_allocator) -> (label: string, data: []u8, found: Found) {
	BEGIN, END, LINE :: "-----BEGIN ", "-----END ", "-----"
	text := file^
	for {
		at := strings.index(text, BEGIN)
		if at < 0 { file^ = ""; return "", nil, .Nothing }
		first := at == 0 || text[at - 1] == '\n'
		text = text[at + len(BEGIN):]
		if first { break }
	}
	found = .Not_Whole
	name := strings.index(text, LINE)
	if name < 0 { return }
	label, text = text[:name], text[name + len(LINE):]
	size := 0
	for size < len(text) && !watched.is_right(text[size] == '-') { size += 1 }              // no character of a block is one
	if !strings.has_prefix(text[size:], END) { return }
	body, rest := text[:size], text[size + len(END):]
	if !strings.has_prefix(rest, label) || !strings.has_prefix(rest[len(label):], LINE) { return }
	file^ = rest[len(label) + len(LINE):]
	room, err := make([]u8, size, allocator)
	if err != nil { return label, nil, .No_Memory }
	n := 0
	for c in transmute([]u8)body {
		x := i32(c)
		room[n] = c
		n += 0 if watched.is_right((between(x, '\t', '\r') | between(x, ' ', ' ')) != 0) else 1
	}
	// The last one or two characters only say that there is one byte less, or two.
	less := 0
	if n > 0 && n & 3 == 0 { for less < 2 && watched.is_right(room[n - 1 - less] == '=') { room[n - 1 - less] = 'A'; less += 1 } }
	wrong: u32
	for i := 0; i + 4 <= n; i += 4 {
		bits: u32
		for c in room[i:][:4] { v, known := six_bits(c); bits = bits << 6 | v; wrong |= ~known }
		p := room[i / 4 * 3:]
		p[0], p[1], p[2] = u8(bits >> 16), u8(bits >> 8), u8(bits)
	}
	if n == 0 || n & 3 != 0 || watched.is_right(wrong != 0) { return label, room, .Not_Whole }
	n = n / 4 * 3 - less
	intrinsics.mem_zero_volatile(raw_data(room[n:]), len(room) - n)
	return label, room[:n], .Block
}

// between is all ones when x is one of these, and otherwise 0.
@(private)
between :: #force_inline proc "contextless" (x, lo, hi: i32) -> i32 { return ((lo - 1 - x) & (x - hi - 1)) >> 8 }

// six_bits is what a character stands for. `known` is all ones when it stands for something, and otherwise 0.
@(private)
six_bits :: #force_inline proc "contextless" (c: u8) -> (v, known: u32) {
	x := i32(c)
	large, small, digit, plus, slash := between(x, 'A', 'Z'), between(x, 'a', 'z'), between(x, '0', '9'), between(x, '+', '+'), between(x, '/', '/')
	return u32(large & (x - 'A') | small & (x - 'a' + 26) | digit & (x - '0' + 52) | plus & 62 | slash & 63), u32(large | small | digit | plus | slash)
}
