package skadi_crypt_test

import "core:encoding/base64"
import corepem "core:encoding/pem"
import "core:fmt"
import "core:strings"
import "core:testing"
import "../../crypt/pem"

// lines is a block whose lines are as long as somebody likes.
@(private)
lines :: proc(data: []u8, width: int, end: string) -> string {
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&b, "-----BEGIN A THING-----%s", end)
	for text := base64.encode(data, allocator = context.temp_allocator); len(text) > 0; {
		n := min(width, len(text))
		fmt.sbprintf(&b, "%s%s", text[:n], end)
		text = text[n:]
	}
	fmt.sbprintf(&b, "-----END A THING-----%s", end)
	return strings.to_string(b)
}

@(test)
pem_with_any_lines :: proc(t: ^testing.T) {
	data: [300]u8
	for &x, i in data { x = u8(i * 167 + i >> 3) }
	for n in 1 ..= len(data) {
		for width in ([]int{64, 76, 1, 7, 1 << 20}) { for end in ([]string{"\n", "\r\n"}) {
			file := lines(data[:n], width, end)
			label, got, found := pem.next(&file)
			testing.expectf(t, found == .Block && label == "A THING" && string(got) == string(data[:n]), "%d bytes with lines of %d: %v", n, width, found)
			_, _, found = pem.next(&file)
			testing.expect(t, found == .Nothing, "there is only one")
		} }
		if n % 50 == 0 { free_all(context.temp_allocator) }
	}
	// What the core library writes, we read.
	theirs, _ := corepem.encode("X", data[:], allocator = context.temp_allocator)
	file := string(theirs)
	_, got, found := pem.next(&file)
	testing.expect(t, found == .Block && string(got) == string(data[:]))
	free_all(context.temp_allocator)
}

@(test)
pem_that_is_not_good :: proc(t: ^testing.T) {
	// Several blocks, with something between them, and a name in the middle of a line that begins nothing.
	file := "subject=/CN=a -----BEGIN no\n-----BEGIN A-----\nAAEC\n-----END A-----\nBag Attributes\n    x: 1\n-----BEGIN B-----\n/+==\n-----END B-----"
	a, x, one := pem.next(&file)
	b, y, two := pem.next(&file)
	_, _, three := pem.next(&file)
	testing.expect(t, a == "A" && one == .Block && string(x) == "\x00\x01\x02" && b == "B" && two == .Block && string(y) == "\xff" && three == .Nothing)
	Bad :: struct { what, text: string, found: pem.Found }
	for c in ([]Bad{
		{"nothing at all", "", .Nothing},
		{"only text", "hello\n", .Nothing},
		{"the file ends in the first line", "-----BEGIN A", .Not_Whole},
		{"it ends in the middle", "-----BEGIN A-----\nAAEC\nAA", .Not_Whole},
		{"it ends before the last name", "-----BEGIN A-----\nAAEC\n-----END ", .Not_Whole},
		{"another name at the end", "-----BEGIN A-----\nAAEC\n-----END B-----\n", .Not_Whole},
		{"nothing in it", "-----BEGIN A-----\n-----END A-----\n", .Not_Whole},
		{"one character is missing", "-----BEGIN A-----\nAAE\n-----END A-----\n", .Not_Whole},
		{"a key with a password", "-----BEGIN A-----\nProc-Type: 4,ENCRYPTED\n\nAAEC\n-----END A-----\n", .Not_Whole},
		{"a sign in the middle", "-----BEGIN A-----\nAA=C\n-----END A-----\n", .Not_Whole},
		{"three signs at the end", "-----BEGIN A-----\nA===\n-----END A-----\n", .Not_Whole},
		{"only signs", "-----BEGIN A-----\n====\n-----END A-----\n", .Not_Whole},
		{"a character that means nothing", "-----BEGIN A-----\nAA_C\n-----END A-----\n", .Not_Whole},
	}) {
		file = c.text
		_, _, found := pem.next(&file)
		testing.expectf(t, found == c.found, "%s: %v and not %v", c.what, found, c.found)
	}
	// All characters: only 64 of them stand for something.
	good := 0
	for i in 0 ..< 256 {
		file = fmt.tprintf("-----BEGIN A-----\nAAA%c\n-----END A-----\n", rune(i)) if i < 128 else strings.concatenate({"-----BEGIN A-----\nAAA", string([]u8{u8(i)}), "\n-----END A-----\n"}, context.temp_allocator)
		_, data, found := pem.next(&file)
		if found == .Block && len(data) == 3 { good += 1 }
	}
	testing.expect_value(t, good, 64)
	free_all(context.temp_allocator)
}
