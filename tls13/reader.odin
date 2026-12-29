package skadi_tls13

// Reader takes numbers and lists from the start of a text. When there is too little, `bad` stays true and all is empty.
Reader :: struct { b: []u8, bad: bool }

@(private)
take :: proc(r: ^Reader, n: int) -> []u8 {
	if n > len(r.b) { r.bad = true; r.b = nil; return nil }
	b := r.b[:n]
	r.b = r.b[n:]
	return b
}
@(private)
number :: proc(r: ^Reader, n: int) -> (v: int) {
	for x in take(r, n) { v = v << 8 | int(x) }
	return
}
@(private)
list :: proc(r: ^Reader, n: int) -> []u8 { return take(r, number(r, n)) }

// entries goes through a list of lists. Each has some bytes before it, `n` bytes that say how long it is, and some bytes behind it. It gives how many there
// are, or -1 when one is not whole or has less in it than the least.
@(private)
entries :: proc(b: []u8, before, n, least, behind: int) -> (count: int) {
	for r := (Reader{b = b}); len(r.b) > 0; count += 1 {
		take(&r, before)
		if size := len(list(&r, n)); size < least { return -1 }
		take(&r, behind)
		if r.bad { return -1 }
	}
	return
}

// all_of is a list that has to be the whole text.
@(private)
all_of :: proc(b: []u8, n: int) -> (l: []u8, ok: bool) {
	r := Reader{b = b}
	l = list(&r, n)
	return l, !r.bad && len(r.b) == 0
}

@(private)
has16 :: proc(b: []u8, v: int) -> bool {
	for i := 0; i + 1 < len(b); i += 2 { if int(b[i]) << 8 | int(b[i + 1]) == v { return true } }
	return false
}
