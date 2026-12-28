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
