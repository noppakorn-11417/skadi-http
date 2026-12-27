// A second parser, written on its own for an earlier server. ../cuts asks both, and they have to agree about whatever this one knows.
package scalar

import "base:intrinsics"
import "core:simd"

// What a request says, in the bytes where the kernel put them. Nothing is copied, and a header is looked up by going
// through them: a request has five or ten, and the ones that HTTP itself needs are found while they are read.
Request :: struct {
	method, path, query: string,
	body:      []u8,
	headers:   [MAX_HEADERS]Header,
	count:     int,
	minor:     u8,   // of HTTP/1.x
	close:     bool, // nothing more comes on this connection
	wanted:    int,  // so many bytes this request has at least, when it is not whole yet
}

Header :: struct { name, value: string }

MAX_HEADERS :: 100
MAX_HEAD    :: 16 << 10
MAX_BODY    :: 1 << 20

// parse reads the request at the start of `data`. `size` is how many bytes it has, 0 when there have to be more.
// A status says that it cannot be answered. What is checked is what RFC 9110 and 9112 say, no obs-fold,
// no bare CR or LF, one Host that can be a name, one Content-Length or `chunked`, and not both.
parse :: proc(r: ^Request, data: []u8) -> (size: int, status: int) #no_bounds_check {
	n, i := len(data), 0
	if n >= 2 && data[0] == '\r' && data[1] == '\n' { i = 2 }

	from := i
	for i < n && TOKEN[data[i]] { i += 1 }
	if i == n { return 0, 400 if i - from > 32 else 0 }
	if data[i] != ' ' || i == from { return 0, 400 }
	r.method = string(data[from:i])
	i += 1

	from = i
	question := -1
	for i < n && VISIBLE[data[i]] {
		if data[i] == '?' && question < 0 { question = i }
		i += 1
	}
	if i == n { return 0, 414 if n > MAX_HEAD else 0 }
	if data[i] != ' ' || i == from { return 0, 400 }
	if question >= 0 {
		r.path, r.query = string(data[from:question]), string(data[question + 1:i])
	} else {
		r.path, r.query = string(data[from:i]), ""
	}
	i += 1

	if n - i < 10 { return 0, 0 }
	switch intrinsics.unaligned_load((^u64)(&data[i])) {
	case HTTP_1_1: r.minor = 1
	case HTTP_1_0: r.minor = 0
	case:
		digit :: proc(c: u8) -> bool { return c >= '0' && c <= '9' }
		return 0, 505 if string(data[i:][:5]) == "HTTP/" && digit(data[i + 5]) && data[i + 6] == '.' && digit(data[i + 7]) && data[i + 8] == '\r' && data[i + 9] == '\n' else 400
	}
	if data[i + 8] != '\r' || data[i + 9] != '\n' { return 0, 400 }
	i += 10

	r.count, r.wanted = 0, 0
	hosts, lengths, codings, length := 0, 0, 0, 0
	r.close = r.minor == 0
	for {
		if i + 1 >= n { return 0, 431 if n > MAX_HEAD else 0 }
		if data[i] == '\r' {
			if data[i + 1] != '\n' { return 0, 400 }
			i += 2
			break
		}
		from = i
		for i < n && TOKEN[data[i]] { i += 1 }
		if i == n { return 0, 431 if n > MAX_HEAD else 0 }
		if data[i] != ':' || i == from { return 0, 400 }
		name := string(data[from:i])
		i += 1
		for i < n && (data[i] == ' ' || data[i] == '\t') { i += 1 }
		from = i
		i = value_end(data, i)
		if i + 1 >= n { return 0, 431 if n > MAX_HEAD else 0 }
		if data[i] != '\r' || data[i + 1] != '\n' { return 0, 400 }
		to := i
		for to > from && (data[to - 1] == ' ' || data[to - 1] == '\t') { to -= 1 }
		value := string(data[from:to])
		i += 2
		if r.count == MAX_HEADERS { return 0, 431 }
		r.headers[r.count] = {name, value}
		r.count += 1

		switch len(name) {
		case 4:
			if is(name, "host") {
				hosts += 1
				if hosts > 1 || !host_is_valid(value) { return 0, 400 }
			}
		case 10:
			if is(name, "connection") && has_word(value, "close") { r.close = true }
		case 14:
			if is(name, "content-length") {
				lengths += 1
				ok: bool
				length, ok = number(value)
				if lengths > 1 || !ok { return 0, 400 }
			}
		case 17:
			if is(name, "transfer-encoding") {
				codings += 1
				if codings > 1 || !is(value, "chunked") { return 0, 400 }
			}
		}
	}
	if hosts != 1 && r.minor == 1 || codings > 0 && (lengths > 0 || r.minor == 0) { return 0, 400 }

	r.body = nil
	switch {
	case codings > 0:
		return chunks(r, data, i)
	case length > MAX_BODY:
		return 0, 413
	case n - i < length:
		r.wanted = i + length
		return 0, 0
	}
	r.body = data[i:][:length]
	return i + length, 0
}

// chunks puts the pieces of a body next to each other, once all of them are there.
chunks :: proc(r: ^Request, data: []u8, start: int) -> (size: int, status: int) {
	whole := false
	for _ in 0 ..< 2 {
		i, to := start, start
		for {
			length, digits := 0, 0
			for ; i < len(data) && hex(data[i]) >= 0; i += 1 {
				length = length << 4 | hex(data[i])
				digits += 1
				if length > MAX_BODY { return 0, 413 }
			}
			if i == len(data) { return 0, 0 }
			if digits == 0 { return 0, 400 }
			if data[i] == ';' { i = value_end(data, i) }
			if i + 1 >= len(data) { return 0, 0 }
			if data[i] != '\r' || data[i + 1] != '\n' { return 0, 400 }
			i += 2
			if length == 0 { break }
			if to - start + length > MAX_BODY { return 0, 413 }
			if i + length + 2 > len(data) { return 0, 0 }
			if whole { copy(data[to:], data[i:][:length]) }
			to += length
			i += length
			if data[i] != '\r' || data[i + 1] != '\n' { return 0, 400 }
			i += 2
		}
		// The trailers, which nobody here looks at.
		for {
			if i + 1 >= len(data) { return 0, 0 }
			if data[i] == '\r' && data[i + 1] == '\n' { i += 2; break }
			from := i
			for i < len(data) && TOKEN[data[i]] { i += 1 }
			if i == len(data) { return 0, 0 }
			if data[i] != ':' || i == from { return 0, 400 }
			i = value_end(data, i + 1)
			if i + 1 >= len(data) { return 0, 0 }
			if data[i] != '\r' || data[i + 1] != '\n' { return 0, 400 }
			i += 2
		}
		if whole {
			r.body = data[start:to]
			return i, 0
		}
		whole = true
	}
	return
}

// value_end finds the first character that cannot be in a value, which has to be the end of its line.
value_end :: #force_inline proc(data: []u8, start: int) -> int #no_bounds_check {
	i := start
	when SIMD {
		for i + 16 <= len(data) {
			v := intrinsics.unaligned_load((^simd.u8x16)(&data[i]))
			bad := (simd.lanes_lt(v, (simd.u8x16)(0x20)) & simd.lanes_ne(v, (simd.u8x16)('\t'))) | simd.lanes_eq(v, (simd.u8x16)(0x7f))
			if m := transmute(u16)simd.extract_msbs(bad); m != 0 { return i + int(intrinsics.count_trailing_zeros(m)) }
			i += 16
		}
	}
	for i < len(data) && (data[i] >= 0x20 && data[i] != 0x7f || data[i] == '\t') { i += 1 }
	return i
}

SIMD :: #config(SIMD, true)

// is compares a name with one in lower case, of the same length.
is :: #force_inline proc(name, lower: string) -> bool #no_bounds_check {
	if len(name) != len(lower) { return false }
	diff: u8
	for i in 0 ..< len(lower) { diff |= (name[i] | 0x20) ~ lower[i] }
	return diff == 0
}

has_word :: proc(value, lower: string) -> bool {
	rest := value
	for len(rest) > 0 {
		at := 0
		for at < len(rest) && rest[at] != ',' { at += 1 }
		word := rest[:at]
		for len(word) > 0 && (word[0] == ' ' || word[0] == '\t') { word = word[1:] }
		for len(word) > 0 && (word[len(word) - 1] == ' ' || word[len(word) - 1] == '\t') { word = word[:len(word) - 1] }
		if is(word, lower) { return true }
		rest = rest[min(at + 1, len(rest)):]
	}
	return false
}

number :: proc(s: string) -> (n: int, ok: bool) {
	if len(s) == 0 || len(s) > 18 { return }
	for c in transmute([]u8)s {
		if c < '0' || c > '9' { return 0, false }
		n = n * 10 + int(c - '0')
	}
	return n, true
}

host_is_valid :: proc(host: string) -> bool {
	for c in transmute([]u8)host {
		switch c {
		case 'a' ..= 'z', 'A' ..= 'Z', '0' ..= '9', '-', '.', '_', '~', '!', '$', '&', '\'', '(', ')', '*', '+', ';', '=', ':', '[', ']', '%':
		case: return false
		}
	}
	return true
}

hex :: #force_inline proc(c: u8) -> int {
	switch c {
	case '0' ..= '9': return int(c - '0')
	case 'a' ..= 'f': return int(c - 'a') + 10
	case 'A' ..= 'F': return int(c - 'A') + 10
	}
	return -1
}

HTTP_1_1 :: u64('H') | u64('T') << 8 | u64('T') << 16 | u64('P') << 24 | u64('/') << 32 | u64('1') << 40 | u64('.') << 48 | u64('1') << 56
HTTP_1_0 :: u64('H') | u64('T') << 8 | u64('T') << 16 | u64('P') << 24 | u64('/') << 32 | u64('1') << 40 | u64('.') << 48 | u64('0') << 56

@(rodata) TOKEN := #partial [256]bool {
	'!' = true, '#' = true, '$' = true, '%' = true, '&' = true, '\'' = true, '*' = true, '+' = true, '-' = true, '.' = true,
	'^' = true, '_' = true, '`' = true, '|' = true, '~' = true, '0' ..= '9' = true, 'A' ..= 'Z' = true, 'a' ..= 'z' = true,
}
@(rodata) VISIBLE := #partial [256]bool { 0x21 ..= 0x7e = true, 0x80 ..= 0xff = true }
