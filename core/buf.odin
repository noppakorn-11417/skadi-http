package skadi_core

import "base:runtime"

// Buf is a [dynamic]u8 without the allocator that each one would carry: 16 bytes and not 40.
Buf :: struct { data: [^]u8, len, cap: u32 }

buf_bytes :: #force_inline proc(b: Buf) -> []u8 { return b.data[:b.len] }

@(private)
buf_reserve :: proc(b: ^Buf, n: int, memory: runtime.Allocator) -> runtime.Allocator_Error {
	if n <= int(b.cap) { return nil }
	if n > int(max(u32)) { return .Out_Of_Memory }       // the length has 32 bits, so an answer of 4 GB and more is refused
	data := runtime.mem_alloc(n, 16, memory) or_return
	if b.len > 0 { copy(data, b.data[:b.len]) }
	if b.data != nil { runtime.mem_free_with_size(b.data, int(b.cap), memory) }
	b.data, b.cap = raw_data(data), u32(n)
	return nil
}

// There is room: whoever calls has asked for it.
@(private)
buf_append :: #force_inline proc(b: ^Buf, data: []u8) {
	need := int(b.len) + len(data)
	assert(need <= int(b.cap))
	copy(b.data[b.len:need], data)
	b.len = u32(need)
}

@(private)
buf_delete :: proc(b: ^Buf, memory: runtime.Allocator) { if b.data != nil { runtime.mem_free_with_size(b.data, int(b.cap), memory) }; b^ = {} }

@(private)
buf_drop :: proc(b: ^Buf, n: int) { rest := int(b.len) - n; copy(b.data[:rest], b.data[n:int(b.len)]); b.len = u32(rest) }
