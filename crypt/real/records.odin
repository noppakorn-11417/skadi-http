package skadi_crypt_real

import "core:crypto/aead"
import "core:crypto/chacha20poly1305"
import "../gcm"
import "../kinds"
import "../watched"

// Key is for the records of one direction, with everything that can be worked out from it once.
Key :: struct {
	using _: struct #raw_union {
		gcm:    gcm.Key,
		chacha: chacha20poly1305.Context,
		plain:  [32]u8,                       // for AES on a processor that has no instructions for it: core:crypto begins anew with every record
	},
	how:     enum u8 { None, GCM, ChaCha, AES_128, AES_256 },
}

aes_is_slow :: proc() -> bool { return !gcm.is_there() }

key_set :: proc(k: ^Key, suite: kinds.Suite, key: []u8) {
	switch {
	case suite == .CHACHA20: k.how = .ChaCha; chacha20poly1305.init(&k.chacha, key)
	case gcm.is_there():     k.how = .GCM; gcm.init(&k.gcm, key)
	case:                    k.how = .AES_128 if len(key) == 16 else .AES_256; copy(k.plain[:], key)
	}
}

// seal works in place. With `from` the beginning of the text is still there, and comes from there sealed.
seal :: proc(k: ^Key, iv: ^[12]u8, more, text, tag: []u8, from: []u8 = nil) {
	if k.how != .GCM { copy(text, from) }
	switch k.how {
	case .None:
	case .GCM:     gcm.seal(&k.gcm, iv, more, text, (^[16]u8)(raw_data(tag)), from)
	case .ChaCha:  chacha20poly1305.seal(&k.chacha, text, tag, iv[:], more, text); burn_little()
	case .AES_128: aead.seal(.AES_GCM_128, text, tag, k.plain[:16], iv[:], more, text)
	case .AES_256: aead.seal(.AES_GCM_256, text, tag, k.plain[:], iv[:], more, text)
	}
}

@(require_results)
open :: proc(k: ^Key, iv: ^[12]u8, more, text, tag: []u8) -> (ok: bool) {
	defer watched.known(text)              // TLS has to look at what was in a record
	switch k.how {
	case .None:
	case .GCM:     return gcm.open(&k.gcm, iv, more, text, (^[16]u8)(raw_data(tag)))
	case .ChaCha:  ok = chacha20poly1305.open(&k.chacha, text, iv[:], more, text, tag); burn_little()
	case .AES_128: ok = aead.open(.AES_GCM_128, text, k.plain[:16], iv[:], more, text, tag)
	case .AES_256: ok = aead.open(.AES_GCM_256, text, k.plain[:], iv[:], more, text, tag)
	}
	return
}

// ChaCha20 leaves its key on the stack with every record.
@(private)
burn_little :: #force_no_inline proc() { below: [2 << 10]u8 = ---; wipe(&below, size_of(below)) }
