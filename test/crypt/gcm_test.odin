// What we have written ourselves against core:crypto: the same bytes for everything that can be asked, and what is damaged is refused.
package skadi_crypt_test

import "core:crypto"
import "core:crypto/aead"
import "core:math/rand"
import "core:slice"
import "core:testing"
import "../../crypt/gcm"

@(test)
records_are_those_of_core :: proc(t: ^testing.T) {
	if !gcm.is_there() { testing.expect(t, ODIN_ARCH != .arm64 && ODIN_ARCH != .amd64, "this processor has no AES of its own"); return }
	for size in ([?]int{16, 32}) {
		key: [32]u8
		crypto.rand_bytes(key[:])
		k: gcm.Key
		gcm.init(&k, key[:size])
		o: aead.Context
		aead.init(&o, .AES_GCM_128 if size == 16 else .AES_GCM_256, key[:size])
		text, a, b := make([]u8, 20000), make([]u8, 20000), make([]u8, 20000)
		defer { delete(text); delete(a); delete(b) }
		crypto.rand_bytes(text)
		for turn in 0 ..< 12_000 {
			n := turn if turn <= 700 else rand.int_max(700) if turn % 50 != 0 else rand.int_max(17000)
			m := rand.int_max(40)
			nonce: [12]u8
			more: [40]u8
			crypto.rand_bytes(nonce[:]); crypto.rand_bytes(more[:])
			t0, t1: [16]u8
			copy(a, text[:n]); copy(b, text[:n])
			after := a[n]
			gcm.seal(&k, &nonce, more[:m], a[:n], &t0)
			aead.seal(&o, b[:n], t1[:], nonce[:], more[:m], text[:n])
			if !testing.expectf(t, t0 == t1 && slice.equal(a[:n], b[:n]) && a[n] == after, "AES-%d, %d bytes and %d more: core:crypto says something else", 8 * size, n, m) { return }
			if !testing.expectf(t, gcm.open(&k, &nonce, more[:m], a[:n], &t0) && slice.equal(a[:n], text[:n]), "AES-%d, %d bytes and %d more do not come back", 8 * size, n, m) { return }
			// The same when most of the text is still somewhere else. What is there stays, and nobody reads behind its end.
			if n > 0 {
				whole := n - 1
				if turn > 700 { for whole > 0 && n - (whole - 1) & ~int(127) <= 128 && rand.int_max(8) > 0 { whole -= 1 } }
				from, t2 := make([]u8, whole), [16]u8{}
				defer delete(from)
				copy(from, text[:whole])
				for &x in a[:whole] { x = 0xaa }
				copy(a[whole:n], text[whole:n])
				gcm.seal(&k, &nonce, more[:m], a[:n], &t2, from)
				if !testing.expectf(t, t2 == t1 && slice.equal(a[:n], b[:n]) && a[n] == after && slice.equal(from, text[:whole]), "AES-%d, %d bytes, %d of them from another place, and %d more: not the same", 8 * size, n, whole, m) { return }
			}
			// One wrong bit, in the text, in the tag or in what is said beside it.
			copy(a, b[:n])
			switch w := rand.int_max(3); {
			case w == 0 && n > 0: a[rand.int_max(n)] ~= 1 << uint(rand.int_max(8))
			case w == 1 && m > 0: more[rand.int_max(m)] ~= 1 << uint(rand.int_max(8))
			case: t0[rand.int_max(16)] ~= 1 << uint(rand.int_max(8))
			}
			if !testing.expect(t, !gcm.open(&k, &nonce, more[:m], a[:n], &t0), "a record with a wrong bit is taken") { return }
			for c in a[:n] { if !testing.expect(t, c == 0, "something of a wrong record is left") { return } }
		}
	}
}
