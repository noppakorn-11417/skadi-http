package skadi_crypt_test

import "core:crypto"
import core "core:crypto/_mlkem"
import "core:math/rand"
import "core:testing"
import "../../crypt/mlkem"

@(test)
secrets_are_those_of_core :: proc(t: ^testing.T) {
	if !mlkem.is_there() { testing.expect(t, ODIN_ARCH != .arm64 && ODIN_ARCH != .amd64, "this processor has not enough for ML-KEM"); return }
	dk, ek := new(core.Decapsulation_Key), new(core.Encapsulation_Key)
	defer { free(dk); free(ek) }
	refused := 0
	for turn in 0 ..< 5_000 {
		seed: [64]u8
		m: [32]u8
		crypto.rand_bytes(seed[:]); crypto.rand_bytes(m[:])
		switch turn { case 0: m = {}; case 1: m = {0 ..< 32 = 0xff}; case 2: seed = {} }
		core.kem_keygen_internal(dk, seed[:], core.K_768)
		key: [mlkem.KEY]u8
		copy(key[:], dk.ek.raw_bytes[:])
		if turn % 5 == 4 {
			// Damaged, or with a number that is as large as 12 bits allow, or exactly q, or one less.
			at := rand.int_max(1152 / 3) * 3
			switch rand.int_max(4) {
			case 0: key[rand.int_max(len(key))] ~= 1 << uint(rand.int_max(8))
			case 1: key[at], key[at + 1] = 0xff, key[at + 1] | 0x0f
			case 2: key[at], key[at + 1] = 0x01, key[at + 1] & 0xf0 | 0x0d
			case 3: key[at], key[at + 1] = 0x00, key[at + 1] & 0xf0 | 0x0d
			}
		}
		text, text_: [mlkem.TEXT]u8
		secret, secret_, back: [32]u8
		right := core.encapsulation_key_set_bytes(ek, core.K_768, key[:])
		ok := mlkem.encapsulate(&key, &m, &text, &secret)
		if !testing.expectf(t, ok == right, "turn %d: core:crypto says %v about a key, and we say %v", turn, right, ok) { return }
		if !ok { refused += 1; continue }
		core.kem_encaps_internal(secret_[:], text_[:], ek, m[:])
		if !testing.expectf(t, secret == secret_, "turn %d: another secret", turn) { return }
		if !testing.expectf(t, text == text_, "turn %d: another text", turn) { return }
		if turn % 5 != 4 {
			core.kem_decaps_internal(back[:], dk, text[:])
			if !testing.expectf(t, back == secret, "turn %d: whoever made the key does not find the secret", turn) { return }
		}
	}
	testing.expectf(t, refused > 300, "only %d keys were refused", refused)
}
