package skadi_crypt_test

import "core:slice"
import "core:testing"
import "../../crypt/kinds"
import "../../crypt/pem"
import "../../crypt/real"
import "../papers"

// Somebody copies a machine while it runs, and starts both: then the same random numbers come twice. Two signatures with the same secret number
// would give away the key, and whoever looks at them sees it, because the first half of them is the same.
@(test)
random_numbers_that_come_again :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	always := kinds.Random{fill = proc(data: rawptr, b: []u8) { for &x in b { x = 7 } }}
	for kind in ([]papers.Kind{.P256, .P384}) {
		mine, others := papers.make_one(kind, {"a"}), papers.make_one(kind, {"b"})
		k, other: real.Signer
		if !testing.expect(t, real.signer_read(&k, mine.key) && real.signer_read(&other, others.key)) { return }
		one, two, third: [kinds.MOST_SIGNATURE]u8
		sign :: proc(t: ^testing.T, k: ^real.Signer, text: string, r: kinds.Random, to: ^[kinds.MOST_SIGNATURE]u8) -> (all, first: []u8) {
			n, ok := real.sign(k, transmute([]u8)text, r, to[:])
			testing.expect(t, ok)
			return to[:n], to[4:][:to[3]]
		}
		a, first := sign(t, &k, "one text", always, &one)
		b, second := sign(t, &k, "another text", always, &two)
		_, with_another_key := sign(t, &other, "one text", always, &third)
		testing.expectf(t, !slice.equal(first, second) && !slice.equal(first, with_another_key), "%v: two signatures have the same secret number", kind)
		chain := string(mine.chain)
		_, der, found := pem.next(&chain)
		testing.expect(t, found == .Block)
		testing.expect(t, real.verify(k.scheme, der, transmute([]u8)string("one text"), a) && real.verify(k.scheme, der, transmute([]u8)string("another text"), b))
		testing.expect(t, !real.verify(k.scheme, der, transmute([]u8)string("another text"), a), "a signature is good for another text")
	}
}
