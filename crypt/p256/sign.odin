package skadi_p256

import "core:crypto"
import secec "core:crypto/_weierstrass"

// The order of the base point has no shape as good as that of the prime, so a step needs two real products more. A scalar is one of core:crypto,
// which has it in Montgomery's form already.

N0, N1, N2, N3 :: u64(0xf3b9cac2fc632551), u64(0xbce6faada7179e84), u64(0xffffffffffffffff), u64(0xffffffff00000000)
N_INVERSE :: u64(0xccd1c8aaee00bc4f)

@(private)
mul_n_here :: #force_inline proc "contextless" (a, b: Fe) -> Fe {
	t0, t1, t2, t3, t4, t5, c: u64
	#unroll for i in 0 ..< 4 {
		l0, h0 := wide(a[0], b[i]); l1, h1 := wide(a[1], b[i]); l2, h2 := wide(a[2], b[i]); l3, h3 := wide(a[3], b[i])
		t0, c = adc(t0, l0, 0); t1, c = adc(t1, l1, c); t2, c = adc(t2, l2, c); t3, c = adc(t3, l3, c); t4, t5 = adc(t4, 0, c)
		t1, c = adc(t1, h0, 0); t2, c = adc(t2, h1, c); t3, c = adc(t3, h2, c); t4, c = adc(t4, h3, c); t5 += c
		m := t0 * N_INVERSE
		l0, h0 = wide(m, N0); l1, h1 = wide(m, N1); l2, h2 = wide(m, N2); l3, h3 = wide(m, N3)
		_, c = adc(t0, l0, 0); t1, c = adc(t1, l1, c); t2, c = adc(t2, l2, c); t3, c = adc(t3, l3, c); t4, c = adc(t4, 0, c); t5 += c
		t0, c = adc(t1, h0, 0); t1, c = adc(t2, h1, c); t2, c = adc(t3, h2, c); t3, c = adc(t4, h3, c); t4 = t5 + c
	}
	r: Fe
	r[0], c = sbb(t0, N0, 0); r[1], c = sbb(t1, N1, c); r[2], c = sbb(t2, N2, c); r[3], c = sbb(t3, N3, c)
	_, c = sbb(t4, 0, c)
	keep := 0 - c
	return {(t0 & keep) | (r[0] &~ keep), (t1 & keep) | (r[1] &~ keep), (t2 & keep) | (r[2] &~ keep), (t3 & keep) | (r[3] &~ keep)}
}

// scalar_inverse is a to the power of n - 2, four bits at a time. The power is no secret.
@(private)
scalar_inverse :: proc "contextless" (s: ^secec.Scalar_p256r1) {
	a := transmute(Fe)s^
	powers: [16]Fe
	powers[1] = a
	for i in 2 ..< 16 { powers[i] = mul_n(powers[i - 1], a) }
	POWER := [4]u64{N0 - 2, N1, N2, N3}
	r := powers[15]
	for i := 62; i >= 0; i -= 1 {
		for _ in 0 ..< 4 { r = mul_n(r, r) }
		if digit := POWER[i / 16] >> uint(i % 16 * 4) & 15; digit != 0 { r = mul_n(r, powers[digit]) }
	}
	s^ = transmute(secec.Scalar_p256r1)r
	crypto.zero_explicit(&powers, size_of(powers))
}

// sign makes the two numbers of a signature of a hash of 32 bytes. The secret number is what is left of 48 random bytes after a division by n, and with so
// many more bits than n has all numbers are equally likely. FIPS 186-5 A.3.1 divides by n - 1 and adds one, so that it is never zero. Here it says false
// then, which happens once in 2^256 times. Nobody else may ever see these bytes: whoever has them and the signature has the key.
@(require_results)
sign :: proc "contextless" (key: ^secec.Scalar_p256r1, digest: []u8, raw: ^[48]u8, out: ^[64]u8) -> bool {
	e, k, r, s: secec.Scalar_p256r1 = ---, ---, ---, ---
	defer secec.sc_clear(&k)
	_ = secec.sc_set_bytes(&e, digest)
	wide_scalar(&k, raw)
	bad := secec.sc_is_zero(&k)
	kb: [32]u8 = ---
	secec.sc_bytes(kb[:], &k)
	x := x_of(times_base(&kb))
	crypto.zero_explicit(&kb, size_of(kb))
	_ = secec.sc_set_bytes(&r, x[:])
	bad |= secec.sc_is_zero(&r)
	scalar_inverse(&k)
	secec.sc_mul(&s, &r, key)
	secec.sc_add(&s, &s, &e)
	secec.sc_mul(&s, &s, &k)
	bad |= secec.sc_is_zero(&s)
	secec.sc_bytes(out[:32], &r)
	secec.sc_bytes(out[32:], &s)
	return bad == 0
}

@(private)
wide_scalar :: proc "contextless" (k: ^secec.Scalar_p256r1, raw: ^[48]u8) {
	// high * 2^192 + low, with 24 bytes each.
	a, b, shift: secec.Scalar_p256r1
	x: [32]u8
	copy(x[8:], raw[:24]); _ = secec.sc_set_bytes(&a, x[:])
	copy(x[8:], raw[24:]); _ = secec.sc_set_bytes(&b, x[:])
	x = {}; x[7] = 1; _ = secec.sc_set_bytes(&shift, x[:])
	secec.sc_mul(&a, &a, &shift)
	secec.sc_add(k, &a, &b)
	crypto.zero_explicit(&x, size_of(x)); secec.sc_clear(&a); secec.sc_clear(&b)
}
