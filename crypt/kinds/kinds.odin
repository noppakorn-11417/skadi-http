// package skadi_crypt_kinds has the names that both kinds of cryptography share: what the two sides of a connection can agree on.
package skadi_crypt_kinds

Suite  :: enum u16 { None, AES_128 = 0x1301, AES_256 = 0x1302, CHACHA20 = 0x1303 }
Group  :: enum u16 { None, P256 = 0x0017, X25519 = 0x001D, X25519MLKEM768 = 0x11EC }
Scheme :: enum u16 { None, ECDSA_P256 = 0x0403, ECDSA_P384 = 0x0503, RSA_PSS = 0x0804, ED25519 = 0x0807 }

// Random is where random numbers come from. Without a procedure they come from the system.
Random :: struct { fill: proc(data: rawptr, b: []u8), data: rawptr }

MOST_HASH      :: 48
MOST_KEY       :: 32
MOST_SHARE     :: 1184 + 32
MOST_SECRET    :: 64
MOST_SIGNATURE :: 512
TAG            :: 16

hash_size :: proc "contextless" (s: Suite) -> int { return 48 if s == .AES_256 else 32 }
key_size  :: proc "contextless" (s: Suite) -> int { return 16 if s == .AES_128 else 32 }

// share_size is how long the public half of a key is that a side sends.
share_size :: proc "contextless" (g: Group, of_the_server: bool) -> int {
	switch g {
	case .P256:           return 65
	case .X25519:         return 32
	case .X25519MLKEM768: return (1088 if of_the_server else 1184) + 32
	case .None:
	}
	return 0
}
