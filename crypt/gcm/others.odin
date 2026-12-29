#+build !arm64
#+build !amd64
package skadi_gcm

Key :: struct {}

is_there :: proc "contextless" () -> bool { return false }
init     :: proc "contextless" (k: ^Key, key: []u8) {}
seal     :: proc "contextless" (k: ^Key, nonce: ^[12]u8, more: []u8, text: []u8, tag: ^[16]u8, from: []u8 = nil) {}
open     :: proc "contextless" (k: ^Key, nonce: ^[12]u8, more: []u8, text: []u8, tag: ^[16]u8) -> bool { return false }
