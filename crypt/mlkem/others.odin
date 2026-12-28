#+build !arm64
#+build !amd64
package skadi_mlkem

KEY    :: 1184
TEXT   :: 1088
SECRET :: 32

is_there    :: proc "contextless" () -> bool { return false }
encapsulate :: proc "contextless" (key: ^[KEY]u8, chance: ^[32]u8, text: ^[TEXT]u8, secret: ^[SECRET]u8) -> bool { return false }
