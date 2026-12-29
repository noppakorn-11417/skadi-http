package skadi_openssl

import "core:c"
import "core:dynlib"
import "core:os"
import "core:sync"

// Lib is what is used of OpenSSL. Some of it lives in libcrypto, which libssl brings along. It is loaded when the first server asks for it, so a
// program that imports this package is built without OpenSSL, and starts without it too.
@(private)
Lib :: struct {
	TLS_server_method:                    proc "c" () -> rawptr,
	SSL_CTX_new:                          proc "c" (method: rawptr) -> rawptr,
	SSL_CTX_free:                         proc "c" (ctx: rawptr),
	SSL_CTX_ctrl:                         proc "c" (ctx: rawptr, what: c.int, n: c.long, p: rawptr) -> c.long,
	SSL_CTX_callback_ctrl:                proc "c" (ctx: rawptr, what: c.int, f: rawptr) -> c.long,
	SSL_CTX_set_options:                  proc "c" (ctx: rawptr, options: u64) -> u64,
	SSL_CTX_set_timeout:                  proc "c" (ctx: rawptr, seconds: c.long) -> c.long,
	SSL_CTX_set_cipher_list:              proc "c" (ctx: rawptr, list: cstring) -> c.int,
	SSL_CTX_use_cert_and_key:             proc "c" (ctx, x, key, chain: rawptr, over: c.int) -> c.int,
	SSL_CTX_set_cert_cb:                  proc "c" (ctx: rawptr, f: proc "c" (s, data: rawptr) -> c.int, data: rawptr),
	SSL_CTX_set_alpn_select_cb:           proc "c" (ctx: rawptr, f: Choose_Protocol, data: rawptr),
	SSL_CTX_set_tlsext_ticket_key_evp_cb: proc "c" (ctx: rawptr, f: Ticket_Key) -> c.int,
	SSL_CTX_set_session_ticket_cb:        proc "c" (ctx: rawptr, gives: Ticket_Goes, takes: Ticket_Comes, data: rawptr) -> c.int,
	SSL_CTX_set_session_id_context:       proc "c" (ctx: rawptr, b: rawptr, n: c.uint) -> c.int,
	SSL_CTX_set_num_tickets:              proc "c" (ctx: rawptr, n: c.size_t) -> c.int,
	SSL_get_session:                      proc "c" (s: rawptr) -> rawptr,
	SSL_SESSION_set1_ticket_appdata:      proc "c" (session: rawptr, b: rawptr, n: c.size_t) -> c.int,
	SSL_SESSION_get0_ticket_appdata:      proc "c" (session: rawptr, b: ^[^]u8, n: ^c.size_t) -> c.int,
	SSL_new:                              proc "c" (ctx: rawptr) -> rawptr,
	SSL_free:                             proc "c" (s: rawptr),
	SSL_set_bio:                          proc "c" (s, read, write: rawptr),
	SSL_set_ex_data:                      proc "c" (s: rawptr, index: c.int, data: rawptr) -> c.int,
	SSL_get_ex_data:                      proc "c" (s: rawptr, index: c.int) -> rawptr,
	SSL_certs_clear:                      proc "c" (s: rawptr),
	SSL_use_cert_and_key:                 proc "c" (s, x, key, chain: rawptr, over: c.int) -> c.int,
	SSL_get_servername:                   proc "c" (s: rawptr, kind: c.int) -> cstring,
	SSL_get0_alpn_selected:               proc "c" (s: rawptr, name: ^[^]u8, n: ^c.uint),
	SSL_version:                          proc "c" (s: rawptr) -> c.int,
	SSL_set_accept_state:                 proc "c" (s: rawptr),
	SSL_do_handshake:                     proc "c" (s: rawptr) -> c.int,
	SSL_read:                             proc "c" (s, to: rawptr, n: c.int) -> c.int,
	SSL_write:                            proc "c" (s, from: rawptr, n: c.int) -> c.int,
	SSL_get_error:                        proc "c" (s: rawptr, result: c.int) -> c.int,
	SSL_shutdown:                         proc "c" (s: rawptr) -> c.int,
	BIO_get_new_index:                    proc "c" () -> c.int,
	BIO_meth_new:                         proc "c" (kind: c.int, name: cstring) -> rawptr,
	BIO_meth_set_read:                    proc "c" (m: rawptr, f: proc "c" (b, to: rawptr, n: c.int) -> c.int) -> c.int,
	BIO_meth_set_write:                   proc "c" (m: rawptr, f: proc "c" (b, from: rawptr, n: c.int) -> c.int) -> c.int,
	BIO_meth_set_ctrl:                    proc "c" (m: rawptr, f: proc "c" (b: rawptr, what: c.int, n: c.long, p: rawptr) -> c.long) -> c.int,
	BIO_new:                              proc "c" (m: rawptr) -> rawptr,
	BIO_new_mem_buf:                      proc "c" (p: rawptr, n: c.int) -> rawptr,
	BIO_free:                             proc "c" (b: rawptr) -> c.int,
	BIO_set_data:                         proc "c" (b, data: rawptr),
	BIO_get_data:                         proc "c" (b: rawptr) -> rawptr,
	BIO_set_init:                         proc "c" (b: rawptr, on: c.int),
	BIO_set_flags:                        proc "c" (b: rawptr, flags: c.int),
	BIO_clear_flags:                      proc "c" (b: rawptr, flags: c.int),
	PEM_read_bio_X509:                    proc "c" (b, to: rawptr, ask: No_Password, data: rawptr) -> rawptr,
	PEM_read_bio_PrivateKey:              proc "c" (b, to: rawptr, ask: No_Password, data: rawptr) -> rawptr,
	X509_free:                            proc "c" (x: rawptr),
	X509_check_private_key:               proc "c" (x, key: rawptr) -> c.int,
	X509_get0_pubkey:                     proc "c" (x: rawptr) -> rawptr,
	X509_get_ext_d2i:                     proc "c" (x: rawptr, what: c.int, critical, index: ^c.int) -> rawptr,
	GENERAL_NAMES_free:                   proc "c" (names: rawptr),
	ASN1_STRING_get0_data:                proc "c" (s: rawptr) -> [^]u8,
	ASN1_STRING_length:                   proc "c" (s: rawptr) -> c.int,
	OPENSSL_sk_new_null:                  proc "c" () -> rawptr,
	OPENSSL_sk_push:                      proc "c" (s, x: rawptr) -> c.int,
	OPENSSL_sk_num:                       proc "c" (s: rawptr) -> c.int,
	OPENSSL_sk_value:                     proc "c" (s: rawptr, i: c.int) -> rawptr,
	OPENSSL_sk_pop_free:                  proc "c" (s: rawptr, f: proc "c" (x: rawptr)),
	EVP_PKEY_get_base_id:                 proc "c" (key: rawptr) -> c.int,
	EVP_PKEY_get_int_param:               proc "c" (key: rawptr, name: cstring, n: ^c.int) -> c.int,
	EVP_PKEY_free:                        proc "c" (key: rawptr),
	EVP_aes_256_cbc:                      proc "c" () -> rawptr,
	EVP_EncryptInit_ex:                   proc "c" (ctx, cipher, engine, key, iv: rawptr) -> c.int,
	EVP_DecryptInit_ex:                   proc "c" (ctx, cipher, engine, key, iv: rawptr) -> c.int,
	EVP_MAC_CTX_set_params:               proc "c" (ctx: rawptr, params: [^]Param) -> c.int,
	RAND_bytes:                           proc "c" (to: rawptr, n: c.int) -> c.int,
	ERR_clear_error:                      proc "c" (),
	ERR_peek_last_error:                  proc "c" () -> c.ulong,
	__handle:                             dynlib.Library,
}

@(private) Choose_Protocol :: #type proc "c" (s: rawptr, out: ^[^]u8, n: ^u8, theirs: [^]u8, size: c.uint, data: rawptr) -> c.int
@(private) Ticket_Key      :: #type proc "c" (s: rawptr, name: ^[16]u8, iv: rawptr, cipher, mac: rawptr, seals: c.int) -> c.int
@(private) Ticket_Goes     :: #type proc "c" (s, data: rawptr) -> c.int
@(private) Ticket_Comes    :: #type proc "c" (s, session: rawptr, name: [^]u8, size: c.size_t, status: c.int, data: rawptr) -> c.int
@(private) No_Password     :: #type proc "c" (to: [^]u8, n, writes: c.int, data: rawptr) -> c.int
@(private) Param           :: struct { name: cstring, kind: c.uint, data: rawptr, size, returned: uint }

@(private) lib: Lib
@(private) once: sync.Once
@(private) ours: rawptr         // how OpenSSL reads and writes: the BIO_METHOD

// path says which library it is. Nothing means that it is not there. Tests ask for more of the same one.
path: string

@(private)
load :: proc() {
	when ODIN_OS == .Darwin { NAMES := [2]string{"libssl.3.dylib", "libssl.4.dylib"} }
	else when ODIN_OS == .Windows { NAMES := [2]string{"libssl-3-x64.dll", "libssl-4-x64.dll"} }
	else { NAMES := [2]string{"libssl.so.3", "libssl.so.4"} }
	@(static) buffer: [1024]u8
	if asked := os.get_env(buffer[:], "LIBSSL"); asked != "" { if try(asked) { return } }
	for name in NAMES { if try(name) { return } }
	when ODIN_OS == .Darwin {
		// brew puts it where the system does not look.
		for name in ([]string{"/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib", "/usr/local/opt/openssl@3/lib/libssl.3.dylib", "/opt/homebrew/opt/openssl@4/lib/libssl.4.dylib", "/usr/local/opt/openssl@4/lib/libssl.4.dylib"}) { if try(name) { return } }
	}

	try :: proc(name: string) -> bool {
		if _, ok := dynlib.initialize_symbols(&lib, name); !ok { return false }
		// Every one of them is needed.
		for f in ([^]rawptr)(&lib)[:size_of(Lib) / size_of(rawptr) - 1] { if f == nil { return false } }
		m := lib.BIO_meth_new(lib.BIO_get_new_index() | 0x0400, "skadi")
		if m == nil { return false }
		lib.BIO_meth_set_read(m, read)
		lib.BIO_meth_set_write(m, write)
		lib.BIO_meth_set_ctrl(m, control)
		ours, path = m, name
		return true
	}
}
