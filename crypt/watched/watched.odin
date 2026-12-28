// package skadi_watched is for two programs that look after secrets: ../../test/traces sees where they are left behind, and ../../test/secrets
// whether the time that something takes depends on one. -define:SKADI_WATCHED=true lets them know. Without it nothing of this is in a program.
package skadi_watched

ON :: #config(SKADI_WATCHED, false)

when ON {
	secret: proc "contextless" (b: []u8, what: string)
	public: proc "contextless" (b: []u8)
}

// told says that this is a secret.
told :: #force_inline proc "contextless" (b: []u8, what: string) { when ON { if secret != nil { secret(b, what) } } }

// known says that everybody may know this, although it has come out of a secret.
known :: #force_inline proc "contextless" (b: []u8) { when ON { if public != nil { public(b) } } }

// is_right is the same for an answer: whether a tag was right, or whether random bytes are a key.
is_right :: #force_inline proc "contextless" (ok: bool) -> bool {
	when ON { ok := ok; known(([^]u8)(&ok)[:1]); return ok } else { return ok }
}
