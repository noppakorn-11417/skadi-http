// package skadi_crypt is everything that TLS wants from cryptography, and nothing else. Behind the same names there are two of it. The real one
// stands on core:crypto and on faster parts of our own. The pretended one is for the simulation: it takes next to no time, its random numbers
// come from a seed, and it watches how it is used.
//
//	-define:SKADI_PRETENDED=true      the pretended one. A build for the simulation has it anyway
package skadi_crypt

import "kinds"
@(require) import "real"
@(require) import "pretended"

PRETENDED :: #config(SKADI_PRETENDED, #config(SKADI_SIM, false))

Suite  :: kinds.Suite
Group  :: kinds.Group
Scheme :: kinds.Scheme
Random :: kinds.Random

MOST_HASH, MOST_KEY, MOST_SHARE, MOST_SECRET, MOST_SIGNATURE, TAG :: kinds.MOST_HASH, kinds.MOST_KEY, kinds.MOST_SHARE, kinds.MOST_SECRET, kinds.MOST_SIGNATURE, kinds.TAG

hash_size  :: kinds.hash_size
key_size   :: kinds.key_size
share_size :: kinds.share_size

when PRETENDED {
	Script         :: pretended.Script          // all messages so far, as a digest that goes on
	script_start   :: pretended.script_start
	script_add     :: pretended.script_add
	script_now     :: pretended.script_now
	digest         :: pretended.digest
	extract        :: pretended.extract
	expand         :: pretended.expand
	mac            :: pretended.mac
	Key            :: pretended.Key             // for the records of one direction
	key_set        :: pretended.key_set
	seal           :: pretended.seal            // in place
	open           :: pretended.open            // in place. What it leaves in `text` when it says false is worth nothing
	agree          :: pretended.agree           // the server: a key of its own, and the secret of both
	Offer          :: pretended.Offer           // the client: first a key of its own, then the secret
	offer          :: pretended.offer
	secret_of      :: pretended.secret_of
	Signer         :: pretended.Signer
	signer_read    :: pretended.signer_read
	sign           :: pretended.sign
	verify         :: pretended.verify          // against the key in a certificate. It does not ask who has signed that one
	names_of       :: pretended.names_of        // for whom a certificate is, and whether it is one
	random         :: pretended.random
	same           :: pretended.same
	wipe           :: pretended.wipe
	burn           :: pretended.burn            // the stack below, where procedures leave keys behind
	aes_is_slow    :: pretended.aes_is_slow     // whether this processor has no instructions for it
} else {
	Script         :: real.Script
	script_start   :: real.script_start
	script_add     :: real.script_add
	script_now     :: real.script_now
	digest         :: real.digest
	extract        :: real.extract
	expand         :: real.expand
	mac            :: real.mac
	Key            :: real.Key
	key_set        :: real.key_set
	seal           :: real.seal
	open           :: real.open
	agree          :: real.agree
	Offer          :: real.Offer
	offer          :: real.offer
	secret_of      :: real.secret_of
	Signer         :: real.Signer
	signer_read    :: real.signer_read
	sign           :: real.sign
	verify         :: real.verify
	names_of       :: real.names_of
	random         :: real.random
	same           :: real.same
	wipe           :: real.wipe
	burn           :: real.burn
	aes_is_slow    :: real.aes_is_slow
}
