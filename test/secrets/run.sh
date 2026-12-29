#!/bin/bash
# ./run.sh    Says whether the time of a server depends on a secret. Only on Linux, because the memory sanitizer is only there.
#
# clang does the last step with what Odin gives it, after ./carry.pl has changed that so that no secret gets lost in a sum. This takes a clang that is not
# older than the LLVM of Odin. When it is older, Odin builds it on x86-64 by itself. That finds less, and it stops at the first place.
cd "$(dirname "$0")"; ODIN=${ODIN:-odin}; work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
[ "$(uname)" = Linux ] || { echo "only on Linux"; exit 2; }
flags="-o:speed -debug -define:SKADI_WATCHED=true"; machine=$(uname -m)
theirs=$(clang --version | sed -n 's/.*version \([0-9]*\).*/\1/p' | head -1); ours=$($ODIN report | sed -n 's/.*LLVM \([0-9]*\).*/\1/p')
[ "$theirs" -ge "$ours" ] && carry=carry || carry=
[ "$carry" = carry ] || [ "$machine" = x86_64 ] || { echo "nobody has looked: clang $theirs cannot read what the LLVM $ours of Odin writes"; exit 0; }
if [ "$carry" != carry ]; then $ODIN build . $flags -sanitize:memory -out:"$work/secrets" || exit 1
else
  if [ "$machine" = x86_64 ]; then more="-march=x86-64-v2 -maes -mpclmul"; on=; else more="-march=armv8.2-a+aes+sha2+sha3"; on="-target-features:aes,sha2,sha3"; fi
  mkdir "$work/ir"; $ODIN build . $flags $on -build-mode:llvm-ir -use-single-module -out:"$work/ir" || exit 1
  MACHINE=$machine perl carry.pl "$work"/ir/*.ll > "$work/all.ll"
  clang $more -O1 -g -fsanitize=memory -fsanitize-recover=memory -Wno-override-module "$work/all.ll" -o "$work/secrets" -lm || exit 1
  export MSAN_OPTIONS=halt_on_error=0
fi
make() { openssl req -x509 -nodes -days 2 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$work/$1.key" -out "$work/$1.pem" "${@:2}" 2> "$work/log" || { cat "$work/log"; exit 1; }; }
make p256 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve
make p384 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve
make ed25519 -newkey ed25519
make rsa -newkey rsa:2048
one() { "$work/secrets" "$1" "$work" $carry > "$work/$1.txt" 2>&1; echo "$?" > "$work/$1.code"; }
what=$("$work/secrets"); [ -n "$what" ] || { echo "the program does not say what it can look at"; exit 1; }
names="!branch !table !early $([ "$carry" = carry ] && echo '!carry') $what"; i=0
for n in $names; do one "$n" & i=$((i + 1)); [ $((i % $(nproc))) = 0 ] && wait; done; wait
# Of every place the first line that is not in the runtime of Odin.
places() {
  sed -E 's/^ *(#[0-9]+) 0x[0-9a-f]+ in /\1 /; s/ \([^()]*\+0x.*//; s#/[^ ]*/(core|base)/#\1/#; s#/[^ ]*/(crypt|tls|tls13|buf|test)/#\1/#; s/:proc[^ ]*\(.*\) / /' "$1" |
    awk '/WARNING: MemorySanitizer/ {look = 1} look && /^#/ && !/^#[0-9]+ (runtime|bytes)::/ {sub(/^#[0-9]+ /, ""); print; look = 0}'
}
# What everybody may know, asked in the core of Odin, where nobody says so: whether a tag is right, whether a number is a key, and whether it is zero or a
# point is nowhere, which it never is. An RSA key signs something when it is read, and the core asks each time whether that was right.
known='^chacha20poly1305::open |^ecdsa::(private_key_set_bytes |.*sign_internal )|^_weierstrass::pt_bytes |^rsa::(private_key_set_bytes|verify_pkcs1|private_key_size|.*private_modpow) '
bad=0
for n in $names; do
  places "$work/$n.txt" > "$work/$n.places"; found=$(grep -Evc "$known" "$work/$n.places"); asked=$(grep -Ec "$known" "$work/$n.places"); right=
  case $n in
    !*) [ "$found" -gt 0 ] && right=ok;;
    # The first question of the core ends it when it stops at the first place.
    *)  if [ "$found" = 0 ]; then { grep -q '^done' "$work/$n.txt" && ! grep -q '^the mark got lost' "$work/$n.txt"; } || { [ "$carry" != carry ] && [ "$asked" = 1 ]; } && right=ok; fi;;
  esac
  [ "$right" = ok ] || { bad=$((bad + 1)); grep -Ev "$known" "$work/$n.places" >> "$work/wrong"; }
  printf '%-6s %-34s %s\n' "${right:-WRONG}" "$n" "$found places where the time depends on a secret, $asked questions with an answer that everybody knows"
  [ "$right" = ok ] || grep -av '^ *#\|^$\|=====\|MemorySanitizer' "$work/$n.txt" | sort | uniq -c | head -8
done
[ $bad = 0 ] && { echo "nothing depends on a secret$([ "$carry" = carry ] || echo ", as far as clang $theirs can say: it is older than the LLVM $ours of Odin")"; exit 0; }
echo; sort "$work/wrong" | uniq -c | sort -rn | head -40; exit 1
