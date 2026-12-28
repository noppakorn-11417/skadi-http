#!/bin/bash
# ./ask.sh    Asks the kernel of this machine the questions in script/, and looks whether the pretended one knows every answer. A slow
# machine answers late, so when something is not known, it is asked once more with five times the patience. Four ask at the same time, and
# most of that is waiting. It takes about a minute.
cd "$(dirname "$0")/.."; ODIN=${ODIN:-odin}; out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
$ODIN build sim/litmus -o:speed -out:"$out/litmus" && $ODIN build sim/run -o:speed -define:SKADI_SIM=true -out:"$out/sim" || exit 1
ask() {
  local good=1 patience
  for patience in 3 15; do
    for part in 0 1 2 3; do "$out/litmus" $((patience == 3 ? 10 : 5)) $1 $patience $part 4 > "$out/$1.$part" & done; wait
    cat "$out/$1".[0-3] > "$out/$1"
    "$out/sim" litmus "$out/$1" $1 > "$out/$1.said" && good=0 && break
  done
  [ $good = 0 ] || cat "$out/$1.said"
  echo "$(uname -sr), $1: $(cut -f1 "$out/$1" | sort -u | wc -l | tr -d ' ') questions, $(tail -1 "$out/$1.said")"
  return $good
}
ask ready & ready=$!
bad=0; [ "$(uname)" != Linux ] || ask ring || bad=1
wait $ready || bad=1
exit $bad
