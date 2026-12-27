#!/bin/sh
# ./mistakes.sh <program> [seconds for each]: puts in every mistake, one after the other, and says how many worlds it
# takes until the judge notices, and how many milliseconds on four processors.
printf '%-30s %10s %9s   %s\n' mistake worlds ms 'what the judge says'
all=0; missed=0
for m in $("$1" names); do all=$((all+1)); perl -e 'alarm 60; exec @ARGV or exit 9' "$1" hunt "$m" "${2:-4}" 2>/dev/null || missed=$((missed+1)); done
echo "$missed of $all not found"
[ $missed -eq 0 ]
