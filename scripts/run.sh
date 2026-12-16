#!/usr/bin/env bash

for b in seq mt cuda; do
  [ -x build/$b ] || { echo "Skipping execution of '$b' as it is not executable" && continue; }
  echo "--- $b"
  build/$b -s "pot pune orice aici :)" -x 456789abcdef
done