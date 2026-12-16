#!/usr/bin/env bash

for b in seq mt cuda; do
  [ -x build/release/$b ] || { echo "Skipping $b as it is not executable" && continue; }
  echo "--- $b"
  build/release/$b -s "hello world" -x 00000000
done