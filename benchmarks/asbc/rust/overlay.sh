#!/bin/sh
set -eu
cp /source/benchmarks/asbc/rust/policy.rs /tmp/work/sdks/rust/src/benchmark_policy.rs
awk '
  /^#\[cfg\(feature = "proxy-lab"\)\]$/ { skip=1; replaced++; while ((getline line < "/tmp/work/sdks/rust/src/benchmark_policy.rs") > 0) print line; close("/tmp/work/sdks/rust/src/benchmark_policy.rs"); next }
  /^\/\/\/ Test fixture operations/ { skip=0 }
  !skip { print }
  END { if (replaced != 1 || skip) exit 1 }
' /tmp/work/sdks/rust/src/lib.rs > /tmp/lib.rs
mv /tmp/lib.rs /tmp/work/sdks/rust/src/lib.rs
