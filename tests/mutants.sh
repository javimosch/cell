#!/bin/sh
# Mutant testing: plant specific bugs in the shim, rebuild, and prove the
# threat harness catches them. A harness that cannot fail is not evidence.
# Each mutant is a minimal edit to a copy of the sources in a temp dir.
set -u
cd "$(dirname "$0")/.."
CELLDIR=$PWD
WORK=/tmp/cell-mutant-work
PASS=0
FAIL=0

mutant_build() {
    rm -rf $WORK
    mkdir -p $WORK/src
    cp src/*.h src/*.src $WORK/src/
    cp build.sh $WORK/
    sed -i 's|cd "$(dirname "$0")"|cd '$WORK'|' $WORK/build.sh
}

run_subset() {
    # run the harness against the mutant binary; args: binary
    CELL_BIN_OVERRIDE=$1 sh tests/threat.sh 2>/dev/null | tail -2 | head -1
}

verdict() {
    name=$1 want=$2 got=$3
    if [ "$got" = "$want" ]; then
        echo "ok   $name (harness fails as it must)"
        PASS=$((PASS+1))
    else
        echo "MISS $name — harness did NOT catch it ($got)"
        FAIL=$((FAIL+1))
    fi
}

# the harness must support binary override for this to work
grep -q CELL_BIN_OVERRIDE tests/threat.sh || {
    echo "harness lacks CELL_BIN_OVERRIDE support"
    exit 1
}

echo "=== mutant 1: no CLONE_NEWNET — payload shares host network"
mutant_build
sed -i 's@if (cell_cfg.net != 1) flags |= CLONE_NEWNET;@/* mutant */@'  $WORK/src/shim.h
(cd $WORK && sh build.sh >/dev/null 2>&1)
out=$(run_subset $WORK/build/cell)
verdict "no-newnet" "fail" "$(echo $out | grep -q 'fail=0' && echo pass || echo fail)"

echo "=== mutant 2: seccomp blocklist skipped"
mutant_build
sed -i 's|if (cell_cfg.seccomp) cell_install_seccomp();|/* mutant: no seccomp */|' $WORK/src/shim.h
(cd $WORK && sh build.sh >/dev/null 2>&1)
out=$(run_subset $WORK/build/cell)
verdict "no-seccomp" "fail" "$(echo $out | grep -q 'fail=0' && echo pass || echo fail)"

echo "=== mutant 3: old root not detached — host fs reachable"
mutant_build
sed -i 's@if (umount2("/.oldroot", MNT_DETACH) != 0)@if (0)@' $WORK/src/shim.h
(cd $WORK && sh build.sh >/dev/null 2>&1)
out=$(run_subset $WORK/build/cell)
verdict "oldroot-attached" "fail" "$(echo $out | grep -q 'fail=0' && echo pass || echo fail)"

echo "=== mutant 4: environment not scrubbed"
mutant_build
sed -i 's|clearenv();|/* mutant: no clearenv */|' $WORK/src/shim.h
(cd $WORK && sh build.sh >/dev/null 2>&1)
out=$(run_subset $WORK/build/cell)
verdict "no-clearenv" "fail" "$(echo $out | grep -q 'fail=0' && echo pass || echo fail)"

echo "=== mutant 5: fd hygiene skipped — host fds leak"
mutant_build
sed -i 's@if (syscall(SYS_close_range, 4, ~0u, 0) != 0)@if (0)@' $WORK/src/shim.h
sed -i 's|for (int fd = 4; fd < 1024; fd++) close(fd);|/* mutant */|' $WORK/src/shim.h
(cd $WORK && sh build.sh >/dev/null 2>&1)
out=$(run_subset $WORK/build/cell)
verdict "fd-leak" "fail" "$(echo $out | grep -q 'fail=0' && echo pass || echo fail)"

echo "=== mutant 6: proxy policy disabled — private addresses allowed"
mutant_build
sed -i 's@if ip_private(ip) == 1 {@if 0 == 1 {@' $WORK/src/proxy.src
(cd $WORK && sh build.sh >/dev/null 2>&1)
out=$(run_subset $WORK/build/cell)
verdict "proxy-no-policy" "fail" "$(echo $out | grep -q 'fail=0' && echo pass || echo fail)"

echo "=== mutant 7: audit outcome inverted (exit/signal confusion)"
mutant_build
sed -i 's@outcome = (long)WEXITSTATUS(status);@outcome = 256 + (long)WEXITSTATUS(status);@' $WORK/src/parent.h
(cd $WORK && sh build.sh >/dev/null 2>&1)
out=$(run_subset $WORK/build/cell)
verdict "audit-inverted" "fail" "$(echo $out | grep -q 'fail=0' && echo pass || echo fail)"

rm -rf $WORK
echo "---"
echo "mutants caught: $PASS/$((PASS+FAIL))"
[ "$FAIL" -eq 0 ]
