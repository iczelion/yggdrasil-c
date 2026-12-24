#!/bin/bash
# Live byte-for-byte comparison: yggdrasilctl-c vs the official Go release
# yggdrasilctl 0.5.16 against a running admin socket (contract Я-2.11.8).
#
# Usage: yggdrasilctl_live.sh <ctl-c-bin> <go-reference-bin> <endpoint>
# Example: tests/yggdrasilctl_live.sh ./yggdrasilctl-c \
#              /tmp/ygg0516ext/usr/bin/yggdrasilctl tcp://127.0.0.1:19500
set -u
MY="${1:?ctl-c binary}"
GO="${2:?go reference binary}"
EP="${3:?admin endpoint}"
pass=0
fail=0

cmp_out() { # desc, args...
    local desc="$1"
    shift
    local a b
    a=$("$MY" -endpoint "$EP" "$@" 2>&1)
    b=$("$GO" -endpoint "$EP" "$@" 2>&1)
    if [ "$a" = "$b" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL: $desc"
        diff <(echo "$a") <(echo "$b") | head -6
    fi
}

cmp_err() { # desc, full args (no auto endpoint) — normalizes timestamps+argv0
    local desc="$1"
    shift
    local ao bo ar br
    ao=$("$MY" "$@" 2>&1); ar=$?
    bo=$("$GO" "$@" 2>&1); br=$?
    ao=$(echo "$ao" | sed -e 's/^[0-9/-]* [0-9:]* //' -e "s|$MY|CTL|g")
    bo=$(echo "$bo" | sed -e 's/^[0-9/-]* [0-9:]* //' -e "s|$GO|CTL|g")
    if [ "$ao" = "$bo" ] && [ "$ar" = "$br" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL: $desc (rc $ar vs $br)"
        diff <(echo "$ao") <(echo "$bo") | head -6
    fi
}

# ---- pretty tables (dynamic Sequence column in gettree is normalized) ----
for c in list getself gettun getpaths getsessions getmulticastinterfaces getnodeinfo; do
    cmp_out "$c" $c
done
a=$("$MY" -endpoint "$EP" gettree 2>&1 | sed 's/ [0-9]* *│/ N      │/')
b=$("$GO" -endpoint "$EP" gettree 2>&1 | sed 's/ [0-9]* *│/ N      │/')
if [ "$a" = "$b" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL: gettree"; fi

# ---- -json / -borders=false ----
for f in "getself" "list" "getpaths" "gettun" "getpeers" "gettree" "getsessions" "getmulticastinterfaces" "getnodeinfo"; do
    cmp_out "-json $f" -json $f
    a=$("$MY" -endpoint "$EP" -borders=false $f 2>&1 | sed 's/ [0-9]* *$/ N/')
    b=$("$GO" -endpoint "$EP" -borders=false $f 2>&1 | sed 's/ [0-9]* *$/ N/')
    if [ "$a" = "$b" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL: -borders=false $f"; fi
done

# ---- version ----
a=$("$MY" -version 2>&1 | sed "s|$MY|CTL|g")
b=$("$GO" -version 2>&1 | sed "s|$GO|CTL|g")
if [ "$a" = "$b" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL: -version"; fi

# ---- usage ----
cmp_err "usage" dummy-placeholder; a=$("$MY" 2>&1 | sed "s|$MY|CTL|g"); b=$("$GO" 2>&1 | sed "s|$GO|CTL|g")
if [ "$a" = "$b" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL: usage"; fi

# ---- usage / help with exit codes (Go flag.ExitOnError: -h/-help -> 0) ----
for h in "" "-h" "-help" "--help" "--h" "-json -h" "-version -h"; do
    a=$(eval "\"$MY\" $h" 2>&1); ar=$?
    b=$(eval "\"$GO\" $h" 2>&1); br=$?
    a=$(echo "$a" | sed -e 's/^[0-9/-]* [0-9:]* //' -e "s|$MY|CTL|g")
    b=$(echo "$b" | sed -e 's/^[0-9/-]* [0-9:]* //' -e "s|$GO|CTL|g")
    if [ "$a" = "$b" ] && [ "$ar" = "$br" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL: help [$h] (rc $ar vs $br)"
        diff <(echo "$a") <(echo "$b") | head -6
    fi
done
cmp_err "bad bool json" -json=X
cmp_err "bad bool borders" -borders=X

# ---- error paths ----
cmp_err "unknown flag" -foo
cmp_err "endpoint without value" -endpoint
cmp_err "tcp refused" -endpoint tcp://127.0.0.1:19999 getself
cmp_err "unix refused" -endpoint unix:///tmp/ctl-live-nosuch.sock getself
cmp_err "bad scheme" -endpoint foo://bar getself
cmp_err "bare ip:port" -endpoint 127.0.0.1:1 getself
cmp_err "bare word" -endpoint foo getself
cmp_err "localhost scheme" -endpoint localhost:1 getself
cmp_err "tcp no host" -endpoint tcp:// getself
cmp_err "slash host" -endpoint //127.0.0.1:1/x getself
cmp_err "unknown command" -endpoint "$EP" nosuchcmd
cmp_err "flag after command" -endpoint "$EP" getself -borders=false
cmp_err "invalid argument token" -endpoint "$EP" getself badarg

echo "yggdrasilctl_live: $pass passed, $fail failed"
[ "$fail" = 0 ]
