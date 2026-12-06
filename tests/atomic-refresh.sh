#!/bin/sh
# Exercise the real nft command only inside a fresh, disposable network namespace.
set -eu
cd "$(dirname "$0")/.."
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if ! unshare --user --map-root-user --net nft list tables >/dev/null 2>&1; then
    echo "SKIP atomic refresh: nft and unprivileged user/network namespaces are required"
    exit 0
fi
exec unshare --user --map-root-user --net sh -eu <<'ISOLATED'
ip link set lo up
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export BLOCKLIST_CONFIG="$tmp/blocklist.conf"
export no_proxy=127.0.0.1
unset http_proxy HTTP_PROXY https_proxy HTTPS_PROXY all_proxy ALL_PROXY
# Serve deterministic feeds locally, including HTTP 404 for a missing file.
python3 -m http.server 8000 --bind 127.0.0.1 --directory "$tmp" >"$tmp/http.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; rm -rf -- "$tmp"' EXIT
perl -MIO::Socket::INET -e '
    for (1..50) {
        exit 0 if IO::Socket::INET->new(PeerAddr => "127.0.0.1:8000");
        select undef, undef, undef, 0.1;
    }
    die "Local HTTP fixture failed to start\n";
'

cat > "$BLOCKLIST_CONFIG" <<EOF
list_url=http://127.0.0.1:8000/first
list_url=http://127.0.0.1:8000/second
log_file=$tmp/blocklist.log
white_list=$tmp/whitelist
black_list=$tmp/blacklist
EOF
touch "$tmp/whitelist" "$tmp/blacklist"
export NFT=$(command -v nft)
refresh() {
    perl ./blocklist.pl "$@" >"$tmp/run.log" 2>&1 || { cat "$tmp/run.log" >&2; return 1; }
}
expect_unchanged() {
    nft -s list ruleset >"$tmp/before"
    if perl ./blocklist.pl "$@" >"$tmp/run.log" 2>&1; then
        echo "Expected refresh to fail: $*" >&2
        exit 1
    fi
    nft -s list ruleset >"$tmp/after"
    cmp "$tmp/before" "$tmp/after"
}

nft add table inet unrelated
echo 192.0.2.1 >"$tmp/first"
echo 2001:db8::1 >"$tmp/second"
refresh
nft get element ip blocklist ipv4 '{ 192.0.2.1 }' >/dev/null
nft get element ip6 blocklist ipv6 '{ 2001:db8::1 }' >/dev/null

# A healthy first feed and local entries must not hide a failing second feed.
echo 192.0.2.2 >"$tmp/first"
echo 192.0.2.3 >"$tmp/blacklist"
rm "$tmp/second"
expect_unchanged
: >"$tmp/second"
expect_unchanged
printf '%s\n' '# no usable entries' 'invalid' '192.0.2.1/33' '2001:db8::1/129' >"$tmp/second"
expect_unchanged

echo 2001:db8::2 >"$tmp/second"
cat "$tmp/first" "$tmp/second" "$tmp/blacklist" >"$tmp/whitelist"
expect_unchanged
: >"$tmp/whitelist"

# Force the kernel to reject the last command after it has seen a valid replacement.
# With separate delete/load batches the old tables would already be gone.
cat >"$tmp/reject-batch" <<'WRAPPER'
#!/bin/sh
if [ "$1" = -f ] && grep -Fq "table ip6 blocklist {" "$2"; then
    echo 'delete chain inet unrelated missing_chain' >>"$2"
fi
exec nft "$@"
WRAPPER
chmod +x "$tmp/reject-batch"
NFT="$tmp/reject-batch" expect_unchanged
grep -q missing_chain "$tmp/run.log"
refresh
nft get element ip blocklist ipv4 '{ 192.0.2.2 }' >/dev/null
nft get element ip6 blocklist ipv6 '{ 2001:db8::2 }' >/dev/null
if nft get element ip blocklist ipv4 '{ 192.0.2.1 }' >/dev/null 2>&1; then exit 1; fi

# Remove obsolete tables on a mode change, even if a feed has only one address family.
echo 192.0.2.4 >"$tmp/second"
refresh -n
nft get element inet blocklist ipv4 '{ 192.0.2.4 }' >/dev/null
nft list set inet blocklist ipv6 >/dev/null
if nft list table ip blocklist >/dev/null 2>&1; then exit 1; fi
if nft list table ip6 blocklist >/dev/null 2>&1; then exit 1; fi
refresh -b
nft get element bridge blocklist ipv4 '{ 192.0.2.4 }' >/dev/null
if nft list table inet blocklist >/dev/null 2>&1; then exit 1; fi

echo 2001:db8::4 >"$tmp/first"
echo 2001:db8::5 >"$tmp/second"
: >"$tmp/blacklist"
refresh
nft get element ip6 blocklist ipv6 '{ 2001:db8::4 }' >/dev/null
if nft list table ip blocklist >/dev/null 2>&1; then exit 1; fi
if nft list table bridge blocklist >/dev/null 2>&1; then exit 1; fi

refresh -c
test "$(nft list tables)" = "table inet unrelated"
echo "PASS atomic refresh (input, NAT, bridge, failed updates and explicit cleanup)"
ISOLATED
