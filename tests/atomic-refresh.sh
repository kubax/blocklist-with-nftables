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
export no_proxy=127.0.0.1 TZ=UTC0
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

first_url=http://127.0.0.1:8000/first
second_url=http://127.0.0.1:8000/second
cat > "$BLOCKLIST_CONFIG" <<EOF
list_url=$first_url
list_url=$second_url
cache_dir=$tmp/feeds
state_dir=$tmp/state
cache_max_age_hours=0
log_file=$tmp/blocklist.log
white_list=$tmp/whitelist
black_list=$tmp/blacklist
EOF
touch "$tmp/whitelist" "$tmp/blacklist"
export NFT=$(command -v nft)
refresh() {
    perl ./blocklist.pl "$@" >"$tmp/run.log" 2>&1 || { cat "$tmp/run.log" >&2; return 1; }
}
expect_feed_outage() {
    status=0
    perl ./blocklist.pl "$@" >"$tmp/run.log" 2>&1 || status=$?
    test "$status" -eq 1
    grep -Fxq 'Error: no usable feeds; applied only the local blacklist and whitelist' "$tmp/run.log"
}
expect_unchanged() {
    nft -s list ruleset >"$tmp/before"
    if perl ./blocklist.pl "$@" >"$tmp/run.log" 2>&1; then
        echo "Expected refresh to fail: $*" >&2
        exit 1
    fi
    nft -s list ruleset >"$tmp/after"
    cmp "$tmp/before" "$tmp/after"
    if grep -Fxq 'Global' "$tmp/run.log"; then exit 1; fi
}

expect_counts() {
    awk -v heading="$1" -v v4="  IPv4: loaded=$2 added=$3 removed=$4" \
        -v v6="  IPv6: loaded=$5 added=$6 removed=$7" '
        $0 == heading {
            if (getline && $0 == v4 && getline && $0 == v6) found = 1
        }
        END { exit !found }
    ' "$tmp/run.log" || { cat "$tmp/run.log" >&2; return 1; }
}

has_element() {
    nft get element "$1" blocklist "$2" "{ $3 }" >/dev/null 2>&1
}
expect_absent() {
    if has_element "$@"; then
        echo "Unexpected blocklist entry: $3" >&2
        exit 1
    fi
}

# With file logging disabled, both progress and errors remain available to systemd.
sed 's/^log_file=/#log_file=/' "$BLOCKLIST_CONFIG" >"$tmp/no-file.conf"
status=0
BLOCKLIST_CONFIG="$tmp/no-file.conf" perl ./blocklist.pl >"$tmp/stdout" 2>"$tmp/stderr" || status=$?
test "$status" -eq 1
grep -Fxq 'Feeds: downloaded=0 cached=0 missing=2' "$tmp/stdout"
grep -Fxq 'Error: no usable feeds; applied only the local blacklist and whitelist' "$tmp/stderr"
test ! -e "$tmp/blocklist.log"

nft add table inet unrelated
nft 'add set inet unrelated ipv4 { type ipv4_addr; }'
nft 'add element inet unrelated ipv4 { 203.0.113.1 }'
# Start without any caches and apply both local lists.
printf '%s\n' '192.0.2.40' '192.0.2.41' >"$tmp/blacklist"
echo '192.0.2.41' >"$tmp/whitelist"
expect_feed_outage
expect_counts Global 1 1 0  0 0 0
has_element ip ipv4 192.0.2.40
expect_absent ip ipv4 192.0.2.41
grep -Fxq 'Feeds: downloaded=0 cached=0 missing=2' "$tmp/run.log"
grep -Fq 'Error: no usable feeds' "$tmp/run.log"
grep -Fq 'Error: no usable feeds' "$tmp/blocklist.log"

# A cache directory that cannot be opened must also allow a local-only update.
sed 's|^cache_dir=.*|cache_dir=/dev/null/feeds|' "$BLOCKLIST_CONFIG" >"$tmp/inaccessible.conf"
: >"$tmp/blacklist"
: >"$tmp/whitelist"
BLOCKLIST_CONFIG="$tmp/inaccessible.conf" expect_feed_outage
expect_counts Global 0 0 1  0 0 0
nft get element inet unrelated ipv4 '{ 203.0.113.1 }' >/dev/null

# One valid feed is enough even if another has never been fetched.
printf '%s\n' '2001:db8::1' '2001:db8::8' >"$tmp/second"
refresh
has_element ip6 ipv6 2001:db8::8
grep -Eq 'Warning: .*/first \(HTTP 404 [^)]*\); no usable cached feed, skipping' "$tmp/blocklist.log"
grep -Fxq 'Feeds: downloaded=1 cached=0 missing=1' "$tmp/run.log"
expect_counts "$second_url [baseline]" 0 unknown unknown  2 unknown unknown
set -- "$tmp/feeds/"*.list
test "$#" -eq 1
second_cache=$1
test -s "$second_cache"

# Switching an existing installation to output only leaves its old log intact.
cp "$tmp/blocklist.log" "$tmp/log-before"
BLOCKLIST_CONFIG="$tmp/no-file.conf" refresh
grep -Fxq 'Global' "$tmp/run.log"
cmp "$tmp/log-before" "$tmp/blocklist.log"

# With the only cached feed corrupted, drop its old entries unless blocked locally.
mv "$tmp/second" "$tmp/second.saved"
sed -i '$d' "$second_cache"
printf '%s\n' '2001:db8::1' '2001:db8::9' >"$tmp/blacklist"
echo '2001:db8::9' >"$tmp/whitelist"
expect_feed_outage
expect_counts Global 0 0 0  1 0 1
has_element ip6 ipv6 2001:db8::1
expect_absent ip6 ipv6 2001:db8::8
mv "$tmp/second.saved" "$tmp/second"
: >"$tmp/blacklist"
: >"$tmp/whitelist"
refresh
touch -t 202001011200.00 "$second_cache"
rm "$tmp/second"
refresh
grep -Fxq 'Feeds: downloaded=0 cached=1 missing=1' "$tmp/run.log"
has_element ip6 ipv6 2001:db8::8
printf '%s\n' '192.0.2.1' '2001:db8::1' >"$tmp/first"
refresh
has_element ip ipv4 192.0.2.1
has_element ip6 ipv6 2001:db8::8
grep -Eq '/second \(HTTP 404 [^)]*\); using cached feed from 2020-01-01 12:00:00 UTC' "$tmp/run.log"

expect_counts Global 1 1 0  2 0 0
expect_counts "$first_url [baseline]" 1 unknown unknown  1 unknown unknown
expect_counts "$second_url [cached]" 0 0 0  2 0 0
grep -Fxq 'Feeds: downloaded=1 cached=1' "$tmp/run.log"

# A healthy feed adds and withdraws entries while the other one is still down.
# Their shared IPv6 address must remain present through the cached feed alone.
echo 192.0.2.2 >"$tmp/first"
echo 192.0.2.3 >"$tmp/blacklist"
echo 2001:db8::8 >"$tmp/whitelist"
refresh
has_element ip ipv4 192.0.2.2
has_element ip ipv4 192.0.2.3
has_element ip6 ipv6 2001:db8::1
expect_absent ip ipv4 192.0.2.1
expect_absent ip6 ipv6 2001:db8::8
expect_counts Global 2 2 1  1 0 1
expect_counts "$first_url [downloaded]" 1 1 1  0 0 1
expect_counts "$second_url [cached]" 0 0 0  2 0 0

# Unusable HTTP 200 responses must not replace the last valid download.
: >"$tmp/second"
refresh
expect_counts Global 2 0 0  1 0 0
has_element ip6 ipv6 2001:db8::1
printf '%s\n' '# no usable entries' 'invalid' '192.0.2.1/33' '2001:db8::1/129' >"$tmp/second"
refresh
grep -Fq 'second (no valid IP addresses or networks); using cached feed from 2020-01-01 12:00:00 UTC' "$tmp/run.log"
has_element ip6 ipv6 2001:db8::1

# Local exceptions still take effect when every provider is offline.
mv "$tmp/first" "$tmp/first.saved"
: >"$tmp/whitelist"
refresh
has_element ip ipv4 192.0.2.2
has_element ip6 ipv6 2001:db8::8
grep -Fxq 'Feeds: downloaded=0 cached=2' "$tmp/run.log"
mv "$tmp/first.saved" "$tmp/first"

# Even a truncated cache with one valid IP left must be rejected.
sed -i '$d' "$second_cache"
refresh
expect_absent ip6 ipv6 2001:db8::8
has_element ip ipv4 192.0.2.2
grep -Fq 'second (no valid IP addresses or networks); no usable cached feed' "$tmp/run.log"

# Recovery replaces the old copy. The next outage must use the recovered version.
echo 2001:db8::2 >"$tmp/second"
refresh
expect_counts "$second_url [baseline]" 0 unknown unknown  1 unknown unknown
rm "$tmp/second"
refresh
has_element ip6 ipv6 2001:db8::2
expect_absent ip6 ipv6 2001:db8::1
echo 2001:db8::2 >"$tmp/second"

# A replacement URL cannot inherit another URL's cache. Removed feeds are ignored.
cp "$BLOCKLIST_CONFIG" "$tmp/original.conf"
sed -i 's|:8000/second|:8000/replacement|' "$BLOCKLIST_CONFIG"
refresh
expect_absent ip6 ipv6 2001:db8::2
grep -Eq '/replacement \(HTTP 404 [^)]*\); no usable cached feed' "$tmp/run.log"
sed -i '/:8000\/replacement/d' "$BLOCKLIST_CONFIG"

# Leave only the healthy feed's address blocked, then whitelist it too.
cp "$tmp/blacklist" "$tmp/whitelist"
refresh
has_element ip ipv4 192.0.2.2
expect_absent ip6 ipv6 2001:db8::2
cat "$tmp/first" >>"$tmp/whitelist"
refresh
grep -Fxq 'Feeds: downloaded=1 cached=0' "$tmp/run.log"
expect_counts Global 0 0 1  0 0 0
test "$(nft list tables)" = "table inet unrelated"

# Removing the exceptions restores both the feed and the local block.
: >"$tmp/whitelist"
refresh
expect_counts Global 2 2 0  0 0 0
mv "$tmp/original.conf" "$BLOCKLIST_CONFIG"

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
expect_counts "$first_url [downloaded]" 1 0 0  0 0 0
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
expect_counts Global 3 0 0  0 0 0
nft get element bridge blocklist ipv4 '{ 192.0.2.4 }' >/dev/null
if nft list table inet blocklist >/dev/null 2>&1; then exit 1; fi

echo 2001:db8::4 >"$tmp/first"
echo 2001:db8::5 >"$tmp/second"
: >"$tmp/blacklist"
refresh
nft get element ip6 blocklist ipv6 '{ 2001:db8::4 }' >/dev/null
if nft list table ip blocklist >/dev/null 2>&1; then exit 1; fi
if nft list table bridge blocklist >/dev/null 2>&1; then exit 1; fi

# Equivalent IPv6 spellings must match for both a feed and the local blacklist.
echo '2001:0DB8:0000:0000:0000:0000:0000:0006' >"$tmp/blacklist"
printf '%s\n' '2001:0DB8:0000:0000:0000:0000:0000:0004' '2001:db8::6' >"$tmp/whitelist"
refresh
expect_absent ip6 ipv6 2001:db8::4
expect_absent ip6 ipv6 2001:db8::6
has_element ip6 ipv6 2001:db8::5

# Replacing one prefix per family keeps both totals constant.
echo '198.51.100.0/28' >"$tmp/first"
echo '2001:db8:1::/120' >"$tmp/second"
: >"$tmp/blacklist"
refresh
expect_counts Global 1 1 0  1 1 1
echo '198.51.100.16/28' >"$tmp/first"
echo '2001:db8:2::/120' >"$tmp/second"
refresh
expect_counts Global 1 1 1  1 1 1
expect_counts "$first_url [downloaded]" 1 1 1  0 0 0
expect_counts "$second_url [downloaded]" 0 0 0  1 1 1
grep -Fq 'Feeds: downloaded=2 cached=0' "$tmp/blocklist.log"

# Read the actual firewall, including changes made between runs.
nft 'add element ip blocklist ipv4 { 192.0.2.99 }'
echo '2001:0DB8:0002::/120' >"$tmp/second"
refresh
expect_counts Global 1 0 1  1 0 0
expect_counts "$second_url [downloaded]" 0 0 0  1 0 0

# A failed pre-update read leaves the delta unknown while the refresh still succeeds.
cat >"$tmp/fail-first-read" <<'WRAPPER'
#!/bin/sh
if [ "$1" = -j ] && [ ! -e "$0.seen" ]; then
    touch "$0.seen"
    exit 1
fi
exec nft "$@"
WRAPPER
chmod +x "$tmp/fail-first-read"
echo '192.0.2.7' >"$tmp/first"
NFT="$tmp/fail-first-read" refresh
expect_counts Global 1 unknown unknown  1 unknown unknown
grep -Fq 'Warning: blocklist counts unavailable' "$tmp/run.log"
has_element ip ipv4 192.0.2.7

# One source withdraws a shared IP. The other source keeps the global entry.
printf '%s\n' '192.0.2.10' '192.0.2.11' '2001:DB8::7' >"$tmp/first"
echo '192.0.2.10' >"$tmp/second"
refresh
printf '%s\n' '192.0.2.11' '192.0.2.11/32' 'invalid' '2001:db8::7/128' >"$tmp/first"
refresh
expect_counts Global 2 0 0  1 0 0
expect_counts "$first_url [downloaded]" 1 0 1  1 0 0
expect_counts "$second_url [downloaded]" 1 0 0  0 0 0

# Existing configs inherit a 24-hour limit. Cache reads must not reset its age.
sed -i '/^cache_max_age_hours=/d' "$BLOCKLIST_CONFIG"
printf '%s\n' '192.0.2.10' '192.0.2.11' >"$tmp/first"
printf '%s\n' '192.0.2.10' '2001:db8::8' >"$tmp/second"
echo '192.0.2.90' >"$tmp/blacklist"
: >"$tmp/whitelist"
refresh
mv "$tmp/second" "$tmp/second.saved"
touch -d '23 hours ago' "$second_cache"
mtime=$(stat -c %Y "$second_cache")
refresh
grep -Fxq 'Feeds: downloaded=1 cached=1' "$tmp/run.log"
test "$(stat -c %Y "$second_cache")" = "$mtime"
has_element ip6 ipv6 2001:db8::8

touch -d '24 hours ago' "$second_cache"
mtime=$(stat -c %Y "$second_cache")
refresh
grep -Fxq "$second_url [expired]" "$tmp/run.log"
grep -Fxq 'Feeds: downloaded=1 cached=0 expired=1' "$tmp/run.log"
test "$(stat -c %Y "$second_cache")" = "$mtime"
expect_absent ip6 ipv6 2001:db8::8
has_element ip ipv4 192.0.2.10
has_element ip ipv4 192.0.2.90

# Extending the limit allows reuse. A valid identical download renews the copy.
echo 'cache_max_age_hours=48' >>"$BLOCKLIST_CONFIG"
refresh
has_element ip6 ipv6 2001:db8::8
mv "$tmp/second.saved" "$tmp/second"
refresh
expect_counts "$second_url [downloaded]" 1 0 0  1 0 0
test "$(stat -c %Y "$second_cache")" -gt "$mtime"

# On total expiry, apply the local lists and still report the outage to systemd.
printf '%s\n' '192.0.2.90' '192.0.2.11' '2001:db8::8' >"$tmp/blacklist"
echo '2001:db8::8' >"$tmp/whitelist"
echo "list_url=http://127.0.0.1:8000/missing" >>"$BLOCKLIST_CONFIG"
touch -d '49 hours ago' "$tmp/feeds/"*.list
rm "$tmp/first" "$tmp/second"
expect_feed_outage
grep -Fxq 'Feeds: downloaded=0 cached=0 expired=2 missing=1' "$tmp/run.log"
expect_counts Global 2 0 1  0 0 1
has_element ip ipv4 192.0.2.90
has_element ip ipv4 192.0.2.11
expect_absent ip ipv4 192.0.2.10
expect_absent ip6 ipv6 2001:db8::8
sed -i '/:8000\/missing/d' "$BLOCKLIST_CONFIG"
: >"$tmp/blacklist"
expect_feed_outage
grep -Fxq 'Feeds: downloaded=0 cached=0 expired=2' "$tmp/run.log"
expect_counts Global 0 0 2  0 0 0
test "$(nft list tables)" = "table inet unrelated"
nft get element inet unrelated ipv4 '{ 203.0.113.1 }' >/dev/null

# Empty local lists must also withdraw a loaded feed in NAT and bridge mode.
for mode in -n -b; do
    echo '2001:db8::55' >"$tmp/second"
    refresh "$mode"
    rm "$tmp/second"
    touch -d '49 hours ago' "$second_cache"
    expect_feed_outage "$mode"
    expect_counts Global 0 0 0  0 0 1
    nft get element inet unrelated ipv4 '{ 203.0.113.1 }' >/dev/null
done

# Four of five feeds supply data after a total outage. One more URL also works.
echo '192.0.2.90' >"$tmp/blacklist"
cp "$BLOCKLIST_CONFIG" "$tmp/two.conf"
for n in 1 2 3 4; do
    echo "192.0.2.$n" >"$tmp/feed$n"
    echo "list_url=http://127.0.0.1:8000/feed$n" >>"$BLOCKLIST_CONFIG"
done
sed -i -e '/:8000\/first$/d' -e 's|:8000/second$|:8000/missing|' "$BLOCKLIST_CONFIG"
refresh
grep -Fxq 'Feeds: downloaded=4 cached=0 missing=1' "$tmp/run.log"
expect_counts Global 5 5 0  0 0 0
echo "list_url=$second_url" >>"$BLOCKLIST_CONFIG"
refresh
grep -Fxq 'Feeds: downloaded=4 cached=0 expired=1 missing=1' "$tmp/run.log"
expect_counts Global 5 0 0  0 0 0

# Excluding a source can leave only whitelisted entries in the usable feed.
sed 's|:8000/second$|:8000/missing|' "$tmp/two.conf" >"$BLOCKLIST_CONFIG"
: >"$tmp/blacklist"
echo '192.0.2.7' >"$tmp/first"
echo '192.0.2.7' >"$tmp/whitelist"
refresh
expect_counts Global 0 0 5  0 0 0

# Reject the first N writes in the kernel. Reads and later writes reach real nft.
cat >"$tmp/reject-writes" <<'WRAPPER'
#!/bin/sh
set -eu
if [ "$1" = -f ]; then
    echo attempt >>"$ATTEMPTS"
    if [ "$(wc -l <"$ATTEMPTS")" -le "$REJECT_WRITES" ]; then
        echo 'delete chain inet unrelated missing_chain' >>"$2"
    fi
fi
exec nft "$@"
WRAPPER
chmod +x "$tmp/reject-writes"
export ATTEMPTS="$tmp/attempts"
rejected_refresh() {
    : >"$ATTEMPTS"
    status=0
    NFT="$tmp/reject-writes" REJECT_WRITES=$1 perl ./blocklist.pl >"$tmp/run.log" 2>&1 || status=$?
    test "$status" -eq 1
    test "$(wc -l <"$ATTEMPTS")" -eq "$2"
    grep -Fq "$3" "$tmp/run.log" || { cat "$tmp/run.log" >&2; return 1; }
    nft get element inet unrelated ipv4 '{ 203.0.113.1 }' >/dev/null
}

last="$tmp/state/last-feed-apply"
first_failure="$tmp/state/first-apply-failure"
echo '192.0.2.7' >"$tmp/first"
printf '%s\n' 192.0.2.8 192.0.2.9 >"$tmp/blacklist"
echo '192.0.2.9' >"$tmp/whitelist"
refresh
test "$(cat "$last")" -ge "$(date -d '1 minute ago' +%s)"
has_element ip ipv4 192.0.2.7

# An existing installation has no timestamp. Repeated rejections never restart its grace period.
rm "$last"
rejected_refresh 1 1 '24-hour grace period'
test -s "$first_failure"
date -d '23 hours ago' +%s >"$first_failure"
anchor=$(cat "$first_failure")
rejected_refresh 1 1 '24-hour grace period'
test "$(cat "$first_failure")" = "$anchor"
test ! -e "$last"
has_element ip ipv4 192.0.2.7

date -d '24 hours ago' +%s >"$first_failure"
anchor=$(cat "$first_failure")
rejected_refresh 1 2 'applied only the local blacklist and whitelist'
expect_absent ip ipv4 192.0.2.7
has_element ip ipv4 192.0.2.8
expect_absent ip ipv4 192.0.2.9
test "$(cat "$first_failure")" = "$anchor"
test ! -e "$last"

# Recovery from a cached feed also records a success and retires the migration marker.
rm "$tmp/first"
refresh
grep -Fq "$first_url [cached]" "$tmp/run.log"
has_element ip ipv4 192.0.2.7
test ! -e "$first_failure"
test "$(cat "$last")" -ge "$(date -d '1 minute ago' +%s)"

date -d '24 hours ago' +%s >"$last"
anchor=$(cat "$last")
nft -s list ruleset >"$tmp/before"
rejected_refresh 3 3 'previous blocklist rules may still be active'
nft -s list ruleset >"$tmp/after"
cmp "$tmp/before" "$tmp/after"
rejected_refresh 2 3 'managed blocklist tables cleared, including local blocks'
test "$(nft list tables)" = "table inet unrelated"
test "$(cat "$last")" = "$anchor"

# Without a usable feed, a successful local update stays in place even after 24 h.
# If that same local update is rejected, the only retry needed is scoped cleanup.
touch -d '49 hours ago' "$tmp/feeds/"*.list
expect_feed_outage
has_element ip ipv4 192.0.2.8
test "$(cat "$last")" = "$anchor"
rejected_refresh 1 2 'managed blocklist tables cleared, including local blocks'
test "$(nft list tables)" = "table inet unrelated"
test "$(cat "$last")" = "$anchor"

refresh -c
test "$(nft list tables)" = "table inet unrelated"
echo "PASS per-feed cache and atomic refresh (input, NAT, bridge, failed updates and explicit cleanup)"
ISOLATED
