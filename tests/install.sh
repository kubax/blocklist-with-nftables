#!/bin/sh
# Exercise the installer inside a disposable filesystem tree.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
root="$tmp/staging root"
etc="$root/etc/blocklist"
units="$root/usr/lib/systemd/system"
program="$root/sbin/blocklist.pl"

install_to_root() {
    make -s --no-print-directory install PREFIX="$root"
}

check_program_and_units() {
    cmp blocklist.pl "$program"
    test -x "$program"
    cmp systemd/blocklist.service "$units/blocklist.service"
    cmp systemd/blocklist.timer "$units/blocklist.timer"
    test "$(sed -n 's/^ExecStart=//p' "$units/blocklist.service")" = '/sbin/blocklist.pl -n'
}

install_to_root
check_program_and_units
for file in blocklist.conf whitelist blacklist; do
    cmp "$file" "$etc/$file"
done

grep -Fxq '#log_file=/var/log/blocklist' "$etc/blocklist.conf"
if grep -Eq '^[[:space:]]*log_file[[:space:]]*=' "$etc/blocklist.conf"; then exit 1; fi

# Locally selected feeds and lists must survive while the program and units update.
printf '%s\n' 'list_url=https://example.org/local-feed' >"$etc/blocklist.conf"
echo "log_file=$tmp/existing.log" >>"$etc/blocklist.conf"
echo 192.0.2.1 >"$etc/whitelist"
echo 2001:db8::1 >"$etc/blacklist"
chmod 0600 "$etc/blocklist.conf"
mkdir "$tmp/expected"
cp "$etc/"* "$tmp/expected/"
for file in "$program" "$units/blocklist.service" "$units/blocklist.timer"; do
    echo 'previous version' >"$file"
done
install_to_root
check_program_and_units
for file in blocklist.conf whitelist blacklist; do
    cmp "$tmp/expected/$file" "$etc/$file"
done
test "$(stat -c %a "$etc/blocklist.conf")" = 600

# Restore just the missing default and keep an administrator-managed symlink,
# even if its external target is temporarily unavailable.
rm "$etc/blacklist" "$etc/whitelist"
ln -s "$tmp/external-whitelist" "$etc/whitelist"
install_to_root
cmp blacklist "$etc/blacklist"
cmp "$tmp/expected/blocklist.conf" "$etc/blocklist.conf"
test "$(readlink "$etc/whitelist")" = "$tmp/external-whitelist"
test ! -e "$tmp/external-whitelist"

echo 'PASS staged install, systemd command and preservation of local configuration'
