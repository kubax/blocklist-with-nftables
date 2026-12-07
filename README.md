blocklist-with-nftables
====================
Use at your own risk :)

Tested on Debian Trixie.

## What it does ##
This script automatically downloads blocklists from sources you can define in `blocklist.conf` (simple key=value format).

Then it will create nftables sets. One for IPv4 IPs and one for IPv6 IPs.

The nftables chains log packets from blocked IPs to the kernel log and drop them.

Configure one or more sources with one `list_url` line per URL. Each refresh tries
every distinct URL. A complete HTTP 200 response with at least one valid IPv4 or
IPv6 address or CIDR replaces that URL's cached copy. On a download
error or an empty or unusable list, the script can reuse the cached copy and logs its
last valid download time in UTC.

`cache_max_age_hours` defaults to 24, including when omitted. Set it to a whole
number of hours, or to 0 for unlimited reuse. The age comes from the cache file's
modification time. Each valid download replaces the file, even when the content
is identical. Reading the cache during an outage preserves that timestamp.

At the first refresh at or beyond the age limit, an unavailable feed is excluded.
Its file stays on disk for comparison when downloads resume. Entries shared with
another active source or the local blacklist remain subject to the usual whitelist.
Removing a URL from the configuration drops its contribution on the next successful refresh.

The optional `cache_dir` setting defaults to `/var/lib/blocklist/feeds`. Each
filename is the SHA-256 of the exact URL followed by `.list`. The script checks
the content checksum before reuse. When a download fails and its cache is missing,
invalid or expired, the script logs the URL and the reason and skips that source.
A single valid download or usable cached feed is enough to continue. If every
source is unusable, the script applies the local blacklist with the whitelist
exceptions. This removes addresses blocked solely by a feed. If the local lists
leave no addresses to block, the managed blocklist becomes empty. After applying
the update, the script reports the outage and exits with status 1.

The script combines the selected feeds with the current local blacklist and whitelist.
If the resulting list is empty, the existing rules stay in effect except when an
unavailable feed was excluded. In that case the blocklist can become empty, allowing
stale entries to be withdrawn.
A successful refresh replaces the managed tables in a single nftables transaction, including
when switching between input, NAT and bridge mode. Use `-c` to remove the managed tables.

**If nftables rejects an update**, the script keeps the existing rules for 24 hours
after the last successful `nft -f` using at least one downloaded or cached feed.
Every run tries the normal update first. Once those 24 hours have elapsed, a
rejection triggers a second transaction using only the local blacklist and whitelist.
If nftables rejects the local rules too, the script tries to remove its own
`blocklist` tables, including local blocks. Other firewall tables stay in place.
When the first transaction was already local-only, it goes straight to this cleanup
after a rejection and expiry of the grace period. A successful fallback or cleanup
still exits with status 1. If cleanup also fails, the log warns that old rules may remain.

The optional `state_dir` setting defaults to `/var/lib/blocklist`. Its
`last-feed-apply` file contains the Unix timestamp of the last successful
feed-backed nftables transaction. To display it on Debian, run
`date -u -d "@$(cat /var/lib/blocklist/last-feed-apply)"`.
On upgrade, if that time is unknown, the first rejection starts a full 24-hour
grace period in `first-apply-failure`. Further failures, local-only updates and
cleanup leave the clock alone. This delay is independent of `cache_max_age_hours`.

The log counts downloads and cache fallbacks. It reports expired caches as `expired`
and missing or invalid caches as `missing`. After each applied update, including
withdrawal of expired feeds, the `Global` section compares the managed nftables
sets before and after the update.
Each distinct address, prefix or range counts as one entry. An unreadable snapshot
produces a warning and `unknown` for the affected counts.

Each usable URL also has its own IPv4 and IPv6 totals and changes. These count the
distinct addresses and networks published by that feed, before local filtering.
A shared entry counts once in each feed that publishes it. The status shows how to
interpret its changes:

- `[downloaded]` compares the download with the last valid cache for that URL.
- `[cached]` uses the last valid copy, so both change counts are zero.
- `[expired]` reports the last valid download time. The feed contributes no entries.
- `[baseline]` marks a valid download with no usable previous copy. The total is
  known and both change counts are `unknown`. It counts as a downloaded feed.

Feed reports also appear when a firewall update fails. A `Global` section records
the counts only after the firewall update has been applied.

Changes
--------

- `v1.2.12`: @pingou2712: Use the systemd journal by default and keep writing a separate log file when `log_file` is configured.
- `v1.2.11`: @pingou2712: After 24 hours without a successful feed-backed firewall update, fall back to local rules on rejection and clear the managed tables if those rules also fail.
- `v1.2.10`: @pingou2712: Skip unavailable feeds while another feed has a valid download or cache. Apply only the local lists and report an error when all feeds are unusable.
- `v1.2.9`: @pingou2712: Expire unavailable feeds' cached lists after 24 hours by default. Set `cache_max_age_hours` to change the limit or use `0` for unlimited reuse.
- `v1.2.8`: @pingou2712: Update documentation.
- `v1.2.7`: @pingou2712: Log IPv4 and IPv6 totals, additions and removals for the firewall and for each feed. Report how many feeds were downloaded or reused from cache.
- `v1.2.6`: @pingou2712: Use HTTPS for the default Blocklist.de feed. Existing installations can update the URL in their local `blocklist.conf`.
- `v1.2.5`: @pingou2712: Match individual whitelist addresses by their numeric value so equivalent IPv6 spellings receive the same treatment.
- `v1.2.4`: @pingou2712: Install the systemd service and timer. The service runs the installed script in NAT mode. Reinstallation preserves existing `blocklist.conf`, `whitelist`, and `blacklist` files.
- `v1.2.3`: @pingou2712: Cache the last valid download for each URL so other feeds can still update during a provider outage.
- `v1.2.2`: @pingou2712: Replace the managed tables in one nftables transaction. Keep the existing rules if validation fails or nftables rejects the update.
- `v1.2.1`: move configuration values to external `blocklist.conf` and document external config usage

> Upgrade note: if you are upgrading from an older release that used `config.pl`, migrate your configuration into `blocklist.conf` and place it either next to the script or in `/etc/blocklist/blocklist.conf`.

- `v1.2.0`: modernize Perl implementation, remove wget/rm shell calls, and use safer nft execution
- `v1.1.8`: @pingou2712: add option to block nat instead and add files and script for systemd
- `v1.1.7`: @pingou2712: Update README.md in order to include systemd
- `v1.1.6`: @pingou2712: add option to block bridge instead
- `v1.1.5`: @kubax: greatly improved speed. switching to nft -f instead of pushing every
- `v1.1.4`: switch to nftables
- `v1.1.3`: @Sheogorath-SI: increase maxelemt to fit more than 65536 entries
- `v1.1.2`: @kubax: add support for ip6tables (iptables on Arch Linux refuses ipv6 rules)
- `v1.1.1`: short Help (-h) and Cleanup (-c) available. Binary should now be found automatically.
- `v1.1.0`: blocklist-with-ipset is now IPV6 compatible (Yayyy :) )
- `v1.0.4`: Path to white and blacklist is now set automatically
- `v1.0.3`: Now you can set multiple blocklist sources
- `v1.0.2`: Added a whitelist and blacklist

<br>
**!!! IMPORTANT !!!!**

When upgrading to V1.1.2+ you might want to manually delete the iptables INPUT BLOCKLIST rule with the target match-set blocklist-v6 src

--

When upgrading from a version lower than 1.1.0 you might have to manually remove duplicated INPUT Rules or run

	./blocklist -c

*Ignore error messages that might show up.*

The script uses the `nft` binary. If the script complains that it can't find it, make sure it is in the environment `PATH`, or set the `NFT` environment variable to the full binary path.

You can find the binary path with `which nft`.

## IP Blocking Strategies

### Blocking IPs at the Input Level (No Flag Required)

The foundational defense mechanism involves blocking incoming malicious IPs right at the network interface level. This straightforward approach ensures immediate protection against external threats trying to infiltrate the system.

### Pre-routing for Host and NAT (Use Flag -n)

To secure both the host and manage NAT configurations, pre-routing rules are applied within the inet table. Utilizing the -n flag enables this dual-purpose protection, preventing malicious IPs from affecting the host and any internal networks operating behind NAT.

### Bridge Pre-routing Protection (Use Flag -b)

Activating the -b flag, our IP blocking system addresses scenarios involving virtual bridges linked to physical interfaces. This setup guarantees comprehensive defense for both the host and virtual machines equipped with real IP addresses, fortifying the network against unauthorized access through these bridges.

## INSTALL ##

1. Install Perl 5.32+, nftables and make. If not you can usually install it with your distribution software management tool. E.g. apt for Debian/Ubuntu/Mint.

		apt-get install perl nftables make

2. Download the ZIP, or Clone the repository, to a folder on your system.

3. From the repository directory, run `sudo make install`. Then edit
   `/etc/blocklist/blocklist.conf` to choose your feeds and local paths. On upgrade,
   rerun `sudo make install`. It updates the executable and the systemd units.
   It creates `blocklist.conf`, `whitelist`, and `blacklist` individually when missing.
   Existing local copies are preserved. The separate `make uninstall` target removes
   `/etc/blocklist/`. For a staged installation, use `make install PREFIX=/path/to/staging-root`.

Example `blocklist.conf` (simple `key=value` format):

    # blocklist.conf
    list_url=https://lists.blocklist.de/lists/all.txt
    list_url=https://www.spamhaus.org/drop/drop.txt
    cache_max_age_hours=24
    #log_file=/var/log/blocklist
    white_list=/etc/blocklist/whitelist
    black_list=/etc/blocklist/blacklist

    # You can repeat `list_url=` for multiple sources and add inline comments with `#`.

4. Schedule the script execution using either a cron job or systemd (see below).

5. If you have an ip you definitly want to block just put it in blacklist. If you have an IP you definitly never want to have blocked put it in whitelist. This two files are just text lists seperated by new lines. So for example

		#blacklist
		2.2.2.2
		3.3.3.3

		#and in whitelist
		4.4.4.4
	 	5.5.5.5

To run the installed script manually in input mode:

	sudo /sbin/blocklist.pl

## Refresh logs

When the timer starts `blocklist.service`, systemd captures the script's standard
output and standard error in the journal. This is the default on a new installation.
To see today's refreshes, including feed counts and errors, run:

```sh
journalctl -u blocklist.service --since today
```

Journald handles rotation and retention. When you run the script manually,
messages appear in your terminal. Under cron, cron handles the output according
to its mail settings unless the job redirects it.

### Optional text file and logrotate

To also write refresh messages to a text file, uncomment this line in
`/etc/blocklist/blocklist.conf`:

```ini
log_file=/var/log/blocklist
```

Existing installations with `log_file` set keep writing to their configured path
after an upgrade. To switch to journal-only logging under systemd, comment out
that line. The change takes effect on the next run.

If you enable the file, install `logrotate` and create
`/etc/logrotate.d/blocklist` with the rule below. Use the same path as `log_file`.
The system's scheduled logrotate run rotates a nonempty file daily, keeps four
archives and starts compressing them on the following rotation.

```text
/var/log/blocklist {
    daily
    rotate 4
    missingok
    notifempty
    compress
    delaycompress
}
```

## Scheduling Execution
### Using a Cron Job
For an hourly NAT refresh, add this line to `/etc/crontab`:

```cron
0 * * * * root /sbin/blocklist.pl -n
```

Use `-b` for bridge mode or omit the flag for input mode. If you enable
`log_file` and only want error output sent by cron, append `> /dev/null`.

### Using systemd

`make install` installs `blocklist.service` and `blocklist.timer` in
`/usr/lib/systemd/system/`. The service runs `/sbin/blocklist.pl -n` in NAT mode.
After installation, run:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now blocklist.timer
```

To see the next scheduled run, use `systemctl status blocklist.timer`. To inspect
the most recent service run, use `systemctl status blocklist.service`. The service
exits after each refresh, so `inactive (dead)` is normal between runs. The
timestamped journal includes the result and the per-feed counts (see [Refresh logs](#refresh-logs)).

On upgrade, run `sudo systemctl daemon-reload` so systemd reads the updated units.
If you previously used `create_symlinks.sh` or installed units manually in
`/etc/systemd/system/`, those take precedence. Inspect them with
`systemctl cat blocklist.service blocklist.timer`. Transfer any local changes to drop-ins, then
move the old unit files or links out of `/etc/systemd/system/`. Reload systemd
and run `sudo systemctl reenable blocklist.timer` if the old timer was enabled.

To change the mode, use `sudo systemctl edit blocklist.service`. For bridge mode:

```ini
[Service]
ExecStart=
ExecStart=/sbin/blocklist.pl -b
```

For input mode, use `ExecStart=/sbin/blocklist.pl` in the same override.

## CLEANUP ##
If you want to remove the managed nftables tables just run

	./blocklist.pl -c

## FORWARD CONNECTION ##
If you want to block bridge instead, add the -b flag:

	./blocklist.pl -b

If you want to block nat instead, add the -n flag:

	./blocklist.pl -n

## Credits ##

virus2500: https://github.com/virus2500

Sheogorath-SI: https://github.com/Sheogorath-SI

pingou2712: https://github.com/pingou2712
