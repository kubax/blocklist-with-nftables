#!/usr/bin/env perl
use v5.32;
use strict;
use warnings;

use Digest::SHA qw(sha256_hex);
use Fcntl qw(:flock);
use File::Spec;
use File::Path qw(make_path);
use File::Temp qw(tempfile);
use Getopt::Long qw(GetOptions);
use HTTP::Tiny;
use JSON::PP ();
use POSIX qw(strftime);
use Socket qw(AF_INET AF_INET6 inet_pton inet_ntop);
use Math::BigInt;

#################################################################
###### Script to parse blocklists. Block new IPs and       ######
###### remove deleted entries by rebuilding nftables sets. ######
###### Multiple lists possible. IPv4 and IPv6 supported.   ######
#################################################################

## config ##
my @list_url;
my $cache_dir;
my $cache_max_age_hours;
my $state_dir;
use constant APPLY_GRACE_SECONDS => 24 * 3600;
my $log_file;
my $white_list;
my $black_list;
my $version = '1.2.12';

## binaries ##
$ENV{PATH} = '/bin:/usr/bin:/usr/local/bin:/sbin:/usr/sbin:/usr/local/sbin';
my $nft = $ENV{NFT} // "nft";

my $table = "blocklist";
my $mode  = "input";

my $skipped = 0;

open my $self, '<', $0 or die "Couldn't open self: $!";
flock $self, LOCK_EX | LOCK_NB or die "This script is already running\n";

init();

sub init {
    my $help;
    my $cleanup;
    my $bridge;
    my $nat;

    GetOptions(
        'h|help'    => \$help,
        'c|cleanup' => \$cleanup,
        'b|bridge'  => \$bridge,
        'n|nat'     => \$nat,
    ) or usage(1);

    usage(0) if $help;
    die "Options --bridge and --nat are mutually exclusive\n" if $bridge && $nat;

    if ($cleanup) {
        my $error = apply_ruleset(managed_table_deletions(managed_table_families()));
        die "$error\n" if defined $error;
        exit 0;
    }

    $mode = "bridge" if $bridge;
    $mode = "nat"    if $nat;

    # determine the config file path
    my ($volume, $directories, $script_name) = File::Spec->splitpath(File::Spec->rel2abs(__FILE__));
    my $default_config = File::Spec->catfile($directories, 'blocklist.conf');
    my $installed_config = '/etc/blocklist/blocklist.conf';
    my $config_file = $ENV{BLOCKLIST_CONFIG} // $default_config;

    unless (-e $config_file) {
        $config_file = $installed_config if -e $installed_config;
    }

    die "Config file not found: $config_file" unless -e $config_file;

    my %c;
    open my $cfg, '<', $config_file or die "Could not open config file $config_file: $!";
    while (my $line = <$cfg>) {
        chomp $line;
        $line =~ s/^\s+|\s+$//g;
            next if $line eq '';
            next if $line =~ /^\s*[#;]/;
            $line =~ s/\s*[#;].*$//;    # strip inline comments (# or ;)
        next if $line =~ /^\s*$/;
        if ($line =~ /^([^=\s]+)\s*=\s*(.*)$/) {
            my ($k, $v) = ($1, $2);
            die "cache_max_age_hours must be a non-negative integer\n"
                if $k eq 'cache_max_age_hours' && $v !~ /\A[0-9]+\z/;
            next if $v eq '';
            if ($k eq 'list_url') {
                push @{ $c{list_url} }, $v;
            } else {
                $c{$k} = $v;
            }
        }
    }
    close $cfg;

    if (!exists $c{list_url} || !exists $c{white_list} || !exists $c{black_list}) {
        die "Invalid config file: missing required configuration keys";
    }

    @list_url   = @{ $c{list_url} };
    $cache_dir  = $c{cache_dir} // '/var/lib/blocklist/feeds';
    $cache_max_age_hours = $c{cache_max_age_hours} // 24;
    $state_dir = $c{state_dir} // '/var/lib/blocklist';
    $log_file   = $c{log_file};
    $white_list = $c{white_list};
    $black_list = $c{black_list};

    ensure_log_file_exists();
    ensure_list_files_exist();

    # Make progress visible to the journal while a refresh is still running.
    STDOUT->autoflush(1);
    # print the version and config for debugging
    print "blocklist-with-nftables version $version\n";
    print "Using the following configuration:\n";
    print "List URLs:\n";
    print "  - $_\n" for @list_url;
    print "Feed cache: $cache_dir\n";
    print "Log file: $log_file\n" if defined $log_file;
    print "Whitelist file: $white_list\n";
    print "Blacklist file: $black_list\n\n";

    main();
}

sub ensure_log_file_exists {
    return unless defined $log_file && length $log_file;

    my ($volume, $directories, $filename) = File::Spec->splitpath($log_file);
    if ($directories && !-d $directories) {
        make_path($directories) or die "Could not create log directory $directories: $!";
    }

    unless (-e $log_file) {
        open my $fh, '>>', $log_file or die "Could not create log file $log_file: $!";
        close $fh or die "Could not close log file $log_file: $!";
    }
}

sub ensure_list_files_exist {
    for my $path ($white_list, $black_list) {
        die "Missing required file: $path\n" unless defined $path && length $path;
        die "Required file not found: $path\n" unless -e $path;
        die "Required file is not readable: $path\n" unless -r $path;
    }
}

sub usage {
    my ($exit_code) = @_;
    print STDERR <<'EOF';
blocklist-with-nftables

This script downloads and parses text files with IPs and blocks them.
Just run ./blocklist.pl

If you want to clean everything up run:
./blocklist.pl -c

If you want to block IPs on the bridge table run:
./blocklist.pl -b

If you want to block IPs on inet table prerouting to protect NAT run:
./blocklist.pl -n

EOF
    exit $exit_code;
}

sub main {
    # Keep only the formatted feed counts until the firewall outcome is known.
    my @feed_report;
    my $ok = eval { refresh(\@feed_report); 1 };
    my $error = $@;
    logging($_) for @feed_report;
    unless ($ok) {
        chomp $error;
        logging($error, \*STDERR);
        exit 1;
    }
}

sub refresh {
    my ($feed_report) = @_;
    logging("Starting blocklist refresh");

    logging("Generating Whitelist Array");
    my @whitelist = read_list_file($white_list);

    logging("Generating Blacklist Array");
    my @blacklist = read_list_file($black_list);

    logging("Generating Blocklist Array");
    my ($blocklist, $skipped_feeds) = download_blocklists($feed_report, @list_url);

    logging("Adding IPs to Blocklist");
    my ($ipv4, $ipv6) = collect_blocklist_entries($blocklist, \@blacklist, \@whitelist);

    unless (@$ipv4 || @$ipv6) {
        die "Refusing to replace the blocklist with an empty ruleset\n" unless $skipped_feeds;
        logging("Warning: no entries remain after excluding unavailable feeds; clearing the managed blocklist");
    }

    logging("Replacing Blocklist Tables (skipped=$skipped)");
    my @old_families = managed_table_families();
    my $before = read_blocklist_sets(\@old_families);
    my $rules = blocklist_ruleset($ipv4, $ipv6, @old_families);
    my $error = apply_ruleset($rules);
    my $outage;
    if (defined $error) {
        $outage = recover_rejected_update($error, scalar @$blocklist, \@blacklist, \@whitelist);
    } elsif (@$blocklist && length $rules) {
        write_apply_time('last-feed-apply');
        my $first_failure = File::Spec->catfile($state_dir, 'first-apply-failure');
        unlink $first_failure or $!{ENOENT} or die "Could not remove $first_failure: $!";
    }

    my $after = read_blocklist_sets();

    logging('Global');
    logging($_) for entry_counts($before, $after);

    die "$outage\n" if defined $outage;
    # Report the outage after nftables has applied the local lists.
    die "Error: no usable feeds; applied only the local blacklist and whitelist\n"
        unless @$blocklist;
}

# Store Unix seconds in the file itself so copying or touching it cannot reset the clock.
sub read_apply_time {
    my ($name) = @_;
    my $path = File::Spec->catfile($state_dir, $name);
    my $fh;
    unless (open $fh, '<', $path) {
        return if $!{ENOENT};
        die "Could not read $path: $!";
    }
    local $/;
    local $! = 0;
    my $stamp = <$fh>;
    die "Could not read $path: $!" if $!;
    close $fh or die "Could not close $path: $!";
    return $1 if defined $stamp && $stamp =~ /\A([0-9]{1,12})\n?\z/ && $1 <= time();
    logging("Warning: invalid timestamp in $path; treating its age as unknown");
    return;
}

sub write_apply_time {
    my ($name) = @_;
    my $now = time();
    atomic_write($state_dir, File::Spec->catfile($state_dir, $name), "$now\n");
    return $now;
}

sub recover_rejected_update {
    my ($error, $had_feed, $blacklist, $whitelist) = @_;
    logging("Error: $error");
    my $since = read_apply_time('last-feed-apply') // read_apply_time('first-apply-failure');
    $since //= write_apply_time('first-apply-failure');
    my $deadline = $since + APPLY_GRACE_SECONDS;
    if (time() < $deadline) {
        my $until = strftime('%Y-%m-%d %H:%M:%S UTC', gmtime($deadline));
        die "Keeping the existing blocklist during the 24-hour grace period (until $until)\n";
    }

    # When all feeds were unusable, the rejected batch already contained only local rules.
    if ($had_feed) {
        logging("Retrying with only the local blacklist and whitelist");
        my ($ipv4, $ipv6) = collect_blocklist_entries([], $blacklist, $whitelist);
        my $local_error = apply_ruleset(blocklist_ruleset($ipv4, $ipv6, managed_table_families()));
        return "Error: feed update rejected; applied only the local blacklist and whitelist"
            unless defined $local_error;
        logging("Error: $local_error");
    }

    logging("Local update rejected; removing only the managed blocklist tables");
    my $cleanup_error = apply_ruleset(managed_table_deletions(managed_table_families()));
    die "Error: cleanup failed; previous blocklist rules may still be active: $cleanup_error\n"
        if defined $cleanup_error;
    return "Error: managed blocklist tables cleared, including local blocks";
}

sub entry_counts {
    my ($before, $after) = @_;
    my @lines;
    for my $label (qw(IPv4 IPv6)) {
        my $set = lc $label;
        my ($loaded, $added, $removed) = ('unknown') x 3;
        $loaded = keys %{ $after->{$set} } if $after;
        if ($before && $after) {
            my $old = $before->{$set};
            my $new = $after->{$set};
            my $common = $old == $new ? $loaded : grep { exists $old->{$_} } keys %$new;
            $added = $loaded - $common;
            $removed = keys(%$old) - $common;
        }
        push @lines, "  $label: loaded=$loaded added=$added removed=$removed";
    }
    return @lines;
}

sub read_list_file {
    my ($path) = @_;
    open my $fh, '<', $path or die "Could not open $path: $!";
    my @lines;
    while (my $line = <$fh>) {
        chomp $line;
        $line =~ s/^\s+|\s+$//g;
        next if $line eq '';
        next if $line =~ /^\s*[#;]/;   # skip full-line comments starting with # or ;
        $line =~ s/\s*[#;].*$//;       # strip inline comments (# or ;)
        $line =~ s/^\s+|\s+$//g;
        next if $line eq '';
        push @lines, $line;
    }
    # print the number of entries read for verification
    logging("Read " . scalar(@lines) . " entries from $path");
    close $fh or die "Could not close $path: $!";
    return @lines;
}

sub download_blocklists {
    my ($feed_report, @urls) = @_;
    my $http = HTTP::Tiny->new(timeout => 60);
    my @entries;
    my $missing_feeds = 0;
    my ($downloaded_feeds, $cached_feeds, $expired_feeds) = (0, 0, 0);

    for my $url (uniq(@urls)) {
        my $path = File::Spec->catfile($cache_dir, sha256_hex($url) . '.list');
        my $response = $http->get($url);
        my ($content, $mtime) = read_feed_cache($path);
        my $cached = parse_feed($content);
        my $reason = "HTTP $response->{status} $response->{reason}";
        if ($response->{status} == 200) {
            my $fresh = defined($content) && $content eq $response->{content}
                ? $cached : parse_feed($response->{content});
            if ($fresh) {
                my $state = $cached ? 'downloaded' : 'baseline';
                my @counts = entry_counts($cached && $cached->{sets}, $fresh->{sets});
                atomic_write($cache_dir, $path, sha256_hex($response->{content}), "\n", $response->{content});
                push @entries, @{ $fresh->{entries} };
                push @$feed_report, "$url [$state]", @counts;
                $downloaded_feeds++;
                logging("Downloaded blocklist from $url");
                next;
            }
            $reason = 'no valid IP addresses or networks';
        }

        if ($cached) {
            my $date = strftime('%Y-%m-%d %H:%M:%S UTC', gmtime($mtime));
            if ($cache_max_age_hours > 0 && time() - $mtime >= $cache_max_age_hours * 3600) {
                logging("Warning: $url ($reason); cached feed from $date expired (limit: ${cache_max_age_hours}h)");
                push @$feed_report, "$url [expired]", "  No entries used. Last valid download: $date";
                $expired_feeds++;
                next;
            }
            logging("Warning: $url ($reason); using cached feed from $date");
            push @entries, @{ $cached->{entries} };
            push @$feed_report, "$url [cached]", entry_counts($cached->{sets}, $cached->{sets});
            $cached_feeds++;
        } else {
            logging("Warning: $url ($reason); no usable cached feed, skipping");
            $missing_feeds++;
        }
    }

    my $summary = "Feeds: downloaded=$downloaded_feeds cached=$cached_feeds";
    $summary .= " expired=$expired_feeds" if $expired_feeds;
    $summary .= " missing=$missing_feeds" if $missing_feeds;
    logging($summary);
    return (\@entries, $expired_feeds + $missing_feeds);
}

sub parse_feed {
    my ($content) = @_;
    return unless defined $content;
    my @entries;
    my %sets = (ipv4 => {}, ipv6 => {});
    for my $line (split /\R/, $content) {
        $line =~ s/\s*[#;].*$//;
        $line =~ s/^\s+|\s+$//g;
        next if $line eq '';
        push @entries, $line;

        # Key each published entry by its boundaries, independently of local policy.
        my ($start, $end);
        if (index($line, '/') >= 0) {
            ($start, $end) = cidr_to_range($line);
        } else {
            $start = pack_ip($line);
            $end = $start;
        }
        next unless defined $start;
        my $family = length($start) == 4 ? 'ipv4' : 'ipv6';
        $sets{$family}{$start . $end} = 1;
    }
    return unless keys %{ $sets{ipv4} } || keys %{ $sets{ipv6} };
    return { entries => \@entries, sets => \%sets };
}

sub atomic_write {
    my ($dir, $path, @parts) = @_;
    make_path($dir, { mode => 0700 }) unless -d $dir;
    my ($fh, $temp) = tempfile(DIR => $dir, UNLINK => 1);
    print {$fh} @parts or die "Could not write $temp: $!";
    close $fh or die "Could not close $temp: $!";
    rename $temp, $path or die "Could not replace $path: $!";
}

sub read_feed_cache {
    my ($path) = @_;
    open my $fh, '<', $path or return;
    my $checksum = <$fh>;
    my $mtime = (stat $fh)[9];
    local $/;
    my $content = <$fh>;
    close $fh or return;
    return unless defined $mtime && defined $content && defined $checksum
        && $checksum eq sha256_hex($content) . "\n";
    return ($content, $mtime);
}

sub collect_blocklist_entries {
    my ($blocklist, $blacklist, $whitelist) = @_;
    # build whitelist structures for containment checks
    my @wl = @$whitelist;
    my (@wl4_singles, @wl4_cidrs, @wl6_singles, @wl6_cidrs);
    for my $w (@wl) {
        next unless defined $w;
        $w =~ s/^\s+|\s+$//g;
        next if $w eq '';
        if ($w =~ /\//) {
            if (is_ipv4($w)) { push @wl4_cidrs, $w } elsif (is_ipv6($w)) { push @wl6_cidrs, $w }
        } else {
            if (is_ipv4($w)) { push @wl4_singles, $w } elsif (is_ipv6($w)) { push @wl6_singles, $w }
        }
    }

    my %whitelisted_ips = map { pack_ip($_) => 1 } (@wl4_singles, @wl6_singles);
    my @wl4_cidr_structs = map { my ($s,$e)=cidr_to_range($_); { start => $s, end => $e } } @wl4_cidrs;
    my @wl6_cidr_structs = map { my ($s,$e)=cidr_to_range($_); { start => $s, end => $e } } @wl6_cidrs;

    my @raw4;
    my @raw6;

    for my $line (uniq(@$blacklist, @$blocklist)) {
        next unless defined $line;
        $line =~ s/^\s+|\s+$//g;
        next if $line eq '';

        # Compare address bytes so equivalent IPv6 spellings match.
        my $packed = pack_ip($line);
        if (defined $packed && exists $whitelisted_ips{$packed}) {
            $skipped++;
            next;
        }

        if (is_ipv4($line)) {
            if (ip_in_any_ranges($packed, @wl4_cidr_structs)) {
                $skipped++;
                next;
            }
            push @raw4, $line;
        } elsif (is_ipv6($line)) {
            if (ip_in_any_ranges($packed, @wl6_cidr_structs)) {
                $skipped++;
                next;
            }
            push @raw6, $line;
        } else {
            $skipped++;
        }
    }

    # normalize: remove duplicates, remove single IPs contained in CIDRs,
    # and remove CIDRs that are fully contained in other CIDRs or that would
    # block whitelist single IPs.
    my @ipv4 = normalize_entries(\@raw4, \@wl4_singles, \@wl4_cidrs, 4);
    my @ipv6 = normalize_entries(\@raw6, \@wl6_singles, \@wl6_cidrs, 6);

    return (\@ipv4, \@ipv6);
}

sub normalize_entries {
    my ($entries_ref, $wl_singles_ref, $wl_cidrs_ref, $family) = @_;
    my @entries = @$entries_ref;
    my %seen;
    my (@singles, @cidrs);

    # separate singles and cidrs, dedupe exact strings
    for my $e (@entries) {
        next unless defined $e;
        $e =~ s/^\s+|\s+$//g;
        next if $e eq '';
        next if $seen{$e}++;
        if ($e =~ /\//) { push @cidrs, $e } else { push @singles, $e }
    }

    # memoize packed IPs for whitelist singles and input singles
    my %pack_cache;
    my @wl_packed = sort { $a cmp $b } grep { defined } map { $pack_cache{$_} //= pack_ip($_) } grep { defined && length } @$wl_singles_ref;

    # build cidr structs with packed ranges
    my @cidr_structs;
    for my $c (@cidrs) {
        my ($start, $end) = cidr_to_range($c);
        next unless defined $start;
        push @cidr_structs, { cidr => $c, start => $start, end => $end };
    }

    # sort cidrs by start to allow linear scan for containment and overlap
    @cidr_structs = sort { $a->{start} cmp $b->{start} } @cidr_structs;

    # remove cidrs that would block any whitelist single or whitelist cidr using binary search
    for my $c (@cidr_structs) {
        next unless @wl_packed || @{$wl_cidrs_ref};
        my $skip = 0;
        if (@wl_packed) {
            my $idx = lower_bound_pack(\@wl_packed, $c->{start});
            for my $j ($idx-1, $idx) {
                next if $j < 0 || $j > $#{\@wl_packed};
                if (ip_in_range($wl_packed[$j], $c->{start}, $c->{end})) { $skip = 1; last }
            }
        }
        if (!$skip && @{$wl_cidrs_ref}) {
            my @wl_ranges = map { my ($s,$e)=cidr_to_range($_); { start => $s, end => $e } } @{$wl_cidrs_ref};
            if (range_overlaps_any($c->{start}, $c->{end}, @wl_ranges)) {
                $skip = 1;
            }
        }
        $c->{skip} = 1 if $skip;
    }

    # linear sweep to remove cidrs contained in previous (non-skipped) cidr
    my @kept;
    for my $c (@cidr_structs) {
        next if $c->{skip};
        if (@kept) {
            my $last = $kept[-1];
            # if current is fully contained in last, skip it
            if ($c->{start} ge $last->{start} && $c->{end} le $last->{end}) {
                next;
            }
            # if overlaps partially, expand last end to cover both to avoid conflicts
            if ($c->{start} le $last->{end}) {
                $last->{end} = $c->{end} if $c->{end} gt $last->{end};
                # we also mark current as merged so we won't output it
                $c->{skip} = 1;
                next;
            }
        }
        push @kept, $c;
    }

    # produce final cidr list by converting merged/kept ranges into minimal CIDRs
    my @final_cidrs;
    my @kept_ranges;
    for my $k (@kept) {
        next if $k->{skip};
        push @kept_ranges, { start => $k->{start}, end => $k->{end} };
        push @final_cidrs, range_to_cidrs($k->{start}, $k->{end});
    }

    # remove singles that fall into any remaining cidr using binary search
    my @final_singles;
    for my $s (@singles) {
        my $sp = $pack_cache{$s} //= pack_ip($s);
        next unless defined $sp;
        my $in = 0;
        # binary search on kept_ranges by start
        my $idx = lower_bound_ranges(\@kept_ranges, $sp);
        for my $j ($idx-1, $idx) {
            next if $j < 0 || $j > $#{\@kept_ranges};
            if (ip_in_range($sp, $kept_ranges[$j]{start}, $kept_ranges[$j]{end})) { $in = 1; last }
        }
        push @final_singles, $s unless $in;
    }

    return (@final_cidrs, @final_singles);
}

sub pack_ip {
    my ($ip) = @_;
    return undef unless defined $ip && length $ip;
    my $p = inet_pton(AF_INET, $ip);
    return $p if defined $p;
    return inet_pton(AF_INET6, $ip);
}

sub cidr_to_range {
    my ($cidr) = @_;
    return unless $cidr =~ m{^([^/]+)/(\d+)$};
    my ($ip, $prefix) = ($1, $2);
    my $p = pack_ip($ip);
    return unless defined $p;
    my $len = length $p;    # 4 or 16
    return if $prefix > $len * 8;

    # build mask bytes
    my @mask;
    my $bits = $prefix;
    for my $i (1..$len) {
        if ($bits >= 8) { push @mask, 0xFF; $bits -= 8 }
        elsif ($bits <= 0) { push @mask, 0x00 }
        else { push @mask, ((0xFF << (8 - $bits)) & 0xFF); $bits = 0 }
    }

    # compute network base (start) and end
    my $start = '';
    my $end = '';
    for my $i (0..$len-1) {
        my $b = ord(substr($p, $i, 1));
        my $m = $mask[$i];
        my $nb = $b & $m;
        my $eb = $nb | (~$m & 0xFF);
        $start .= chr($nb);
        $end   .= chr($eb);
    }

    return ($start, $end);
}

sub ip_in_range {
    my ($ip_packed, $start, $end) = @_;
    return 0 unless defined $ip_packed && defined $start && defined $end;
    return ($ip_packed ge $start && $ip_packed le $end) ? 1 : 0;
}

sub ip_in_any_ranges {
    my ($ip_packed, @ranges) = @_;
    return 0 unless defined $ip_packed;
    for my $range (@ranges) {
        next unless defined $range->{start} && defined $range->{end};
        return 1 if ip_in_range($ip_packed, $range->{start}, $range->{end});
    }
    return 0;
}

sub range_overlaps_any {
    my ($start, $end, @ranges) = @_;
    return 0 unless defined $start && defined $end;
    for my $range (@ranges) {
        next unless defined $range->{start} && defined $range->{end};
        return 1 if !($end lt $range->{start} || $range->{end} lt $start);
    }
    return 0;
}

sub cidr_contains {
    my ($outer, $inner) = @_; # both are {start =>..., end=>...}
    return 0 unless defined $outer && defined $inner;
    return ($inner->{start} ge $outer->{start} && $inner->{end} le $outer->{end}) ? 1 : 0;
}

# lower_bound for packed strings array: first index with value >= target
sub lower_bound_pack {
    my ($arr_ref, $target) = @_;
    my $lo = 0;
    my $hi = scalar(@$arr_ref);
    while ($lo < $hi) {
        my $mid = int(($lo + $hi) / 2);
        if ($arr_ref->[$mid] lt $target) { $lo = $mid + 1 } else { $hi = $mid }
    }
    return $lo;
}

# lower_bound for ranges array (each element {start=>..., end=>...}), compare by start
sub lower_bound_ranges {
    my ($arr_ref, $target) = @_;
    my $lo = 0;
    my $hi = scalar(@$arr_ref);
    while ($lo < $hi) {
        my $mid = int(($lo + $hi) / 2);
        if ($arr_ref->[$mid]{start} lt $target) { $lo = $mid + 1 } else { $hi = $mid }
    }
    return $lo;
}

sub packed_to_bigint {
    my ($packed) = @_;
    return unless defined $packed;
    my $hex = unpack('H*', $packed);
    return Math::BigInt->from_hex('0x' . $hex);
}

sub bigint_to_packed {
    my ($bi, $len) = @_;
    return unless defined $bi;
    my $hex = $bi->as_hex(); # '0x...'
    $hex =~ s/^0x//i;
    $hex = '0' . $hex unless length($hex) % 2 == 0;
    my $need = $len * 2;
    $hex = ('0' x ($need - length($hex))) . $hex if length($hex) < $need;
    return pack('H*', $hex);
}

sub range_to_cidrs {
    my ($start_packed, $end_packed) = @_;
    my $len = length $start_packed;
    my @cidrs;

    if ($len == 4) {
        # IPv4: use native integers for speed and correctness
        my $s = unpack('N', $start_packed);
        my $e = unpack('N', $end_packed);
        while ($s <= $e) {
            # largest block aligned at s
            my $tmp = $s;
            my $tz = 0;
            while (($tmp & 1) == 0 && $tz < 32) { $tmp >>= 1; $tz++; }
            my $max_block = 1 << $tz;
            # reduce block if it exceeds range
            while ($s + $max_block - 1 > $e) {
                $max_block >>= 1;
            }
            my $prefix = 32 - (int(log($max_block)/log(2)));
            my $ip_text = sprintf('%d.%d.%d.%d', ($s>>24)&0xFF, ($s>>16)&0xFF, ($s>>8)&0xFF, $s&0xFF);
            push @cidrs, "$ip_text/$prefix";
            $s += $max_block;
        }
        return @cidrs;
    }

    # IPv6: BigInt path
    my $maxbits = $len * 8;
    my $start_bi = packed_to_bigint($start_packed);
    my $end_bi = packed_to_bigint($end_packed);

    while ($start_bi <= $end_bi) {
        # find largest block aligned at start
        my $max_pref = 0;
        for (my $pref = 0; $pref <= $maxbits; $pref++) {
            my $block = Math::BigInt->new(2)->bpow($maxbits - $pref);
            # alignment check: start_bi % block == 0
            my $mod = $start_bi->copy()->bmod($block);
            last if $mod->is_pos();
            $max_pref = $pref;
        }
        # adjust prefix so block does not exceed end
        while (1) {
            my $block = Math::BigInt->new(2)->bpow($maxbits - $max_pref);
            my $block_end = $start_bi->copy()->badd($block)->bdec();
            last if $block_end <= $end_bi;
            $max_pref++;
        }

        # produce cidr for start_bi with prefix max_pref
        my $packed = bigint_to_packed($start_bi, $len);
        my $ip_text = inet_ntop(AF_INET6, $packed);
        push @cidrs, "$ip_text/$max_pref";

        # advance start_bi by block size
        my $advance = Math::BigInt->new(2)->bpow($maxbits - $max_pref);
        $start_bi = $start_bi->copy()->badd($advance);
    }

    return @cidrs;
}

sub is_ipv4 {
    my ($value) = @_;
    return 0 unless defined $value && length $value;
    if ($value =~ m{^([^/]+)/(\d+)$}) {
        return 0 if $2 > 32;
        $value = $1;
    }
    return defined inet_pton(AF_INET, $value);
}

sub is_ipv6 {
    my ($value) = @_;
    return 0 unless defined $value && length $value;
    if ($value =~ m{^([^/]+)/(\d+)$}) {
        return 0 if $2 > 128;
        $value = $1;
    }
    return defined inet_pton(AF_INET6, $value);
}

sub render_set {
    my ($name, $type, $entries) = @_;
    my $rules = "\tset $name {\n"
        . "\t\ttype $type\n"
        . "\t\tflags interval\n";
    if (@$entries) {
        $rules .= "\t\telements = {\n";
        $rules .= join "", map { "\t\t\t$_,\n" } @$entries;
        $rules .= "\t\t}\n";
    }
    return $rules . "\t}\n";
}

sub input_ruleset {
    my ($family, $set_name, $set_type, $field, $entries) = @_;
    return "create table $family $table {\n"
        . render_set($set_name, $set_type, $entries)
        . "\tchain input {\n"
        . "\t\ttype filter hook input priority filter; policy accept;\n"
        . "\t\t$field \@$set_name log prefix \"Blocklist Dropped: \" drop\n"
        . "\t}\n"
        . "}\n";
}

sub bridge_or_nat_ruleset {
    my ($family, $prefix, $ipv4, $ipv6) = @_;
    return "create table $family $table {\n"
        . render_set("ipv4", "ipv4_addr", $ipv4)
        . render_set("ipv6", "ipv6_addr", $ipv6)
        . "\tchain prerouting {\n"
        . "\t\ttype filter hook prerouting priority filter; policy accept;\n"
        . "\t\tip saddr \@ipv4 log prefix \"$prefix\" drop\n"
        . "\t\tip6 saddr \@ipv6 log prefix \"$prefix\" drop\n"
        . "\t}\n"
        . "}\n";
}

sub blocklist_ruleset {
    my ($ipv4, $ipv6, @old_families) = @_;

    my $rules = managed_table_deletions(@old_families);
    if ($mode eq "input") {
        $rules .= input_ruleset("ip", "ipv4", "ipv4_addr", "ip saddr", $ipv4) if @$ipv4;
        $rules .= input_ruleset("ip6", "ipv6", "ipv6_addr", "ip6 saddr", $ipv6) if @$ipv6;
    } else {
        my $family = $mode eq "bridge" ? "bridge" : "inet";
        my $prefix = $mode eq "bridge" ? "Blocklist Bridge Dropped: " : "Blocklist Prerouting Dropped: ";
        $rules .= bridge_or_nat_ruleset($family, $prefix, $ipv4, $ipv6);
    }

    # nft validates and commits this whole batch, including removal of the old tables.
    return $rules;
}

sub managed_table_families {
    open my $tables, '-|', $nft, 'list', 'tables' or die "Cannot run $nft: $!";
    my @families;
    while (my $line = <$tables>) {
        push @families, $1 if $line =~ /^table (ip|ip6|inet|bridge) \Q$table\E$/;
    }
    close $tables or die "Could not list nftables tables (status $?)\n";
    return @families;
}

sub managed_table_deletions {
    return join '', map { "delete table $_ $table\n" } @_;
}

sub read_blocklist_sets {
    my ($families) = @_;
    my %sets = (ipv4 => {}, ipv6 => {});
    my $json = JSON::PP->new->utf8->canonical;
    my $ok = eval {
        $families //= [managed_table_families()];
        for my $family (@$families) {
            open my $fh, '-|', $nft, '-j', '-n', 'list', 'table', $family, $table
                or die "Cannot run $nft: $!";
            my $output = do { local $/; <$fh> };
            close $fh or die "Could not read $family $table (status $?)\n";
            my $objects = $json->decode($output)->{nftables};
            die "Invalid nftables output for $family $table\n" unless ref($objects) eq 'ARRAY';
            for my $object (@$objects) {
                my $set = $object->{set} or next;
                my $entries = $sets{$set->{name}} or next;
                for my $entry (@{ $set->{elem} // [] }) {
                    # Compare the value only. Prefixes and ranges are JSON objects.
                    $entry = $entry->{elem}{val} if ref($entry) eq 'HASH' && exists $entry->{elem};
                    my $key = ref($entry) ? $json->encode($entry) : $entry;
                    $entries->{$key} = 1;
                }
            }
        }
        1;
    };
    unless ($ok) {
        chomp(my $reason = $@);
        logging("Warning: blocklist counts unavailable: $reason");
        return;
    }
    return \%sets;
}

sub apply_ruleset {
    my ($rules) = @_;
    return unless length $rules;

    my ($fh, $filename) = tempfile(UNLINK => 1);
    print {$fh} $rules or die "Could not write $filename: $!";
    close $fh or die "Could not close $filename: $!";
    my $status = system($nft, '-f', $filename);
    die "Cannot execute $nft: $!" if $status == -1;
    die "nft terminated by signal " . ($status & 127) . "\n" if $status & 127;
    return "nft -f rejected the update (exit " . ($status >> 8) . ")" if $status;
    return;
}

sub logging {
    my ($message, $stream) = @_;
    $stream //= \*STDOUT;
    print {$stream} "$message\n";
    return unless defined $log_file;

    my ($sec, $min, $hour, $mday, $mon) = localtime();
    my @months = qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec);
    my $date_time = sprintf("%s  %02d %02d:%02d:%02d", $months[$mon], $mday, $hour, $min, $sec);

    open my $fh, '>>', $log_file or die "Can't open logfile $log_file: $!";
    print {$fh} "$date_time $message\n";
}

sub uniq {
    my %seen;
    return grep { !$seen{$_}++ } @_;
}
