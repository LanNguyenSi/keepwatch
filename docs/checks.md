# Checks

Part of the [keepwatch README](../README.md).

A check is an entry of the catalog (embedded in the binary, one YAML file)
that names a kind and its parameters. Every kind is read-only: it runs fixed
programs without a shell, or reads files, and never touches the network.
A program that is not installed makes the check `skipped`; a timeout,
truncated output, an unexpected exit status or output that does not parse
makes it `error`, never `pass`. Some kinds also report `warn`, a soft
deviation: nothing failed, but something needs a look.

| Kind | Reads | Parameters |
|---|---|---|
| `service_active` | `systemctl is-active -- <service>` | `service` (unit name) |
| `package_installed` | `dpkg-query -W` for one package | `package` (Debian package name) |
| `sshd_effective` | `sshd -T`, the effective configuration with drop-ins merged in, and [the command line of the running listener](#the-command-line-of-the-running-sshd) | `option`, `allow` (list), `aliases` (list, optional) |
| `fail2ban_jail` | `fail2ban-client -- status <jail>` | `jail` |
| `listeners` | `ss -Hltn` and `ss -Hlun`, compared with `listeners.allow`; `ss -Hltnp` and `ss -Hlunp` only to name the processes | `allow_loopback` (default true), `protos` (list, default tcp and udp) |
| `reboot_required` | `/var/run/reboot-required` and `.pkgs`, and `needrestart -b -k -r l` when installed | none |
| `firewall_default` | `nft -j list ruleset`, `iptables -V` and `-S INPUT`, `ip6tables -V` and `-S INPUT`; `ufw status verbose` for the explanation | none |
| `security_updates` | `apt-get -s -o Debug::NoLocking=true dist-upgrade`, `apt-cache policy -- <packages>` for the packages it upgrades, keeps back or removes, `apt-cache show --no-all-versions -- <packages>` and `dpkg-query -W` (source names and versions of the installed packages) when it adds a new package from a security pocket or with an unclear origin, and the age of `/var/lib/apt/lists/*InRelease` | `max_list_age_hours` (default 48), `max_security_list_age_hours` (default 336) |
| `docker_exposure` | `/etc/docker/daemon.json`, the command lines of the host's running dockerd processes (found through the pid file and `/proc`), `docker ps` and `docker inspect` | none |
| `docker_health` | `docker ps` and `docker inspect` (`State.Health.Status` of each running container) | none |
| `failed_units` | `systemctl --system list-units --all --state=failed --no-pager --output=json`, the units of the system manager that are in the state `failed` | none |
| `authorized_keys` | `sshd -T` (the shared run), [the command line of the running listener](#the-command-line-of-the-running-sshd), `/etc/passwd`, and the users' authorized keys files | none (`authorized_keys.expected` is a top-level section) |
| `disk_usage` | `/proc/self/mountinfo` and statfs on the mounts | `warn_percent` (80), `fail_percent` (90), `fstypes` (list) |
| `cert_expiry` | certificate files | `paths` (list), `globs` (list, default Let's Encrypt), `warn_days` (30), `fail_days` (14) |
| `file_age` | the modification time of the files that match each glob | `globs` (list, default none), `warn_hours` (26), `fail_hours` (50) |

Names that reach a command line (unit, package and jail names) are checked
against a strict pattern, and a leading `-` is always rejected.

### The command line of the running sshd

`sshd -T` reads the configuration files as they are on disk. An option given to
the daemon with `-o`, and another configuration file given with `-f`, are in
effect in the daemon and not in that output (on Ubuntu both can come from
`SSHD_OPTS` in `/etc/default/ssh`). So `sshd_effective` and `authorized_keys`
also look at the command line of the running listener. When it was started with
`-o` or `-f`, also grouped or glued to the value (`-Do`, `-oPort=22`,
`-f/path`), the check is a `fail` with an item with the subject
`sshd_command_line`, whatever `sshd -T` says; a dated exception for this subject
covers it like any other failing item. A failure that `sshd -T` shows by itself
stays, and an `error` stays an `error` that keeps the item. The item names the
option letters that were seen and never a value of the command line.
`authorized_keys` without `authorized_keys.expected` stays `skipped`, and
without the `sshd` program both kinds stay `skipped`.

Which process counts: each process with the command name `sshd` that root owns,
that runs a program named `sshd`, and that has the pid namespace, the network
namespace and the root directory of process 1, so that an sshd in a container is
not taken for the daemon of the host. The command name and the owner do not say
which program runs, so `/proc/<pid>/exe` has to lead to a program named `sshd`;
the link of a daemon whose program was replaced since it started (a package
update) reads `... (deleted)` and counts. A link that cannot be read leaves the
process out. The mount namespace is not compared, because a hardened
`ssh.service` has its own. All such listeners count, not only the one the pid
file names. A session process (`sshd: user [priv]`) does not. The listener
overwrites its arguments with one title, which has lost the quoting: every word
that starts with `-` is read as options, so a value that holds such a word can
be reported although no option was given, and `-f` is reported also when it
names the default file.

Limits: a host where no listener is found or can be read keeps the result that
`sshd -T` alone gives. That is the case

- with socket activation before the first connection (`ssh.socket` of Ubuntu
  24.04: no `ssh.service` yet),
- when every connection gets a process of its own (`sshd -i`, the `ssh.socket`
  of Ubuntu 22.04),
- when the caller may not examine the process: not root, or root without the
  capability `CAP_SYS_PTRACE`, which reading the namespaces of the listener
  takes (the shipped check service keeps it),
- when `sshd` is a link to a program with another file name (a versioned
  `/opt/sshd-9` for example; the Ubuntu package is not affected),
- when the title is cut before the option, which takes a daemon that was started
  with almost no environment (`env -i`). For a daemon started by an absolute
  path an option that is visible in the cut title is reported, and only an option
  in the last few characters of the arguments can be hidden. A title is also cut
  when a long value with characters that sshd escapes makes it longer than about
  1 KiB; everything behind that cut is hidden. A daemon started
  otherwise is known by the `[listener]` mark in its title alone, so its title is
  not read when it is cut before the end of that mark.

`listeners` takes the socket set from `ss` without `-p` alone; the process
names in the evidence come from a separate best-effort `ss -p` run that only
fills the detail text (a failing run leaves the processes "unknown" and never
changes the status). A listener bound to an interface is reported with the
interface after the address, for example `udp/[fe80::1]%eth0:546` or
`tcp/*%lo:7002`. `listeners.allow` cannot name an interface, so such a
listener is allowed by an entry for its address without the interface, or by
`bind: "*"`; `allow_loopback` only covers loopback addresses, not a wildcard
bound to `lo`. An IPv4-mapped listener (`[::ffff:0.0.0.0]:N`) matches only an
entry with bind `*` or the mapped literal. The two runs that decide the socket
set may print up to 64 MiB, so a flood of listening sockets from an
unprivileged process does not reach the limit. If the output is cut anyway,
the complete lines before the cut are still examined and the result is
`error`, with the not allowed sockets found there as evidence and a summary
that says the output was truncated; it is never `pass`. The limit that
remains: `ss` prints in the order of the kernel, so a flood beyond 64 MiB can
hide sockets that come after the cut. Files are read without following a symbolic link in the last
path component and only if they are regular files.

`firewall_default` judges what the kernel enforces: a base chain of type
filter on the input hook with policy drop in an `ip`, `ip6` or `inet` nftables
table, and `-P INPUT DROP` of iptables (IPv4) and ip6tables (IPv6). Both
families need a drop, from any one readable source, because a drop in any hook
is final. Forward and nat chains (Docker sets some up), chains without a hook
and tables that are dormant do not count. Which iptables it is decides what its
`DROP` means: the legacy variant programs the kernel's xtables, so its policy
counts; the `nf_tables` variant (what Ubuntu 22.04 and 24.04 install) only
writes an nftables table, and prints `-P INPUT DROP` for a table that nft shows
as dormant, where packets are accepted. For that variant the policy counts
only when nft shows the active chain, or (with a note) when nft is not
installed; when nft cannot be read the result is `error`. `ufw` is only read to
explain: it can neither add a drop nor remove one, and the check says when it
reports `deny` while the kernel does not drop. A source that cannot be read
does not stop a pass that another source confirms, but turns a fail into
`error`. Limit: it judges the default policy of the base chains, not their
rules; a drop chain that starts with a rule accepting everything passes. The
priority order of several input chains does not matter: an accept in a chain
with a lower priority number ends only that chain, so a later chain with policy
drop still drops the packet (measured on both releases).

`security_updates` simulates `apt-get dist-upgrade` (nothing is installed, no lock
is taken, and `apt-get update` is not run) and asks `apt-cache policy` about the
packages it upgrades, keeps back or removes; `apt-cache show` and `dpkg-query` run only for [new
packages](#new-packages-of-an-update). The apt commands all run with `-o Dir::Cache::pkgcache= -o
Dir::Cache::srcpkgcache=`, which keeps apt from writing its cache files under
`/var/cache/apt` (about 130 MB when the distribution's `docker-clean` snippet
is absent; measured on both releases: nothing under `/var/cache/apt` or
`/var/lib/apt` changes). All also run with `-o
APT::Get::Always-Include-Phased-Updates=true`, so apt counts every phased update
(Ubuntu's staged rollout, `Phased-Update-Percentage` in the package index) as
available: "N other upgrade(s) pending" is what the package lists offer, not what
apt would install on this machine today. This holds even when the host sets
`APT::Get::Never-Include-Phased-Updates`: the command-line option wins, and the
check ignores the host's phasing preference on purpose. Without the option the answer would
depend on where apt runs. apt does not phase when `ischroot -t` says it is in a
chroot, and `ischroot` takes any process whose `/proc/self/mountinfo` differs
from PID 1's for one, which is every service with a mount namespace of its own,
so the scheduled run under systemd upgraded the phased packages while a direct run
as root held them back (the count of "not upgraded" packages and of other upgrades
differed on the same host; measured on Ubuntu 22.04 with apt 2.4.15 and 24.04 with
apt 2.8.4). Security updates are never affected: apt does not phase a package whose
candidate comes from a security pocket, and the security list was the same in both.
The option also matters for a host that switches `APT::Get::Phase-Policy` on: apt
then caps the priority of a phased version, whatever pocket it comes from, and a
phased security fix would vanish from the simulation, neither upgraded nor named as
held back; with the option it is found (measured on both releases). A package
fails when any version that a `-security` pocket carries (`-infra-security`
and `-apps-security` too) is newer than the installed one, even if the version the simulation would install comes from
`-updates` and has superseded the security fix; the order of versions is apt's
own, the check compares no version strings. One evidence item per package. It
also reports how old the package lists are and warns when they are older than
`max_list_age_hours` or missing, because then it cannot see newer updates. The
age is that of the newest `InRelease` file, and apt gives that file the time the
server published it, not the time of the download, so a list can be days old on
a host that was just updated. One repository that publishes often (a third party
one, `-updates`) keeps that age young although the security suites are no longer
refreshed, so the newest `InRelease` of the security suites (a suite name ending
in `-security`) is judged on its own: older than `max_security_list_age_hours`
(default 336, two weeks) is a `warn` with the item `apt-security-lists`. Without
a list of a security suite (only a note; for example a mirror that carries the
fixes in another suite, or a repository without `InRelease`) the age of the
security lists is not judged. Limit: a security suite that publishes nothing for
longer than the limit (an end of life release) warns although the host is
current; raise `max_security_list_age_hours` (at most 8760) or switch the check
off with `enabled: false` (which also stops the check for pending updates). An
exception does not help, it never changes a `warn`.
Packages that apt does not upgrade (held with `apt-mark hold`, or blocked by a
dependency that cannot be met; apt names them under "kept back") are counted
in the summary and looked up the same way: a held package with a newer security
version fails the check, and its detail says apt keeps it back. The output of
both apt commands must be understood line by line (the phased marker
` (phased N%)` that apt prints on a version row is one of the known shapes); a
line of any other shape, or a kept back list that does not match the count in
the summary, makes the result `error`. Together at most 2000 upgraded, kept
back and removed packages are looked up; with more the result is `error`. Limit: an
administrator's apt pin on a `-security` pocket (`Pin-Priority` below 100, or
-1) keeps the security version out of apt's candidates, so the check passes;
that is the administrator's choice and the check does not second-guess it.

Packages that the upgrade would remove (a `Remv` line of the simulation,
`Purg` when the host sets `APT::Get::Purge`) are looked up the same way when
the line names an installed version: with a newer version in a security pocket
the package fails the check, and its detail says that apt's `dist-upgrade`
would remove it. A removal line of any other form makes the result `error`; a
line without a version names a package that is not installed and is not looked
up.

For a newly installed package the pocket is read from the origins on its `Inst`
line: the text after the last `/` and then after the last `:`, so
`<label>:<version>/<suite>`, `<label>:<suite>` (a repository whose `Release`
file has no `Version`) and `<suite>` all count. Where apt knows no suite it
prints the site, or `localhost`, in its place (`<label>:localhost`,
`repo.example.com`). Such a package may come from a security pocket, so it
counts, and its detail says that the pocket is unclear; [the rule for new
packages](#new-packages-of-an-update) applies to it as well. Without a version,
`<label>:<suite>` and `<label>:<site>` look alike, so what follows the last `:`
is taken for a site when it is `localhost` or holds a dot, and so is an origin
with more than one `:` (an IPv6 address; a label that holds a `:` is counted
that way too). Limit: a host name of one word (`http://mirror/`) is not told
from a suite, so a new package from it is not counted. Limit: for an installed
package an origin without a suite changes nothing. It is judged by the pockets
that `apt-cache policy` shows, which are the suite names of the sources list, so
a security fix in a flat repository (`deb <url> ./`), which names none there, is
not seen for it.

#### New packages of an update

A package that the simulation newly installs from a security pocket (or from an
unclear one, see above; the summary does not tell the two apart) is not always
a security fix: a normal update can need a package the host does not
have yet, and Ubuntu puts the version of a security upload into `-security` and
`-updates` alike. Such a package is not counted only when all of this holds:

- an installed package whose own update is not a security update pulls it in
  (`Depends`, `Pre-Depends` or `Recommends`), directly or through other new
  packages, with the same architecture (`pkg:arch`) on both sides;
- no security update pulls it in, directly or over other packages of the
  simulation, new or upgraded (a security update may need the new version of an
  upgraded one). Here `Suggests` counts too and the architecture is ignored.
  The same holds for every other counted new package, and for a new package
  from another pocket that no normal update pulls in;
- it is not a kernel image, modules or headers package (`linux-*image*`,
  `linux-*modules*`, `linux-*headers*`), nor `linux-libc-dev`;
- no installed package of its source package has another source version than
  it. A security fix can come under a new package name, and the installed
  packages of the source are then the unfixed ones. The source of the new
  package is the `Source:` field of its record (without one, the package
  itself), the installed side is what `dpkg-query -W` lists with files on the
  host (not `not-installed`, not `config-files`). What a package counted for
  this reason needs is counted like what a security update needs. This also
  counts a package that a normal update splits off its own source package:
  until that update is installed, the source is installed in the older version.

Every alternative of a dependency and every `Provides` of a virtual package
counts as a possible puller, on both sides; version constraints are ignored.
The dependencies are those of the candidate records that `apt-cache show
--no-all-versions` prints for every package the simulation installs or
upgrades, at most 2000 of them. When that command or `dpkg-query` fails, its
output cannot be read, or the records do not describe exactly these packages
with the version and architecture of the simulation, every new package from a
security pocket is counted: the check fails, it does not report `error`. Neither
command is run when there is no new package that could be left out. The summary
names the
packages that were not counted and why; they are not evidence and are counted
among the other upgrades. Limit: apt installs a `Recommends` of an upgrade only
when the new version adds it (measured on Ubuntu 24.04), and the check does not
compare it with the installed version's, so one the package already had counts
as a puller too.

Limits that can leave a security fix out of the count:

- the dependencies of a security update that apt keeps back are not followed, so
  a new package that it needs can be left out (the kept back update itself is
  counted);
- a normal update that apt installs only because a security update forces it is
  not told apart from any other normal update;
- only the dependencies of the candidate are followed, not those of a security
  version that the candidate has superseded;
- a source package that was renamed together with the fix is not seen: no
  installed package has its name.

The watch service records the pending packages as one `posture` incident per check, not
one per package; see "Posture" under [The five rules](running.md#the-five-rules).

`docker_exposure` fails when the daemon listens on TCP (an entry in
`daemon.json` `hosts`, or `-H`/`--host` on the running dockerd's command line,
including combined single-dash letters such as `-DH tcp://...`, which pflag
reads as `-D` and `-H`; an entry without a scheme counts as TCP) and for every running container that
is privileged, shares the host's PID or network namespace, or has a Docker
socket mounted; the subject is the container name. A listener that systemd
opens for `-H fd://` is seen by the `listeners` check. The process behind the pid
file must be owned by root and be a `dockerd` before its command line (and a
`--config-file` in it) is used; otherwise the result is `error`. The host's
other dockerd processes are found through `/proc`, so a daemon without a pid
file or a second one is examined too, and each one's `--config-file` (or
`daemon.json`) is read: processes named `dockerd` that root owns, that run a
program named `dockerd`, and that have the pid namespace, the network namespace
and the root directory of process 1, so a dockerd inside a container does not
count. Such a process whose owner, program, namespaces or command line cannot be
read makes the result `error` (keepwatch run without root); one that is exiting
is left out. When a daemon could not be examined, `daemon.json` is read as well,
whatever `--config-file` the others name. `docker ps` runs
before the search, so a daemon that socket activation starts for it is found.
When `docker ps` answers or a pid file exists and no daemon was found (podman
with `podman-docker`, a remote context, rootless Docker, a stale pid file, the
snap, which has its own root directory) the pass says that no daemon command line was examined. A running dockerd without
the `docker` program is an `error` too (the containers cannot be examined). At most 500 running containers are examined. Without the `docker`
program it is skipped, unless a daemon configuration exists. Limit: an
exception matches the container name, so it also covers any new reason the same
container gets later (for example a privileged container that was only
host-networked when the exception was written).

`docker_health` (catalog check `docker.health`) fails for every running container
whose healthcheck reports `unhealthy`; the subject is the container name (a name
with other than letters, digits, `_`, `.` and `-`, or longer than 128 characters, is
replaced by `id:` and the first 12 characters of the container id, and the detail
gives the name, as for `docker_exposure`). It lists the containers with `docker ps`
and reads them with `docker inspect`, the same way as `docker_exposure`, and only
reads: it never starts, stops or restarts a container. A container whose status is
`starting` is not a failure (the check does not wait for the start period to end);
the summary counts it. A container without a healthcheck (no `State.Health`, or the
status `none`) cannot be judged and is counted in the summary; with no running
container that has a healthcheck the check is `skipped`. Without the `docker`
program it is `skipped` too. A daemon that does not answer, output that cannot be
read (an entry without `State`, a health status that is none of `healthy`,
`starting`, `unhealthy` and `none`) and more than 500 running containers (only the
first 500 are examined) make the status `error`, with the unhealthy containers found
so far kept as evidence. A container that stopped between `docker ps` and `docker
inspect` is left out and counted in the summary. Like `file_age`, the check runs in
the check service and in `keepwatch check` only: it needs `docker.sock`, and the
watch service has no `AF_UNIX`. A fail reaches a person only when a notifier is
configured. Limit: a container whose healthcheck was never defined, or that stopped
answering without a healthcheck noticing, is not seen; the check reports what Docker
itself judged.

`failed_units` (catalog check `system.failed_units`, severity `medium`) fails for
every unit of the system manager that is in the state `failed`, one failing item per
unit. The subject is the complete unit name as systemd writes it, with its type
suffix, a backslash escape such as `\x2d` included and not decoded (an exception
matches that text), for example `certbot.service` or `mnt-data.mount`. Units of
every type count (service, timer, socket, mount and the others), also a failed unit
whose file is gone, and also keepwatch's own units: `keepwatch-check.service` and
`keepwatch-report.service` end as failed after exit status 3 or 4, so a run by hand
after such an end names them, while the scheduled run, in which the unit is still
`activating`, does not name itself, so this finding can appear and vanish between
the two. A unit that systemd is about to restart is `activating` and not failed. A
unit that another check asks about by name (`fail2ban.service` for
`services.fail2ban_active`) is reported by that check and by this one. Only the
system manager is asked: the units of the managers of users (`systemctl --user`) are
not reported. The kind runs one query that lists units and never starts, stops,
restarts, reloads or resets a unit; to clear the state of a unit that was dealt with,
run `systemctl reset-failed <unit>` yourself.

The listing is the JSON output of systemctl (systemd 249 and 255 have it), one array
in one line. `failed_units` is `pass` only for a listing it understood completely and
that holds no unit: exit status 0, the whole array with its closing bracket and the
line end behind it, every item with a unit name, a load state, the active state
`failed` and a sub state, no unit twice. Anything else is `error` and never `pass`: a
timeout, a signal, truncated output, an exit status other than 0 (also "System has
not been booted with systemd", where systemctl is installed but systemd is not
running), output that is not understood, and an empty listing with a text on stderr.
A listing with units is a `fail` whatever stderr holds. Without `systemctl` the check
is `skipped`. With more than 100 failed units the report lists 99 and a marker "(N
more not shown)"; the comparison with the previous run still counts every unit (see
"At most 100 evidence items" below). A unit that failed and was reset or started again between two runs
is not seen, as for every check. The check runs in the check service and in `keepwatch
check`; the watch service runs no checks (it only records, as `posture` incidents,
the alert-worthy changes between two runs).

`authorized_keys` compares the SHA256 fingerprints of the keys in each user's
authorized keys files with the top-level `authorized_keys.expected` section
(user name to a list of `SHA256:...` fingerprints, as `ssh-keygen -lf` prints
them); without it the check is skipped, and a `TrustedUserCAKeys` is then not
reported either. Users are the accounts of `/etc/passwd`
with uid 0 or 1000 and above and a login shell, plus the users named in
`expected` (accounts that only exist in NSS or LDAP are not seen). A passwd line
that does not have exactly seven fields is a `warn` and its user is not
examined. The files come from `AuthorizedKeysFile` in `sshd -T`. A key that is
not expected is a `fail` (subject `user:SHA256:...`); an expected key that is
missing, a file that could not be read or has lines that are not keys, and an
`AuthorizedKeysCommand` (whose keys cannot be checked) are `warn`. While the check
fails the warn items are not listed (the summary counts them and names up to
five), and a new one is still a change that alerts, also while the check stays in
`error` (see [running.md](running.md#the-comparison-with-the-last-run)). A
`TrustedUserCAKeys` other than `none` (in any letter case) is a `fail` (subject
`trustedusercakeys`): a login with a user certificate of that CA needs no
entry in any authorized keys file, so its keys are never compared; the item
names the option and the path `sshd -T` printed, never the content of the file,
and an exception for the subject covers it like any other failing item.
When more than 100 items would be listed, this one and the item
`sshd_command_line` (see
[the command line of the running sshd](#the-command-line-of-the-running-sshd))
stay listed and the last keys that would be shown give way to them; the warning
about `AuthorizedKeysCommand` stays listed among the warnings the same way. A
CA that is set only inside a `Match`
block is not reported, because plain `sshd -T` does not show it.

A line is read the way OpenSSH 8.9 and 9.6 read it, and the differences are
stated here. Mirrored (ports of `check_authkey_line`, `sshkey_read`,
`sshkey_advance_past_options`, `b64_pton` and the integer rules of
`sshkey_from_blob`): a line ends at a NUL; a key at the start of the line, else
the options are stepped over (quotes, backslash-quote; they are not
interpreted) and a key follows; the key type must be one of the names `sshkey_read`
accepts (`ssh-ed25519`, `ssh-rsa`, `rsa-sha2-256`, `rsa-sha2-512`, `ssh-dss`,
`ecdsa-sha2-nistp256`/`384`/`521`, `sk-ssh-ed25519@openssh.com`,
`sk-ecdsa-sha2-nistp256@openssh.com`,
`webauthn-sk-ecdsa-sha2-nistp256@openssh.com`), compared exactly and
case-sensitively (`ED25519`, `RSA` are not key types in this file); the base64
text may hold any C whitespace character (vertical tab, form feed, carriage
return) and must decode strictly; the fingerprint is taken over the key as
OpenSSH writes it back (RSA and DSA integers with extra leading zero bytes give
the fingerprint of their canonical form), so it equals the one `ssh-keygen -l`
prints; a comment of any length is ignored. Not mirrored: the options are not
parsed, so a line that sshd refuses because of a bad option is still listed (a
key may be listed that cannot log in); an ECDSA point is checked for its size
and uncompressed form, not for lying on the curve, and an RSA key is not checked
for its length; certificates (`-cert-v01@openssh.com` types) are read by sshd but
never match a login key, so they count as lines that are not keys (a `warn`);
a key blob over 16 KiB (a security key with a very long application string, for
example) is not fingerprinted and counts as a line that cannot be read (a
`fail`, see below).
A line that cannot be read but starts with the name of a key type that sshd
reads (as its first word, or as the first word after the options) is a `fail`
and not a `warn`: sshd may accept a key from it that is not checked (subject
`user:path:line`, the reason is a fixed text, the line is never quoted).
The test set holds 85 lines on each release with what `ssh-keygen -lf` printed
and which keys a real sshd accepted for them (`testdata/ubuntuXXXX/keycases`,
`keycases.sh`), and a test asserts: a key that sshd accepts is listed with
exactly its fingerprint, and no key is listed that neither sshd accepts nor
`ssh-keygen` lists. The users own their files and every directory below
their home, so a path inside the home is resolved by the kernel inside the home:
a symbolic link that leaves it (sshd would follow it), a file that is not a
regular file, one owned by somebody else, and one over 256 KiB are refused and
reported as a `warn`, never read, so their keys are not listed. A line that is
not a key is reported by line number and never quoted.
Limits: `Match` blocks of `sshd_config` are not evaluated, and a `warn` of this
check deserves attention, because it can stand for keys that were not checked.

`disk_usage` examines the mounts of the given file system types (`fstypes`
replaces the default list ext4, xfs, btrfs, vfat, zfs; network and pseudo file
systems are left out so that a hung NFS cannot block the run) for blocks and
inodes, computed like `df`. Each statfs call has a timeout. Mounts that share
one device (the major:minor of mountinfo) are judged once, at the entry with
the shortest mount point (the first one in mountinfo order on a tie, where a
mount point takes its place in the order from its first line of an examined
type): a bind
mount, such as the ones a systemd sandbox adds for `/tmp`, `/var/tmp` and a
state directory of the file system it already sees, is not counted again. If
that kept mount cannot be read or its call times out, the other mounts of the
same device are tried in turn (shortest first) until one reads, so a bind mount
that cannot be statted through does not make the whole device unreadable; the
device is still judged once, keyed on the kept mount point, and the detail names
the mount that answered (`... (ext4, read via /other/point)`). Only when every
mount of the device fails is it an `error`.

The mounts come from `/proc/self/mountinfo`, read line by line. Lines of types
that are not examined are dropped while reading, so their number does not decide
whether the check works. A line that is not a mountinfo line is an `error`,
whatever its type, and so is a table without a line. For a mount point that
appears more than once the last line counts, also when its type is not examined.
The check is an `error` that names the bound above any of these:

- one line: 1 MiB (1048576 bytes), its newline not counted
- mounts kept: 100000 mount points with a mount of an examined type, also one
  that a later line hides
- the whole table: 64 MiB (67108864 bytes)

`cert_expiry` reads certificate files (`paths`, and files matching `globs`;
setting `paths` does not remove the default glob, `globs: []` does) and examines
the first certificate in each. Symbolic links are followed (certbot's `live/`
points into `archive/`) only when every directory the path goes through (the ones
that hold a link as well as the ones it leads into), every link and the resolved
file are owned by root and not writable by group or others; otherwise that file
is an `error` with the reason. A link in a directory that a user can write to is
refused although it names a root-owned certificate. A match of a glob that is a
symbolic link without a target (the certificate it named is gone) is an `error`
that names the path, next to the findings of the other certificates; a match
that is gone altogether is left out. A listed path that does not exist is an `error`;
with no file found at all the check is `skipped`.

`file_age` (catalog check `backups.freshness`) reports how old the newest file is
that matches each of `globs`, absolute `filepath.Glob` patterns such as
`/var/backups/app-*.dump`, one per set of files. It reads no content and runs no
program: the pattern is expanded and every match is looked at with `lstat`.
Symbolic links, directories and other non-regular files do not count, so a link
to a fresh file cannot stand in for a backup. Per glob the newest regular file
decides: an age of `fail_hours` or more is a `fail`, of `warn_hours` or more a
`warn` (`warn_hours` must not exceed `fail_hours`), anything younger a `pass`.
The subject of an evidence item is the glob, the detail names the newest file,
its modification time and its age. The status of the check is the worst of its
globs. No glob configured means `skipped`: the catalog enables every check, and a
host without backups has nothing to report. Once a glob is configured the check
never passes on silence; each of these is an `error` for that glob:

- the directory the pattern starts in (the part before the first path element with a
  wildcard, or the parent directory of a pattern without one) does not exist or
  cannot be listed;
- no regular file matches;
- a match has a modification time in the future, also after a second reading of
  the clock (a backup that is still being written is not one; a future time
  would hide every older file);
- more than 20000 entries match (a pattern that is too broad).

An `error` keeps the failing globs found next to it as evidence, as
`cert_expiry` does. A pattern may be listed once only; at most 50 globs are
allowed. Because the check service runs with `PrivateTmp=yes`, a pattern below
`/tmp` or `/var/tmp` sees the service's own empty directories, not the host's.
The service's `ProtectHome=read-only` still lets it look at files below `/home`,
which is where the backups of a user's application usually are; a pattern may
name them. No age says whether the backup is usable, only that something was
written recently: the content is never read. An example for the nightly
PostgreSQL dumps of deploy-panel, which land in `~/deploy-panel-backups` as
`deploy-panel-<YYYYMMDD_HHMMSS>.dump`:

```yaml
checks:
  backups.freshness:
    params:
      globs:
        - "/home/<user>/deploy-panel-backups/deploy-panel-*.dump"
      warn_hours: 26
      fail_hours: 50
```

A fail or an error reaches a person only when a notifier is configured
(`notify.ntfy`, see [Running](running.md)); without one it shows in
`keepwatch check` and its report only. The check runs in the
check service and in `keepwatch check` only: the watch service is not given it.
Its unit has no `AF_UNIX` and no capability on purpose, and an age check needs
the file system, not the journal, so there is nothing for the watcher to do.

At most 100 evidence items come back from a check, sorted by subject; when
there are more, the last item is a marker "(N more not shown)" and the summary
says "and N more". The marker keeps an exception for the shown items from
hiding the rest. The complete list is kept next to it as a set of keys so that the
comparison with the previous run sees every item, not only the shown ones (see
"The comparison with the last run").

Under `checks.<id>` in the configuration, `enabled: false` skips a check,
`severity` replaces the catalog severity, and `params` are merged over the
catalog's parameters key by key: a key set in the configuration replaces
the catalog value as a whole. For the list parameters that means the
configured list replaces the catalog default (`allow` and `aliases` of
`sshd_effective`, `protos` of `listeners`, `fstypes` of `disk_usage`, `paths`
and `globs` of `cert_expiry`, `globs` of `file_age`); it never extends it. As for any
list in the configuration, lists set in `conf.d` drop-ins are appended to the
main file's list before the checks see them, so a drop-in can widen an
`allow`. The listener allowlist is the top-level `listeners.allow` section,
not a check parameter. Unknown parameter keys, wrong types and bad values
are errors, and so is a `checks.<id>` or `exceptions[].check` that names an id
the catalog does not have (an exception may also name `exception_expired`).

An active exception without `match` covers the whole check. With `match` it
covers the evidence items whose subject equals `match` exactly (for example
`tcp/0.0.0.0:8080`, `passwordauthentication`, `fail2ban.service`). `match` is compared with
the raw subject the check produced, not with the text a report shows: a subject with a
control character has to be written as a YAML double-quoted string with the
escape (`"/etc/x\x01.pem"`), and a subject that the report redacted, escaped or
cut cannot be matched by copying it from the report. A check
whose failing items are all covered becomes `excepted`, unless the check also
found warnings (for example an expected key that is missing next to an
unexpected one): then it becomes `warn`, its evidence the warnings, because an
exception removes failures and never warnings. Otherwise it stays `fail` and the
covered items are marked. Exceptions never change an `error` or a `warn`.
An `error` of a check that reads two sources (`reboot_required`, and
`listeners` with tcp and udp) keeps the failing items that the readable source
confirmed and says in its summary that the picture is partial.
Each expired exception is reported as its own `exception_expired` result
(severity low).
