# Probe fixtures

Real outputs of the commands the probes run, captured in local containers of
`ubuntu:22.04` and `ubuntu:24.04` (arm64 images; the output formats do not
depend on the architecture). Fixture files are read by the fake runner as
`<name>.stdout`, `<name>.stderr` and `<name>.exit`; a missing `.stdout` or
`.stderr` means empty. `ubuntu2204/` and `ubuntu2404/` hold one set each.
`debian12/` and `debian13/` (arm64 images of `debian:bookworm` and
`debian:trixie`) hold only the `aptdeps_*` set.

Package versions at capture time:

| | 22.04 | 24.04 |
|---|---|---|
| openssh-server | 8.9p1-3ubuntu0.18 | 9.6p1-3ubuntu13.20 |
| systemd | 249.11-0ubuntu3.23 | 255.4-1ubuntu8.18 |
| fail2ban | 0.11.2-6 | 1.0.2-3ubuntu0.1 |
| needrestart | 3.5-5ubuntu2.5 | 3.6-7ubuntu4.5 |
| iproute2 (ss) | 5.15.0-1ubuntu2.2 | 6.1.0-1ubuntu6.4 |
| dpkg | 1.21.1ubuntu2.6 | 1.22.6ubuntu6.6 |
| ufw | 0.36.1-4ubuntu0.1 | 0.36.2-6 |
| nftables | 1.0.2-1ubuntu3.1 | 1.0.9-1ubuntu0.1 |
| iptables (nf_tables variant) | 1.8.7-1ubuntu5.2 | 1.8.10-3ubuntu2 |
| apt | 2.4.15ubuntu0.1 | 2.8.4ubuntu0.1 |
| docker.io | 29.1.3-0ubuntu3~22.04.2 | 29.1.3-0ubuntu3~24.04.2 |
| openssh-client (ssh-keygen) | 8.9p1-3ubuntu0.18 | 9.6p1-3ubuntu13.20 |
| openssl | 3.0.2-0ubuntu1.30 | 3.0.13-0ubuntu3.16 |

## Reproducing

`capture.sh` regenerates everything. It needs four containers per run (two
per release), all started by hand and removed afterwards:

1. A plain container, no systemd as PID 1, privileged (the `zones` scenario
   creates a dummy interface and binds sockets to devices):
   `docker run -d --privileged ubuntu:XX.04 sleep 7200`, then
   `apt-get update && apt-get install -y openssh-server fail2ban
   unattended-upgrades needrestart iproute2 perl`. Used for `sshd -T`, `ss`,
   `dpkg-query` and `needrestart`.
2. A systemd container: a privileged container whose PID 1 is `/sbin/init`
   (`docker run -d --privileged --cgroupns=host -v
   /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock
   ubuntu:XX.04 ...` that installs the packages above plus `systemd`,
   `systemd-sysv` and `dbus`, then `exec /sbin/init`). Used for
   `systemctl is-active`, `fail2ban-client` and the loopback sockets of
   systemd-resolved.

The sections after `base` (`firewall`, `apt`, `aptrepo`, `aptphased`, `keys`,
`keycases`, `sshdcmdline`, `certs`, `disk`, `docker`) run in the plain containers, which need
these packages in addition: `ufw nftables iptables openssl docker.io procps
e2fsprogs util-linux python3 xz-utils` (and
network access: `apt` upgrades packages, `docker` pulls `alpine:3`). Docker
runs inside the privileged container with the `vfs` storage driver, because the
overlay driver does not work inside a container. `KW_SECTIONS` (a comma
separated list, default all) selects sections; the `apt` section starts by
putting `apt`, `libpcre2-8-0` and the apt library back to the versions of the
release pocket, so that updates are pending, and ends with an upgrade.

The section `failedunits` runs in the systemd containers (its units are made to
fail there and removed afterwards) and takes one command in the plain
containers.

Set `KW_PLAIN_2204`, `KW_PLAIN_2404`, `KW_SYSTEMD_2204` and
`KW_SYSTEMD_2404` to the container names and run `./capture.sh`. The section
`aptdeps` also runs in plain Debian containers named by `KW_DEBIAN_12` and
`KW_DEBIAN_13`; it needs network access for its last capture. The script
runs `docker exec` for the commands below; the arguments listed are exactly
what the probes pass.

## Fixtures

All of them are captured output, not synthesised, except where marked.

The `apt_*` and `aptcorpus/` fixtures of the real archive were captured before the
probe passed `-o APT::Get::Always-Include-Phased-Updates=true`; `capture.sh` and
`aptcorpus.sh` pass it now, and the fake runner maps the probe's argv to the files
by name. On a current 22.04 and 24.04 container the simulation of the real archive
was the same with and without the option; `apt_real_phased` was captured again
with it and did not change.

| Name | Command | State |
|---|---|---|
| `sshd_T_default` | `sshd -T` | distribution defaults (password login on, X11 forwarding on) |
| `sshd_T_dropin_hardened` | `sshd -T` | `sshd_config` sets `PasswordAuthentication yes`, `PermitRootLogin yes`, `X11Forwarding yes` after the `Include`; the drop-in `sshd_config.d/10-hardening.conf` sets `no`, `prohibit-password`, `no`. sshd -T shows the drop-in values: the first value found wins, and the `Include` line comes first |
| `sshd_T_rootlogin_no` | `sshd -T` | drop-in with `PermitRootLogin no` and `PasswordAuthentication no` |
| `sshd_T_dropin_open` | `sshd -T` | drop-in with password login, root login, keyboard-interactive and X11 forwarding all on |
| `sshd_T_bad_config` | `sshd -T` | an unknown option in a drop-in: exit 255, message on stderr |
| `sshd_T_no_privsep_dir` | `sshd -T` | `/run/sshd` missing: exit 255 |
| `ss_tcp_<scenario>`, `ss_udp_<scenario>` | `ss -Hltn`, `ss -Hlun` | the socket set the probe trusts: no process column. No UDP socket prints nothing |
| `ssp_tcp_<scenario>`, `ssp_udp_<scenario>` | `ss -Hltnp`, `ss -Hlunp` | the same state with the process column, taken right after; the probe reads it only to name processes |
| `dpkg_installed` | `dpkg-query -W -f=${Status}\t${Version}\n -- fail2ban` | installed |
| `dpkg_unknown` | the same for `nosuchpkg-x` | exit 1, `no packages found matching` on stderr |
| `dpkg_config_files` | the same for `rsync` after `apt-get remove` | `deinstall ok config-files`, exit 0 |
| `systemctl_active`, `systemctl_unattended` | `systemctl is-active -- fail2ban.service`, `... unattended-upgrades.service` | active, exit 0 |
| `systemctl_inactive` | `systemctl is-active -- fail2ban.service` | fail2ban stopped, exit 3 |
| `systemctl_failed` | a unit whose `ExecStart=/bin/false` | `failed`, exit 3 |
| `systemctl_activating` | a unit with `ExecStartPre=/bin/sleep 300` | `activating`, exit 3 |
| `systemctl_unknown_unit` | `systemctl is-active -- nosuchunit.service` | `inactive`; exit 3 on 22.04, exit 4 on 24.04 |
| `systemctl_no_systemd` | the same in the plain container | exit 1, `System has not been booted with systemd` on stderr |
| `systemctl_list_failed_none`, `_one`, `_several` | `systemctl --system list-units --all --state=failed --no-pager --output=json` | the JSON listing of the failed units (one array in one line, systemd 249 and 255 alike, exit 0 also with units): none (`[]`); `kwfail.service` only; and seven, made by the `failedunits` section of `capture.sh`: `kwfail.service`, `kw\x2dfail.service` (an escape in the name), `-dash.service` (a name that starts with `-`), a service with a name of 95 characters and a description of 200 characters, `kwgone.service` (failed, its unit file removed afterwards: load state `not-found`), `kwsock.socket` and `kwmnt.mount`. These were captured on systemd 249.11-0ubuntu3.23 and 255.4-1ubuntu8.19. The root mount `-.mount` cannot be made to fail |
| `systemctl_list_failed_no_systemd` | the same in the plain container | exit 1, nothing on stdout, `System has not been booted with systemd as init system (PID 1). Can't operate.` and `Failed to connect to bus: Host is down` on stderr |
| `fail2ban_status_sshd` | `fail2ban-client -- status sshd` | running jail, exit 0 |
| `fail2ban_status_nojail` | `fail2ban-client -- status nosuchjail` | `Sorry but the jail ... does not exist` on stdout, exit 255 |
| `fail2ban_status_server_down` | `fail2ban-client -- status sshd` with the server stopped | `Failed to access socket path` on stderr, exit 255 |
| `needrestart_kernel` | `needrestart -b -k -r l` | plain container: kernel status 0 (unknown), exit 0 |
| `needrestart_kernel_in_container` | the same in the systemd container | needrestart detects the container, skips the kernel check and prints only the version line, exit 0 |

Fixtures of the second group of kinds (all captured by the sections named in
`capture.sh`; the `.stdout` of a few are files, not command output, as noted):

| Name | Command | State |
|---|---|---|
| `fw_<scenario>_ufw`, `_nft`, `_iptables`, `_ip6tables`, `_iptablesV`, `_ip6tablesV` | `ufw status verbose`, `nft -j list ruleset`, `iptables -S INPUT`, `ip6tables -S INPUT`, `iptables -V`, `ip6tables -V` | one set per firewall scenario, see below; the `-V` output names the variant, `(nf_tables)` or `(legacy)` |
| `fw_notroot_*` | the same commands | run as user 65534 with `setpriv`: ufw exits 1 ("You need to be root"), nft exits 1, iptables and ip6tables exit 4; `-V` works without root |
| `apt_pending` | `apt-get -s -o Debug::NoLocking=true -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= dist-upgrade` | three packages upgradable, available from `-updates` and `-security` |
| `apt_policy_pending` | `apt-cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= policy -- <the packages of apt_pending, sorted>` | the version tables of those packages: newest first, the installed one marked `***`, one origin line per pocket |
| `apt_superseded`, `apt_policy_superseded`, `apt_policy_superseded_one` | the simulation, the policy of the packages it upgrades, and the policy of the one package | `libapparmor1` (22.04) or `krb5-locales` (24.04) put back to the release pocket's version: the security pocket has a version in between, the updates pocket one above it, so the simulation installs the `-updates` version and prints no `-security` pocket |
| `apt_annotations`, `apt_policy_annotations` | the simulation and the policy | the e2fsprogs family put back to the release pocket's versions: `Inst` lines end in annotation groups (`[e2fsprogs:arm64 on libext2fs2:arm64] [e2fsprogs:arm64 ]`). On 22.04 the security pocket has a fix that -updates superseded, on 24.04 the fix is in -updates only |
| `apt_policy_updates_only` | the policy under the same source list as `apt_updates_only` | the version tables without any security row |
| `apt_updates_only` | the same with `-o Dir::Etc::sourcelist=<list without the security suite> -o Dir::Etc::sourceparts=/nonexistent` | the same packages, available from `-updates` only (the argv differs from the probe's; the fake runner maps the probe's argv to this file) |
| `apt_current` | the same | nothing to upgrade |
| `apt_notroot` | the same as user 65534 | prints the "NOTE: This is only a simulation!" lines first |
| `apt_error` | the same with `-o Dir::State::status=<unparseable file>` | exit 100, `E:` lines on stderr (argv differs as above) |
| `aptcorpus/` | `aptcorpus.sh` (`KW_CORPUS_INSTALLED_EVERY=8 KW_CORPUS_SAMPLE=40`) | a slice of the corpus the apt parsers are tested against: the simulation of the `apt_pending` state, `apt-cache policy` for its packages (`simpolicy.000`), for every 8th installed package (`instpolicy.*`) and for 40 package names out of `apt-cache pkgnames` (`samplepolicy.*`), the names, `META`. Each file is read by `TestAptCorpus` line by line. The full corpus (every installed package, 3000 names, dirty states) is made by the same script without the limits |
| `aptlr_<scenario>`, `aptlr_<scenario>_policy` | the simulation, and `apt-cache policy -- kwtest` | `aptrepo.sh` builds a local repository with `kwtest` 1.0 installed. `plain`: security 1.1; `superseded`: security 1.1 and updates 1.2; `phased`: updates 1.2 with `Phased-Update-Percentage: 0`; `phasedonly`: updates 1.1 phased, no security; `secphased`: security 1.1 phased; `hold`: security 1.1 and `apt-mark hold`; `holdupdate`: updates 1.1 and a hold; `newdep`: security 1.1 that depends on a package that does not exist. Captured with `-o APT::Get::Always-Include-Phased-Updates=true`, the option the probe passes, so apt upgrades the phased `kwtest` in `phased`, `phasedonly` and `secphased`; without it apt 2.4 lists a phased package under "kept back" and apt 2.8 under "The following upgrades have been deferred due to phasing:" (see `aptphasing_*`) |
| `aptphasing_<ctx>_<mode>`, `aptphasing_<ctx>_<mode>_policy`, `aptphasing_ischroot_<ctx>.txt` | the simulation, `apt-cache policy` for the packages it names, and the exit status of `ischroot -t` | `aptphasing.sh` in the systemd containers (keepwatch installed): a local repository with `kwdep` (its update needs the new package `kwnew`), `kwph1` to `kwph3` (updates with `Phased-Update-Percentage: 0`), `kwsec` (security fix) and `kwsecph` (security fix with `Phased-Update-Percentage: 0`). `<ctx>` is `direct` (a root shell) or `service` (a unit that has the hardening of `keepwatch-check.service` with another `ExecStart`). `<mode>` is the apt options: `default` none, `fixed` `-o APT::Get::Always-Include-Phased-Updates=true` (what the probe passes), `cap` `-o APT::Get::Phase-Policy=true` (a host that switched policy-based phasing on), `capfixed` both. In `default` the direct run defers the phased packages and the service upgrades them (ischroot says "chroot" in the service because its mount namespace differs from PID 1's); in `fixed` the two contexts print the same bytes; in `cap` the phased security fix `kwsecph` is missing from the output |
| `apt_real_phased`, `apt_policy_real_phased` | the simulation and the policy of `libnvidia-common-535-server` (22.04 only) | an installed version of a package that the real archive carries with `Phased-Update-Percentage: 40` in `-updates` and `-security`: the version rows end in ` (phased 40%)`. 24.04 has no phased package in the archive when this was captured; its phased rows come from `aptlr_phased` |
| `aptdeps_<scenario>`, `_policy`, `_show`, `_dpkg` | the simulation, `apt-cache policy` for the packages it upgrades, `apt-cache show --no-all-versions` for all packages of its `Inst` lines and `dpkg-query -W` for source name, source version and status of the installed packages (the policy answer also names the packages apt removes) | `aptdeps.sh` builds a local repository in which updates of installed packages need packages that are not installed (also over two steps, through a virtual package, an alternative, a `Pre-Depends`, a `Recommends` and in a foreign architecture). `normal`: the updates are in `-updates`; `security`: in `-security`; `mixed`: as `normal`, plus a security update that needs the virtual package. In the other three a normal update needs a new package of `-security` whose source package also built an installed one: `renamed` has that one in the older source version, `replaced` too and the new package replaces it (the simulation removes it), `samesrc` has it in the source version of the new package. `noversion` and `nosuite` are `mixed` with `Release` files without a `Version` (origins `kwtest:<suite>`) and without a `Suite` (origins `kwtest:localhost`). In `removed` a normal update needs a new package that replaces `kwgone`, which has a fix in `-security`, so the simulation removes it |
| `aptdeps_removed_purge` | the simulation of `removed` with `-o APT::Get::Purge=true` (the argv differs from the probe's; the option stands for a host that sets it in its apt configuration) | `Purg` in place of `Remv` |
| `aptdeps_closure_show` | `apt-cache show --no-all-versions` for `apt` and what `apt-cache depends --recurse --installed` lists for it (dependencies and recommendations) | records of the real archive, to show that they are all read |
| `sshkey_<type>.pub`, `sshkey_<type>_fp` | files and `ssh-keygen -lf <file>` | throw-away ed25519, rsa and ecdsa keys; `_fp.stdout` is what ssh-keygen prints for the key. `sshkey_cert.pub` is a user certificate; ssh-keygen prints the fingerprint of the key inside it, keepwatch does not compare certificates |
| `keycases/<NN>.keys`, `.fp`, `.exit`, `.about`, `.login`, `KEYS` | one authorized_keys line, `ssh-keygen -lf <file>` on it, and which of the keys `good`, `evil`, `rsa`, `ecdsa`, `dsa` and the certificate `goodcert` a real sshd (listening on 127.0.0.1:2222 in the container, with `PubkeyAcceptedAlgorithms +ssh-dss`) accepted for a login with that line as the only line of the user's file (`none` when it accepted none); `KEYS` holds the fingerprint of each key | 85 lines per release made by `keycases.sh`: options with quotes and backslash-quote, tabs, an unterminated quote, options without a key type, a NUL after the key, comments of 40000 bytes and a second key in the comment, certificate and unknown types, malformed blobs. `.fp` is what ssh-keygen printed (empty with exit 255 when it finds no key). The authorized_keys tests compare keepwatch with it |
| `etc_passwd` | `cat /etc/passwd` | the container's passwd plus `alice` (1001, bash), `svc` (1002, nologin) and `bob` (1003, default shell) |
| `sshd_T_authkeys_custom` | `sshd -T` | drop-in with `AuthorizedKeysFile %h/.ssh/authorized_keys /etc/ssh/keys/%u .ssh/ak_%U`, `AuthorizedKeysCommand /usr/local/bin/kwkeys %u`: sshd prints the tokens unexpanded |
| `sshd_T_authkeys_none` | `sshd -T` | `AuthorizedKeysFile none` |
| `sshd_cmdline_<form>` | `cat /proc/<pid>/cmdline` of the process the pid file names | the title of a real listener on port 2201 (NUL terminated and padded): `plain` without options; `o`, `o_glued`, `o_group` (`-Do`), `o_group_glued` (`-qoLogLevel=...`); `f`, `f_glued`, `f_group` (`-qf/...`); `values`, an `-o` value with blanks and text that looks like options; `bare_argv0`, started as `sshd` with `-r`; `long`, arguments too long for a title, which stay NUL separated; `cut` and `cut_hidden`, started with `env -i`, so that the title is cut behind `-o` and before `-f` |
| `sshd_cmdline_session` | the same for the child of the listener during a login | a session process, `sshd: root@notty` |
| `sshd_comm` | `cat /proc/<pid>/comm` of the listener | the process name `sshd` |
| `cert_leaf.pem`, `cert_chain.pem`, `cert_leaf_info`, `cert_ca_info` | files and `openssl x509 -noout -subject -enddate` | self-signed leaf (90 days) and a CA (365 days), the chain is leaf followed by CA; the `_info` files are what openssl prints |
| `mountinfo` | `cat /proc/self/mountinfo` | the container's mounts plus an ext4 loop mount `/mnt/kw ext4`, tmpfs mounts `/mnt/kw tmp`, `/mnt/kw\back` and a mount point with a newline, shown with the octal escapes `\040`, `\134`, `\012` |
| `daemon_json_plain`, `daemon_json_tcp` | the `/etc/docker/daemon.json` of the run (files) | storage driver and snapshotter settings; the second adds `hosts` with a `tcp://127.0.0.1:2375` entry, which the daemon started with |
| `docker_pid` | `cat /run/docker.pid` | the pid file of the running dockerd (no newline) |
| `dockerd_cmdline_plain`, `_hostsfile`, `_tcp`, `_group` | `cat /proc/<pid>/cmdline` (NUL separated) | dockerd without arguments, dockerd with the hosts in `daemon.json`, `dockerd -H unix:///var/run/docker.sock -H tcp://127.0.0.1:2375`, and `dockerd -DH tcp://127.0.0.1:2375` (this daemon listens on TCP only) |
| `dockerd_comm`, `dockerd_proc_owner` | `cat /proc/<pid>/comm`, `stat -c %u /proc/<pid>` | the process name `dockerd` and its owner, 0 |
| `docker_ps_none`, `docker_ps_mixed`, `docker_ps_nodaemon` | `docker ps -q --no-trunc` | no container; six containers; the daemon stopped (exit 1, message on stderr) |
| `docker_inspect_mixed` | `docker inspect --type container -- <ids of docker_ps_mixed>` | `kwplain` (plain), `kwpriv` (`--privileged`), `kwhostpid` (`--pid=host`), `kwhostnet` (`--network=host`), `kwsock` (`-v /var/run/docker.sock:/var/run/docker.sock:ro`), `kwall` (privileged, host pid and network, `/run/docker.sock` mounted at another place) |
| `docker_inspect_gone` | the same for the first id and an id that does not exist | exit 1, the found container on stdout, `No such container` on stderr |
| `fw_docker_*` | the four firewall commands | with the Docker daemon running: Docker 29 creates nat and forward chains, the input policy stays accept |

Firewall scenarios (`fw_<scenario>_*`):

| Scenario | State |
|---|---|
| `none` | nothing configured, ufw inactive |
| `ufw_deny`, `ufw_reject`, `ufw_allow` | ufw enabled with `default deny incoming`, `reject incoming` and `allow incoming` (deny and reject make ufw set the iptables and ip6tables policy to DROP, allow leaves it ACCEPT) |
| `ufw_stale` | ufw still reports `deny`, but iptables and ip6tables were reset to ACCEPT behind its back |
| `nft_drop_inet`, `nft_drop_ip4`, `nft_drop_ip6`, `nft_accept_inet` | an nftables input chain with policy drop in an `inet`, an `ip`, an `ip6` table, and one with policy accept |
| `nft_forward_drop` | a chain on the forward hook with policy drop, input accepts |
| `nft_dormant` | a table with `flags dormant` and an input chain with policy drop. nft 1.0.9 prints the table's `flags` as an unrelated string (here the table name), which is why keepwatch counts a table with flags it does not know as not hooked |
| `ipt_drop`, `ipt_drop4` | `iptables -P INPUT DROP` and `ip6tables -P INPUT DROP`, and the first one alone |
| `ipt_drop_dormant`, `ipt_drop_dormant6` | the same policies, then `nft add table ip filter '{ flags dormant; }'` and the `ip6` one, or the `ip6` one alone: iptables-nft still prints `-P INPUT DROP`, nft shows the table with unknown flags, and a connection to a listening port is accepted (checked in the real-tool run) |
| `ipt_legacy_drop` | `update-alternatives` set to `iptables-legacy` and `ip6tables-legacy`, then `-P INPUT DROP`: `iptables -V` says `(legacy)`, the nft ruleset is empty. Captured last, because a legacy table makes iptables-nft print `iptables-legacy tables present` on stderr afterwards |

In every scenario but `ipt_legacy_drop` iptables and nftables show the same
state, because the iptables of both releases is the nf_tables variant, and
`iptables -P` creates the `ip filter` and `ip6 filter` tables with their three
base chains.

Scenarios of the `ss` fixtures:

| Scenario | State |
|---|---|
| `sshd_only` | only sshd listens |
| `mixed` | `listen.pl` binds IPv4 and IPv6 wildcard and loopback sockets, one dual-stack socket (printed as `*:3000`), UDP sockets |
| `resolved` | systemd container: systemd-resolved on `127.0.0.53%lo:53` (interface suffix), sshd socket-activated by PID 1 on 24.04 |
| `zones` | `zones.pl` binds sockets to a device (`SO_BINDTODEVICE`) to `lo` and to a dummy interface `dum0` that holds `fe80::1`, and two IPv4-mapped sockets. ss prints the interface after the address and, for IPv6, after the closing bracket: `[::]%lo:7001`, `*%lo:7002`, `0.0.0.0%lo:7003`, `[fe80::1]%dum0:7007`. The same forms appear on 22.04 and 24.04 |
| `newline` | `newline.pl` renames itself (`/proc/self/comm`) to `a`, a newline and `LISTEN 0 0 x`, and listens on three ports. In the `ssp_` files that name splits the record over two lines, the second one starting with `LISTEN` (also in the UDP output); the `ss_` files are unaffected |

On 22.04 the sshd jail needs a log file to start; the script touches
`/var/log/auth.log` first. The package status of `rsync` is the only package
state that was changed by hand (installed, then removed with `apt-get
remove`).

## Synthesised inputs

Real `needrestart` output with a pending kernel upgrade (`NEEDRESTART-KSTA`
2 or 3) could not be produced in a container, because there is no kernel
image to compare with. The tests build that output from the documented batch
format (`NEEDRESTART-VER`, `-KCUR`, `-KEXP`, `-KSTA`); the same applies to
the contents of `/var/run/reboot-required` and `.pkgs` (a marker line and
package names), and to the process-name edge cases of the listener tests
(control characters, quotes, very long names, text that looks like further
ss lines, a failing or garbled `ss -p` run) and the table of address forms
that ss does not print (an interface inside the brackets, empty or
overlong interface names). Those are inline in the test files.

Not captured, built by the tests from the documented formats: the `apt-cache
show` records and simulations of the dependency rows of `updates_test.go`, ESM pocket names
(`UbuntuESM:<release>/<release>-infra-security`), the `sk-` key types of
authorized keys, `apt` simulation lines for new packages, held packages and
removals (with the origin forms of a site name or an IPv6 address, taken from
apt's source), `docker inspect` output with missing fields, `nft` output with unusual
table flags, `apt-cache policy` output with more or fewer rows than the
fixtures, and the contents of `/etc/passwd` edge cases. Certificates for the
expiry thresholds are generated by the tests with a chosen `NotAfter`.

## Addresses

No real addresses appear in the fixtures: the containers only listen on
wildcard and loopback addresses (the Docker TCP fixtures use `127.0.0.1`). Where a test needs a routable address it
uses a documentation range: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` or `2001:db8::/32`.
