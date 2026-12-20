#!/bin/bash
# Runs inside the container of test/systemd/run.sh, as root, with systemd as
# PID 1. It installs keepwatch, measures what the sandbox of the installed
# check service hides, and then asks keepwatch about every path it found.
# Last it enables the watch service and runs it through an incident, a burst
# of journal lines and the ways it can end (section 4).
#
# usage: measure.sh OUTDIR
#   OUTDIR/measured.txt  the measurement, in the format of test/systemd/measured/
#   OUTDIR/product.txt   one line per question put to keepwatch, and per check of
#                        the watch service: ok, note or FAIL
#   OUTDIR/log.txt       versions, counts, directories that changed meanwhile,
#                        and the memory, CPU and times of the watch service
# Exit status: 0 when keepwatch answered every question as expected.
set -euo pipefail
export LC_ALL=C

out=$1
lib=/usr/local/lib/kwsandbox
units=/etc/systemd/system
mkdir -p "$out" "$lib"
: >"$out/product.txt"

install -o root -g root -m 0755 /opt/keepwatch/keepwatch /usr/local/bin/keepwatch
keepwatch init >/dev/null
# Without a notification channel: no run of this harness talks to a server.
sed -i '/^notify:/,$d' /etc/keepwatch/keepwatch.yaml
keepwatch install >/dev/null

{
  grep PRETTY_NAME /etc/os-release
  systemctl --version | head -1
} >"$out/log.txt"

# --- 1. The measurement -------------------------------------------------------
#
# Candidates: every directory down to three levels on the root file system,
# every mount point and two levels below it (of /proc and /sys only the two
# directories themselves: what is inside is the kernel's and differs from host
# to host), and the module directories by name.
findmnt -rno TARGET,FSTYPE | sort -u >"$lib/mounts"
{
  find / -xdev -mindepth 1 -maxdepth 3 -type d 2>/dev/null
  while read -r target _; do
    case $target in /proc | /proc/* | /sys | /sys/*) continue ;; esac
    echo "$target"
    find "$target" -xdev -mindepth 1 -maxdepth 2 -type d 2>/dev/null
  done <"$lib/mounts"
  printf '%s\n' /lib/modules /usr/lib/modules
} | grep -v '[[:space:]]' | sort -u >"$lib/candidates"

# list.sh prints, for every candidate, the device and inode of the directory
# that is at the path where it runs. The same directory has the same pair on
# the host and in the sandbox; a directory the sandbox replaces or takes away
# does not.
cat >"$lib/list.sh" <<'EOF'
#!/bin/sh
while read -r d; do
  if [ -d "$d" ]; then
    printf '%s %s\n' "$d" "$(stat -L -c %d:%i "$d" 2>/dev/null || echo unreadable)"
  else
    printf '%s absent\n' "$d"
  fi
done </usr/local/lib/kwsandbox/candidates
EOF
chmod 755 "$lib/list.sh"

# The probe is the check service as install rendered it, hardening included,
# with another program: what it sees is what a scheduled run sees.
sed -e "s#^ExecStart=.*#ExecStart=$lib/list.sh#" \
  -e 's#^Description=.*#Description=keepwatch sandbox measurement#' \
  "$units/keepwatch-check.service" >"$units/kwsandbox.service"
echo "StandardOutput=file:/var/lib/keepwatch/sandbox.list" >>"$units/kwsandbox.service"
[ "$(grep -c '^ExecStart=' "$units/kwsandbox.service")" -eq 1 ]
systemctl daemon-reload

"$lib/list.sh" >"$lib/host1"
systemctl start kwsandbox.service
"$lib/list.sh" >"$lib/host2"
mv /var/lib/keepwatch/sandbox.list "$lib/sandbox"
rm -f "$units/kwsandbox.service"
systemctl daemon-reload
[ "$(wc -l <"$lib/sandbox")" -eq "$(wc -l <"$lib/candidates")" ]

# A candidate counts when the host showed the same directory before and after
# the probe ran. It is hidden when the sandbox showed another one, or none.
awk '
  FILENAME == ARGV[1] { before[$1] = $2; next }
  FILENAME == ARGV[2] { after[$1] = $2; next }
  { inside[$1] = $2 }
  END {
    for (d in before) {
      if (before[d] == "absent") continue
      if (before[d] != after[d]) { print "unstable " d; continue }
      print (inside[d] != before[d] ? "hidden " : "same ") d
    }
  }' "$lib/host1" "$lib/host2" "$lib/sandbox" | sort -k2 >"$lib/verdicts"

# Symbolic links of the root file system that lead to a directory, with where
# they lead: a path through such a link lies where the link points.
find / -xdev -mindepth 1 -maxdepth 2 -type l 2>/dev/null | grep -v '[[:space:]]' | sort |
  while read -r link; do
    [ -d "$link" ] && printf '%s %s\n' "$link" "$(realpath "$link")"
  done >"$lib/links" || true

{
  echo "candidates: $(wc -l <"$lib/candidates")"
  echo "directories that changed on the host while the probe ran (not judged):"
  grep '^unstable ' "$lib/verdicts" || echo "  none"
} >>"$out/log.txt"

{
  echo "# What the sandbox of the keepwatch services does to the file system of an"
  echo "# Ubuntu host, measured by test/systemd/run.sh with systemd as PID 1."
  echo "#"
  echo "# hidden DIR: the service sees another directory at DIR than the host, or"
  echo "#   none. Directories below a hidden one are left out, except:"
  echo "# visible DIR: DIR lies below a hidden directory, and the service sees the"
  echo "#   directory of the host there all the same. Directories below it are left out."
  echo "# mount DIR TYPE: a file system that does not keep files over a reboot, or"
  echo "#   that belongs to the kernel, is mounted at DIR. Mounts below a listed one"
  echo "#   are left out."
  echo "# link PATH DIR: PATH is a symbolic link to DIR, and DIR lies in a hidden"
  echo "#   directory or on such a file system."
  # Hidden directories, the topmost of each tree only; and inside a hidden
  # tree the directories of the host that are still there, topmost only.
  awk '
    $1 == "hidden" {
      for (p in hidden) if (index($2, p "/") == 1) next
      hidden[$2] = 1
      print
    }
    $1 == "same" {
      inside = 0
      for (p in hidden) if (index($2, p "/") == 1) inside = 1
      if (!inside) next
      for (p in visible) if (index($2, p "/") == 1) next
      visible[$2] = 1
      print "visible " $2
    }' "$lib/verdicts" | sort
  # Volatile and kernel file systems, the topmost mount of each tree only
  # (mounts.awk says why devtmpfs is written as tmpfs).
  awk -f /opt/keepwatch/mounts.awk "$lib/mounts"
} >"$out/measured.txt"
# Links into what was just listed.
while read -r link target; do
  if awk -v t="$target" '$1 != "#" && $1 != "visible" && (t == $2 || index(t, $2 "/") == 1) { found = 1 } END { exit !found }' "$out/measured.txt"; then
    echo "link $link $target"
  fi
done <"$lib/links" >"$lib/linklines"
cat "$lib/linklines" >>"$out/measured.txt"

# --- 2. The installed service still runs --------------------------------------
fail=0
systemctl start keepwatch-check.service || true
result=$(systemctl show keepwatch-check.service -p Result --value)
status=$(systemctl show keepwatch-check.service -p ExecMainStatus --value)
if [ "$result" = success ]; then
  echo "ok   the installed check service runs (Result=success, exit status $status)" >>"$out/product.txt"
else
  echo "FAIL the installed check service: Result=$result, exit status $status" >>"$out/product.txt"
  fail=1
fi

# --- 2b. The installed service names a failed unit ----------------------------
#
# A oneshot service that ends in /bin/false is a failed unit. The installed
# check service, run with all its hardening, has to name it, so systemctl
# reaches systemd from inside that sandbox on this release; after
# systemctl reset-failed it must not name it as a finding any more. The output
# of each run is what the service wrote to the journal.
failed_unit=kwfailed.service
cat >"$units/$failed_unit" <<'EOF'
[Unit]
Description=keepwatch harness: a unit that fails

[Service]
Type=oneshot
ExecStart=/bin/false
EOF
systemctl daemon-reload
systemctl start "$failed_unit" 2>/dev/null || true
# check_output runs the installed check service and prints what that run wrote.
check_output() {
  local cursor after=()
  journalctl --sync
  cursor=$(journalctl -u keepwatch-check.service -n 0 --show-cursor --no-pager | sed -n 's/^-- cursor: //p')
  [ -z "$cursor" ] || after=(--after-cursor="$cursor")
  systemctl start keepwatch-check.service || true
  journalctl --sync
  journalctl -u keepwatch-check.service "${after[@]}" -o cat --no-pager
}
# lists_unit TEXT: whether the findings of a report name the failed unit.
lists_unit() { grep -Eq '^      - kwfailed\.service' <<<"$1"; }
check_fails() { grep -Eq '^  \[FAIL\] system\.failed_units ' <<<"$1"; }
# check_passes TEXT: whether the check is in the passing line of a report.
check_passes() { grep -Eq '^passing \([0-9]+\): (.*, )?system\.failed_units(,|$)' <<<"$1"; }
check_errors() { grep -Eq '^  \[ERROR\] system\.failed_units ' <<<"$1"; }

if [ "$(systemctl is-failed "$failed_unit" || true)" != failed ]; then
  echo "FAIL the unit of the harness is not failed: $(systemctl is-failed "$failed_unit" || true)" >>"$out/product.txt"
  fail=1
else
  first=$(check_output)
  if lists_unit "$first" && check_fails "$first" && ! check_errors "$first"; then
    echo "ok   the installed check service names a failed unit" >>"$out/product.txt"
  else
    echo "FAIL the installed check service does not name a failed unit:" >>"$out/product.txt"
    printf '%s\n' "$first" >>"$out/log.txt"
    fail=1
  fi
  systemctl reset-failed "$failed_unit"
  second=$(check_output)
  # Positive proof that the run took place and ran the check: the check passes,
  # or it fails for another unit. A run that wrote nothing, did not start, or
  # skipped or lacked the check is no proof.
  if ! lists_unit "$second" && ! check_errors "$second" && { check_passes "$second" || check_fails "$second"; }; then
    echo "ok   the installed check service does not name a unit that was reset" >>"$out/product.txt"
  else
    echo "FAIL the installed check service names a unit that was reset, or the check is an error or did not run:" >>"$out/product.txt"
    printf '%s\n' "$second" >>"$out/log.txt"
    fail=1
  fi
fi
rm -f "$units/$failed_unit"
systemctl daemon-reload
systemctl reset-failed "$failed_unit" 2>/dev/null || true

# --- 3. The questions to keepwatch --------------------------------------------
#
# For every directory of the measurement: does keepwatch refuse a path below it,
# in every role? install must refuse (exit 2) and doctor must report a problem
# (exit 1), each naming the path as lying under something.
cfgdir=/etc/kwsandbox
mkdir -p "$cfgdir"
chmod 750 "$cfgdir"

# answer ROLE DIR WANTED_STATUS STATUS TEXT WANTED_TEXT [OR_TEXT]
# OR_TEXT is a second text that also counts: the configuration loader walks
# every ancestor of the configuration and of the token file and refuses a
# symbolic link there (/lib, /var/lock and /var/run are links) before the
# placement rules are reached. It is only passed when the path has such a
# link, and it names that link (see link_refusal).
# link_refusal PATH prints the loader's refusal for the first symbolic link
# among the ancestors of PATH, or nothing when there is none.
link_refusal() {
  local d="" c
  local -a parts
  IFS=/ read -ra parts <<<"${1#/}"
  for c in "${parts[@]}"; do
    d="$d/$c"
    if [ "$d" != "$1" ] && [ -L "$d" ]; then
      echo "ancestor $d: is a symlink, whoever can change it can redirect the path"
      return
    fi
  done
}

answer() {
  if [ "$4" -eq "$3" ] && { grep -qF -- "$6" <<<"$5" || { [ -n "${7:-}" ] && grep -qF -- "$7" <<<"$5"; }; }; then
    echo "ok   $1 below $2 is refused" >>"$out/product.txt"
  else
    echo "FAIL $1 below $2: exit status $4, wanted $3 and \"$6\": $(head -c 400 <<<"$5" | tr '\n' ' ')" >>"$out/product.txt"
    fail=1
  fi
}

# config FILE STATE_DIR [TOKEN_FILE]
config() {
  printf 'state_dir: %s\n' "$2" >"$1"
  if [ -n "${3:-}" ]; then
    printf 'notify:\n  ntfy:\n    url: http://127.0.0.1:9\n    topic: kwsandbox\n    token_file: %s\n' "$3" >>"$1"
  fi
  chmod 640 "$1"
}

while read -r dir; do
  p=$dir/kwsandbox

  # state_dir: a real install, which must refuse and must not create it.
  config "$cfgdir/keepwatch.yaml" "$p/state"
  set +e
  text=$(keepwatch install --config "$cfgdir/keepwatch.yaml" 2>&1)
  status=$?
  set -e
  answer state_dir "$dir" 2 "$status" "$text" "state_dir $p/state is under "
  if [ -e "$p" ]; then
    echo "FAIL state_dir below $dir: $p was created" >>"$out/product.txt"
    fail=1
    rmdir "$p/state" "$p" 2>/dev/null || true
  fi

  # The binary: the installed units, pointed at a program there, in front of
  # doctor. install puts the units back.
  sed -i "s#^ExecStart=/usr/local/bin/keepwatch #ExecStart=$p/keepwatch #" \
    "$units/keepwatch-check.service" "$units/keepwatch-report.service"
  set +e
  text=$(keepwatch doctor 2>&1)
  status=$?
  set -e
  answer binary "$dir" 1 "$status" "$text" "the keepwatch binary $p/keepwatch is under "
  keepwatch install >/dev/null

  # token_file and the configuration need a file there. A kernel file system
  # takes none, so these two cannot be asked for it.
  if mkdir "$p" 2>/dev/null && (printf 'tk_kwsandbox_0123456789abcdef\n' >"$p/ntfy.token") 2>/dev/null; then
    chmod 700 "$p"
    chmod 600 "$p/ntfy.token"
    config "$cfgdir/keepwatch.yaml" /var/lib/keepwatch "$p/ntfy.token"
    set +e
    text=$(keepwatch install --dry-run --config "$cfgdir/keepwatch.yaml" 2>&1)
    status=$?
    set -e
    answer token_file "$dir" 2 "$status" "$text" "the directory of notify.ntfy.token_file $p is under " "$(link_refusal "$p")"

    chmod 750 "$p"
    config "$p/keepwatch.yaml" /var/lib/keepwatch
    set +e
    text=$(keepwatch install --print --config "$p/keepwatch.yaml" 2>&1)
    status=$?
    set -e
    answer configuration "$dir" 2 "$status" "$text" "the configuration directory $p is under " "$(link_refusal "$p")"
    rm -f "$p/ntfy.token" "$p/keepwatch.yaml"
  else
    echo "note configuration and token_file below $dir: no file can be created there, not asked" >>"$out/product.txt"
    rm -f "$p/ntfy.token"
  fi
  rmdir "$p" 2>/dev/null || true
done < <(grep -v '^#' "$out/measured.txt" | awk '{ print $2 }' | sort -u)

# --- 4. The watch service -----------------------------------------------------
#
# Only now, after the questions, is the watch service enabled, so that none of
# their installs meets a running watcher. Each result is a line of product.txt
# without numbers, so that it can be compared with answers/; the numbers
# (memory, CPU, times) go to log.txt.
#
# The rules believe journald's own fields only: an sshd line counts when it
# comes from ssh.service as root. logger and systemd-cat log under their own
# unit, so a fake ssh.service (the image has no sshd) writes the lines to its
# standard output, which journald stores with _SYSTEMD_UNIT=ssh.service and
# _UID=0.
wunit=keepwatch-watch.service
state=/var/lib/keepwatch
audit=$state/audit.jsonl
watch_ok() { echo "ok   watch: $1" >>"$out/product.txt"; }
watch_fail() {
  echo "FAIL watch: $1" >>"$out/product.txt"
  fail=1
}
prop() { systemctl show "$wunit" -p "$1" --value; }
# within SECONDS FUNCTION [ARG...]: true as soon as FUNCTION succeeds, false
# after SECONDS. FUNCTION is called anew each time, so the whole condition is
# polled; pass a function, never "$(...)", which would be expanded only once.
within() {
  local n=$1
  shift
  for _ in $(seq 1 "$((n * 5))"); do
    "$@" && return 0
    sleep 0.2
  done
  return 1
}
is() { [ "$(prop "$1")" = "$2" ]; }
has() { grep -qF -- "$2" "$1" 2>/dev/null; }
size() { stat -c %s "$1" 2>/dev/null || echo 0; }
# records KIND: how many audit records of KIND there are.
records() {
  local n
  n=$(grep -c "\"kind\":\"$1\"" "$audit" 2>/dev/null)
  echo "${n:-0}"
}
# shellcheck disable=SC2329 # called through within
grows() { [ "$(size "$1")" -gt "$2" ]; }
# opened IP: the ssh_brute_force rule (not another one) opened an incident for
# IP; the audit summary of incident_open names the rule and the source.
# shellcheck disable=SC2329 # called through within
opened() { has "$audit" "ssh_brute_force: $1:"; }
# journal_child prints the pid of the journalctl the watcher runs (the image
# has no procps).
journal_child() {
  local main
  main=$(prop MainPID)
  awk -v p="$main" '$4 == p && $2 == "(journalctl)" && $3 != "Z" { print $1 }' /proc/[0-9]*/stat 2>/dev/null | head -1
}
# shellcheck disable=SC2329 # called through within
have_child() { [ -n "$(journal_child)" ]; }
# cgroup_file NAME prints the cgroup file NAME of the running watcher.
cgroup_file() { cat "/sys/fs/cgroup$(cut -d: -f3 "/proc/$(prop MainPID)/cgroup")/$1"; }
mib() { echo "$(($1 / 1048576))"; }
# fake_ssh SCRIPT: ssh.service runs the shell SCRIPT, whose output goes to the
# journal. systemd expands $ in ExecStart itself, so each is doubled.
fake_ssh() {
  local script=${1//\$/\$\$}
  cat >"$units/ssh.service" <<EOF
[Unit]
Description=fake sshd of the keepwatch measurement
[Service]
Type=oneshot
LogRateLimitIntervalSec=0
ExecStart=/bin/sh -c '$script'
EOF
  systemctl daemon-reload
  systemctl start ssh.service
}
# fresh_start: start the service and wait until it follows the journal; a
# signal before then would meet the process before keepwatch runs.
fresh_start() {
  systemctl reset-failed "$wunit" 2>/dev/null || true
  systemctl start "$wunit"
  within 10 have_child
}
# shellcheck disable=SC2329 # called through within
# stopped_clean STOPS: inactive, Result=success, exit 0, and a daemon_stop
# record more than STOPS.
stopped_clean() {
  is ActiveState inactive && is Result success && is ExecMainStatus 0 && [ "$(records daemon_stop)" -gt "$1" ]
}

# The watch block goes after the notify strip at the top. The notification
# goes to a loopback port nothing listens on: the attempt shows that the
# service may open an internet socket, and no server is ever reached.
cat >>/etc/keepwatch/keepwatch.yaml <<'EOF'
watch:
  enabled: true
notify:
  ntfy:
    url: http://127.0.0.1:9
    topic: kwwatch
EOF
keepwatch install >/dev/null
started=$(date +%s)
echo "watch service:" >>"$out/log.txt"
if within 10 is ActiveState active && [ "$(systemctl is-enabled "$wunit")" = enabled ]; then
  watch_ok "install with watch.enabled true leaves the service enabled and active"
else
  watch_fail "after install the service is $(systemctl is-enabled "$wunit") and $(systemctl is-active "$wunit")"
fi
grep -q '^ExecStart=.* watch --notify --config ' "$units/$wunit" ||
  watch_fail "the installed watch service has no --notify"
sleep 5
idle=$(prop MemoryCurrent)
echo "  idle: MemoryCurrent $(mib "$idle") MiB ($idle)" >>"$out/log.txt"
if [ "$idle" -lt 104857600 ]; then
  watch_ok "idle memory is below 100 MiB"
else
  watch_fail "idle memory is $(mib "$idle") MiB, not below 100 MiB"
fi

# An incident from five failed logins of one source.
audit0=$(size "$audit")
t0=$(date +%s%N)
fake_ssh 'for i in 1 2 3 4 5 6; do echo "Failed password for root from 203.0.113.7 port 2222 ssh2"; done'
if within 30 opened 203.0.113.7; then
  echo "  time to incident: $((($(date +%s%N) - t0) / 1000000)) ms" >>"$out/log.txt"
  watch_ok "failed logins from the fake ssh.service open an ssh_brute_force incident"
else
  watch_fail "no ssh_brute_force incident for 203.0.113.7 within 30 s"
fi
if grows "$audit" "$audit0" && has "$state/incidents.json" 203.0.113.7; then
  watch_ok "the audit log grows and incidents.json holds the incident"
else
  watch_fail "the audit log did not grow, or incidents.json lacks 203.0.113.7"
fi
# The notification is attempted: refused by the port, not by the sandbox.
if within 30 has "$audit" '"notify_failed"' && ! has "$audit" 'address family'; then
  watch_ok "the notification reaches connect (AF_INET is allowed)"
else
  watch_fail "no notify_failed record, or the socket was refused: $(grep -o '"summary":"notification failed[^"]*' "$audit" | head -1)"
fi

# The sandbox has no unix sockets, so nothing in it can ask systemd (over
# /run/systemd/private) to start a unit outside it. The probe is the installed
# watch service with systemd-run as its program.
sed -e 's#^ExecStart=.*#ExecStart=/usr/bin/systemd-run --wait -q /usr/bin/touch /etc/kwescaped#' \
  -e 's#^Description=.*#Description=keepwatch watch sandbox escape probe#' \
  -e 's#^Type=simple$#Type=oneshot#' -e 's#^Restart=on-failure$#Restart=no#' -e '/^RestartForceExitStatus=/d' \
  "$units/$wunit" >"$units/kwescape.service"
systemctl daemon-reload
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl start kwescape.service 2>/dev/null || true
if [ ! -e /etc/kwescaped ] && [ "$(systemctl show kwescape.service -p ExecMainStatus --value)" != 0 ] &&
  journalctl -u kwescape.service --since "$since" --no-pager -q | grep -q 'Address family not supported'; then
  watch_ok "a process with the watch sandbox cannot reach systemd (no unix sockets)"
else
  watch_fail "a process with the watch sandbox reached systemd: $(journalctl -u kwescape.service --since "$since" --no-pager -q | tail -1)"
fi
rm -f "$units/kwescape.service" /etc/kwescaped
systemctl daemon-reload

# A burst: 20000 lines the rules ignore, then five that open an incident.
t0=$(date +%s%N)
# shellcheck disable=SC2016 # the script is expanded by sh in the service
fake_ssh 'i=0; while [ $i -lt 20000 ]; do echo "kwburst line $i"; i=$((i+1)); done; for i in 1 2 3 4 5; do echo "Failed password for root from 203.0.113.8 port 2222 ssh2"; done'
if within 120 opened 203.0.113.8; then
  echo "  burst of 20005 lines: time to incident $((($(date +%s%N) - t0) / 1000000)) ms" >>"$out/log.txt"
  watch_ok "after a burst of 20000 lines the next ssh_brute_force incident opens"
else
  watch_fail "no ssh_brute_force incident for 203.0.113.8 within 120 s of the burst"
fi
peak=$(cgroup_file memory.peak 2>/dev/null || prop MemoryPeak)
{
  echo "  after the burst: memory.peak $(mib "$peak") MiB ($peak), MemoryCurrent $(prop MemoryCurrent)"
  cgroup_file cpu.stat | sed 's/^/  cpu.stat /' || true
} >>"$out/log.txt"
if [ "$peak" -lt 104857600 ]; then
  watch_ok "peak memory after the burst is below 100 MiB"
else
  watch_fail "peak memory after the burst is $(mib "$peak") MiB, not below 100 MiB"
fi

# A crash after the service has been up for longer than the start limit can
# see (about 50 s, docs/install.md): started again. Up since install, by the
# wall clock, and never restarted in between.
while [ $(($(date +%s) - started)) -lt 60 ]; do sleep 1; done
echo "  up since install before the crash: $(($(date +%s) - started)) s, NRestarts $(prop NRestarts)" >>"$out/log.txt"
main=$(prop MainPID)
restarts=$(prop NRestarts)
# shellcheck disable=SC2329 # called through within
restarted_after_crash() { is ActiveState active && [ "$(prop MainPID)" != "$main" ] && [ "$(prop NRestarts)" -eq 1 ]; }
if [ "$restarts" -eq 0 ]; then
  kill -KILL "$main"
  if within 20 restarted_after_crash; then
    watch_ok "a crash (SIGKILL) after 60 s up is restarted"
  else
    watch_fail "after SIGKILL: $(prop ActiveState), NRestarts $(prop NRestarts) (was 0)"
  fi
else
  watch_fail "the service was restarted $restarts times before the crash"
fi

# The journalctl child dies: the watcher starts it again itself, and the
# next failed logins still open an incident.
within 10 have_child || true
main=$(prop MainPID)
restarts=$(prop NRestarts)
child=$(journal_child)
# shellcheck disable=SC2329 # called through within
new_child() { [ -n "$(journal_child)" ] && [ "$(journal_child)" != "$child" ]; }
[ -n "$child" ] && kill -KILL "$child"
if [ -n "$child" ] && within 15 new_child &&
  is ActiveState active && [ "$(prop MainPID)" = "$main" ] && [ "$(prop NRestarts)" = "$restarts" ]; then
  watch_ok "a killed journalctl is started again by the watcher, the service stays up"
else
  watch_fail "after killing journalctl ($child): $(prop ActiveState), child $(journal_child), MainPID $(prop MainPID) (was $main), NRestarts $(prop NRestarts) (was $restarts)"
fi
fake_ssh 'for i in 1 2 3 4 5; do echo "Failed password for root from 203.0.113.9 port 2222 ssh2"; done'
if within 30 opened 203.0.113.9; then
  watch_ok "after the new journalctl failed logins still open an ssh_brute_force incident"
else
  watch_fail "no ssh_brute_force incident for 203.0.113.9 within 30 s of the new journalctl"
fi
rm -f "$units/ssh.service"
systemctl daemon-reload

# A clean exit (SIGINT) and SIGTERM of the main process: exit 0, not restarted.
for sig in INT TERM; do
  fresh_start || true
  restarts=$(prop NRestarts)
  stops=$(records daemon_stop)
  kill "-$sig" "$(prop MainPID)"
  if within 15 stopped_clean "$stops" && [ "$(prop NRestarts)" = "$restarts" ]; then
    watch_ok "SIG$sig of the main process ends it with exit 0 and daemon_stop, not restarted"
  else
    watch_fail "after SIG$sig: $(prop ActiveState)/$(prop SubState), Result $(prop Result), status $(prop ExecMainStatus), daemon_stop $(records daemon_stop) (was $stops)"
  fi
done

# SIGHUP and SIGPIPE: systemd counts a death by either as a clean end, which
# Restart=on-failure alone leaves down; RestartForceExitStatus starts the
# service again. A SIGPIPE sent from outside is dropped by Go, so the watcher
# dies of SIGPIPE the way it does in production: it writes to a broken stderr.
# That needs journald stopped and started with its sockets (the stream to the
# old journald is dead) and a daemon error that makes it write: journalctl
# moved away and its child killed.
# shellcheck disable=SC2329 # called through within
restarted_after_signal() {
  is ActiveState active && [ "$(prop MainPID)" != "$main" ] && [ "$(prop MainPID)" != 0 ] &&
    [ "$(prop NRestarts)" -eq $((restarts + 1)) ]
}
fresh_start || true
main=$(prop MainPID)
restarts=$(prop NRestarts)
kill -HUP "$main"
if within 30 restarted_after_signal; then
  watch_ok "SIGHUP of the main process is restarted, with a new MainPID and NRestarts one higher"
else
  watch_fail "after SIGHUP: $(prop ActiveState)/$(prop SubState), Result $(prop Result), MainPID $(prop MainPID) (was $main), NRestarts $(prop NRestarts) (was $restarts)"
fi
# Start from a running watcher, whatever the SIGHUP case left.
fresh_start || true
main=$(prop MainPID)
restarts=$(prop NRestarts)
jc=$(command -v journalctl)
journald_sockets="systemd-journald.socket systemd-journald-dev-log.socket systemd-journald-audit.socket"
# shellcheck disable=SC2086 # the unit names are separate words
systemctl stop $journald_sockets systemd-journald.service 2>/dev/null || true
# shellcheck disable=SC2086
systemctl start $journald_sockets systemd-journald.service 2>/dev/null || true
child=$(journal_child)
mv "$jc" "$jc.kwaway" || true
[ -n "$child" ] && kill -KILL "$child" || true
# shellcheck disable=SC2329 # called through within
waits_to_restart() { [ "$(prop SubState)" = auto-restart ]; }
died=0
if within 40 waits_to_restart; then
  died=1
  endcode=$(prop ExecMainCode)
  endstatus=$(prop ExecMainStatus)
fi
# Put journalctl back at once, whatever happened.
[ -e "$jc.kwaway" ] && mv "$jc.kwaway" "$jc"
echo "  broken stderr: ExecMainCode ${endcode:-none}, ExecMainStatus ${endstatus:-none}" >>"$out/log.txt"
# CLD_KILLED is 2 (systemd 249 prints the number, later versions the name); exit
# 1 would restart without the option, so it must be signal 13.
if [ "$died" = 1 ] && { [ "$endcode" = 2 ] || [ "$endcode" = killed ]; } && [ "$endstatus" = 13 ] &&
  within 40 restarted_after_signal && within 10 have_child; then
  watch_ok "SIGPIPE from a write to a broken stderr is restarted, with a new MainPID and NRestarts one higher"
else
  watch_fail "after a write to a broken stderr: $(prop ActiveState)/$(prop SubState), Result $(prop Result), end code ${endcode:-none} status ${endstatus:-none}, MainPID $(prop MainPID) (was $main), NRestarts $(prop NRestarts) (was $restarts)"
fi
# The next case needs the service stopped: a start of a running one does nothing.
systemctl stop "$wunit"

# A start that always fails (watch.enabled false: exit 3) ends in the failed
# state through the start limit, and stays there until reset-failed. systemd
# 249 and 255 both keep Result=exit-code then; the limit shows in the journal,
# and NRestarts counts the four restarts and the one the limit refused.
sed -i 's/^  enabled: true$/  enabled: false/' /etc/keepwatch/keepwatch.yaml
t0=$(date +%s)
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl reset-failed "$wunit" 2>/dev/null || true
systemctl start "$wunit" || true
# shellcheck disable=SC2329 # called through within
limit_hit() {
  is ActiveState failed && [ "$(prop NRestarts)" -eq 5 ] &&
    journalctl -u "$wunit" --since "$since" --no-pager -q | grep -q 'Start request repeated too quickly'
}
if within 120 limit_hit; then
  echo "  start limit hit after $(($(date +%s) - t0)) s, NRestarts $(prop NRestarts), Result $(prop Result)" >>"$out/log.txt"
  watch_ok "a start that always fails reaches failed through the start limit after five starts"
else
  watch_fail "a failing start: $(prop ActiveState), Result $(prop Result), NRestarts $(prop NRestarts) after 120 s"
fi
sed -i 's/^  enabled: false$/  enabled: true/' /etc/keepwatch/keepwatch.yaml
if systemctl start "$wunit" 2>/dev/null; then
  watch_fail "start succeeded while the start limit was hit"
else
  watch_ok "start is refused while the start limit is hit"
fi
# Recovery: install clears the failed state (reset-failed) and starts the
# service, and says what it found. The watcher follows the journal, has written
# daemon_start, and is not restarted a few seconds later.
starts=$(records daemon_start)
rc=0
text=$(keepwatch install 2>&1) || rc=$?
if [ "$rc" -eq 0 ] && grep -qF "$wunit is enabled and running (ActiveState=active, SubState=running" <<<"$text"; then
  watch_ok "install after the start limit reports the watch service as running"
else
  watch_fail "install after the start limit: exit $rc: $(tail -3 <<<"$text" | tr '\n' ' ')"
fi
if within 10 have_child && [ "$(records daemon_start)" -gt "$starts" ]; then
  main=$(prop MainPID)
  restarts=$(prop NRestarts)
  sleep 3
  if is ActiveState active && [ "$(prop MainPID)" = "$main" ] && [ "$(prop NRestarts)" = "$restarts" ] && have_child; then
    watch_ok "install clears the failed state and brings back a running watcher"
  else
    watch_fail "after install the watcher did not stay up: $(prop ActiveState), NRestarts $(prop NRestarts) (was $restarts)"
  fi
else
  watch_fail "after install no running watcher: $(prop ActiveState), Result $(prop Result), daemon_start $(records daemon_start) (was $starts)"
fi
# A start that fails although the configuration passes install: the audit log
# is a symbolic link, which the watcher refuses (exit 3). install must not call the service running; it exits 1,
# names the state and the unit files stay.
systemctl stop "$wunit"
mv "$audit" "$audit.keep"
ln -s /etc/hostname "$audit"
rc=0
text=$(keepwatch install 2>&1) || rc=$?
echo "  install with a symbolic link for the audit log: exit $rc: $(tail -2 <<<"$text" | tr '\n' ' ')" >>"$out/log.txt"
if [ "$rc" -eq 1 ] && grep -q "ActiveState=\(activating\|failed\)" <<<"$text" && ! grep -q "enabled and running" <<<"$text" &&
  grep -q "journalctl -u $wunit" <<<"$text" && [ -f "$units/$wunit" ]; then
  watch_ok "install reports a watch service that does not start, exit 1"
else
  watch_fail "install with a symbolic link for the audit log: exit $rc: $(tail -3 <<<"$text" | tr '\n' ' ')"
fi
rm -f "$audit"
mv "$audit.keep" "$audit"
systemctl reset-failed "$wunit" 2>/dev/null || true
systemctl restart "$wunit"
within 10 have_child || watch_fail "after the audit log was put back the watcher does not run: $(prop ActiveState), Result $(prop Result)"
stops=$(records daemon_stop)
systemctl stop "$wunit"
if within 10 stopped_clean "$stops"; then
  watch_ok "systemctl stop ends it with exit 0, Result=success and daemon_stop"
else
  watch_fail "after stop: $(prop ActiveState), Result $(prop Result), status $(prop ExecMainStatus), daemon_stop $(records daemon_stop) (was $stops)"
fi

exit "$fail"
