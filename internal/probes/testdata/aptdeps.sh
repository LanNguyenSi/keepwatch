#!/usr/bin/env bash
# Runs inside a plain Ubuntu or Debian container. Builds a local apt repository
# /srv/kwdeps with the suites <release>, <release>-security and
# <release>-updates, in which the updates of installed packages depend on
# packages that are not installed, and replaces the package sources of the host
# with it. It adds a foreign architecture (armhf on arm64, else i386). The
# Release files carry a Version, as the archives do (not in "noversion"): apt
# then prints an origin as "kwtest:<version>/<suite>", and the pocket is behind
# the slash.
#
#   aptdeps.sh <scenario>    build the repository for a scenario and install the packages
#   aptdeps.sh restore       put the host's package sources back
#
# Installed: kwapp 1.0, kwsec 1.0, kwf 1.0 (foreign architecture). Not
# installed, and new in the upgrade: kwpre, kwlib (needs kwdeep), kwprov
# (provides kwvirt), kwalt, kwrec and kwfdep (foreign).
#
# Scenarios:
#   normal    kwapp 1.1 and kwf 1.1 in -updates need the new packages, which
#             are in -security (kwlib also in -updates): no security fix is pending
#   security  the same, with kwapp 1.1 and kwf 1.1 in -security
#   mixed     as normal, and kwsec 1.1 in -security needs kwvirt
#   noversion as mixed, with Release files without a Version: apt prints an
#             origin as "kwtest:<suite>"
#   nosuite   as mixed, with Release files without a Suite: apt prints the site
#             in its place, "kwtest:localhost" for a file: source
#
# The other scenarios install kwbar 1.0 and kwold1 2.0 or 1.0 (both of the
# source kwsrc); kwbar 1.1 in -updates needs kwnew1 2.0 (also of kwsrc), which
# is not installed and is in -security and -updates:
#   renamed   kwold1 1.0 is installed: kwnew1 is the security fix of kwsrc
#             under a new package name, and kwold1 stays installed
#   replaced  as renamed, and kwnew1 replaces kwold1, which apt removes
#   samesrc   kwold1 2.0 is installed: kwsrc is up to date
#
# In "removed", kwbar 1.0 and kwgone 1.0 are installed. kwbar 1.1 in -updates
# needs kwnew1, which conflicts with and replaces kwgone, so apt removes
# kwgone although -security has kwgone 1.1.
set -eu
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
save=/etc/apt/kwsave
rel=$(. /etc/os-release; echo "$VERSION_CODENAME")
release=$(. /etc/os-release; echo "$VERSION_ID")
arch=$(dpkg --print-architecture)
if [ "$arch" = arm64 ]; then foreign=armhf; else foreign=i386; fi
drop() {
  dpkg --purge kwapp kwsec "kwf:$foreign" kwbar kwold1 kwgone >/dev/null 2>&1 || true
}
if [ "${1:-}" = restore ]; then
  if [ -e $save/done ]; then
    drop
    dpkg --remove-architecture "$foreign" || true
    rm -f /etc/apt/sources.list.d/kw.list
    [ -e $save/sources.list ] && cp $save/sources.list /etc/apt/sources.list
    for f in $save/sources.list.d/*; do [ -e "$f" ] && cp "$f" /etc/apt/sources.list.d/; done
    rm -rf $save /srv/kwdeps /tmp/kwpkg
    apt-get update -qq 2>&1 | grep -v '^W:' || true
  fi
  exit 0
fi
sc=${1:?usage: aptdeps.sh <scenario>|restore}
case $sc in normal | security | mixed | noversion | nosuite | renamed | replaced | samesrc | removed) ;; *) echo "aptdeps.sh: unknown scenario $sc" >&2; exit 2 ;; esac
dpkg --add-architecture "$foreign"
rm -rf /srv/kwdeps /tmp/kwpkg; mkdir -p /tmp/kwpkg
mk() { # name version architecture [control line...]
  local n=$1 v=$2 a=$3
  shift 3
  local d=/tmp/kwpkg/$n-$v
  mkdir -p "$d/DEBIAN"
  { printf 'Package: %s\nVersion: %s\nArchitecture: %s\nMaintainer: kw <kw@example.test>\n' "$n" "$v" "$a"
    for line in "$@"; do echo "$line"; done
    printf 'Description: test package\n'; } >"$d/DEBIAN/control"
  dpkg-deb --build "$d" "/tmp/kwpkg/${n}_${v}.deb" >/dev/null
}
mk kwapp 1.0 all
mk kwapp 1.1 all 'Pre-Depends: kwpre' 'Depends: kwlib (>= 1.0), kwvirt, kwmissing | kwalt' 'Recommends: kwrec'
mk kwsec 1.0 all
mk kwsec 1.1 all 'Depends: kwvirt'
mk kwpre 1.0 all
mk kwlib 1.0 all 'Depends: kwdeep'
mk kwdeep 1.0 all
mk kwprov 1.0 all 'Provides: kwvirt (= 1.0)'
mk kwalt 1.0 all
mk kwrec 1.0 all
mk kwf 1.0 "$foreign"
mk kwf 1.1 "$foreign" 'Depends: kwfdep'
mk kwfdep 1.0 "$foreign"
mk kwbar 1.0 all
mk kwbar 1.1 all 'Depends: kwnew1'
mk kwold1 1.0 all 'Source: kwsrc'
mk kwold1 2.0 all 'Source: kwsrc'
mk kwgone 1.0 all
mk kwgone 1.1 all
case $sc in
  replaced) mk kwnew1 2.0 all 'Source: kwsrc' 'Conflicts: kwold1' 'Replaces: kwold1' ;;
  removed) mk kwnew1 2.0 all 'Source: kwsrc' 'Conflicts: kwgone' 'Replaces: kwgone' ;;
  *) mk kwnew1 2.0 all 'Source: kwsrc' ;;
esac
suite() { # suite name_version...
  local s=$1
  shift
  local a p file dir
  for a in "$arch" "$foreign"; do
    dir=/srv/kwdeps/dists/$s/main/binary-$a
    mkdir -p "$dir" "/srv/kwdeps/pool/$s"
    : >"$dir/Packages"
    for p in "$@"; do
      file=/tmp/kwpkg/$p.deb
      case $(dpkg-deb -f "$file" Architecture) in "$a" | all) ;; *) continue ;; esac
      cp "$file" "/srv/kwdeps/pool/$s/"
      { dpkg-deb -f "$file"
        echo "Filename: pool/$s/$p.deb"
        echo "Size: $(stat -c %s "$file")"
        echo "SHA256: $(sha256sum "$file" | cut -d' ' -f1)"
        echo; } >>"$dir/Packages"
    done
  done
  { printf 'Origin: kwtest\nLabel: kwtest\n'
    [ "$sc" = noversion ] || printf 'Version: %s\n' "$release"
    [ "$sc" = nosuite ] || printf 'Suite: %s\n' "$s"
    printf 'Codename: %s\nDate: %s\nArchitectures: %s %s\nComponents: main\nSHA256:\n' "$s" "$(date -Ru)" "$arch" "$foreign"
    for a in "$arch" "$foreign"; do
      file=/srv/kwdeps/dists/$s/main/binary-$a/Packages
      echo " $(sha256sum "$file" | cut -d' ' -f1) $(stat -c %s "$file") main/binary-$a/Packages"
    done; } >"/srv/kwdeps/dists/$s/Release"
}
new="kwpre_1.0 kwlib_1.0 kwdeep_1.0 kwprov_1.0 kwalt_1.0 kwrec_1.0 kwfdep_1.0"
sec="$new" upd="kwlib_1.0"
install="kwapp_1.0 kwsec_1.0 kwf_1.0"
case $sc in
  normal) upd="$upd kwapp_1.1 kwf_1.1" ;;
  security) sec="$sec kwapp_1.1 kwf_1.1" ;;
  mixed | noversion | nosuite) upd="$upd kwapp_1.1 kwf_1.1"; sec="$sec kwsec_1.1" ;;
  renamed | replaced | samesrc)
    sec="kwnew1_2.0" upd="kwnew1_2.0 kwbar_1.1"
    old=1.0
    [ "$sc" != samesrc ] || old=2.0
    install="kwbar_1.0 kwold1_$old"
    ;;
  removed)
    sec="kwnew1_2.0 kwgone_1.1" upd="kwnew1_2.0 kwbar_1.1"
    install="kwbar_1.0 kwgone_1.0"
    ;;
esac
# the lists are split into words on purpose
suite "$rel" $install
# the lists are split into words on purpose
suite "$rel-security" $sec
suite "$rel-updates" $upd
# only the local repository
if [ ! -e $save/done ]; then
  mkdir -p $save/sources.list.d
  cp /etc/apt/sources.list $save/ 2>/dev/null || true
  cp /etc/apt/sources.list.d/* $save/sources.list.d/ 2>/dev/null || true
  touch $save/done
fi
: >/etc/apt/sources.list
rm -f /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list
for s in "$rel" "$rel-security" "$rel-updates"; do
  echo "deb [trusted=yes] file:/srv/kwdeps $s main"
done >/etc/apt/sources.list.d/kw.list
apt-get update -qq 2>&1 | grep -v '^W:' || true
drop
files=""
for p in $install; do files="$files /tmp/kwpkg/$p.deb"; done
dpkg -i $files >/dev/null
