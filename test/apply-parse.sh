#!/bin/bash
# airlock-envoy-apply's site file parser: what it refuses, and what a valid file expands to.
# Runs as any user, without Envoy (--list). Exits non-zero if any case fails.
# shellcheck disable=SC2015  # "A && ok || fail": ok always succeeds
set -u
cd "$(dirname "$0")/.." || exit
apply=install/airlock-envoy-apply
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fails=0

refuses() {  # refuses <name> <expected message part> <site text>
  printf '%b' "$3" > "$work/site"
  if out="$("$apply" --list "$work/site" 2>&1)"; then
    echo "FAIL $1: accepted"; fails=$((fails+1))
  elif [[ "$out" == *"$2"* ]]; then echo "ok   $1"
  else echo "FAIL $1: wrong message: $out"; fails=$((fails+1)); fi
}
lists() {  # lists <name> <expected --list lines for the site's own listeners> <site text>
  printf '%b' "$3" > "$work/site"
  if ! out="$("$apply" --list "$work/site" 2>&1)"; then echo "FAIL $1: refused: $out"; fails=$((fails+1)); return; fi
  out="$(grep -v '^anthropic ' <<< "$out")"
  if [ "$out" = "$(printf '%b' "$2")" ]; then echo "ok   $1"
  else echo "FAIL $1: got:"; echo "$out"; fails=$((fails+1)); fi
}

A='a api.anthropic.com:443\na platform.claude.com:443'
refuses "uppercase host"               "only lowercase"        'a Example.com:443\n'
refuses "log-journal without a value"  "want: log-journal on|off" 'log-journal\na example.com:443\n'
refuses "log-journal maybe"            "want: log-journal on|off" 'log-journal maybe\na example.com:443\n'
lists "log-journal on in --list"           'a example.com:443\na client t\nlog-journal on' 'log-journal on\na example.com:443\nclient a t\n'
refuses "socket-owner without a value"  "want: socket-owner service|client" 'socket-owner\na example.com:443\n'
refuses "socket-owner anyone"           "want: socket-owner service|client" 'socket-owner group\na example.com:443\n'
refuses "socket-owner twice"            "socket-owner given twice"          'socket-owner client\nsocket-owner service\na example.com:443\n'
lists "socket-owner client in --list"         'a example.com:443\na client t\nsocket-owner client' 'socket-owner client\na example.com:443\nclient a t\n'
lists "socket-owner service: not in --list"   'a example.com:443\na client t'                      'socket-owner service\na example.com:443\nclient a t\n'
lists "log-journal off: not in --list"        'a example.com:443\na client t'                  'log-journal off\na example.com:443\nclient a t\n'
refuses "wildcard"                     "only lowercase"        'a *.example.com:443\n'
refuses "CRLF line ending"             "only lowercase"        'a example.com:443\r\n'
refuses "IPv6 literal"                 "only lowercase"        'a [fd00::1]:443\n'
refuses "URL"                          "only lowercase"        'a https://example.com/\n'
refuses "no port"                      "bad destination"       'a example.com\n'
refuses "port 0"                       "bad destination"       'a example.com:0\n'
refuses "port 65536"                   "bad destination"       'a example.com:65536\n'
refuses "port with a leading zero"     "bad destination"       'a example.com:0443\n'
refuses "single-label host"            "bad destination"       'a localhost:443\n'
refuses "label starting with -"        "bad destination"       'a -x.example.com:443\n'
refuses "empty label"                  "bad destination"       'a example..com:443\n'
refuses "numeric top-level label"      "bad destination"       'a example.123:443\n'
refuses "IPv4 octet over 255"          "bad destination"       'a 10.0.0.256:443\n'
refuses "IPv4 with a leading zero"     "bad destination"       'a 10.0.0.010:443\n'
refuses "IPv4 with three octets"       "bad destination"       'a 10.0.1:443\n'
refuses "loopback address"             "bad destination"       'a 127.0.0.1:8080\n'
refuses "0.0.0.0"                      "bad destination"       'a 0.0.0.0:443\n'
refuses "multicast address"            "bad destination"       'a 224.0.0.1:443\n'
refuses "link-local address"           "bad destination"       'a 169.254.169.254:80\n'
refuses "a bare @"                     "bad include"           'a @\n'
refuses "@ with a port"                "bad include"           'a @x:443\n'
refuses "listener name with a dot"     "bad listener name"     'a.b example.com:443\n'
refuses "listener name starting with a digit" "bad listener name" '1a example.com:443\n'
refuses "listener name over 32"        "bad listener name"     'abcdefghijabcdefghijabcdefghijabc example.com:443\n'
refuses "listener named admin"         "reserved"              'admin example.com:443\n'
refuses "redefining the built-in"      "built in"              'anthropic example.com:443\n'
refuses "a listener with nothing"      "lists nothing"         'a\n'
refuses "include of an unknown"        "not a listener defined above" 'a @b\n'
refuses "include of one defined below" "not a listener defined above" 'a @b\nb example.com:443\n'
refuses "self include"                 "includes itself"       'a example.com:443\na @a\n'
refuses "extending after an include"   "already included by b" 'a example.com:443\nb @a\na example.org:443\n'
refuses "a host as listener name"      "bad listener name"     'example.com:443\n'
refuses "line number in the message"   "site:3:"               '# c\na example.com:443\na Bad.com:443\n'

lists "comments, blanks, tabs, no final newline" 'a example.com:443\na 10.0.0.1:6443\na client t' \
  'client a t\n# a comment\n\n a\texample.com:443   # trailing\na 10.0.0.1:6443'
lists "include expands, duplicates collapse" \
  "$A\na example.com:443\nb example.com:443\nb example.org:443\nc api.anthropic.com:443\nc platform.claude.com:443\nc example.com:443\nc example.org:443\nc client t" \
  'a @anthropic example.com:443 example.com:443\nb example.com:443 example.org:443\nc @a @b\nclient c t\n'
lists "highest port, IPv4 edges"       'a example.com:65535\na 1.0.0.0:1\na 223.255.255.255:443\na client t' \
  'a example.com:65535 1.0.0.0:1 223.255.255.255:443\nclient a t\n'
lists "empty site file: built-in only" '' ''

# web and what counts as internal for it.
refuses "web as a listener name"       "is a destination"      'web example.com:443\n'
refuses "web with a port"              "bad destination"       'a web:443\n'
refuses "internal-name with nothing"   "internal-name lists nothing" 'internal-name\n'
refuses "internal-net with nothing"    "internal-net lists nothing"  'internal-net\n'
refuses "internal name with a port"    "bad internal name"     'internal-name corp.example:443\n'
refuses "internal name with a leading dot" "bad internal name" 'internal-name .corp.example\n'
refuses "internal name, numeric label" "bad internal name"     'internal-name corp.123\n'
refuses "CIDR outside internal-net"    "only lowercase"        'a 10.0.0.0/8\n'
refuses "internal-net without a prefix" "bad internal network" 'internal-net 10.0.0.0\n'
refuses "internal-net IPv4 /33"        "bad internal network"  'internal-net 10.0.0.0/33\n'
refuses "internal-net IPv4 octet 256"  "bad internal network"  'internal-net 10.0.0.256/32\n'
refuses "internal-net prefix leading zero" "bad internal network" 'internal-net 10.0.0.0/08\n'
refuses "internal-net IPv6 /129"       "bad internal network"  'internal-net fd00::/129\n'
refuses "internal-net IPv6 two ::"     "bad internal network"  'internal-net fd00::1::/64\n'
refuses "internal-net IPv6 nine groups" "bad internal network" 'internal-net 1:2:3:4:5:6:7:8:9/64\n'
refuses "internal-net IPv6 seven groups, no ::" "bad internal network" 'internal-net 1:2:3:4:5:6:7/64\n'
refuses "internal-net IPv6 five hex digits" "bad internal network" 'internal-net fd000::/16\n'
refuses "internal-net IPv6 leading single colon" "bad internal network" 'internal-net :fd00::/16\n'
refuses "internal-net IPv6 :::"        "bad internal network"  'internal-net fd00:::1/64\n'
refuses "internal-net IPv6 uppercase"  "only lowercase"        'internal-net FD00::/8\n'
refuses "internal-net IPv6 zone"       "only lowercase"        'internal-net fe80::1%eth0/64\n'
refuses "internal-net a host name"     "bad internal network"  'internal-net example.com/32\n'
lists "web expands through an include, after the exact entries" \
  'a web\nb example.com:443\nb web\nb client t' 'a web\nb @a example.com:443\nclient b t\n'
lists "internal lines are listed while some listener has web" \
  'a web\na client t\ninternal-name corp.example\ninternal-name lab.example.net\ninternal-net 198.51.100.0/24\ninternal-net 2001:db8:1::/48' \
  'internal-name corp.example lab.example.net corp.example\ninternal-net 198.51.100.0/24 2001:db8:1::/48\na web\nclient a t\n'
lists "internal lines without any web listener change nothing" 'a example.com:443\na client t' \
  'internal-name corp.example\ninternal-net 10.0.0.0/8\na example.com:443\nclient a t\n'
lists "IPv6 CIDR forms" \
  'a web\na client t\ninternal-net ::/0\ninternal-net fd00:99::/32\ninternal-net 2001:db8:1:2:3:4:5:6/128\ninternal-net ::ffff:0:0/96\ninternal-net 1::/16\ninternal-net 0.0.0.0/0' \
  'a web\nclient a t\ninternal-net ::/0 fd00:99::/32 2001:db8:1:2:3:4:5:6/128 ::ffff:0:0/96 1::/16 0.0.0.0/0\n'

# Plain HTTP: the http lines, http:// destinations, one mode per host.
refuses "http without rules"           "want: http"            'http x.example\n'
refuses "http, unknown rules"          "unknown rules"         'http x.example rules nope\n'
refuses "http, unknown option"         "unknown http option"   'http x.example rules any header x\n'
refuses "http, bad credential name"    "bad credential name"   'http x.example rules any credential 1x\n'
refuses "http, uppercase credential"   "only lowercase"        'http x.example rules any credential Gh\n'
refuses "http host a loopback address" "bad http host"         'http 127.0.0.1:6443 rules kubernetes-read\n'
refuses "http host a link-local address" "bad http host"       'http 169.254.169.254 rules any\n'
refuses "http host an IPv4 octet over 255" "bad http host"     'http 10.0.0.256:6443 rules any\n'
refuses "http, bad ca name"            "bad ca name"           'http x.example rules any ca 1x\n'
refuses "http, ca without a name"      "ca needs a name"       'http x.example rules any ca\n'
refuses "an address both by plain HTTP and CONNECT" "lists 10.0.0.1 both" \
  'http 10.0.0.1:6443 rules kubernetes-read\na http://10.0.0.1 10.0.0.1:6443\nclient a t\n'
refuses "http host with a path"        "only lowercase"        'http x.example/p rules any\n'
refuses "socket without a path"        "socket needs a path"   'http x.example rules any socket\n'
refuses "socket, a relative path"      "bad socket path"       'http x.example rules any socket run/x.sock\n'
refuses "socket, a .. part"            "bad socket path"       'http x.example rules any socket /run/../etc/x.sock\n'
refuses "socket, a . part"             "bad socket path"       'http x.example rules any socket /run/./x.sock\n'
refuses "socket, a trailing slash"     "bad socket path"       'http x.example rules any socket /run/x/\n'
refuses "socket, a double slash"       "bad socket path"       'http x.example rules any socket /run//x.sock\n'
refuses "socket, a space-free glob"    "bad socket path"       'http x.example rules any socket /run/*.sock\n'
refuses "socket, over 107 characters"  "bad socket path"       "http x.example rules any socket /$(printf 'a%.0s' $(seq 107))\n"
refuses "socket in Envoy's runtime dir"  "airlock-envoy's own" 'http x.example rules any socket /run/airlock-envoy-internal/admin.sock\n'
refuses "socket in the box sockets' dir" "airlock-envoy's own" 'http x.example rules any socket /run/airlock-envoy/t/a.sock\n'
refuses "socket through /var/run"      "airlock-envoy's own"  'http x.example rules any socket /var/run/airlock-envoy-web/admin.sock\n'
refuses "socket in Envoy's log dir" "airlock-envoy's own" 'http x.example rules any socket /var/log/airlock-envoy/x.sock\n'
refuses "socket in the web Envoy's log dir (it writes there)" "airlock-envoy's own" 'http x.example rules any socket /var/log/airlock-envoy-web/x.sock\n'
refuses "socket in the web Envoy's config dir" "airlock-envoy's own" 'http x.example rules any socket /etc/airlock-envoy-web/x.sock\n'
refuses "socket in Envoy's config dir" "airlock-envoy's own"   'http x.example rules any socket /etc/airlock-envoy/credentials/x.sock\n'
refuses "socket through /proc/self/cwd"  "under /proc"          'http x.example rules any socket /proc/self/cwd/run/airlock-envoy-internal/admin.sock\n'
refuses "socket under /sys"              "under /proc"          'http x.example rules any socket /sys/x.sock\n'
for h in /home/x.sock /root/x.sock /run/user/1000/x.sock /tmp/a.sock /var/tmp/a.sock /dev/log; do
  refuses "socket at $h (hidden from Envoy)" "hidden from Envoy" "http x.example rules any socket $h\n"
done
if [ -L /var/run ]; then
  refuses "socket through the /var/run link" "is a link" 'http x.example rules any socket /var/run/store/vl.sock\n'
fi
refuses "socket below a file"          "is not a directory"    'http x.example rules any socket /etc/passwd/x.sock\n'
refuses "socket path a regular file"   "not a socket"          'http x.example rules any socket /etc/passwd\n'
# A group-writable directory of root's, where one is on this host (mail spools often are).
gw="$(for d in /var/mail /var/spool/mail /var/local /var/games; do [ -d "$d" ] && [ ! -L "$d" ] && [ "$(stat -c %u "$d")" = 0 ] && (( 8#$(stat -c %a "$d") & 020 )) && echo "$d" && break; done)"
if [ -n "$gw" ]; then
  refuses "socket in a group-writable dir ($gw)" "writable by others" "http x.example rules any socket $gw/x.sock\n"
else echo "skip socket in a group-writable dir: none on this host (the walk's mode check is tested below)"; fi
# The walk itself, in scratch directories under $work. $work is in /tmp, which the real check
# refuses as hidden, under a sticky world-writable /tmp, in directories this (ordinary) user
# owns: so each case runs a copy of the apply patched just enough to reach what it tests, and
# each patch is checked to have applied.
walkcopy() {  # walkcopy <name> <sed expressions...>: a patched copy of install/ at $work/<name>
  local n=$1 e; shift
  rm -rf "${work:?}/$n"; mkdir -p "$work/$n"; cp -R install "$work/$n/"
  for e in "$@"; do
    sed -i "$e" "$work/$n/install/airlock-envoy-apply"
  done
  echo "$work/$n/install/airlock-envoy-apply"
}
HIDDEN_OFF='s#^    /home/\*|/root/\*|/run/user/\*|/tmp/\*|/var/tmp/\*|/dev/\*)$#    /hidden-off/*)#'
# shellcheck disable=SC2016  # sed/grep patterns, matched literally
STICKY_OK='s#(( (8\#$m \& 022) == 0 ))#(( (8\#$m \& 022) == 0 || (8\#$m \& 01000) ))#'
# shellcheck disable=SC2016  # sed/grep patterns, matched literally
ME_SYSTEM='s#^  case "$uid_min" in .*#&; uid_min=$(( $(id -u) + 1 ))#'
# shellcheck disable=SC2016  # sed/grep patterns, matched literally
DIRS_PASS='s#^      sys_uid "$o" || { echo "$q is owned by uid#      true || { echo "$q is owned by uid#'
real_apply=$apply
d="$work/w"; mkdir -p "$d/grp" "$d/open"; chmod 0711 "$work"; chmod 0755 "$d"; chmod 0775 "$d/grp"; chmod 0777 "$d/open"
ln -sfn /run "$d/lnk"; ln -sfn "$d/loop2" "$d/loop1"; ln -sfn "$d/loop1" "$d/loop2"; ln -sfn "$d/loop1" "$d/last.sock"; ln -sfn "$d/nothere" "$d/dangling"
python3 -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$d/s.sock"
apply="$(walkcopy walk-links "$HIDDEN_OFF" "$STICKY_OK" "$ME_SYSTEM")"
# shellcheck disable=SC2016  # sed/grep patterns, matched literally
if grep -q hidden-off "$apply" && grep -q '01000' "$apply" && grep -q 'uid_min=$(( $(id -u) + 1 ))' "$apply"; then
  refuses "walk: a link on the way (repointable later)" "$d/lnk is a link" "http x.example rules any socket $d/lnk/store/vl.sock\n"
  refuses "walk: a link loop on the way" "$d/loop1 is a link" "http x.example rules any socket $d/loop1/x.sock\n"
  refuses "walk: the socket itself a link" "$d/last.sock is a link" "http x.example rules any socket $d/last.sock\n"
  refuses "walk: a dangling link on the way" "$d/dangling is a link" "http x.example rules any socket $d/dangling/x.sock\n"
  refuses "walk: a group-writable directory" "$d/grp is writable by others (mode 775)" "http x.example rules any socket $d/grp/x.sock\n"
  refuses "walk: a world-writable directory" "$d/open is writable by others (mode 777)" "http x.example rules any socket $d/open/x.sock\n"
  if [ "$(id -u)" != 0 ]; then
    mkdir -p "$d/shut"; chmod 0001 "$d/shut"   # Envoy (others) may pass; this user (the owner) may not look
    refuses "walk: a directory this user can't look into" "can't check $d/shut/x.sock as $(id -un) (Permission denied)" "http x.example rules any socket $d/shut/x.sock\n"
    chmod 0700 "$d/shut"
  fi
  lists "walk: a socket in good directories passes" "a http://x.example rules any socket $d/s.sock\na client t" "http x.example rules any socket $d/s.sock\na http://x.example\nclient a t\n"
else echo "FAIL walk tests: a patch did not apply to the copy"; fails=$((fails+1)); fi
if [ "$(id -u)" -ge 1000 ]; then
  apply="$(walkcopy walk-owner "$HIDDEN_OFF" "$STICKY_OK")"
  if grep -q hidden-off "$apply"; then
    refuses "walk: a directory an ordinary user owns" "is owned by uid $(id -u), an ordinary user or nobody (it could put" "http x.example rules any socket $d/x.sock\n"
  else echo "FAIL walk owner test: a patch did not apply"; fails=$((fails+1)); fi
  apply="$(walkcopy walk-sock "$HIDDEN_OFF" "$STICKY_OK" "$DIRS_PASS")"
# shellcheck disable=SC2016  # sed/grep patterns, matched literally
  if grep -q hidden-off "$apply" && grep -q '      true || { echo "$q is owned' "$apply"; then
    refuses "walk: a socket an ordinary user owns" "owned by uid $(id -u), an ordinary user or nobody: only root or a system account's socket" "http x.example rules any socket $d/s.sock\n"
  else echo "FAIL walk socket-owner test: a patch did not apply"; fails=$((fails+1)); fi
else echo "skip walk owner tests: run as a login account (uid 1000 and up)"; fi
apply=$real_apply
# Owners and filesystems this user can't make: a copy whose stat and id answer from a table
# (path -> "uid mode gid type", "fs <path> <type>"; airlock-envoy is uid and gid 990).
cat > "$work/fakes.sh" <<'FAKE'
stat() {
  local a f=0 p=""
  for a; do case "$a" in -f) f=1 ;; -c|--) ;; %*) ;; *) p=$a ;; esac; done
  if [ "$f" = 1 ]; then
    [ "$(awk -v p="$p" '$1 == "fs" && $2 == p { print $3 }' "$FAKE_STAT")" != ERROR ] || return 1
    awk -v p="$p" '$1 == "fs" && $2 == p { print $3; found=1 } END { if (!found) print "ext2/ext3" }' "$FAKE_STAT"; return 0
  fi
  awk -v p="$p" -F'|' '$1 == p { print $2; found=1 } END { exit !found }' "$FAKE_STAT" && return 0
  echo "stat: cannot statx '$p': No such file or directory" >&2; return 1
}
id() { case "$*" in "-u airlock-envoy"|"-g airlock-envoy") echo 990 ;; "-G airlock-envoy") echo "990 995" ;; "-u airlock-envoy-mint") echo 991 ;; *) command id "$@" ;; esac; }
FAKE
apply="$(walkcopy walk-fake "1r $work/fakes.sh")"
fake() {  # fake <name> <expected message part or "ok"> <socket path> <table lines...>
  local n=$1 want=$2 sp=$3; shift 3
  printf '%s\n' "/|0 755 0 directory" "/srv|0 755 0 directory" "$@" > "$work/fake.tab"
  if [ "$want" = ok ]; then
    FAKE_STAT="$work/fake.tab" lists "fake: $n" "a http://x.example rules any socket $sp\na client t" "http x.example rules any socket $sp\na http://x.example\nclient a t\n"
  else
    FAKE_STAT="$work/fake.tab" refuses "fake: $n" "$want" "http x.example rules any socket $sp\n"
  fi
}
export FAKE_STAT
if grep -q '^stat() {' "$apply"; then
  fake "a directory of airlock-envoy's" "belongs to one of airlock-envoy's own accounts" /srv/s/x.sock "/srv/s|990 755 990 directory"
  fake "a socket of airlock-envoy-mint's" "belongs to one of airlock-envoy's own accounts" /srv/s/x.sock "/srv/s|0 755 0 directory" "/srv/s/x.sock|991 600 991 socket"
  fake "a directory of nobody's" "uid 65534, an ordinary user or nobody" /srv/s/x.sock "/srv/s|65534 755 65534 directory"
  fake "DynamicUser's lowest uid" ok /srv/s/x.sock "/srv/s|61184 755 61184 directory" "/srv/s/x.sock|61184 600 61184 socket"
  fake "DynamicUser's highest uid" ok /srv/s/x.sock "/srv/s|65519 711 65519 directory"
  fake "above DynamicUser's range" "uid 65520, an ordinary user" /srv/s/x.sock "/srv/s|65520 755 65520 directory"
  fake "below DynamicUser's range" "uid 61183, an ordinary user" /srv/s/x.sock "/srv/s|61183 755 61183 directory"
  fake "a directory Envoy can't pass" "can't be passed by Envoy's account (mode 750)" /srv/s/x.sock "/srv/s|0 750 0 directory"
  fake "a directory Envoy passes by its group" ok /srv/s/x.sock "/srv/s|0 750 990 directory"
  fake "a directory Envoy passes by a supplementary group" ok /srv/s/x.sock "/srv/s|0 750 995 directory"
  fake "a directory of a group Envoy isn't in" "can't be passed by Envoy's account (mode 750)" /srv/s/x.sock "/srv/s|0 750 996 directory"
  fake "a filesystem it can't tell" "can't tell the filesystem of /srv/s" /srv/s/x.sock "/srv/s|0 755 0 directory" "fs /srv/s ERROR"
  fake "a FUSE filesystem on the way" "on a FUSE filesystem" /srv/s/x.sock "/srv/s|0 755 0 directory" "fs /srv/s fuseblk"
else echo "FAIL fake-stat tests: the fakes did not go into the copy"; fails=$((fails+1)); fi
apply=$real_apply
refuses "the journal's socket"          "a system service's socket" 'http x.example rules any socket /run/systemd/journal/stdout\n'
refuses "D-Bus's socket"                "a system service's socket" 'http x.example rules any socket /run/dbus/system_bus_socket\n'
refuses "Envoy's logrotate state dir"   "airlock-envoy's own"       'http x.example rules any socket /var/lib/airlock-envoy/x.sock\n'
refuses "the mint's config dir"         "airlock-envoy's own"       'http x.example rules any socket /etc/airlock-envoy-mint/x.sock\n'
refuses "socket given twice"           "socket given twice"    'http x.example rules any socket /run/a.sock socket /run/b.sock\n'
refuses "socket with a port"           "socket with a port"    'http x.example:8080 rules any socket /run/a.sock\n'
refuses "socket with an address"       "socket with an address" 'http 10.99.0.1 rules any socket /run/a.sock\n'
refuses "socket with ca"               "socket with ca"        'http x.example rules any ca c socket /run/a.sock\n'
refuses "socket with credential"       "socket with credential" 'http x.example rules any credential c socket /run/a.sock\n'
refuses "a slash outside http values"  "only lowercase"        'http x.example rules any socket /run/a.sock\na x.example/p:443\n'
lists "socket: in --list without a port" 'a http://store.example rules victoria-logs socket /run/store_1/vl.sock\na client t' \
  'http store.example rules victoria-logs socket /run/store_1/vl.sock\na http://store.example\nclient a t\n'
lists "socket: two definitions of one host share it" 'l http://x.example variant a rules git socket /run/x/a.sock repos o/a\nl http://x.example variant b rules git socket /run/x/a.sock repos o/b\nl client t' \
  'http x.example@a rules git repos o/a socket /run/x/a.sock\nhttp x.example@b rules git repos o/b socket /run/x/a.sock\nl http://x.example@a http://x.example@b\nclient l t\n'
refuses "a socket host on two users' listeners" "a socket upstream belongs to one user" \
  'http s.example rules victoria-logs socket /run/s/vl.sock\na http://s.example\nclient a t\nb http://s.example\nclient b u\n'
refuses "a socket host through a shared include" "is reachable by t (listener a) and by u (listener b)" \
  'http s.example rules victoria-logs socket /run/s/vl.sock\nshared http://s.example\na @shared\nclient a t\nb @shared\nclient b u\n'
refuses "one socket under two names for two users" "socket /run/s/vl.sock (http://t.example)" \
  'http s.example rules victoria-logs socket /run/s/vl.sock\nhttp t.example rules victoria-logs socket /run/s/vl.sock\na http://s.example\nclient a t\nb http://t.example\nclient b u\n'
lists "a socket host through a definition-only listener, one user" 'sh http://s.example rules victoria-logs socket /run/s/vl.sock\na http://s.example rules victoria-logs socket /run/s/vl.sock\na client t' \
  'http s.example rules victoria-logs socket /run/s/vl.sock\nsh http://s.example\na @sh\nclient a t\n'
lists "a socket host on two listeners of one user" 'a http://s.example rules victoria-logs socket /run/s/vl.sock\na client t\nb http://s.example rules victoria-logs socket /run/s/vl.sock\nb client t' \
  'http s.example rules victoria-logs socket /run/s/vl.sock\na http://s.example\nclient a t\nb http://s.example\nclient b t\n'
refuses "socket, two definitions of one host differ" "another port, ca, socket" \
  'http x.example@a rules git repos o/a socket /run/a.sock\nhttp x.example@b rules git repos o/b socket /run/b.sock\nl http://x.example@a http://x.example@b\nclient l t\n'
refuses "http defined twice"           "defined twice"         'http x.example rules any\nhttp x.example rules git\n'
refuses "http:// with no http line"    "has no 'http x.example"  'a http://x.example\n'
refuses "http:// before its http line" "has no 'http x.example"  'a http://x.example\nhttp x.example rules any\n'
refuses "a host as http:// and CONNECT" "use one"              'http x.example rules any\na x.example:443 http://x.example\n'
refuses "...also through an include"   "use one"               'http x.example rules any\na http://x.example\nb @a x.example:8443\n'
lists "http destinations, through an include" \
  'a http://x.example:443 rules git credential gh\nb http://x.example:443 rules git credential gh\nb http://y.example:8443 rules any\nb client t' \
  'http x.example rules git credential gh\nhttp y.example:8443 rules any\na http://x.example\nb @a http://y.example\nclient b t\n'

# Variants: another definition of a host (its own rules, credential, projects), one per listener.
refuses "variant: bad name"            "bad variant"           'http x.example@1v rules any\n'
refuses "variant: empty"               "bad variant"           'http x.example@ rules any\n'
refuses "variant: defined twice"       "defined twice"         'http x.example@v rules any\nhttp x.example@v rules git\n'
refuses "variant: not defined"         "has no 'http x.example@w" 'http x.example@v rules any\na http://x.example@w\n'
refuses "two definitions of a host in one listener" "lists x.example twice" 'http x.example rules any\nhttp x.example@v rules git\na http://x.example http://x.example@v\n'
refuses "...also through an include"   "lists x.example twice" 'http x.example rules any\nhttp x.example@v rules git\na http://x.example\nb @a http://x.example@v\n'
refuses "a variant and CONNECT to its host" "use one"          'http x.example@v rules any\na x.example:443 http://x.example@v\n'
lists "variants: each listener its own definition of the host" \
  'a http://x.example:443 rules github-api credential c1\na client t\nb http://x.example:443 variant board rules github-issues credential c2 projects PVT_kwDOAB12cd,PVT_x-Y_9\nb client u' \
  'http x.example rules github-api credential c1\nhttp x.example@board rules github-issues credential c2 projects PVT_kwDOAB12cd,PVT_x-Y_9\na http://x.example\nb http://x.example@board\nclient a t\nclient b u\n'
# projects: Projects v2 node IDs, on the GitHub presets only; mixed case only there.
refuses "projects: not a PVT_ ID"      "bad project ID"        'http x.example rules github-api projects PR_kw12\n'
refuses "projects: a quote"            "bad project ID"        'http x.example rules github-api projects PVT_a"b\n'
refuses "projects: an empty ID"        "bad project ID"        'http x.example rules github-api projects PVT_\n'
refuses "projects: with other rules"   "projects only with"    'http x.example rules any projects PVT_abc\n'
refuses "projects: none given"         "projects needs"        'http x.example rules github-api projects\n'
refuses "projects: a glob is not expanded" "bad project ID '*'"  'http x.example rules github-api projects *\n'
refuses "projects: a trailing comma"   "bad project ID ''"     'http x.example rules github-api projects PVT_a,\n'
refuses "projects: a double comma"     "bad project ID ''"     'http x.example rules github-api projects PVT_a,,PVT_b\n'
refuses "mixed case elsewhere on an http line" "only lowercase" 'http X.example rules github-api projects PVT_abc\n'
refuses "mixed case on a listener line" "only lowercase"       'a PVT_abc.example:443\n'
# repos: <owner>/<repo> or <owner>/*, on the git, forgejo and GitHub presets; kept lowercase.
refuses "repos: with other rules"      "repos only with"       'http x.example rules any repos a/b\n'
refuses "repos: with kubernetes-read"  "repos only with"       'http x.example rules kubernetes-read repos a/b\n'
refuses "repos: and projects on one line" "can't be on one line" 'http x.example rules github-api projects PVT_a repos a/b\n'
refuses "repos: none given"            "repos needs"           'http x.example rules git repos\n'
refuses "repos: given twice"           "repos given twice"     'http x.example rules git repos a/b repos a/c\n'
refuses "repos: no slash"              "bad repo 'acme'"       'http x.example rules git repos acme\n'
refuses "repos: a wildcard owner"      "bad repo '*/r'"        'http x.example rules git repos */r\n'
refuses "repos: just a wildcard"       "bad repo '*'"          'http x.example rules git repos *\n'
refuses "repos: an empty repo"         "bad repo 'acme/'"      'http x.example rules git repos acme/\n'
refuses "repos: a deeper path"         "bad repo 'acme/r/x'"   'http x.example rules git repos acme/r/x\n'
refuses "repos: a partial glob"        "bad repo 'acme/r*'"    'http x.example rules git repos acme/r*\n'
refuses "repos: a dot segment"         "bad repo 'acme/..'"    'http x.example rules git repos acme/..\n'
refuses "repos: a single dot"          "bad repo 'acme/.'"     'http x.example rules git repos acme/.\n'
refuses "repos: a .git name"           "bad repo 'acme/r.GIT'" 'http x.example rules git repos acme/r.GIT\n'
refuses "repos: a wiki"                "bad repo 'acme/r.wiki'" 'http x.example rules git repos acme/r.wiki\n'
refuses "repos: an owner starting with -" "bad repo '-acme/r'" 'http x.example rules git repos -acme/r\n'
refuses "repos: an owner over 40"      "bad repo"              "http x.example rules git repos $(printf 'o%.0s' $(seq 41))/r\\n"
refuses "repos: a repo over 100"       "bad repo"              "http x.example rules git repos o/$(printf 'r%.0s' $(seq 101))\\n"
refuses "repos: over 64"               "over 64 repos"         "http x.example rules git repos $(for i in $(seq 65); do printf 'o/r%s,' "$i"; done | sed 's/,$//')\\n"
refuses "repos: an escape"             "bad repo 'acme/r%2e'"  'http x.example rules git repos acme/r%2e\n'
refuses "repos: a quote"               "bad repo 'acme/r\"'"   'http x.example rules git repos acme/r"\n'
refuses "repos: a trailing comma"      "bad repo ''"           'http x.example rules git repos a/b,\n'
refuses "repos: a double comma"        "bad repo ''"           'http x.example rules git repos a/b,,a/c\n'
refuses "repos: mixed case elsewhere on the line" "only lowercase" 'http X.example rules git repos a/b\n'
lists "repos: lowercased, deduplicated, <owner>/* kept" \
  'b http://x.example:443 rules git-read repos acme/*,octo-cat/hello.world\nb client t' \
  'http x.example rules git-read repos ACME/*,Octo-Cat/Hello.World,octo-cat/hello.world\nb http://x.example\nclient b t\n'
# What repos lets through, against the rendered regexes (letters as [aA]: RE2 and bash agree).
printf 'http api.example.com rules github-api credential c1 repos Octo-Cat/Hello.World,acme/*\nhttp git.example.com rules git credential c2 repos octo-cat/hello.world\nhttp fj.example.com rules forgejo credential c3 repos me/r\nb http://api.example.com http://git.example.com http://fj.example.com\nclient b t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
# A route's regex; for a scoped route (one per repo: <name>-1, -2, ...), all of them joined.
rrx() { grep -A3 -E "name: \"$1(-[0-9]+)?\"" <<< "$r" | sed -n 's/.*regex: "\(.*\)" }$/\1/p' | sed 's/\\\\/\\/g' | paste -sd '|'; }
order="$(grep -o 'name: "api.example.com-[a-z0-9-]*"' <<< "$r" | sed 's/^name: "api.example.com-//; s/"$//' | tr '\n' ' ')"
rfail=""
for p in /repos/octo-cat/hello.world /repos/Octo-Cat/HELLO.World/pulls/1 /repos/octo-cat/hello.world/issues/2/comments \
         /repos/acme/anything /repos/ACME/x.y-z_1/actions/runs; do
  [[ "$p" =~ ^($(rrx api.example.com-read))$ ]] || rfail+=" not-read:$p"
done
for p in /repos/octo-cat/hello.worlds /repos/octo-cat/helloXworld /repos/octo-cat/hello.worldXgit /repos/octo-cat/hello.world-x/pulls /repos/other/hello.world \
         /repos/acme /repos/acmex/r /repos/acme/r%2fx /repos/acme/r%2e%2e /repositories/1 /search/issues /users/x/repos /orgs/acme/repos \
         /user/repos /gists /graphql; do
  [[ "$p" =~ ^($(rrx api.example.com-read))$ ]] && rfail+=" read:$p"
done
for p in /repos/acme/r/%2e%2e/%2e%2e/other/x /repos/acme/r/%2E%2E /repos/acme/r/contents/a%2ex; do
  [[ "$p" =~ ^($(rrx api.example.com-escaped-unreserved))$ ]] || rfail+=" escaped-unreserved-through:$p"
done
[[ /repos/acme/r/contents/a%20b =~ ^($(rrx api.example.com-escaped-unreserved))$ ]] && rfail+=" escaped-space-refused"
for p in /repos/acme/r/c%6fmpare/a...b:c /repos/acme/r/c%6Fmpare /repos/acme/r/%4A /repos/acme/r/%41 /repos/acme/r/x%5Fy /repos/acme/r/x%7e /repos/acme/r/x%2D /repos/acme/r/x%39 /repos/acme/r/x%7A; do
  [[ "$p" =~ ^($(rrx api.example.com-escaped-unreserved))$ ]] || rfail+=" escaped-unreserved-through:$p"
done
for p in /repos/acme/r/contents/a%2Bb /repos/acme/r/contents/%C3%A9 /repos/acme/r/contents/a%40b /repos/acme/r/contents/a%3Fb; do
  [[ "$p" =~ ^($(rrx api.example.com-escaped-unreserved))$ ]] && rfail+=" escaped-reserved-refused:$p"
done
[[ /repos/acme/r/COMPARE/main...other:main =~ ^($(rrx api.example.com-compare-across))$ ]] || rfail+=" compare-upper-through"
for p in /repos/acme/r/compare/main...other:main /repos/acme/r/compare/main...other:r:main /repos/acme/r/compare/main...other%3Amain; do
  [[ "$p" =~ ^($(rrx api.example.com-compare-across))$ ]] || rfail+=" compare-across-through:$p"
done
[[ /repos/acme/r/compare/main...dev =~ ^($(rrx api.example.com-compare-across))$ ]] && rfail+=" compare-same-repo-refused"
[[ /api/v1/repos/me/r/compare/main...other:main =~ ^($(rrx fj.example.com-compare-across))$ ]] || rfail+=" fj-compare-across-through"
[[ /repos/acme/r/pulls =~ ^($(rrx api.example.com-create))$ ]] || rfail+=" create"
[[ /repos/other/r/pulls =~ ^($(rrx api.example.com-create))$ ]] && rfail+=" create-other"
[[ /repos/other/r/issues/1/comments =~ ^($(rrx api.example.com-issue-sub))$ ]] && rfail+=" comment-other"
[[ /repos/other/r/issues/comments/1 =~ ^($(rrx api.example.com-edit-comment))$ ]] && rfail+=" edit-comment-other"
for p in /octo-cat/hello.world/info/refs /Octo-Cat/Hello.World.git/info/refs; do
  [[ "$p" =~ ^($(rrx git.example.com-info-refs))$ ]] || rfail+=" not-git:$p"
done
for p in /octo-cat/hello.world.wiki.git/info/refs /octo-cat/hello.worldXgit/info/refs /octo-cat/other/info/refs /octo-cat/hello.world.git.git/info/refs /x/octo-cat/hello.world/info/refs; do
  [[ "$p" =~ ^($(rrx git.example.com-info-refs))$ ]] && rfail+=" git:$p"
done
[[ /octo-cat/other/git-receive-pack =~ ^($(rrx git.example.com-pack))$ ]] && rfail+=" push-other"
[[ /api/v1/repos/me/r/pulls/1 =~ ^($(rrx fj.example.com-read))$ ]] || rfail+=" fj-read"
for p in /api/v1/repos/search /api/v1/repos/me/rr /api/v1/users/me/repos /api/v1/orgs/me/repos /api/v1/repos/issues/search /api/v1/admin/users; do
  [[ "$p" =~ ^($(rrx fj.example.com-read))$ ]] && rfail+=" fj-read:$p"
done
if [ -z "$rfail" ] && [ "$order" = "escaped-unreserved compare-across graphql-other user rate-limit read-1 read-2 create-1 create-2 issue-sub-1 issue-sub-2 edit-1 edit-2 edit-comment-1 edit-comment-2 reviewers-1 reviewers-2 refused " ] \
   && ! grep -q 'github-graphql: { rules' <<< "$r" && grep -q '^layered_runtime:' <<< "$r" \
   && grep -q 're2: { max_program_size: { error_level: 1000, warn_level: 1000 } }' <<< "$r" \
   && grep -A2 'name: "api.example.com-graphql-other"' <<< "$r" | grep -qF 'regex: "(?i)/graphql.*"' \
   && grep -A2 'name: "fj.example.com-wiki"' <<< "$r" | grep -qF 'regex: "/[^/]+/[^/]+\\.wiki(\\.git)?/.*"' \
   && [ "$(grep -o 'name: "fj.example.com-[a-z-]*"' <<< "$r" | head -6 | tr '\n' ' ')" = 'name: "fj.example.com-query-token" name: "fj.example.com-query-access-token" name: "fj.example.com-query-sudo" name: "fj.example.com-query-escaped-name" name: "fj.example.com-query-semicolon" name: "fj.example.com-form-body" ' ]; then
  echo "ok   repos: reads and writes only in the listed repos (any case, dots literal, .git optional for git, no escapes), only /user and /rate_limit outside them, GraphQL refused, deny routes kept first"
else echo "FAIL repos rendering (route order: $order):$rfail"; fails=$((fails+1)); fi
# Outside a repo only exact paths (a prefix /user would take /user/repos), and the two refusals
# first take every method.
xfail=""
for rt in api.example.com-user:/user api.example.com-rate-limit:/rate_limit fj.example.com-user:/api/v1/user fj.example.com-version:/api/v1/version; do
  grep -A2 "name: \"${rt%%:*}\"" <<< "$r" | grep -qx "                  path: \"${rt#*:}\"" || xfail+=" ${rt%%:*}"
done
for rt in api.example.com-escaped-unreserved api.example.com-compare-across fj.example.com-escaped-unreserved fj.example.com-compare-across; do
  grep -A3 "name: \"$rt\"" <<< "$r" | grep -q ':method' && xfail+=" $rt-method"
  grep -A3 "name: \"$rt\"" <<< "$r" | grep -q 'direct_response: { status: 403' || xfail+=" $rt-not-403"
done
if [ -z "$xfail" ]; then echo "ok   repos: /user, /rate_limit, /api/v1/user, /api/v1/version exact; the escape and compare refusals take every method"
else echo "FAIL repos: outside-repo routes or refusals:$xfail"; fails=$((fails+1)); fi
# Scoped forgejo git routes keep the preset's long flag (no request timeout or stream cap: a
# large clone or push), the rendered config is valid YAML, and every letter folds (z too).
if grep -A4 'name: "fj.example.com-info-refs-1"' <<< "$r" | grep -q 'timeout: 0s, idle_timeout: 300s }' \
   && grep -A4 'name: "fj.example.com-pack-1"' <<< "$r" | grep -q 'timeout: 0s, idle_timeout: 300s }' \
   && grep -A4 'name: "fj.example.com-read-1"' <<< "$r" | grep -q 'timeout: 120s'; then
  echo "ok   repos: scoped git routes stay long, API routes capped"
else echo "FAIL repos: scoped git routes lost the long flag"; fails=$((fails+1)); fi
if ! python3 -c 'import yaml' 2>/dev/null; then echo "skip repos: rendered YAML parse (no PyYAML)"
elif python3 -I -c 'import sys, yaml; yaml.safe_load(sys.stdin)' <<< "$r" 2>/dev/null; then echo "ok   repos: the rendered config parses as YAML"
else echo "FAIL repos: the rendered config is not valid YAML"; fails=$((fails+1)); fi
printf 'http z.example.com rules git repos Zeta/Fuzz\nb http://z.example.com\nclient b t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
if [[ /ZETA/FUZZ.git/info/refs =~ ^($(rrx z.example.com-info-refs))$ ]] && [[ /zeta/fuzz/info/refs =~ ^($(rrx z.example.com-info-refs))$ ]] \
   && ! [[ /zeta/fuzy/info/refs =~ ^($(rrx z.example.com-info-refs))$ ]]; then echo "ok   repos: every letter matches in either case"
else echo "FAIL repos: letter case folding"; fails=$((fails+1)); fi

# A preset route with no repo part stops the render and --check (the guard in
# preset_rules_scoped), instead of rendering on without it. A stub Envoy for --check, and a
# control copy without the broken route that passes it.
mkdir -p "$work/guard" "$work/control"; cp install/github-graphql.lua "$work/guard/"; cp install/github-graphql.lua "$work/control/"
printf '#!/bin/sh\nexit 0\n' > "$work/envoy-stub"; chmod +x "$work/envoy-stub"
sed "s|^ENVOY=/usr/local/bin/envoy\$|ENVOY=$work/envoy-stub|" "$apply" > "$work/control/apply"
sed 's|^reviewers POST regex /repos/\[^/\]+/\[^/\]+/pulls/\[0-9\]+/requested_reviewers$|reviewers POST exact /no-repo-part|' "$work/control/apply" > "$work/guard/apply"
chmod +x "$work/control/apply" "$work/guard/apply"
printf 'http api.example.com rules github-api repos a/b\nb http://api.example.com\nclient b %s\n' "$(id -un)" > "$work/site"
if grep -q '^reviewers POST exact /no-repo-part$' "$work/guard/apply" && "$work/control/apply" --check "$work/site" >/dev/null 2>&1 \
   && ! out="$("$work/guard/apply" --render "$work/site" 2>&1 >/dev/null)" && [[ "$out" == *"no repo part"* ]] \
   && ! out="$("$work/guard/apply" --check "$work/site" 2>&1 >/dev/null)" && [[ "$out" == *"no repo part"* ]]; then
  echo "ok   repos: a route with no repo part to scope stops the render and the check (a control copy passes)"
else echo "FAIL repos: the no-repo-part guard did not stop the render or the check"; fails=$((fails+1)); fi

# Several definitions of one host on a listener: each with repos, no repo in two, rules shared
# (the two GitHub presets may mix). One virtual host; each repo's routes carry their own
# definition's credential and upstream; the first one's refusals and /user stand for all.
refuses "two definitions, one without repos" "give both repos" 'http x.example@a rules git repos o/a\nhttp x.example@b rules git\nl http://x.example@a http://x.example@b\n'
refuses "...the first without repos"   "give both repos"       'http x.example@a rules git\nhttp x.example@b rules git repos o/a\nl http://x.example@a http://x.example@b\n'
refuses "two definitions, the same repo" "also in http://x.example@a" 'http x.example@a rules git repos o/a\nhttp x.example@b rules git repos O/A\nl http://x.example@a http://x.example@b\n'
refuses "two definitions, a repo under the other's owner/*" "also in" 'http x.example@a rules git repos o/*\nhttp x.example@b rules git repos p/b,o/b\nl http://x.example@a http://x.example@b\n'
refuses "...and owner/* after a repo of that owner" "also in" 'http x.example@a rules git repos o/b\nhttp x.example@b rules git repos o/*\nl http://x.example@a http://x.example@b\n'
refuses "two definitions, other rules" "share their rules" 'http x.example@a rules git repos o/a\nhttp x.example@b rules github-api repos o/b\nl http://x.example@a http://x.example@b\n'
refuses "...git and git-read"           "share their rules"     'http x.example@a rules git repos o/a\nhttp x.example@b rules git-read repos o/b\nl http://x.example@a http://x.example@b\n'
refuses "...through an include"         "also in"               'http x.example@a rules git repos o/a\nhttp x.example@b rules git repos o/a\nl http://x.example@a\nm @l http://x.example@b\n'
refuses "two definitions, other ports"  "another port, ca"      'http x.example:8443@a rules git repos o/a\nhttp x.example@b rules git repos o/b\nl http://x.example@a http://x.example@b\n'
refuses "two definitions, other cas"    "another port, ca"      'http x.example@a rules git ca c1 repos o/a\nhttp x.example@b rules git ca c2 repos o/b\nl http://x.example@a http://x.example@b\n'
refuses "two definitions, a credential and none" "another port, ca" 'http x.example@a rules git repos o/a\nhttp x.example@b rules git credential c repos o/b\nl http://x.example@a http://x.example@b\n'
lists "two definitions of a host, disjoint repos (the GitHub presets mix)" \
  'l http://x.example:443 variant a rules github-api credential c1 repos o/*\nm http://x.example:443 variant a rules github-api credential c1 repos o/*\nm http://x.example:443 variant b rules github-issues credential c2 repos p/a,o2/b\nm client t' \
  'http x.example@a rules github-api credential c1 repos o/*\nhttp x.example@b rules github-issues credential c2 repos p/a,o2/b\nl http://x.example@a\nm @l http://x.example@b\nclient m t\n'
printf 'http api.example.com@org rules github-api credential c-org repos example-org/*\nhttp api.example.com@me rules github-issues credential c-me repos alice/tools\nhttp git.example.com@org rules git credential g-org repos example-org/*\nhttp git.example.com@me rules git credential g-me repos alice/tools\nb http://api.example.com@org http://api.example.com@me http://git.example.com@org http://git.example.com@me\nclient b t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
mfail=""
# The route that takes a path (the first match, as Envoy does), and its injected credential.
takes() {  # takes <method> <path> <vhost>: route name and credential, or "refused" ("refused-ro" for a read-only repo)
  local name="" rx m cred cl ci
  while IFS= read -r name; do
    rx="$(grep -A3 "name: \"$name\"" <<< "$r" | sed -n 's/.*\(regex\|path\|prefix\): "\(.*\)"\( }\)\{0,1\}$/\1 \2/p' | head -1)"
    m="$(grep -A4 "name: \"$name\"" <<< "$r" | sed -n 's/.*":method", string_match: { safe_regex: { regex: "\([^"]*\)".*/\1/p' | head -1)"
    [ -z "$m" ] || [[ "$1" =~ ^($m)$ ]] || continue
    # Query or other header matchers aren't modelled: such a route never takes the path here.
    grep -A4 "name: \"$name\"" <<< "$r" | sed -n '2,4p' | grep -q 'query_parameters\|name: "[a-z-]*", string_match\|present_match' && continue
    case "${rx%% *}" in
      regex) rx=${rx#* }; rx=${rx//\\\\/\\}
        if [[ "$rx" == "(?i)"* ]]; then
          shopt -s nocasematch; [[ "$2" =~ ^(${rx#"(?i)"})$ ]]; ci=$?; shopt -u nocasematch; [ "$ci" = 0 ] || continue
        else [[ "$2" =~ ^($rx)$ ]] || continue; fi ;;
      path) [ "$2" = "${rx#* }" ] || continue ;;
      prefix) [[ "$2" == "${rx#* }"* ]] || continue ;;
      *) continue ;;
    esac
    if sed -n "/name: \"$name\"/,/- name:/p" <<< "$r" | grep -q direct_response; then
      if sed -n "/name: \"$name\"/,/- name:/p" <<< "$r" | grep -q 'this repo is read only'; then echo refused-ro; else echo refused; fi
      return
    fi
    cred="$(sed -n "/name: \"$name\"/,/- name:/p" <<< "$r" | grep -o '"inject-[a-z-]*"' | head -1)"
    cl="$(sed -n "/name: \"$name\"/,/- name:/p" <<< "$r" | grep -o 'cluster: "[^"]*"' | head -1)"
    echo "$name $cl $cred"; return
  done < <(sed -n "/- name: \"http-$3\"/,/- name: \"http-\|- name: \"b\"/p" <<< "$r" | grep -o '^              - name: "[^"]*"' | sed 's/.*name: "//; s/"$//')
  echo none
}
[[ "$(takes GET /repos/example-org/x api.example.com_org)" == *'cluster: "http-api.example.com_org" "inject-c-org"' ]] || mfail+=" org-read"
[[ "$(takes GET /repos/Alice/Tools/issues api.example.com_org)" == *'cluster: "http-api.example.com_me" "inject-c-me"' ]] || mfail+=" me-read"
[[ "$(takes POST /repos/alice/tools/issues api.example.com_org)" == *'cluster: "http-api.example.com_me" "inject-c-me"' ]] || mfail+=" me-issue"
[ "$(takes POST /repos/alice/tools/pulls api.example.com_org)" = refused ] || mfail+=" me-pull-not-refused"
[[ "$(takes POST /repos/example-org/x/pulls api.example.com_org)" == *'"inject-c-org"' ]] || mfail+=" org-pull"
[[ "$(takes GET /user api.example.com_org)" == 'api.example.com_org-user cluster: "http-api.example.com_org" "inject-c-org"' ]] || mfail+=" user"
[ "$(takes GET /repos/alice/other api.example.com_org)" = refused ] || mfail+=" unlisted"
[ "$(takes POST /graphql api.example.com_org)" = refused ] || mfail+=" graphql"
[ "$(takes POST /GraphQL api.example.com_org)" = refused ] || mfail+=" graphql-case"
[ "$(takes GET /repos/alice/tools/c%6fmpare api.example.com_org)" = refused ] || mfail+=" escape"
[[ "$(takes GET /alice/tools.git/info/refs git.example.com_org)" == *'cluster: "http-git.example.com_me" "inject-g-me"' ]] || mfail+=" me-git"
[[ "$(takes POST /example-org/x/git-receive-pack git.example.com_org)" == *'cluster: "http-git.example.com_org" "inject-g-org"' ]] || mfail+=" org-push"
[ "$(grep -c 'domains: \["api.example.com", "api.example.com:80"\]' <<< "$r")" = 1 ] || mfail+=" one-vhost"
[ "$(grep -c 'escaped-unreserved"' <<< "$r")" = 2 ] || mfail+=" refusals-once"
[ "$(grep -c 'name: "[^"]*-user"' <<< "$r")" = 1 ] || mfail+=" user-once"
[ "$(grep -c 'name: "deny-connect-http-api.example.com"' <<< "$r")" = 1 ] || mfail+=" deny-connect-once"
grep -q 'cluster_name: "http-api.example.com_me"' <<< "$r" || mfail+=" me-cluster"
[ "$("$apply" --clients b "$work/site" | grep -v '^#')" = "$(printf 'api.example.com 443 github-api yes\ngit.example.com 443 git yes')" ] || mfail+=" manifest"
if [ -z "$mfail" ]; then echo "ok   several definitions of a host: one virtual host, each repo its own credential, refusals and /user once (the first's), one manifest line"
else echo "FAIL several definitions of a host:$mfail"; fails=$((fails+1)); fi

# repos-read: repos the box may only read, on the same line as repos (or alone). Not on
# git-read (read only already), nor where repos isn't; a repo in one list only.
refuses "repos-read: with git-read"     "read only already"      'http x.example rules git-read repos-read a/b\n'
refuses "repos-read: with other rules"  "repos-read only with"   'http x.example rules any repos-read a/b\n'
refuses "repos-read: with kubernetes-read" "repos-read only with" 'http x.example rules kubernetes-read repos-read a/b\n'
refuses "repos-read: none given"        "repos-read needs"       'http x.example rules git repos-read\n'
refuses "repos-read: given twice"       "repos-read given twice" 'http x.example rules git repos-read a/b repos-read a/c\n'
refuses "repos-read: a bad name"        "bad repo 'acme/..'"     'http x.example rules git repos-read acme/..\n'
refuses "repos-read: and projects"      "can't be on one line"   'http x.example rules github-api projects PVT_a repos-read a/b\n'
refuses "repos-read: a repo in both lists" "overlap"             'http x.example rules git repos a/b repos-read A/B\n'
refuses "repos-read: under an owner/* in repos" "overlap"        'http x.example rules git repos a/* repos-read a/b\n'
refuses "repos-read: an owner/* over a repo in repos" "overlap"  'http x.example rules git repos a/b repos-read a/*\n'
refuses "repos-read: over 64 with repos" "over 64 repos"         "http x.example rules git repos $(for i in $(seq 40); do printf 'o/r%s,' "$i"; done | sed 's/,$//') repos-read $(for i in $(seq 25); do printf 'p/r%s,' "$i"; done | sed 's/,$//')\\n"
refuses "repos-read: two definitions, one repo in each" "also in" 'http x.example@a rules git repos o/a\nhttp x.example@b rules git repos-read o/a\nl http://x.example@a http://x.example@b\n'
refuses "...an owner/* read-only, a repo of it in another" "also in" 'http x.example@a rules git repos-read o/*\nhttp x.example@b rules git repos o/b\nl http://x.example@a http://x.example@b\n'
lists "repos-read: lowercased, with repos or alone, a second definition with only repos-read" \
  'b http://x.example:443 variant a rules git credential c repos acme/r repos-read octo-cat/hello.world,zed/*\nb http://x.example:443 variant b rules git credential d repos-read o/b\nb client t' \
  'http x.example@a rules git credential c repos acme/r repos-read Octo-Cat/Hello.World,zed/*\nhttp x.example@b rules git credential d repos-read o/b\nb http://x.example@a http://x.example@b\nclient b t\n'
# What repos-read lets through: reads and git fetch with the line's credential; writes and
# push refused with their own message; other repos as before. On GitHub, git and Forgejo,
# and in a further definition of a host (its refusals are its own, not the first's).
printf 'http api.example.com rules github-api credential c-ro repos alice/tools repos-read bob/lib,ro-org/*\nhttp git.example.com@w rules git credential g-w repos alice/tools\nhttp git.example.com@r rules git credential g-r repos-read bob/lib\nhttp fj.example.com rules forgejo credential f-ro repos-read me/r\nb http://api.example.com http://git.example.com@w http://git.example.com@r http://fj.example.com\nclient b t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
ofail=""
[[ "$(takes GET /repos/bob/lib/pulls/1 api.example.com)" == 'api.example.com-read-ro-1 cluster: "http-api.example.com" "inject-c-ro"' ]] || ofail+=" api-read"
[[ "$(takes HEAD /repos/Bob/Lib api.example.com)" == 'api.example.com-read-ro-1 '* ]] || ofail+=" api-head"
[[ "$(takes GET /repos/ro-org/any.thing/contents/x api.example.com)" == 'api.example.com-read-ro-2 '* ]] || ofail+=" api-owner-read"
for mp in "POST /repos/bob/lib/issues" "POST /repos/bob/lib/pulls" "PATCH /repos/bob/lib/issues/1" "POST /repos/bob/lib/issues/1/comments" \
          "PATCH /repos/bob/lib/issues/comments/1" "POST /repos/bob/lib/pulls/1/requested_reviewers" "POST /repos/ro-org/x/issues" \
          "DELETE /repos/bob/lib" "PUT /repos/bob/lib/pulls/1/merge" "POST /repos/BOB/LIB.git/issues"; do
  # shellcheck disable=SC2086  # method and path
  [ "$(takes $mp api.example.com)" = refused-ro ] || ofail+=" api-write[$mp]"
done
[[ "$(takes POST /repos/alice/tools/issues api.example.com)" == 'api.example.com-create-1 '* ]] || ofail+=" api-write-listed"
[ "$(takes POST /repos/carol/x/issues api.example.com)" = refused ] || ofail+=" api-other"
[ "$(takes GET /repos/bob/lib/compare/a...x:b api.example.com)" = refused ] || ofail+=" api-compare-across"
[ "$(takes GET /repos/bob/lib/%2e%2e/%2e%2e/carol/x api.example.com)" = refused ] || ofail+=" api-escape"
[ "$(takes POST /graphql api.example.com)" = refused ] || ofail+=" api-graphql"
[[ "$(takes GET /user api.example.com)" == 'api.example.com-user '* ]] || ofail+=" api-user"
[[ "$(takes GET /bob/lib.git/info/refs git.example.com_w)" == 'git.example.com_r-info-refs-ro-1 cluster: "http-git.example.com_r" "inject-g-r"' ]] || ofail+=" git-info-refs"
[[ "$(takes POST /bob/lib/git-upload-pack git.example.com_w)" == 'git.example.com_r-pack-ro-1 cluster: "http-git.example.com_r" "inject-g-r"' ]] || ofail+=" git-fetch"
[ "$(takes POST /bob/lib.git/git-receive-pack git.example.com_w)" = refused-ro ] || ofail+=" git-push"
[[ "$(takes POST /alice/tools.git/git-receive-pack git.example.com_w)" == 'git.example.com_w-pack-1 '*'"inject-g-w"' ]] || ofail+=" git-push-listed"
[ "$(takes POST /carol/x/git-receive-pack git.example.com_w)" = refused ] || ofail+=" git-other"
[[ "$(takes GET /api/v1/repos/me/r/pulls fj.example.com)" == 'fj.example.com-read-ro-1 '*'"inject-f-ro"' ]] || ofail+=" fj-read"
[[ "$(takes POST /me/r.git/git-upload-pack fj.example.com)" == 'fj.example.com-pack-ro-1 '* ]] || ofail+=" fj-fetch"
[ "$(takes POST /me/r.git/git-receive-pack fj.example.com)" = refused-ro ] || ofail+=" fj-push"
[ "$(takes POST /api/v1/repos/me/r/issues/1/comments fj.example.com)" = refused-ro ] || ofail+=" fj-comment"
[ "$(takes GET /me/r.wiki.git/info/refs fj.example.com)" = refused ] || ofail+=" fj-wiki"
[ "$(takes GET /me/r/issues fj.example.com)" = refused ] || ofail+=" fj-web-ui"
grep -q 'name: "fj.example.com-query-token"' <<< "$r" || ofail+=" fj-token"
# The read-only routes keep the git timeouts (fetch streams long) and the API's caps.
grep -A4 'name: "git.example.com_r-pack-ro-1"' <<< "$r" | grep -q 'timeout: 0s, idle_timeout: 300s }' || ofail+=" git-timeout"
grep -A4 'name: "fj.example.com-pack-ro-1"' <<< "$r" | grep -q 'timeout: 0s, idle_timeout: 300s }' || ofail+=" fj-long"
grep -A4 'name: "api.example.com-read-ro-1"' <<< "$r" | grep -q 'max_stream_duration: 300s' || ofail+=" api-cap"
grep -q 'this repo is read only on api.example.com (repos-read): reads and git fetch only' <<< "$r" || ofail+=" message"
[ "$("$apply" --clients b "$work/site" | grep -v '^#')" = "$(printf 'api.example.com 443 github-api yes\ngit.example.com 443 git yes\nfj.example.com 443 forgejo yes')" ] || ofail+=" manifest"
if ! python3 -c 'import yaml' 2>/dev/null; then :
elif ! python3 -I -c 'import sys, yaml; yaml.safe_load(sys.stdin)' <<< "$r" 2>/dev/null; then ofail+=" yaml"; fi
# repos-read alone still raises RE2's program size limit for the long per-repo regexes.
printf 'http x.example rules git repos-read o/r\nb http://x.example\nclient b t\n' > "$work/site"
"$apply" --render "$work/site" | grep -q max_program_size || ofail+=" runtime-layer"
if [ -z "$ofail" ]; then echo "ok   repos-read: reads and fetch with the line's credential, writes and push refused as read only (GitHub, git, Forgejo, a further definition), the rest as before"
else echo "FAIL repos-read rendering:$ofail"; fails=$((fails+1)); fi

# protect: branches a push may not touch, on the git and forgejo rules; kept lowercase.
refuses "protect: with git-read"        "refuse every push already" 'http x.example rules git-read protect main\n'
refuses "protect: with github-api"      "protect only with"      'http x.example rules github-api protect main\n'
refuses "protect: with any"             "protect only with"      'http x.example rules any protect main\n'
refuses "protect: none given"           "protect needs"          'http x.example rules git protect\n'
refuses "protect: given twice"          "protect given twice"    'http x.example rules git protect main protect dev\n'
refuses "protect: a trailing comma"     "bad branch ''"          'http x.example rules git protect main,\n'
refuses "protect: a bare *"             "bad branch '*'"         'http x.example rules git protect *\n'
refuses "protect: * inside"             "bad branch 'a*'"        'http x.example rules git protect a*\n'
refuses "protect: * not last"           "bad branch 'a/*/b'"     'http x.example rules git protect a/*/b\n'
refuses "protect: .."                   "bad branch 'a..b'"      'http x.example rules git protect a..b\n'
refuses "protect: a part starting with ." "bad branch 'a/.b'"    'http x.example rules git protect a/.b\n'
refuses "protect: .lock"                "bad branch 'a.LOCK'"    'http x.example rules git protect a.LOCK\n'
refuses "protect: starting with -"      "bad branch '-a'"        'http x.example rules git protect -a\n'
refuses "protect: a refs/heads/ path"   "the name alone: main"   'http x.example rules git protect refs/heads/main\n'
refuses "...in another case"            "the name alone: Main"   'http x.example rules git protect REFS/Heads/Main\n'
refuses "protect: a refs/tags/ path"    "branch names, not refs/" 'http x.example rules git protect refs/tags/v1\n'
refuses "protect: refs/heads/ alone"    "branch names, not refs/" 'http x.example rules git protect refs/heads/\n'
refuses "protect: a colon"              "bad branch 'ma:n'"      'http x.example rules git protect ma:n\n'
refuses "protect: an empty part"        "bad branch 'a//b'"      'http x.example rules git protect a//b\n'
refuses "protect: over 32"              "over 32 protected"      "http x.example rules git protect $(for i in $(seq 33); do printf 'b%s,' "$i"; done | sed 's/,$//')\\n"
lists "protect: lowercased, deduplicated, prefix/* kept, with repos and per variant" \
  'b http://x.example:443 variant a rules git repos o/a protect main,release/*\nb http://x.example:443 variant b rules git repos o/b\nb http://f.example:443 rules forgejo protect staging\nb client t' \
  'http x.example@a rules git repos o/a protect Main,release/*,MAIN\nhttp x.example@b rules git repos o/b\nhttp f.example rules forgejo protect Staging\nb http://x.example@a http://x.example@b http://f.example\nclient b t\n'
# mcp: exact endpoints, required; tools or deny-tools per endpoint, never both.
refuses "mcp: no endpoints"             "the mcp rules need endpoints" 'http m.example rules mcp\n'
refuses "mcp: endpoints with other rules" "only with the mcp rules" 'http m.example rules any endpoints /mcp\n'
refuses "mcp: tools with other rules"   "only with the mcp rules" 'http m.example rules any tools /mcp:a\n'
refuses "mcp: endpoints given twice"    "endpoints given twice" 'http m.example rules mcp endpoints /a endpoints /b\n'
refuses "mcp: an endpoint twice"        "endpoint /a given twice" 'http m.example rules mcp endpoints /a,/a\n'
refuses "mcp: a trailing comma"         "bad endpoint ''"       'http m.example rules mcp endpoints /a,\n'
refuses "mcp: a relative endpoint"      "bad endpoint 'mcp'"    'http m.example rules mcp endpoints mcp\n'
refuses "mcp: a .. part"                "bad endpoint '/a/../b'" 'http m.example rules mcp endpoints /a/../b\n'
refuses "mcp: a . part"                 "bad endpoint '/a/./b'" 'http m.example rules mcp endpoints /a/./b\n'
refuses "mcp: an empty part"            "bad endpoint '/a//b'"  'http m.example rules mcp endpoints /a//b\n'
refuses "mcp: a query"                  "bad endpoint '/a?b'"   'http m.example rules mcp endpoints /a?b\n'
refuses "mcp: an escape"                "bad endpoint '/a%%2fb'" 'http m.example rules mcp endpoints /a%%2fb\n'
refuses "mcp: a wildcard"               "bad endpoint '/a/*'"   'http m.example rules mcp endpoints /a/*\n'
refuses "mcp: over 200 characters"      "bad endpoint"          "http m.example rules mcp endpoints /$(head -c 200 /dev/zero | tr '\0' a)\\n"
refuses "mcp: over 32 endpoints"        "over 32 endpoints"     "http m.example rules mcp endpoints $(for i in $(seq 33); do printf '/e%s,' "$i"; done | sed 's/,$//')\\n"
refuses "mcp: a tool on no endpoint"    "/b (in tools or deny-tools) is not one of the line's endpoints" 'http m.example rules mcp endpoints /a tools /b:x\n'
refuses "mcp: a tool without endpoint"  "bad tools entry 'x'"   'http m.example rules mcp endpoints /a tools x\n'
refuses "mcp: a bad tool name"          "bad deny-tools entry '/a:x~y'" 'http m.example rules mcp endpoints /a deny-tools /a:x~y\n'
refuses "mcp: a tool name with /"       "bad deny-tools entry '/a:x/y'" 'http m.example rules mcp endpoints /a deny-tools /a:x/y\n'
refuses "mcp: a tool name over 128"     "bad tools entry"       "http m.example rules mcp endpoints /a tools /a:$(head -c 129 /dev/zero | tr '\0' a)\\n"
refuses "mcp: tools and deny-tools on one endpoint" "both tools and deny-tools" 'http m.example rules mcp endpoints /a tools /a:x deny-tools /a:y\n'
refuses "mcp: deny-tools given twice"   "deny-tools given twice" 'http m.example rules mcp endpoints /a deny-tools /a:x deny-tools /a:y\n'
lists "mcp: endpoints in order, tools per endpoint (case kept), / and a trailing slash" \
  'b http://m.example:443 rules mcp credential t endpoints /Alpha/mcp,/beta/mcp/,/ tools /beta/mcp/:Read_A,/beta/mcp/:read.b deny-tools /Alpha/mcp:write-x\nb client t' \
  'http m.example rules mcp credential t endpoints /Alpha/mcp,/beta/mcp/,/ tools /beta/mcp/:Read_A,/beta/mcp/:read.b,/beta/mcp/:Read_A deny-tools /Alpha/mcp:write-x\nb http://m.example\nclient b t\n'
# What mcp renders: the query refusal first, then per endpoint POST (with the check only where
# the endpoint has a list), its two refusals, GET, DELETE and the other methods, then the
# refusal of every other path; the check's filters only on a listener that has a list.
printf 'http m.example rules mcp credential t endpoints /a/mcp,/b/mcp deny-tools /a/mcp:w\nhttp n.example rules mcp endpoints /mcp\nb http://m.example\nc http://n.example\nclient b t\nclient c u\n' > "$work/site"
r="$("$apply" --render "$work/site")"
mfail=""
order="$(grep -o 'name: "m.example-[a-z0-9-]*"' <<< "$r" | sed 's/^name: "m.example-//; s/"$//' | tr '\n' ' ')"
[ "$order" = "query ep1-post ep1-post-too-large ep1-post-refused ep1-stream ep1-delete ep1-body ep1-method ep2-post ep2-post-too-large ep2-post-refused ep2-stream ep2-delete ep2-body ep2-method refused " ] || mfail+=" order:$order"
sed -n '/name: "m.example-ep1-post"/,/name: "m.example-ep1-post-too-large"/p' <<< "$r" | grep -q 'mcp-tools: { mode: "deny", tools: "w", endpoint: "/a/mcp" }' || mfail+=" ep1-meta"
sed -n '/name: "m.example-ep2-post"/,/name: "m.example-ep2-post-too-large"/p' <<< "$r" | grep -q 'mcp-' && mfail+=" ep2-checked"
sed -n '/name: "m.example-ep1-post"/,/name: "m.example-ep1-post-too-large"/p' <<< "$r" | grep -q '"inject-t"' || mfail+=" ep1-cred"
sed -n '/name: "n.example-ep1-post"/,/name: "n.example-ep1-post-too-large"/p' <<< "$r" | grep -q 'inject' && mfail+=" no-cred-injects"
[ "$(sed -n '/^  - name: "b"$/,/^  - name: "c"$/p' <<< "$r" | grep -c 'name: mcp-tools$')" = 1 ] || mfail+=" filter-on-b"
sed -n '/^  - name: "c"$/,$p' <<< "$r" | grep -q 'name: mcp-tools$' && mfail+=" filter-on-c"
grep -A2 'name: "m.example-ep1-stream"' <<< "$r" | grep -q 'timeout: 0s, idle_timeout: 900s }' || mfail+=" get-timeouts"
grep -A1 'name: "m.example-ep1-post-too-large"' <<< "$r" | grep -q 'start: 1048577' || mfail+=" too-large"
grep -A2 'name: "m.example-refused"' <<< "$r" | grep -q 'not an endpoint of this line on m.example (its endpoints: /a/mcp, /b/mcp)' || mfail+=" refused-text"
if [ -z "$mfail" ]; then echo "ok   mcp rendering: exact endpoints, the check only where listed, the refusals and timeouts"
else echo "FAIL mcp rendering:$mfail"; fails=$((fails+1)); fi
# What protect renders: per pack route, a push-guard route first (receive-pack, the check on)
# and the pack route narrowed to fetch; one check filter per definition, before the
# credential; the check listener, its cluster and the reply mapping only where used.
printf 'http x.example@a rules git credential c-a repos o/a,o/b repos-read o/ro protect main\nhttp x.example@b rules git credential c-b repos o/c\nhttp f.example rules forgejo credential c-f protect main,dev\nhttp g.example rules git credential c-g\nb http://x.example@a http://x.example@b http://f.example\nc http://g.example\nclient b t\nclient c u\n' > "$work/site"
r="$("$apply" --render "$work/site")"
pfail=""
order="$(grep -o 'name: "x.example_[ab]-[a-z0-9-]*"' <<< "$r" | sed 's/^name: "//; s/"$//' | tr '\n' ' ')"
[[ "$order" == *"x.example_a-push-guard-1 x.example_a-pack-1 x.example_a-push-guard-2 x.example_a-pack-2 x.example_a-pack-ro-1"* ]] || pfail+=" order"
[[ "$order" != *"x.example_b-push-guard"* ]] || pfail+=" guard-on-unprotected-definition"
[[ "$order" != *"push-guard-ro"* ]] || pfail+=" guard-on-read-only"
[[ "$(takes POST /o/a/git-receive-pack x.example_a)" == 'x.example_a-push-guard-1 '*'"inject-c-a"' ]] || pfail+=" guard-takes-push"
[[ "$(takes POST /o/A.git/git-upload-pack x.example_a)" == 'x.example_a-pack-1 '* ]] || pfail+=" pack-takes-fetch"
[[ "$(takes POST /o/c/git-receive-pack x.example_a)" == 'x.example_b-pack-1 '*'"inject-c-b"' ]] || pfail+=" unprotected-push"
[ "$(takes POST /o/ro/git-receive-pack x.example_a)" = refused-ro ] || pfail+=" read-only-push"
[[ "$(takes POST /f/r/git-receive-pack f.example)" == 'f.example-push-guard '* ]] || pfail+=" forgejo-guard"
f_a="$(grep -A6 'name: "x.example_a-push-guard-1"' <<< "$r" | grep -o '"protect-[0-9a-f]*"' | tr -d '"')"
f_f="$(grep -A6 'name: "f.example-push-guard"' <<< "$r" | grep -o '"protect-[0-9a-f]*"' | tr -d '"')"
[ -n "$f_a" ] && [ -n "$f_f" ] && [ "$f_a" != "$f_f" ] || pfail+=" filter-per-definition"
grep -A2 'name: "x.example_a-pack-1"' <<< "$r" | grep -q protect- && pfail+=" filter-on-fetch"
grep -A18 "name: \"$f_a\"" <<< "$r" | grep -q 'key: x-airlock-protect, value: "main"' || pfail+=" header-protect"
grep -A18 "name: \"$f_f\"" <<< "$r" | grep -q 'key: x-airlock-protect, value: "main dev"' || pfail+=" header-protect-f"
grep -A18 "name: \"$f_a\"" <<< "$r" | grep -q 'key: x-airlock-listener, value: "b"' || pfail+=" header-listener"
grep -A18 "name: \"$f_a\"" <<< "$r" | grep -q 'failure_mode_allow: false' || pfail+=" fail-closed"
grep -A18 "name: \"$f_a\"" <<< "$r" | grep -q 'max_request_bytes: 65536, allow_partial_message: true' || pfail+=" body-prefix"
# Before the injectors (the check never sees the credential) and the GraphQL check.
fl="$(sed -n '/^  - name: "b"$/,/^  - name: "c"$/p' <<< "$r" | grep -o '^          - name: "*[a-z0-9.-]*' | sed 's/.*name: "*//' | tr '\n' ' ')"
[[ "$fl" == *"protect-"*"inject-c-a"* ]] || pfail+=" filter-order($fl)"
[ "$(grep -c '^  - name: protect-check$' <<< "$r")" = 2 ] || pfail+=" check-listener-and-cluster"
[ "$(grep -c 'local_reply_config:' <<< "$r")" = 1 ] || pfail+=" mapping-only-on-b"
sed -n '/^  - name: "c"$/,/^  - name: /p' <<< "$r" | sed '$d' | grep -q 'protect-\|local_reply_config' && pfail+=" listener-c-touched"
grep -q 'status_on_error: { code: ServiceUnavailable }' <<< "$r" || pfail+=" error-not-503"
printf 'http g.example rules git credential c-g\nc http://g.example\nclient c u\n' > "$work/site"
"$apply" --render "$work/site" | grep -q 'protect\|local_reply_config\|ext_authz' && pfail+=" unused-rendered"
if [ -z "$pfail" ]; then echo "ok   protect: a push-guard per pack route, fetch apart, a check filter per definition before the credential, the check listener and reply mapping only where used"
else echo "FAIL protect rendering:$pfail"; fails=$((fails+1)); fi

# Pass credentials (airlock-envoy-cred add): read from the tmpfs, the locked check after the
# injectors, upstream's x-airlock-envoy removed; only on listeners that use one. A copy of
# apply with its pass directory here (which credentials are pass ones is root's to read).
mkdir -p "$work/pass" "$work/pcopy"
sed "s#^PASS_DIR=/etc/airlock-envoy/pass#PASS_DIR=$work/pass#" "$apply" > "$work/pcopy/apply"; chmod +x "$work/pcopy/apply"
cp install/github-graphql.lua install/git-protect.lua "$work/pcopy/"
: > "$work/pass/c-pass"
printf 'http api.example.com rules github-api credential c-pass repos o/a\nhttp g.example.com rules git credential c-file\nhttp k.example.com rules git credential c-k\nb http://api.example.com http://g.example.com\nc http://k.example.com\nclient b t\nclient c u\n' > "$work/site"
r="$("$work/pcopy/apply" --render "$work/site")"
cfail=""
grep -q 'path: "/run/airlock-envoy-cred/secrets/c-pass.yaml", watched_directory: { path: "/run/airlock-envoy-cred/secrets" }' <<< "$r" || cfail+=" pass-path"
grep -q 'path: "/etc/airlock-envoy/credentials/c-file.yaml", watched_directory: { path: "/etc/airlock-envoy/credentials" }' <<< "$r" || cfail+=" file-path"
lb="$(sed -n '/^  - name: "b"$/,/^  - name: "c"$/p' <<< "$r")"; lc="$(sed -n '/^  - name: "c"$/,/^  - name: /p' <<< "$r" | sed '$d')"
fl="$(grep -o '^          - name: "*[a-z0-9.-]*' <<< "$lb" | sed 's/.*name: "*//' | tr '\n' ' ')"
[[ "$fl" == *"inject-c-pass inject-c-file credential-locked envoy.filters.http.router"* ]] || cfail+=" order($fl)"
[ "$(grep -c 'response_headers_to_remove: \[x-airlock-envoy\]' <<< "$lb")" = 2 ] || cfail+=" strip-on-b"
grep -q 'credential-locked\|x-airlock-envoy' <<< "$lc" && cfail+=" listener-c-touched"
grep -q 'a:sub(1, 21) == "airlock-envoy-locked "' <<< "$lb" || cfail+=" check"
[ "$("$apply" --render "$work/site" | grep -c '/run/airlock-envoy-cred')" = 0 ] || cfail+=" no-pass-dir-renders-file"
if [ -z "$cfail" ]; then echo "ok   pass credentials: read from the tmpfs, the locked check after the injectors, upstream's marker removed, only where used"
else echo "FAIL pass credential rendering:$cfail"; fails=$((fails+1)); fi

# Every Lua filter's code starts by turning LuaJIT's compiler off: the units set
# MemoryDenyWriteExecute, and the first compiled trace panics Envoy (credential-locked lacked
# it and crashed a host every 15-25 minutes). All five filters rendered at once (a pass
# credential for the locked check), then apply refusing a filter without it, from a file and
# from its own inline code.
mkdir -p "$work/jcopy"
sed "s#^PASS_DIR=/etc/airlock-envoy/pass#PASS_DIR=$work/pass#" "$apply" > "$work/jcopy/apply"; chmod +x "$work/jcopy/apply"
cp install/*.lua "$work/jcopy/"
: > "$work/pass/c-pass"
printf 'http api.example.com rules github-api credential c-pass\nhttp git.example.com rules git credential c-g protect main\nhttp mcp.example.com rules mcp credential c-m endpoints /a/mcp deny-tools /a/mcp:x\nb http://api.example.com http://git.example.com http://mcp.example.com\nclient b t\n' > "$work/site"
jfail=""
r="$("$work/jcopy/apply" --render "$work/site")" || jfail+=" render"
names="$(grep -B3 'lua\.v3\.Lua' <<< "$r" | sed -n 's/^ *- name: \(.*\)$/\1/p' | LC_ALL=C sort | tr '\n' ' ')"
[ "$names" = "credential-locked git-protect github-graphql mcp-nobody mcp-tools " ] || jfail+=" filters($names)"
firsts="$(awk '/lua\.v3\.Lua/ { w = 1; next } w && /inline_string: \|/ { s = 1; next }
  w && s { l = $0; sub(/^ +/, "", l); if (l == "" || l ~ /^--/) next; print l; w = s = 0 }' <<< "$r" | sed 's/ *--.*//' | sort -u)"
[ "$firsts" = "if jit then jit.off() end" ] || jfail+=" first-lines($firsts)"
sed -i '/^if jit then jit.off() end/d' "$work/jcopy/mcp-tools.lua"
out="$("$work/jcopy/apply" --render "$work/site" 2>&1)" && jfail+=" file-without-accepted"
[[ "$out" == *"internal: a Lua filter without jit.off() first"*"starts with:"* ]] || jfail+=" file-message($out)"
cp install/mcp-tools.lua "$work/jcopy/"
sed -i '/name: credential-locked/,/function envoy_on_request/{/if jit then jit.off() end/d}' "$work/jcopy/apply"
out="$("$work/jcopy/apply" --render "$work/site" 2>&1)" && jfail+=" inline-without-accepted"
[[ "$out" == *"internal: a Lua filter without jit.off() first"* ]] || jfail+=" inline-message($out)"
"$work/jcopy/apply" --list "$work/site" >/dev/null || jfail+=" list-needs-no-render"
cp "$apply" "$work/jcopy/apply.orig"; sed "s#^PASS_DIR=/etc/airlock-envoy/pass#PASS_DIR=$work/pass#" "$apply" > "$work/jcopy/apply"
# jit.on later, a block comment hiding the line, per-route Lua: each refused too.
printf 'if jit then jit.off() end\nfunction envoy_on_request(h) end\nif jit then jit.on() end\n' > "$work/jcopy/mcp-tools.lua"
out="$("$work/jcopy/apply" --render "$work/site" 2>&1)" && jfail+=" jit-on-accepted"
[[ "$out" == *"jit.on"* ]] || jfail+=" jit-on-message"
printf -- '--[[\nif jit then jit.off() end\n]]\nfunction envoy_on_request(h) end\n' > "$work/jcopy/mcp-tools.lua"
out="$("$work/jcopy/apply" --render "$work/site" 2>&1)" && jfail+=" block-comment-accepted"
[[ "$out" == *"block comment before jit.off()"* ]] || jfail+=" block-comment-message($out)"
cp install/mcp-tools.lua "$work/jcopy/"
"$work/jcopy/apply" --render "$work/site" >/dev/null || jfail+=" restored-copy-refused"
# Only Lua code is searched: a host or tool name with "jit.on" in it renders.
printf 'http jit.one.example.com rules mcp credential c-j endpoints /a/mcp tools /a/mcp:jit.on\nb http://jit.one.example.com\nclient b t\n' > "$work/site2"
"$apply" --render "$work/site2" >/dev/null 2>&1 || jfail+=" site-name-jit-on-refused"
# A render that fails part way prints nothing and leaves no file behind. The filter is broken in
# place (no jit.off()), not moved away: apply falls back to an installed copy in
# /usr/local/share/airlock-envoy, so on a host with airlock-envoy installed a missing file renders.
mkdir -p "$work/jtmp"; printf 'function envoy_on_request(h) end\n' > "$work/jcopy/github-graphql.lua"
out="$(TMPDIR="$work/jtmp" "$work/jcopy/apply" --render "$work/site" 2>/dev/null)" && jfail+=" broken-render-accepted"
[ -z "$out" ] && [ -z "$(ls -A "$work/jtmp")" ] || jfail+=" broken-render-output-or-leftover"
cp install/github-graphql.lua "$work/jcopy/"
if [ -z "$jfail" ]; then echo "ok   Lua filters: all five start with jit.off(); apply refuses to render one without it (a file or its own code)"
else echo "FAIL Lua jit.off:$jfail"; fails=$((fails+1)); fi

# GitHub App credentials: tokens per line (a write token for repos, a read one for repos-read),
# each route its own, mint.conf what airlock-envoy-mint mints; only named repos of one owner, on
# GitHub rules. A copy of apply with its Apps directory here.
mkdir -p "$work/apps" "$work/acopy"
sed "s#^MINT_APPS=/etc/airlock-envoy-mint/apps#MINT_APPS=$work/apps#" "$apply" > "$work/acopy/apply"; chmod +x "$work/acopy/apply"
cp install/github-graphql.lua install/git-protect.lua "$work/acopy/"
printf 'key pass\n' > "$work/apps/gh-app"
arefuses() {  # arefuses <name> <expected message part> <site text>: as refuses, with the Apps copy
  printf '%b' "$3" > "$work/site"
  if out="$("$work/acopy/apply" --render-mint "$work/site" 2>&1)"; then echo "FAIL $1: accepted"; fails=$((fails+1))
  elif [[ "$out" == *"$2"* ]]; then echo "ok   $1"
  else echo "FAIL $1: wrong message: $out"; fails=$((fails+1)); fi
}
arefuses "app: owner/*"                 "name each repo"        'http api.example.com rules github-api credential gh-app repos o/*\nb http://api.example.com\nclient b t\n'
arefuses "app: owner/* in repos-read"   "name each repo"        'http api.example.com rules github-api credential gh-app repos o/a repos-read q/*\nb http://api.example.com\nclient b t\n'
arefuses "app: two owners"              "one owner per line"    'http api.example.com rules github-api credential gh-app repos o/a,p/b\nb http://api.example.com\nclient b t\n'
arefuses "...across repos and repos-read" "one owner per line"  'http api.example.com rules github-api credential gh-app repos o/a repos-read p/b\nb http://api.example.com\nclient b t\n'
arefuses "app: no repos"                "name its repos"        'http api.example.com rules github-api credential gh-app\nb http://api.example.com\nclient b t\n'
arefuses "app: forgejo rules"           "only with the git"     'http fj.example.com rules forgejo credential gh-app repos o/a\nb http://fj.example.com\nclient b t\n'
arefuses "app: any rules"               "only with the git"     'http x.example.com rules any credential gh-app\nb http://x.example.com\nclient b t\n'
printf 'http api.example.com@w rules github-api credential gh-app repos o/Tools,o/site repos-read o/docs\nhttp api.example.com@i rules github-issues credential gh-app repos o/issues repos-read o/notes\nhttp github.com@w rules git credential gh-app repos o/tools repos-read o/lib protect main\nhttp mirror.example.com rules git-read credential gh-app repos o/mirror\nhttp g.example.com rules git credential plain-cred\nb http://api.example.com@w http://api.example.com@i http://github.com@w http://mirror.example.com http://g.example.com\nclient b t\n' > "$work/site"
m="$("$work/acopy/apply" --render-mint "$work/site")"; r="$("$work/acopy/apply" --render "$work/site")"
afail=""
tok() { printf 'tok-%s-%s' "$(printf '%s' "$1" | sha256sum | cut -c1-12)" "$2"; }
want="token $(tok api.example.com@w rw) app gh-app owner o repos tools,site perms contents=read,issues=write,pull_requests=write format token
token $(tok api.example.com@w ro) app gh-app owner o repos docs perms contents=read,issues=read,pull_requests=read format token
token $(tok api.example.com@i rw) app gh-app owner o repos issues perms contents=read,issues=write format token
token $(tok api.example.com@i ro) app gh-app owner o repos notes perms contents=read,issues=read format token
token $(tok github.com@w rw) app gh-app owner o repos tools perms contents=write format basic
token $(tok github.com@w ro) app gh-app owner o repos lib perms contents=read format basic
token $(tok mirror.example.com rw) app gh-app owner o repos mirror perms contents=read format basic"
[ "$m" = "$want" ] || afail+=" mint.conf($m)"
inj() { grep -A7 "name: \"$1\"" <<< "$r" | grep -o 'inject-[a-z0-9-]*' | head -1; }
[ "$(inj api.example.com_w-read-1)" = "inject-$(tok api.example.com@w rw)" ] || afail+=" read-rw"
[ "$(inj api.example.com_w-read-ro-1)" = "inject-$(tok api.example.com@w ro)" ] || afail+=" read-ro"
[ "$(inj api.example.com_w-create-1)" = "inject-$(tok api.example.com@w rw)" ] || afail+=" create-rw"
[ "$(inj api.example.com_w-user)" = "inject-$(tok api.example.com@w rw)" ] || afail+=" user-rw"
[ "$(inj github.com_w-push-guard-1)" = "inject-$(tok github.com@w rw)" ] || afail+=" push-guard"
[ "$(inj g.example.com-pack)" = "inject-plain-cred" ] || afail+=" plain-cred"
grep -q "path: \"/run/airlock-envoy-mint/tokens/$(tok api.example.com@w ro).yaml\", watched_directory: { path: \"/run/airlock-envoy-mint/tokens\" }" <<< "$r" || afail+=" token-path"
! grep -q 'inject-gh-app' <<< "$r" || afail+=" app-name-injected"
grep -q 'airlock-envoy-unavailable ' <<< "$r" && grep -q 'name: credential-locked' <<< "$r" || afail+=" locked-check"
[ -z "$("$apply" --render-mint "$work/site")" ] || afail+=" mint-conf-without-app-dir"
if [ -z "$afail" ]; then echo "ok   app credentials: a token per line and access, each route its own, mint.conf with each line's repos and permissions"
else echo "FAIL app credential rendering:$afail"; fails=$((fails+1)); fi

# The render stops if a further definition would refuse other paths than the first (it couldn't
# stand for it): a copy whose parser lets git and github-api share a host.
# shellcheck disable=SC2016  # $1 and $2 are the script's text, not this shell's
sed 's|^  \[ "\$1" = "\$2" \] && return 0$|  return 0|' "$apply" > "$work/guard/apply-family"; chmod +x "$work/guard/apply-family"
printf 'http x.example@a rules github-api repos o/a\nhttp x.example@b rules git repos o/b\nl http://x.example@a http://x.example@b\nclient l t\n' > "$work/site"
if grep -q '^  return 0$' "$work/guard/apply-family" && ! out="$("$work/guard/apply-family" --render "$work/site" 2>&1 >/dev/null)" && [[ "$out" == *"refuses other paths"* ]]; then
  echo "ok   several definitions: one whose refusals differ from the first's stops the render"
else echo "FAIL several definitions: differing refusals rendered: $out"; fails=$((fails+1)); fi

# Refusals name the listener and what would change them, so a box can report the cause.
printf 'http api.example.com rules github-api credential c\nmine example.com:443 http://api.example.com\nclient mine t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
if grep -q 'airlock-envoy: host not in allowlist of listener mine (the host.s admin adds host:port to that listener in /etc/airlock-envoy/site.conf)' <<< "$r" \
   && grep -q 'airlock-envoy: not a plain-HTTP host of this profile (listener mine: ' <<< "$r" \
   && grep -q 'airlock-envoy: refused by the github-api rules (listener mine): this method and path are not allowed on api.example.com' <<< "$r" \
   && grep -q 'airlock-envoy: refused by the github-api rules (listener mine): this path is refused on api.example.com' <<< "$r"; then
  echo "ok   refusals name the listener and what to change (CONNECT, plain HTTP, a preset's deny and catch-all)"
else echo "FAIL refusal messages"; fails=$((fails+1)); fi

# Without repos, nothing changes: the presets' own routes.
printf 'http api.example.com rules github-api credential c1\nb http://api.example.com\nclient b t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
if grep -q 'name: "api.example.com-graphql"' <<< "$r" && grep -A2 'name: "api.example.com-read"' <<< "$r" | grep -q 'prefix: "/"' \
   && ! grep -q 'layered_runtime' <<< "$r"; then
  echo "ok   no repos: GraphQL checked, reads anywhere, no runtime layer (as before)"
else echo "FAIL no repos: the preset changed"; fails=$((fails+1)); fi

printf 'http x.example@board rules github-issues credential c2 projects PVT_aB,PVT_cD\nb http://x.example@board\nclient b t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
if grep -q 'name: "http-x.example_board"' <<< "$r" && grep -q 'host_rewrite_literal: "x.example"' <<< "$r" && grep -q 'domains: \["x.example", "x.example:80"\]' <<< "$r" \
   && grep -q 'sni: "x.example"' <<< "$r" && grep -q 'filter_metadata: { github-graphql: { rules: "github-issues", projects: "PVT_aB PVT_cD" } }' <<< "$r" \
   && [ "$("$apply" --clients b "$work/site" | grep -v '^#')" = "x.example 443 github-issues yes" ]; then
  echo "ok   a variant renders to its host (Host, SNI, SAN, domains), its own cluster, its projects; the manifest names the host"
else echo "FAIL variant rendering"; fails=$((fails+1)); fi
if grep -q 'tls_params: { tls_minimum_protocol_version: TLSv1_2, tls_maximum_protocol_version: TLSv1_3 }' <<< "$r"; then
  echo "ok   upstream TLS offers 1.3 (Envoy's client default stops at 1.2; a 1.3-only host refused every handshake)"
else echo "FAIL upstream TLS does not offer 1.3"; fails=$((fails+1)); fi

# A host entry on another port: the CONNECT route matches host:port exactly, and the upstream
# is dialled on that port (the site checks use a host that never resolves, so only this pins it).
printf 'b port-test.invalid:8443\nclient b t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
c="$(sed -n '/^  - name: "upstream-port-test.invalid/,/^  - name: /p' <<< "$r")"
if grep -q 'string_match: { exact: "port-test.invalid:8443" }' <<< "$r" \
   && grep -q 'address: "port-test.invalid", port_value: 8443' <<< "$c" && grep -q 'type: LOGICAL_DNS' <<< "$c" \
   && ! grep -q 'port_value: 443 ' <<< "$c"; then
  echo "ok   a host entry on port 8443: exact host:port route, upstream dialled on 8443"
else echo "FAIL host entry on another port"; fails=$((fails+1)); fi

# A socket upstream: a pipe address, plain HTTP (no transport socket, no DNS), Host fixed, the
# preset's routes as for any host; another host's TLS upstream unchanged beside it.
printf 'http store.example rules victoria-logs socket /run/store/vl.sock\nhttp m.example.com rules victoria-metrics\nb http://store.example http://m.example.com\nclient b t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
c="$(sed -n '/^  - name: "http-store.example"/,/^  - name: /p' <<< "$r" | sed '$d')"
m="$(sed -n '/^  - name: "http-m.example.com"/,/^  - name: /p' <<< "$r")"
if grep -q 'address: { pipe: { path: "/run/store/vl.sock" } }' <<< "$c" && grep -q 'type: STATIC' <<< "$c" \
   && ! grep -qE 'transport_socket|socket_address|LOGICAL_DNS|sni' <<< "$c" \
   && grep -q 'route: { cluster: "http-store.example", host_rewrite_literal: "store.example"' <<< "$r" \
   && grep -q 'name: "store.example-refused"' <<< "$r" \
   && grep -q 'UpstreamTlsContext' <<< "$m" && grep -q 'address: "m.example.com", port_value: 443' <<< "$m"; then
  echo "ok   socket: a pipe upstream with plain HTTP and the preset's routes; a TLS host beside it unchanged"
else echo "FAIL socket upstream render"; echo "$c"; fails=$((fails+1)); fi

# forgejo: git routes have no request timeout or stream cap (long), the API routes do.
printf 'http g.example.com rules forgejo credential fj\nb http://g.example.com\nclient b t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
if grep -A4 'name: "g.example.com-pack"' <<< "$r" | grep -q 'timeout: 0s, idle_timeout: 300s }' \
   && grep -A4 'name: "g.example.com-read"' <<< "$r" | grep -q 'timeout: 120s, idle_timeout: 300s, max_stream_duration' \
   && grep -q '"inject-fj"' <<< "$r" && ! grep -q 'github-graphql' <<< "$r"; then
  echo "ok   forgejo: git routes long, API routes capped, credential injected, no GraphQL check"
else echo "FAIL forgejo rendering"; fails=$((fails+1)); fi

# kubernetes-read on an address: exec, attach, port-forward and proxy refused before the reads,
# upgrades refused first; the address as SAN (no SNI), a static upstream, the ca file alone.
printf 'http 10.0.0.1:6443 rules kubernetes-read credential kube ca k3s\nhttp x.example rules git\nb http://10.0.0.1 http://x.example\nclient b t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
c="$(sed -n '/^  - name: "http-10.0.0.1"$/,/^  - name: /p' <<< "$r")"
order="$(grep -o 'name: "10.0.0.1-[a-z-]*"' <<< "$r" | sed 's/^name: "10.0.0.1-//; s/"$//' | tr '\n' ' ')"
if [ "$order" = "upgrade escaped pod-stream node-proxy legacy-proxy access-review whoami read version refused " ] \
   && grep -A4 'name: "10.0.0.1-read"' <<< "$r" | grep -q 'timeout: 0s, idle_timeout: 300s }' \
   && grep -A4 'name: "10.0.0.1-version"' <<< "$r" | grep -q 'timeout: 120s, idle_timeout: 300s, max_stream_duration' \
   && grep -q 'type: STATIC' <<< "$c" && ! grep -q 'sni:' <<< "$c" && ! grep -q 'dns_lookup_family' <<< "$c" \
   && grep -q 'trusted_ca: { filename: /etc/airlock-envoy/ca/k3s.pem }' <<< "$c" \
   && grep -q 'san_type: IP_ADDRESS, matcher: { exact: "10.0.0.1" }' <<< "$c" \
   && grep -A40 'name: "http-x.example"' <<< "$r" | grep -q 'trusted_ca: { filename: /etc/ssl/certs/ca-certificates.crt }' \
   && grep -A40 'name: "http-x.example"' <<< "$r" | grep -q 'sni: "x.example"' \
   && grep -q 'domains: \["10.0.0.1", "10.0.0.1:80"\]' <<< "$r" && grep -q 'name: "deny-connect-http-10.0.0.1"' <<< "$r" \
   && grep -q 'key_matcher: { prefix: "impersonate-", ignore_case: true }' <<< "$r" \
   && [ "$("$apply" --clients b "$work/site" | grep -v '^#' | head -1)" = "10.0.0.1 6443 kubernetes-read yes" ]; then
  echo "ok   kubernetes-read on an address: upgrades, escapes, exec/attach/port-forward/proxy refused before reads (long: watch, logs -f); IP SAN, no SNI, own ca; impersonation stripped"
else echo "FAIL kubernetes-read rendering (route order: $order)"; fails=$((fails+1)); fi
# What the kubernetes-read paths let through, against the rendered regexes (RE2 and ERE agree
# on these): reads and the two reviews yes, the streaming and proxy subresources no.
krx() { grep -A3 "name: \"10.0.0.1-$1\"" <<< "$r" | sed -n 's/.*regex: "\(.*\)" }$/\1/p' | head -1 | sed 's/\\\\/\\/g'; }
deny="$(krx escaped)|$(krx pod-stream)|$(krx node-proxy)|$(krx legacy-proxy)"
kfail=""
for p in /api/v1/namespaces/a/pods/b/exec /api/v1/namespaces/a/pods/b/attach /api/v1/namespaces/a/pods/b/portforward \
         /api/v1/namespaces/a/pods/b/proxy/x /api/v1/namespaces/a/services/b:80/proxy/ /api/v1/nodes/n1/proxy/metrics /api/v1/proxy/namespaces/a \
         /api/v1/namespaces/a/pods/b/%70roxy/ /api/v1/namespaces/a/pods/b/%65xec /api/v1/nodes/n/%70roxy /api/%2e%2e/x; do
  [[ "$p" =~ ^($deny)$ ]] || kfail+=" not-denied:$p"
done
for p in /api/v1/namespaces/a/pods/b/log /api/v1/namespaces/a/pods /apis/apps/v1/deployments /api/v1/namespaces/proxy/configmaps/exec /openapi/v3; do
  [[ "$p" =~ ^($deny)$ ]] && kfail+=" denied:$p"
  [[ "$p" =~ ^($(krx read))$ ]] || kfail+=" not-read:$p"
done
[[ /apis/authorization.k8s.io/v1/selfsubjectaccessreviews =~ ^($(krx access-review))$ ]] || kfail+=" review"
[[ /apis/authorizationxk8s.io/v1/selfsubjectaccessreviews =~ ^($(krx access-review))$ ]] && kfail+=" review-dot"
[[ /apis/authorization.k8s.io/v1/subjectaccessreviews =~ ^($(krx access-review))$ ]] && kfail+=" sar"
[[ /healthz =~ ^($(krx read))$ ]] && kfail+=" healthz"
if [ -z "$kfail" ]; then echo "ok   kubernetes-read paths: streams, proxies and escaped forms refused, reads and self reviews through, dots literal"
else echo "FAIL kubernetes-read paths:$kfail"; fails=$((fails+1)); fi

lists "kubernetes-read on an address, its ca listed" 'b http://10.0.0.1:6443 rules kubernetes-read credential kube ca k3s\nb client t' \
  'http 10.0.0.1:6443 rules kubernetes-read credential kube ca k3s\nb http://10.0.0.1\nclient b t\n'

# Client manifests: each listener's plain-HTTP hosts (an include's too), nothing else.
printf 'http x.example rules git credential gh\nhttp y.example:8443 rules any\na http://x.example example.com:443\nb @a http://y.example web\nc example.org:443\nclient b t\nclient c t\n' > "$work/site"
m="$("$apply" --clients b "$work/site" | grep -v '^#')"
if [ "$m" = "$(printf 'x.example 443 git yes\ny.example 8443 any no')" ]; then echo "ok   client manifest: the include's host and its own, port, rules, credential yes/no"
else echo "FAIL client manifest: got: $m"; fails=$((fails+1)); fi
m="$("$apply" --clients c "$work/site")"
if [ -n "$m" ] && ! grep -qv '^#' <<< "$m"; then echo "ok   client manifest: a listener without plain HTTP gets comments only"
else echo "FAIL client manifest without plain HTTP: got: $m"; fails=$((fails+1)); fi
m="$("$apply" --clients anthropic "$work/site" | grep -v '^#')"
if [ -z "$m" ]; then echo "ok   client manifest: the built-in anthropic listener has none"
else echo "FAIL client manifest for anthropic: got: $m"; fails=$((fails+1)); fi
if ! "$apply" --clients nope "$work/site" >/dev/null 2>&1 && ! "$apply" --clients >/dev/null 2>&1; then echo "ok   client manifest: an unknown listener, or none named, is refused"
else echo "FAIL client manifest: an unknown listener was accepted"; fails=$((fails+1)); fi

# No log format may name a request field other than method, authority and path: a credential
# Envoy adds is a request header, and the log sees headers after the injection.
printf 'http api.example.com rules github-api credential c1\nhttp g.example.com rules git credential c2\np @anthropic web http://api.example.com http://g.example.com 10.0.0.1:6443\nclient p t\n' > "$work/site"
fields="$({ "$apply" --render "$work/site"; "$apply" --render-web "$work/site"; } | grep -o '%REQ([^)]*)\(:[0-9]*\)\?%\|%RESP([^)]*)%\|%REQ_WITHOUT_QUERY([^)]*)%\|%DOWNSTREAM_PEER[A-Z_]*%' | sed 's/):[0-9]*%$/)%/' | sort -u | tr '\n' ' ')"
if [ "$fields" = "%REQ(:AUTHORITY)% %REQ(:METHOD)% %REQ(:PATH)% " ]; then echo "ok   logs name no request header (only method, authority, path)"
else echo "FAIL logs name request fields beyond method, authority, path: $fields"; fails=$((fails+1)); fi
# What a box chooses is capped in every log line (a line past journald's 48 KiB arrives split).
printf 'a @anthropic\nclient a t\nintercept a anthropic on\n' > "$work/site-icept"
icept_r="$("$apply" --render "$work/site-icept")"
uncapped="$({ "$apply" --render "$work/site"; "$apply" --render-web "$work/site"; echo "$icept_r"; } | grep -o '%REQ(:\(PATH\|AUTHORITY\|METHOD\))%\|%DYNAMIC_METADATA(airlock.intercept:\(path\|query_keys\|typed_tools\|exempt\|model\))%' | sort -u | tr '\n' ' ')"
[ "$(grep -c 'kind: intercept' <<< "$icept_r")" -ge 1 ] || uncapped+="(no intercept line rendered) "
if [ -z "$uncapped" ]; then echo "ok   logs cap the path, authority and method, and the intercept lines' path, query keys, tool types"
else echo "FAIL uncapped request fields in a log: $uncapped"; fails=$((fails+1)); fi
# log-journal on: every access log goes to stdout too (the journal), with the same fields, the
# header rule above included; off (the default): file only. Bad values refused.
printf 'log-journal on\n' >> "$work/site"
lj="$({ "$apply" --render "$work/site"; "$apply" --render-web "$work/site"; })"
ljfields="$(grep -o '%REQ([^)]*)\(:[0-9]*\)\?%\|%RESP([^)]*)%\|%REQ_WITHOUT_QUERY([^)]*)%\|%DOWNSTREAM_PEER[A-Z_]*%' <<< "$lj" | sed 's/):[0-9]*%$/)%/' | sort -u | tr '\n' ' ')"
if [ "$ljfields" = "%REQ(:AUTHORITY)% %REQ(:METHOD)% %REQ(:PATH)% " ] \
   && [ "$(grep -c 'envoy.access_loggers.stdout' <<< "$lj")" -ge 2 ] \
   && [ "$(grep -c 'envoy.access_loggers.stdout' <<< "$lj")" = "$(grep -c 'envoy.access_loggers.file' <<< "$lj")" ] \
   && grep -q 'access_log: \[\*sni_log, \*sni_log_journal\]' <<< "$lj"; then
  echo "ok   log-journal on: a stdout logger beside every file logger, no request header in either"
else echo "FAIL log-journal on rendering: $ljfields"; fails=$((fails+1)); fi
sed -i '/^log-journal on$/d' "$work/site"
if ! grep -q 'envoy.access_loggers.stdout' <<< "$({ "$apply" --render "$work/site"; "$apply" --render-web "$work/site"; })"; then
  echo "ok   log-journal off (the default): no stdout logger"
else echo "FAIL log-journal off: a stdout logger"; fails=$((fails+1)); fi
r="$("$apply" --render "$work/site")"
if [ "$(grep -c 'github-graphql: { "@type"' <<< "$r")" = 1 ] && grep -q 'filter_metadata: { github-graphql: { rules: "github-api", projects: "" } }' <<< "$r" \
   && grep -q 'max_request_bytes: 65536 }' <<< "$r" && grep -q 'token_bucket: { max_tokens: 20' <<< "$r" && grep -q 'name: strip-box-headers' <<< "$r" \
   && grep -q '"inject-c1": {' <<< "$r" && grep -q 'name: "deny-connect-http-api.example.com"' <<< "$r" \
   && grep -q 'disabled: true' <<< "$r" && grep -q 'mergePullRequest\|ALLOWED' <<< "$r"; then
  echo "ok   plain-HTTP rendering: the GraphQL check (rate limit, 64 KiB, the preset's allowlist) on one route only, injectors per route, CONNECT refused, box headers stripped"
else echo "FAIL plain-HTTP rendering"; fails=$((fails+1)); fi

# The web Envoy, per profile: its own listener, socket and DNS cache; IPv4 only (A records);
# no resolv.conf search domains.
printf 'p @anthropic web\nq web\nr example.org:443\nclient p t\nclient q t\nclient r t\n' > "$work/site"
w="$("$apply" --render-web "$work/site")"
if [ "$(grep -c 'dns_lookup_family: V4_ONLY' <<< "$w")" = 2 ] && [ "$(grep -c 'no_default_search_domain: true' <<< "$w")" = 2 ] \
   && ! grep -qE 'dns_lookup_family: (ALL|AUTO|V6)' <<< "$w" \
   && grep -q 'path: /run/airlock-envoy-web/p.sock' <<< "$w" && grep -q 'path: /run/airlock-envoy-web/q.sock' <<< "$w" \
   && ! grep -q 'airlock-envoy-web/r.sock' <<< "$w" && grep -q 'listener: "q"' <<< "$w"; then
  echo "ok   web Envoy: a listener, socket and IPv4-only cache per web profile, no search domains"
else echo "FAIL web Envoy per-profile rendering"; fails=$((fails+1)); fi
# Its own account: the profile sockets 0660 (the main Envoy reaches them through the web
# account's group), the admin socket 0600, the log in its own directory, never the main one's.
if [ "$(grep -c 'path: /run/airlock-envoy-web/[pq].sock, mode: 0660 }' <<< "$w")" = 2 ] \
   && grep -q 'path: /run/airlock-envoy-web/admin.sock, mode: 0600 }' <<< "$w" \
   && ! grep -qE 'mode: 0(666|664|644|606|604)' <<< "$w" \
   && grep -q 'path: /var/log/airlock-envoy-web/web.jsonl' <<< "$w" && ! grep -q '/var/log/airlock-envoy/' <<< "$w"; then
  echo "ok   web Envoy: profile sockets 0660, admin 0600, log in /var/log/airlock-envoy-web"
else echo "FAIL web Envoy socket modes or log path"; fails=$((fails+1)); fi

# A listener's plain-HTTP hosts are refused as a web server name on that listener (exactly, like
# an internal name), so web can't reach one as raw TLS around its rules; other listeners, and IP
# literals, are unaffected.
printf 'http api.example.com rules github-api\nhttp 10.0.0.9:6443 rules kubernetes-read\np @anthropic web http://api.example.com http://10.0.0.9\nq web\nclient p t\nclient q t\n' > "$work/site"
w="$("$apply" --render-web "$work/site")"
wp="$(sed -n '/name: "web-p"/,/name: "web-q"/p' <<< "$w")"; wq="$(sed -n '/name: "web-q"/,$p' <<< "$w")"
if [ "$(grep -c 'value_match: { exact: "api.example.com" }' <<< "$wp")" = 1 ] && ! grep -q 'api.example.com' <<< "$wq" \
   && ! grep -q '10.0.0.9' <<< "$w"; then
  echo "ok   web Envoy: a listener's plain-HTTP host is refused as its web server name, only there"
else echo "FAIL web Envoy: plain-HTTP host not refused on its listener's web, or refused elsewhere"; fails=$((fails+1)); fi

# The web unit runs as its own account, reads its config from its own directory, writes its log
# to its own, and has the main Envoy's paths out of view; the main Envoy's account is in its
# group (sysusers), not the other way round.
wu=systemd/airlock-envoy-web.service
ip="$(sed -n 's/^InaccessiblePaths=//p' "$wu" | tr ' ' '\n' | sort)"
want="$(printf '%s\n' -/run/airlock-envoy-internal -/run/airlock-envoy -/run/airlock-envoy-cred -/run/airlock-envoy-mint -/etc/airlock-envoy -/etc/airlock-envoy-mint -/var/log/airlock-envoy -/var/lib/airlock-envoy | sort)"
if grep -qx 'User=airlock-envoy-web' "$wu" && grep -qx 'Group=airlock-envoy-web' "$wu" \
   && grep -qx 'LogsDirectory=airlock-envoy-web' "$wu" && grep -qx 'RuntimeDirectory=airlock-envoy-web' "$wu" \
   && grep -qx 'RuntimeDirectoryMode=0750' "$wu" && [ "$ip" = "$want" ] \
   && [ "$(grep -c '/etc/airlock-envoy-web/envoy.yaml' "$wu")" = 2 ] && ! grep -q 'envoy-web.yaml' "$wu" \
   && grep -qx 'u airlock-envoy-web - .*' systemd/airlock-envoy.sysusers.conf \
   && grep -qx 'm airlock-envoy airlock-envoy-web' systemd/airlock-envoy.sysusers.conf \
   && ! grep -q '^m airlock-envoy-web ' systemd/airlock-envoy.sysusers.conf \
   && ! grep -q 'airlock-envoy-web' systemd/airlock-envoy.service; then
  echo "ok   web unit: own account, config and log directories, the main Envoy's paths out of view"
else echo "FAIL web unit account, paths or InaccessiblePaths"; fails=$((fails+1)); fi

# The web unit's built-in deny list, against a list kept here on purpose (checked against the
# IANA special-purpose registries for IPv4 and IPv6): an edit to the unit has to edit this too.
WEB_DENY_GOLDEN="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 ::/3 4000::/2 8000::/1 2001::/23 2001:db8::/32 2002::/16 3fff::/20"
got="$(sed -n 's/^IPAddressDeny=//p' systemd/airlock-envoy-web.service | tr ' ' '\n' | sort)"
if [ "$got" = "$(tr ' ' '\n' <<< "$WEB_DENY_GOLDEN" | sort)" ]; then echo "ok   web unit: the built-in deny list is exactly the reviewed one"
else echo "FAIL web unit: the built-in deny list differs from the reviewed one:"; diff <(tr ' ' '\n' <<< "$WEB_DENY_GOLDEN" | sort) <(printf '%s\n' "$got"); fails=$((fails+1)); fi

# The web drop-in: the site's networks denied, each resolver allowed by exact address.
printf 'a web\ninternal-net 198.51.100.0/24 2001:db8:1::/48\nclient a t\n' > "$work/site"
printf 'nameserver 127.0.0.53\nnameserver fe80::1%%eth0\noptions edns0\n' > "$work/resolv"
want='[Service]
IPAddressDeny=198.51.100.0/24
IPAddressDeny=2001:db8:1::/48
IPAddressAllow=127.0.0.53/32
IPAddressAllow=fe80::1/128
Environment=AIRLOCK_ENVOY_WEB_PROBE=127.0.0.2'
got="$(RESOLV_CONF="$work/resolv" "$apply" --render-web-dropin "$work/site" | grep -v '^#')"
if [ "$got" = "$want" ]; then echo "ok   web drop-in: site networks denied, resolvers allowed exactly, the filter probe on 127.0.0.2"
else echo "FAIL web drop-in, got:"; echo "$got"; fails=$((fails+1)); fi

# The unit's filter probe never lands on an allowed resolver: that datagram would go through
# and every start would fail, blaming a filter that works.
printf 'nameserver 127.0.0.2\nnameserver 127.0.0.3%%lo\nnameserver 10.0.0.1\n' > "$work/resolv"
got="$(RESOLV_CONF="$work/resolv" "$apply" --render-web-dropin "$work/site" | grep -E '^(IPAddressAllow|Environment)=')"
want='IPAddressAllow=127.0.0.2/32
IPAddressAllow=127.0.0.3/32
IPAddressAllow=10.0.0.1/32
Environment=AIRLOCK_ENVOY_WEB_PROBE=127.0.0.4'
if [ "$got" = "$want" ]; then echo "ok   web drop-in: resolvers on 127.0.0.2 and 127.0.0.3 (scoped): the probe moves to 127.0.0.4"
else echo "FAIL web drop-in probe beside resolvers, got:"; echo "$got"; fails=$((fails+1)); fi
printf 'nameserver %s\n' 127.0.0.2 127.0.0.3 127.0.0.4 127.0.0.5 127.255.255.254 > "$work/resolv"
if out="$(RESOLV_CONF="$work/resolv" "$apply" --render-web-dropin "$work/site" 2>&1)"; then
  echo "FAIL web drop-in rendered with every probe address a resolver:"; echo "$out"; fails=$((fails+1))
elif grep -q "every filter probe address" <<< "$out" && ! grep -q '^Environment=' <<< "$out"; then
  echo "ok   web drop-in: every probe address a resolver: refused, and says why"
else echo "FAIL web drop-in refusal message, got:"; echo "$out"; fails=$((fails+1)); fi

# ...and apply refuses that before it changes anything: the pre-flight check sits before the
# --check exit and before the first socket is stopped.
# Pinned exactly (each part reports on its own): web_preflight's body as reviewed, called as the
# first thing under "if any_web", before the --check exit and the main flow's first socket stop;
# and the render reads resolv.conf only in its read-only branch, never in an apply.
# shellcheck disable=SC2016  # the reviewed source text, literal
WEB_PREFLIGHT_GOLDEN='web_preflight() {  # an apply'"'"'s one resolv.conf read, checked before its sockets and config change
  mapfile -t WEB_RS < <(resolver_addrs); WEB_RS_READ=1
  [ ${#WEB_RS[@]} -gt 0 ] || die "web: /etc/resolv.conf names no nameserver, so the web Envoy could resolve nothing"
  [ -n "$(web_probe "${WEB_RS[@]}")" ] || die "web: every filter probe address (${WEB_PROBES[*]}) is a resolver in /etc/resolv.conf, so the web unit could not check its kernel filter; nothing was changed"
}'
pf_bad=""
if [ "$(sed -n '/^web_preflight() {/,/^}/p' "$apply")" != "$WEB_PREFLIGHT_GOLDEN" ]; then
  pf_bad+=" body"   # an intended edit: update WEB_PREFLIGHT_GOLDEN here too
  echo "     web_preflight differs from WEB_PREFLIGHT_GOLDEN (test/apply-parse.sh); golden vs actual:"
  diff <(printf '%s\n' "$WEB_PREFLIGHT_GOLDEN") <(sed -n '/^web_preflight() {/,/^}/p' "$apply") | sed 's/^/     /'
fi
# shellcheck disable=SC2016  # literal $ in the fixed-string patterns
{
  pf="$(grep -nx '  web_preflight' "$apply" | cut -d: -f1)"
  ce="$(grep -nF '[ "$mode" = check ] && {' "$apply" | head -1 | cut -d: -f1)"
  st="$(grep -nF 'early+=("$l")' "$apply" | head -1 | cut -d: -f1)"
}
if [ -z "$pf" ] || [ "$(wc -l <<< "$pf")" != 1 ]; then pf_bad+=" call-count"
else
  [ "$(sed -n "$((pf-1))p" "$apply")" = "if any_web; then" ] || pf_bad+=" call-not-first-under-any_web"
  { [ -n "$ce" ] && [ -n "$st" ] && [ "$pf" -lt "$ce" ] && [ "$pf" -lt "$st" ]; } || pf_bad+=" call-order($pf $ce $st)"
fi
body="$(sed -n '/^render_web_dropin() {/,/^}/p' "$apply")"
# shellcheck disable=SC2016  # literal $ in the patterns
{
  [ "$(grep -c resolver_addrs <<< "$body")" = 1 ] && grep -qx '  else mapfile -t rs < <(resolver_addrs); fi' <<< "$body" || pf_bad+=" render-reads"
  [ "$(grep -cE '(^|[^a-z_${])rs=|mapfile -t rs ' <<< "$body")" = 3 ] && grep -qx '  if \[ -n "\$WEB_RS_READ" \]; then rs=("\${WEB_RS\[@\]}")' <<< "$body" || pf_bad+=" render-rs"
  grep -qx '  elif \[ "\$mode" = apply \]; then die "internal: the web drop-in rendered without web_preflight"' <<< "$body" || pf_bad+=" render-guard"
}
if [ -z "$pf_bad" ]; then
  echo "ok   apply: web_preflight (one resolv.conf read, both checks) runs first under any_web, before --check returns or a socket stops; the render reuses that read"
else echo "FAIL apply: web_preflight pin:$pf_bad"; fails=$((fails+1)); fi
# ...and the read-only renders ignore WEB_RS* from the environment.
printf 'nameserver 127.0.0.53\n' > "$work/resolv"
got="$(WEB_RS_READ=1 WEB_RS=192.0.2.9 RESOLV_CONF="$work/resolv" "$apply" --render-web-dropin "$work/site" | grep '^IPAddressAllow=')"
if [ "$got" = "IPAddressAllow=127.0.0.53/32" ]; then echo "ok   web drop-in: WEB_RS/WEB_RS_READ from the environment are ignored"
else echo "FAIL web drop-in took WEB_RS from the environment, got: $got"; fails=$((fails+1)); fi

# The unit's start check itself, as systemd runs it ($$ unescaped), with timeout stubbed: what
# it probes, that only EPERM passes, and that a probe that isn't a plain 127.x address is
# refused before anything is sent.
pre="$(sed -n "s/^ExecStartPre=\/bin\/bash -c '\(.*AIRLOCK_ENVOY_WEB_PROBE.*\)'$/\1/p" systemd/airlock-envoy-web.service | sed 's/[$][$]/$/g')"
mkdir -p "$work/stub"
cat > "$work/stub/timeout" <<'STUB'
#!/bin/bash
printf '%s\n' "$*" >> "$STUB_LOG"
[ "$STUB_EPERM" = 1 ] && echo "bash: connect: Operation not permitted"
exit 0
STUB
chmod +x "$work/stub/timeout"
probe_run() {  # probe_run <eperm 0|1> [probe]: rc, then what the stub was asked
  : > "$work/stub.log"
  env -i PATH="$work/stub:/usr/bin:/bin" STUB_LOG="$work/stub.log" STUB_EPERM="$1" ${2+AIRLOCK_ENVOY_WEB_PROBE="$2"} \
    bash -c "$pre" > "$work/stub.out" 2>&1
  echo "rc=$? $(grep -o '/dev/udp/[^ ]*' "$work/stub.log" | tr '\n' ' ')"
}
if [ -n "$pre" ] && [ "$(probe_run 1 127.0.0.4)" = "rc=0 /dev/udp/127.0.0.4/9 " ] && [ "$(probe_run 1)" = "rc=0 /dev/udp/127.0.0.2/9 " ] \
   && [ "$(probe_run 0 127.0.0.4)" = "rc=1 /dev/udp/127.0.0.4/9 " ] && grep -q "UDP to 127.0.0.4:9 gave: sent" "$work/stub.out"; then
  echo "ok   web unit: the filter check probes AIRLOCK_ENVOY_WEB_PROBE (else 127.0.0.2) and passes only on EPERM"
else echo "FAIL web unit filter check probe address"; fails=$((fails+1)); fi
bad=0
for v in 10.0.0.1 1.2.3.4 "127.0.0.2 x" '127.0.0.2;id' '127.0.0.2/9' 127.0.0.2. .127.0.0.2 127..0.2 127.0.0 127.0.0.2.5 \
         127 localhost x127.0.0.2 "\$(id)"; do
  r="$(probe_run 1 "$v")"
  if [ "$r" != "rc=1 " ] || ! grep -q "is not a 127.x.y.z address" "$work/stub.out"; then echo "  probe '$v': $r"; bad=1; fi
done
if [ "$bad" = 0 ]; then echo "ok   web unit: a probe that isn't a plain 127.x address fails the start, nothing sent"
else echo "FAIL web unit accepted a bad probe address"; fails=$((fails+1)); fi

# Box listeners: idle connections close after 60 s; the other ways to authenticate are
# stripped with the rest (site-checks.sh sends them through a live Envoy).
printf 'http g.example.com rules forgejo credential fj\nb http://g.example.com\nclient b t\n' > "$work/site"
r="$("$apply" --render "$work/site")"
if grep -q 'common_http_protocol_options: { headers_with_underscores_action: REJECT_REQUEST, idle_timeout: 60s }' <<< "$r" \
   && grep -q 'key_matcher: { prefix: "x-webauth", ignore_case: true }' <<< "$r" && grep -q 'key_matcher: { prefix: "x-authentik-", ignore_case: true }' <<< "$r" \
   && grep -q 'key_matcher: { prefix: "x-auth-request-", ignore_case: true }' <<< "$r" \
   && grep -qF 'regex: "(?i)cookie2?|signature(-input)?|proxy-authorization|(x-)?remote-user" }' <<< "$r"; then
  echo "ok   box listeners: 60 s idle timeout; cookies, signatures, proxy and forward-auth identity headers stripped"
else echo "FAIL box listener idle timeout or header strip"; fails=$((fails+1)); fi

# Clients: one user per listener; a listener nothing includes needs one; the built-in has none.
refuses "client: too few words"        "want: client"          'a example.com:443\nclient a\n'
refuses "client: too many words"       "want: client"          'a example.com:443\nclient a t u\n'
refuses "client: uppercase user"       "only lowercase"        'a example.com:443\nclient a Bob\n'
refuses "client: user starting with a digit" "bad user name"   'a example.com:443\nclient a 1bob\n'
refuses "client: machine account (\$)" "only lowercase"        'a example.com:443\nclient a host$\n'
refuses "client: user over 32"         "bad user name"         'a example.com:443\nclient a abcdefghijabcdefghijabcdefghijabc\n'
refuses "client: bad listener name"    "bad listener name"     'client a.b t\n'
refuses "client: two for one listener" "already has a client (t, at" 'a example.com:443\nclient a t\nclient a u\n'
refuses "...even the same user twice"  "already has a client"  'a example.com:443\nclient a t\nclient a t\n'
refuses "client: for the built-in"     "built in and has no socket" 'client anthropic t\n'
refuses "client: for no listener"      "not a listener in this file" 'a example.com:443\nclient a t\nclient b t\n'
refuses "a listener nothing includes, without a client" "listener b has no client" 'a example.com:443\nclient a t\nb example.org:443\n'
refuses "a credential reachable by two users" "credential gh is reachable by t (listener a) and by u (listener b)" \
  'http x.example rules git credential gh\na http://x.example\nb http://x.example\nclient a t\nclient b u\n'
refuses "...also through an include"   "credential gh is reachable by" \
  'http x.example rules git credential gh\nbase http://x.example\na @base\nb @base\nclient a t\nclient b u\n'
lists "client before its listener; underscore and dot in a user name" 'a example.com:443\na client svc_x.y-1' \
  'client a svc_x.y-1\na example.com:443\n'
lists "an included listener without a client is a definition only (no client line)" \
  'base example.com:443\na example.com:443\na example.org:443\na client t' 'base example.com:443\na @base example.org:443\nclient a t\n'
lists "a credential shared by one user's listeners, and by another's through a variant" \
  'a http://x.example:443 rules git credential gh\na client t\nb http://x.example:443 rules git credential gh\nb client t\nc http://x.example:443 variant u rules git credential gh-u\nc client u' \
  'http x.example rules git credential gh\nhttp x.example@u rules git credential gh-u\na http://x.example\nb http://x.example\nc http://x.example@u\nclient a t\nclient b t\nclient c u\n'
printf 'http x.example rules git\nbase @anthropic web http://x.example 10.0.0.1:6443\nk-x @base\no-x @base example.org:443\nclient k-x k\nclient o-x o\n' > "$work/site"
r="$("$apply" --render "$work/site")"; w="$("$apply" --render-web "$work/site")"
if ! grep -q 'name: "base"' <<< "$r" && grep -q 'name: "k-x"' <<< "$r" && grep -q 'name: "o-x"' <<< "$r" \
   && [ "$(grep -c 'user: "k"' <<< "$r")" = 1 ] && [ "$(grep -c 'user: "o"' <<< "$r")" = 1 ] \
   && ! grep -q 'web-base' <<< "$r$w" && grep -q 'name: "web-k-x"' <<< "$w" && grep -q 'user: "o"' <<< "$w" \
   && grep -q 'max_active_downstream_connections: 256$' <<< "$r"; then
  echo "ok   render: a socket's listener per client (its user in the log), none for a definition; web per socket only"
else echo "FAIL render with clients"; fails=$((fails+1)); fi
r="$("$apply" --render /dev/null)"
if grep -q '^  listeners: \[\]$' <<< "$r" && grep -q '^  clusters: \[\]$' <<< "$r" && ! grep -q 'name: "anthropic"' <<< "$r"; then
  echo "ok   render: no site file, no sockets: no listeners at all (the built-in anthropic is a definition only)"
else echo "FAIL render with no sockets"; fails=$((fails+1)); fi
# A definition-only listener's own destinations, reached by no socket, get no upstream.
printf 'x example.org:443\nk @x\nclient k t\n' > "$work/site2"
r="$("$apply" --render "$work/site2")"
if grep -q 'upstream-example.org"' <<< "$r" && ! grep -q 'api.anthropic.com' <<< "$r"; then
  echo "ok   render: only destinations some socket reaches get an upstream (not the built-in's, unused here)"
else echo "FAIL render: unused destinations rendered"; fails=$((fails+1)); fi

# Users, at --check (before Envoy is needed): they must exist and be login accounts.
check_refuses() {  # check_refuses <name> <expected message part> <site text>
  printf '%b' "$3" > "$work/site"
  if out="$("$apply" --check "$work/site" 2>&1)"; then echo "FAIL $1: accepted"; fails=$((fails+1))
  elif [[ "$out" == *"$2"* ]]; then echo "ok   $1"
  else echo "FAIL $1: wrong message: $out"; fails=$((fails+1)); fi
}
check_refuses "client root"                "uid 0: only a login account"     'a example.com:443\nclient a root\n'
check_refuses "client nobody"              "uid 65534: only a login account"                       'a example.com:443\nclient a nobody\n'
check_refuses "client a system account"    "only a login account"               "a example.com:443\nclient a $(getent passwd | awk -F: '$3 > 0 && $3 < 1000 { print $1; exit }')\n"
check_refuses "client that does not exist" "client no-such-user-x of a: no such user" 'a example.com:443\nclient a no-such-user-x\n'
me="$(id -un)"; uid="$(id -u)"
if [ "$uid" -ge 1000 ]; then
  printf 'a example.com:443\nclient a %s\n' "$me" > "$work/site"
  acl="$(command -v setfacl)"
  want="[Socket]
ListenStream=/run/airlock-envoy/$me/a.sock
ExecStartPre=/bin/sh -c '[ \"\$\$(getent passwd $me | cut -d: -f3)\" = $uid ]'
ExecStartPre=/usr/bin/install -d -m 0755 -o root -g root /run/airlock-envoy
ExecStartPre=/usr/bin/mkdir -p -m 0700 /run/airlock-envoy/$me
ExecStartPre=$acl --set u::rwx,g::---,o::---,u:$uid:r-x /run/airlock-envoy/$me
ExecStartPost=$acl --set u::rw-,g::---,o::---,u:$uid:rw- /run/airlock-envoy/$me/a.sock
ExecStartPost=-/usr/bin/install -m 0644 -o root -g root /etc/airlock-envoy/clients/a.clients /run/airlock-envoy/$me/a.clients
ExecStopPost=/usr/bin/rm -f /run/airlock-envoy/$me/a.clients"
  got="$("$apply" --render-socket-dropin a "$work/site" | grep -v '^#')"
  if [ "$got" = "$want" ]; then echo "ok   socket drop-in: the uid still the name's at start, the user's directory and the socket, for that uid alone"
  else echo "FAIL socket drop-in, got:"; echo "$got"; fails=$((fails+1)); fi
  # socket-owner client: the socket is the uid's own (by number, as the ACL names it), no ACL entry.
  printf 'socket-owner client\na example.com:443\nclient a %s\n' "$me" > "$work/site-own"
  wantown="${want/ExecStartPre=\/bin\/sh/SocketUser=$uid
ExecStartPre=/usr/bin/mountpoint -q /run/airlock-envoy
ExecStartPre=/bin/sh}"
  wantown="[Unit]
Requires=run-airlock\\x2denvoy.mount
After=run-airlock\\x2denvoy.mount
$wantown"
  wantown="${wantown/u::rw-,g::---,o::---,u:$uid:rw- /u::rw-,g::---,o::--- }"
  got="$("$apply" --render-socket-dropin a "$work/site-own" | grep -v '^#')"
  if [ "$got" = "$wantown" ] && [ "$got" != "$want" ] && [ "$(grep -c '^SocketUser=' <<< "$got")" = 1 ] && ! grep -q "u:$uid:rw-" <<< "$got"; then
    echo "ok   socket drop-in, socket-owner client: the socket the uid's own, no ACL entry, the directory unchanged, its mount required"
  else echo "FAIL socket drop-in with socket-owner client, got:"; echo "$got"; fails=$((fails+1)); fi
  if ! "$apply" --render-socket-dropin anthropic "$work/site" >/dev/null 2>&1; then echo "ok   socket drop-in: none for a listener without a client"
  else echo "FAIL socket drop-in for the built-in"; fails=$((fails+1)); fi
else echo "skip socket drop-in: run as a login account (uid 1000 and up)"; fi

# A file shaped like a real site renders to a config Envoy accepts (a socket upstream too), scoped
# routes at their largest included: 64 repos with the longest names (40 + 100 characters).
long="$(for i in $(seq 10 73); do printf '%s,' "o$i$(printf 'x%.0s' $(seq 37))/r$i$(printf 'y%.0s' $(seq 97))"; done)"
printf 'http api.example.com rules github-api\nhttp issues.example.com rules github-issues repos %s\nhttp g.example.com rules git protect main,release/*\nhttp fj.example.com rules forgejo repos a/* protect main\nhttp store.example rules victoria-logs socket /run/store/vl.sock\nx http://fj.example.com http://store.example\nx @anthropic metrics.example.net:443 logs.example.net:443 10.0.0.10:6443 http://api.example.com\ny example.org:8443 x-y.example.com:443 http://issues.example.com http://g.example.com\nclient x t\nclient y u\n' "${long%,}" > "$work/site"
"$apply" --render "$work/site" > "$work/envoy.yaml"
if envoy="$(command -v envoy)"; then
  # Envoy picks the format by extension, and validate mode opens the access log.
  sed 's#path: /var/log/airlock-envoy/access.jsonl#path: /dev/null#' "$work/envoy.yaml" > "$work/validate.yaml"
  if "$envoy" --mode validate -c "$work/validate.yaml" >/dev/null 2>&1; then
    echo "ok   rendered config validates (envoy --mode validate)"
  else echo "FAIL rendered config does not validate"; fails=$((fails+1)); fi
  printf 'w @anthropic web example.org:8443\ninternal-name corp.example\nclient w t\n' > "$work/site"
  "$apply" --render-web "$work/site" | sed 's#path: /var/log/airlock-envoy-web/web.jsonl#path: /dev/null#' > "$work/validate-web.yaml"
  "$apply" --render "$work/site" | sed 's#path: /var/log/airlock-envoy/access.jsonl#path: /dev/null#' > "$work/validate.yaml"
  if "$envoy" --mode validate -c "$work/validate-web.yaml" >/dev/null 2>&1 && "$envoy" --mode validate -c "$work/validate.yaml" >/dev/null 2>&1; then
    echo "ok   rendered web configs validate (both Envoys)"
  else echo "FAIL rendered web configs do not validate"; fails=$((fails+1)); fi
else
  echo "skip rendered config validation: no envoy on PATH"
fi
# ---- intercept ------------------------------------------------------------------------------------
I='a @anthropic\nclient a t\n'
refuses "intercept: unknown listener"     "intercept for 'z', which is not a listener" "${I}intercept z anthropic on\n"
refuses "intercept: a definition only"    "has no client (no socket)"   'd @anthropic\na @d\nclient a t\nintercept d anthropic on\n'
refuses "intercept: no anthropic hosts"   "doesn't reach api.anthropic.com:443" 'a example.com:443\nclient a t\nintercept a anthropic on\n'
refuses "intercept: one host only"        "doesn't reach platform.claude.com:443" 'a api.anthropic.com:443\nclient a t\nintercept a anthropic on\n'
refuses "intercept: another group"        "only the built-in anthropic hosts" "${I}intercept a github on\n"
refuses "intercept: no mode"              "want: intercept"             "${I}intercept a anthropic\n"
refuses "intercept: bad mode"             "want prepare or on"          "${I}intercept a anthropic off\n"
refuses "intercept: twice"                "has an intercept line already" "${I}intercept a anthropic prepare\nintercept a anthropic on\n"
refuses "intercept: unknown family"       "unknown word 'tools'"        "${I}intercept a anthropic on tools log\n"
refuses "intercept: bad lever"            "paths wants off, log or enforce" "${I}intercept a anthropic on paths both\n"
refuses "intercept: a family twice"       "content given twice"         "${I}intercept a anthropic on content log content off\n"
refuses "intercept: a family with no lever" "paths wants off, log or enforce" "${I}intercept a anthropic on paths\n"
refuses "intercept on: another Anthropic name too" "can't also reach console.anthropic.com:443" "a @anthropic console.anthropic.com:443\nclient a t\nintercept a anthropic on\n"
refuses "intercept on: the host on another port" "can't also reach api.anthropic.com:8443" "a @anthropic api.anthropic.com:8443\nclient a t\nintercept a anthropic on\n"
refuses "intercept on: claude.ai"          "can't also reach claude.ai:443" "a @anthropic claude.ai:443\nclient a t\nintercept a anthropic on\n"
lists "intercept prepare: other Anthropic names still allowed" 'a api.anthropic.com:443\na platform.claude.com:443\na console.anthropic.com:443\na client t\na intercept anthropic prepare paths log content enforce' 'a @anthropic console.anthropic.com:443\nclient a t\nintercept a anthropic prepare\n'
refuses "intercept on: an http line to Anthropic" "can't also reach http://console.anthropic.com" "http console.anthropic.com rules any\na @anthropic http://console.anthropic.com\nclient a t\nintercept a anthropic on\n"
refuses "intercept on: an http socket named claude.ai" "can't also reach http://claude.ai" "http claude.ai rules any socket /run/x.sock\na @anthropic http://claude.ai\nclient a t\nintercept a anthropic on\n"
lists "intercept in --list (the change apply shows and asks about)" 'a api.anthropic.com:443\na platform.claude.com:443\na client t\na intercept anthropic on paths log content off' 'a @anthropic\nclient a t\nintercept a anthropic on content off\n'
refuses "intercept allow: a body rule"       "'unreadable-body' is not a content rule it can name" "${I}intercept a anthropic on allow unreadable-body\n"
refuses "intercept allow: a paths rule"      "'unknown-path' is not a content rule it can name" "${I}intercept a anthropic on allow unknown-path\n"
refuses "intercept allow: with content log"  "allow only narrows content enforce" "${I}intercept a anthropic on content log allow server-web-tool\n"
refuses "intercept allow: bad list"          "allow wants content rules" "${I}intercept a anthropic on allow server-web-tool,,mcp\n"
refuses "intercept allow: twice"             "allow given twice" "${I}intercept a anthropic on allow mcp allow url-source\n"
printf '%b' "${I}intercept a anthropic on allow server-web-tool,domain-check\n" > "$work/site-allow"
grep -q 'anthropic-intercept: { host: "api.anthropic.com", paths: "log", content: "enforce", allow: "server-web-tool,domain-check", usage: "yes" }' <<< "$("$apply" --render "$work/site-allow")" \
  && echo "ok   intercept allow: in the route's metadata for the check" || { echo "FAIL intercept allow render"; fails=$((fails+1)); }
lists "intercept allow in --list" 'a api.anthropic.com:443\na platform.claude.com:443\na client t\na intercept anthropic on paths log content enforce allow server-web-tool,domain-check' 'a @anthropic\nclient a t\nintercept a anthropic on allow server-web-tool,domain-check\n'
refuses "intercept: built-in listener"    "listener anthropic has no client"   "${I}intercept anthropic anthropic on\n"
# intercept-required: fail closed for the users a site wants inspected.
R='a @anthropic\nclient a t\nb @anthropic example.com:443\nclient b t\nc example.com:443\nclient c t\nd @anthropic\nclient d u\n'
refuses "intercept-required: a listener of t left on the tunnel" "t's listener b reaches Anthropic" "${R}intercept a anthropic on\nintercept-required prepare t\n"
refuses "intercept-required on: a listener of t in prepare" "t's listener b intercepts at prepare, and intercept-required asks for on" "${R}intercept a anthropic on\nintercept b anthropic prepare\nintercept-required on t\n"
refuses "intercept-required: a user with no listener (a typo)" "names x, who has no listener" "${R}intercept a anthropic on\nintercept b anthropic on\nintercept-required on t x\n"
refuses "intercept-required: no level" "want: intercept-required prepare|on" "${R}intercept-required t\n"
refuses "intercept-required: no user" "want: intercept-required prepare|on" "${R}intercept-required on\n"
refuses "intercept-required: twice" "intercept-required given twice" "${R}intercept a anthropic on\nintercept b anthropic on\nintercept-required on t\nintercept-required on u\n"
refuses "intercept-required: a listener reaching one Anthropic host only" "t's listener e reaches Anthropic" "${R}intercept a anthropic on\nintercept b anthropic on\ne api.anthropic.com:443\nclient e t\nintercept-required prepare t\n"
refuses "intercept-required: a web listener of t (web reaches Anthropic unless intercepting)" "t's listener w has web, which reaches Anthropic" "${R}intercept a anthropic on\nintercept b anthropic on\nw web\nclient w t\nintercept-required prepare t\n"
refuses "intercept-required: another Anthropic name" "t's listener w reaches Anthropic" "${R}intercept a anthropic on\nintercept b anthropic on\nw claude.ai:443 console.anthropic.com:443\nclient w t\nintercept-required prepare t\n"
refuses "intercept-required: a built-in host on another port" "t's listener w reaches Anthropic" "${R}intercept a anthropic on\nintercept b anthropic on\nw api.anthropic.com:8443\nclient w t\nintercept-required prepare t\n"
refuses "intercept-required: an http line to Anthropic" "t's listener w reaches Anthropic" "${R}http api.anthropic.com rules any\nintercept a anthropic on\nintercept b anthropic on\nw http://api.anthropic.com\nclient w t\nintercept-required prepare t\n"
lists "intercept-required: t all intercepting (c reaches no Anthropic host), u not named: accepted, and in --list" 'a api.anthropic.com:443\na platform.claude.com:443\na client t\na intercept anthropic prepare paths log content enforce\nb api.anthropic.com:443\nb platform.claude.com:443\nb example.com:443\nb client t\nb intercept anthropic on paths log content enforce\nc example.com:443\nc client t\nd api.anthropic.com:443\nd platform.claude.com:443\nd client u\nintercept-required prepare t' "${R}intercept a anthropic prepare\nintercept b anthropic on\nintercept-required prepare t\n"
lists "intercept-required: a user name with an underscore" 'a api.anthropic.com:443\na platform.claude.com:443\na client t_1\na intercept anthropic on paths log content enforce\nintercept-required on t_1' 'a @anthropic\nclient a t_1\nintercept a anthropic on\nintercept-required on t_1\n'

# prepare changes nothing in Envoy's config (it only publishes the CA); on, only that listener's.
base='a @anthropic metrics.example.net:443\nb @anthropic\nclient a t\nclient b u\n'
printf '%b' "$base" > "$work/site-none"
printf '%b' "${base}intercept a anthropic prepare\n" > "$work/site-prep"
printf '%b' "${base}intercept a anthropic on\n" > "$work/site-on"
printf '%b' "${base}intercept a anthropic on paths enforce content log\nintercept b anthropic on paths off content off\n" > "$work/site-two"
none="$("$apply" --render "$work/site-none")"; prep="$("$apply" --render "$work/site-prep")"; on="$("$apply" --render "$work/site-on")"
[ -n "$none" ] && [ "$none" = "$prep" ] && echo "ok   intercept prepare: Envoy's config exactly as with no line" \
  || { echo "FAIL intercept prepare changed the config"; fails=$((fails+1)); }
if grep -q 'route: { cluster: "icept-a-api.anthropic.com", timeout: 0s' <<< "$on" \
   && grep -q 'route: { cluster: "icept-a-platform.claude.com", timeout: 0s' <<< "$on" \
   && ! grep -q 'icept-b-' <<< "$on" \
   && [ "$(grep -c 'route: { cluster: "sni-api.anthropic.com"' <<< "$on")" = 1 ] \
   && grep -q 'route: { cluster: "sni-metrics.example.net"' <<< "$on"; then
  echo "ok   intercept on: listener a's anthropic CONNECTs into its own intercepting listeners; b and a's other host keep the tunnel"
else echo "FAIL intercept on: routes"; fails=$((fails+1)); fi
if grep -q 'tls_params: { tls_minimum_protocol_version: TLSv1_3, tls_maximum_protocol_version: TLSv1_3, ecdh_curves: \[X25519MLKEM768\] }' <<< "$on" \
   && grep -q 'tls_params: { tls_minimum_protocol_version: TLSv1_3, ecdh_curves: \[X25519MLKEM768, X25519\] }' <<< "$on" \
   && grep -q 'use_downstream_protocol_config: { http_protocol_options: {}, http2_protocol_options: {} }' <<< "$on" \
   && grep -q 'match_typed_subject_alt_names: \[{ san_type: DNS, matcher: { exact: "api.anthropic.com" } }\]' <<< "$on" \
   && grep -q 'sds_config: { path_config_source: { path: "/etc/airlock-envoy/intercept/api.anthropic.com.yaml", watched_directory: { path: "/etc/airlock-envoy/intercept" } } }' <<< "$on" \
   && [ "$(grep -c 'advertise_accept_encoding: false' <<< "$on")" = 2 ] \
   && grep -q 'match: { prefix: "/v1/oauth/" }' <<< "$on" && grep -q 'name: no-upgrade' <<< "$on" \
   && grep -q 'status: 421' <<< "$on"; then
  echo "ok   intercept on: TLS 1.3 both legs (upstream X25519MLKEM768 only, name verified), the client's protocol, SDS certificates, decompressors that leave the request alone, OAuth only on platform, no upgrades, Host pinned"
else echo "FAIL intercept on: the rendered parts"; fails=$((fails+1)); fi
two="$("$apply" --render "$work/site-two")"
if grep -q 'anthropic-intercept: { host: "api.anthropic.com", paths: "enforce", content: "log", usage: "yes" }' <<< "$two" \
   && grep -q 'anthropic-intercept: { host: "platform.claude.com", paths: "enforce", content: "off", usage: "no" }' <<< "$two" \
   && grep -q 'anthropic-intercept: { host: "api.anthropic.com", paths: "off", content: "off", usage: "yes" }' <<< "$two" \
   && [ "$(grep -c 'name: anthropic-intercept$' <<< "$two")" = 2 ] && [ "$(grep -c 'http_filters: \*icept_filters' <<< "$two")" = 1 ] \
   && [ "$(grep -c 'http_filters: \*icept_platform_filters' <<< "$two")" = 1 ] \
   && [ "$(sed -n '/http_filters: &icept_platform_filters/,/envoy.filters.http.router$/p' <<< "$two" | grep -c 'name: envoy.filters.http.json_to_metadata\|name: decompress-')" = 0 ] \
   && grep -q 'user: "u"' <<< "$two" && grep -q 'listener: "b"' <<< "$two"; then
  echo "ok   intercept: each listener's levers in its routes, the check inlined once per chain (platform's: nothing reads its body), each listener's own user in its lines"
else echo "FAIL intercept: per-listener levers"; fails=$((fails+1)); fi
printf 'w @anthropic web\nv @anthropic web\nclient w t\nclient v u\nintercept w anthropic on\nintercept v anthropic prepare\n' > "$work/site"
web="$("$apply" --render-web "$work/site")"
wl="$(sed -n '/name: "web-w"$/,/name: "web-v"$/p' <<< "$web")"; vl="$(sed -n '/name: "web-v"$/,$p' <<< "$web")"
if grep -q 'value_match: { exact: "anthropic.com" }' <<< "$wl" && grep -q 'value_match: { suffix: ".anthropic.com" }' <<< "$wl" \
   && grep -q 'value_match: { suffix: ".claude.ai" }' <<< "$wl" && ! grep -q 'anthropic.com' <<< "$vl" \
   && ! grep -q 'name: envoy.filters.http.json_to_metadata' <<< "$on" && ! grep -q 'stop_accepting_requests' <<< "$on" \
   && grep -q 'max_connections: 16$' <<< "$on" && ! grep -q 'fixed_heap\|reset_high_memory_stream\|max_concurrent_streams' <<< "$on" \
   && grep -q 'alpn_protocols: \["http/1.1"\]' <<< "$on" && grep -q 'codec_type: HTTP1' <<< "$on" \
   && grep -q 'idle_timeout: 60s }' <<< "$on"; then
  echo "ok   intercept on with web: Anthropic's names refused as server names (prepare: not); no json_to_metadata, nothing site-wide; HTTP/1.1 only, 16 connections, idle ones closed"
else echo "FAIL intercept: web refusal or limits"; fails=$((fails+1)); fi
grep -q 'anthropic-intercept: { host: "api.anthropic.com", paths: "log", content: "enforce", usage: "yes" }' <<< "$on" \
  && echo "ok   intercept: defaults paths log, content enforce" || { echo "FAIL intercept defaults"; fails=$((fails+1)); }
if [ "$uid" -ge 1000 ]; then
  printf 'a @anthropic\nclient a %s\nintercept a anthropic prepare\n' "$me" > "$work/site"
  want="[Socket]
ExecStartPost=/bin/sh -c '[ ! -f /etc/airlock-envoy/clients/a.ca.crt ] || /usr/bin/install -m 0644 -o root -g root /etc/airlock-envoy/clients/a.ca.crt /run/airlock-envoy/$me/a.ca.crt'
ExecStopPost=/usr/bin/rm -f /run/airlock-envoy/$me/a.ca.crt"
  ( set -e; # shellcheck disable=SC1090  # the functions out of apply
    source <(sed -n '/^ca_dropin_path()/p; /^render_ca_dropin()/,/^}/p; /^socket_dropin_path()/p' "$apply")
    # shellcheck disable=SC2034  # read by the functions sourced above
    SOCK_DIR=/run/airlock-envoy CLIENTS_ETC=/etc/airlock-envoy/clients
    # shellcheck disable=SC2034
    declare -A CLIENT=([a]=$me)
    [ "$(render_ca_dropin a | grep -v '^#')" = "$want" ] && [ "$(ca_dropin_path a)" = /etc/systemd/system/airlock-envoy-proxy@a.socket.d/ca.conf ] ) \
    && echo "ok   the CA drop-in: its own file beside client.conf, copied in at start, gone at stop" \
    || { echo "FAIL the CA drop-in"; fails=$((fails+1)); }
fi
# Every combination of the levers validates, against a set of certificates made here.
if envoy="$(command -v envoy)" && command -v openssl >/dev/null; then
  mkdir -p "$work/icept"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes -keyout "$work/icept/k" -out "$work/icept/c" -days 2 -subj /CN=t 2>/dev/null
  for h in api.anthropic.com platform.claude.com; do
    { printf 'resources:\n- "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret\n  name: "intercept-%s"\n  tls_certificate:\n' "$h"
      printf '    certificate_chain: { inline_string: "%s" }\n' "$(awk '{ printf "%s\\n", $0 }' "$work/icept/c")"
      printf '    private_key: { inline_string: "%s" }\n' "$(awk '{ printf "%s\\n", $0 }' "$work/icept/k")"; } > "$work/icept/$h.yaml"
  done
  bad=""
  for p in off log enforce; do for c in off log enforce; do for j in off on; do
    printf '%b' "log-journal $j\n${base}intercept a anthropic on paths $p content $c\nintercept b anthropic on\n" > "$work/site"
    "$apply" --render "$work/site" | sed -e 's#path: /var/log/airlock-envoy/access.jsonl#path: /dev/null#' \
      -e "s#/etc/airlock-envoy/intercept#$work/icept#g" > "$work/validate.yaml"
    "$envoy" --mode validate -c "$work/validate.yaml" >/dev/null 2>&1 || bad="$bad paths=$p,content=$c,journal=$j"
  done; done; done
  [ -z "$bad" ] && echo "ok   intercept: every combination of paths, content and log-journal validates" \
    || { echo "FAIL intercept: does not validate:$bad"; fails=$((fails+1)); }
else
  echo "skip intercept validation: no envoy or openssl"
fi
echo "failures: $fails"
exit "$fails"
