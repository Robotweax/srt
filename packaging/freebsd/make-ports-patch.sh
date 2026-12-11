#!/bin/sh
# Produce a git format-patch that adds net/robotweax-srt to the FreeBSD ports
# tree, for attaching to a "New port" report on bugs.freebsd.org.
# The commit is authored with the local git identity.
#
# Usage: make-ports-patch.sh OUTPUT_DIRECTORY [PORTS_BRANCH]
set -eu

mkdir -p "$1"
out=$(cd "$1" && pwd)
branch=${2:-main}
here=$(cd "$(dirname "$0")" && pwd)
port="$here/net/robotweax-srt"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if grep -q '^MAINTAINER=[[:space:]]*ports@FreeBSD.org' "$port/Makefile"; then
  echo "Set MAINTAINER in $port/Makefile before submitting a new port" >&2
  exit 1
fi

# Resolve the author while Git can still see the caller's repository config.
author_ident=$(git var GIT_AUTHOR_IDENT)
author_name=${author_ident% <*}
author_email=${author_ident##*<}
author_email=${author_email%%>*}

git clone --quiet --depth 1 --filter=blob:none --sparse --branch "$branch" \
  https://github.com/freebsd/freebsd-ports.git "$work/ports"
cd "$work/ports"
git sparse-checkout set net
mkdir net/robotweax-srt
cp "$port/Makefile" "$port/distinfo" "$port/pkg-descr" "$port/pkg-plist" net/robotweax-srt/

# Insert the SUBDIR entry in sorted position.
awk '
  /^    SUBDIR \+= / && !done {
    name = $3
    if (name > "robotweax-srt") { print "    SUBDIR += robotweax-srt"; done = 1 }
  }
  { print }
' net/Makefile > net/Makefile.new
mv net/Makefile.new net/Makefile
grep -qx '    SUBDIR += robotweax-srt' net/Makefile

git add net/Makefile net/robotweax-srt
{
  echo "net/robotweax-srt: New port"
  echo
  cat "$port/pkg-descr"
  echo
  echo "WWW: $(sed -n 's/^WWW=[[:space:]]*//p' "$port/Makefile")"
} | git -c user.name="$author_name" -c user.email="$author_email" \
  commit --quiet --author="$author_name <$author_email>" --file -
git format-patch --quiet -1 -o "$out"
ls "$out"/*.patch
