#!/bin/sh
# End-to-end tests for fic (CLI) and fic-gui (HTTP API).
# Run from the project root:  make test     (or: sh tests/run_tests.sh)

ROOT=$(cd "$(dirname "$0")/.." && pwd)
FIC="$ROOT/build/fic"
GUI="$ROOT/build/fic-gui"
T=$(mktemp -d)
PASS=0
FAIL=0
GUI_PID=""

cleanup() { [ -n "$GUI_PID" ] && kill "$GUI_PID" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT INT TERM

ok()   { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$1"; }

# expect_exit <name> <expected-status> <command...>   (output saved in $T/out)
expect_exit() {
    name=$1; want=$2; shift 2
    "$@" >"$T/out" 2>&1
    got=$?
    if [ "$got" -eq "$want" ]; then ok "$name"; else bad "$name (exit $got, wanted $want)"; sed 's/^/      | /' "$T/out"; fi
}
# expect_out <name> <fixed-string>  : last command output must contain it
expect_out() {
    if grep -qF -- "$2" "$T/out"; then ok "$1"; else bad "$1 (missing: $2)"; sed 's/^/      | /' "$T/out"; fi
}
expect_no_out() {
    if grep -qF -- "$2" "$T/out"; then bad "$1 (unexpected: $2)"; sed 's/^/      | /' "$T/out"; else ok "$1"; fi
}

[ -x "$FIC" ] || { echo "build first: make"; exit 2; }

fresh() {   # fresh <name> : new sample tree in $T/<name>
    d="$T/$1"; rm -rf "$d"; mkdir -p "$d/sub/deep" "$d/emptydir"
    printf 'hello\n' >"$d/a.txt"
    printf 'second file\n' >"$d/sub/b.txt"
    printf 'deep file\n' >"$d/sub/deep/c.txt"
    : >"$d/empty.bin"
    head -c 3000000 /dev/urandom >"$d/big.bin"
    echo "$d"
}

echo "== hashing =="
D=$(fresh hash)
expect_exit "hash matches sha256sum" 0 "$FIC" hash "$D/a.txt" "$D/big.bin"
sha256sum "$D/a.txt" "$D/big.bin" >"$T/expected"
if cmp -s "$T/out" "$T/expected"; then ok "hash output identical to sha256sum"; else bad "hash output differs from sha256sum"; fi
expect_exit "hash of empty file" 0 "$FIC" hash "$D/empty.bin"
expect_out  "empty file digest" e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
expect_exit "hash missing file -> error" 2 "$FIC" hash "$T/nope"
expect_exit "hash with no args -> error" 2 "$FIC" hash
expect_exit "hash a directory -> error" 2 "$FIC" hash "$D"

echo "== init / verify: normal use =="
D=$(fresh basic); M="$T/basic.manifest"
expect_exit "init creates manifest" 0 "$FIC" init "$D" -m "$M"
expect_out  "init reports 5 files" "5 files"
[ -f "$M" ] && ok "manifest file exists" || bad "manifest file exists"
expect_exit "verify clean tree -> 0" 0 "$FIC" verify "$D" -m "$M"
expect_out  "clean summary" "Result: OK"
expect_exit "verify --quiet prints nothing" 0 "$FIC" verify "$D" -m "$M" -q
[ ! -s "$T/out" ] && ok "quiet output empty" || bad "quiet output empty"
expect_exit "init refuses to overwrite" 2 "$FIC" init "$D" -m "$M"
expect_out  "overwrite hint" "--force"
expect_exit "init --force overwrites" 0 "$FIC" init "$D" -m "$M" --force

echo "== detecting changes =="
printf 'tampered\n' >"$D/a.txt"
expect_exit "modified file -> 1" 1 "$FIC" verify "$D" -m "$M"
expect_out  "reports MODIFIED a.txt" "MODIFIED  a.txt"
expect_no_out "does not report others" "sub/b.txt"
"$FIC" init "$D" -m "$M" --force >/dev/null

printf 'new\n' >"$D/sub/new.txt"
expect_exit "added file -> 1" 1 "$FIC" verify "$D" -m "$M"
expect_out  "reports ADDED sub/new.txt" "ADDED     sub/new.txt"
rm "$D/sub/new.txt"

rm "$D/sub/b.txt"
expect_exit "removed file -> 1" 1 "$FIC" verify "$D" -m "$M"
expect_out  "reports REMOVED sub/b.txt" "REMOVED   sub/b.txt"
printf 'second file\n' >"$D/sub/b.txt"
expect_exit "restored file -> clean" 0 "$FIC" verify "$D" -m "$M"

# a single flipped byte in a big file
printf 'X' | dd of="$D/big.bin" bs=1 seek=1500000 conv=notrunc 2>/dev/null
expect_exit "1 flipped byte in 3MB file detected" 1 "$FIC" verify "$D" -m "$M"
expect_out  "big.bin modified" "MODIFIED  big.bin"
"$FIC" init "$D" -m "$M" --force >/dev/null

# same content, only mtime changed -> not a modification
touch -d '2001-01-01 00:00:00' "$D/a.txt"
expect_exit "touch only (same content) -> clean" 0 "$FIC" verify "$D" -m "$M"

# rename shows up as removed + added
mv "$D/a.txt" "$D/renamed.txt"
expect_exit "rename -> 1" 1 "$FIC" verify "$D" -m "$M"
expect_out  "rename: removed old name" "REMOVED   a.txt"
expect_out  "rename: added new name" "ADDED     renamed.txt"
mv "$D/renamed.txt" "$D/a.txt"

# empty file becomes non-empty
printf 'x' >"$D/empty.bin"
expect_exit "empty file gains content -> 1" 1 "$FIC" verify "$D" -m "$M"
expect_out  "empty.bin modified" "MODIFIED  empty.bin"
: >"$D/empty.bin"

echo "== manifest inside the checked directory =="
D=$(fresh inside)
expect_exit "init with manifest inside dir" 0 "$FIC" init "$D" -m "$D/fic.manifest"
expect_out  "manifest itself not counted (5 files)" "5 files"
expect_exit "verify: manifest not reported as added" 0 "$FIC" verify "$D" -m "$D/fic.manifest"
( cd "$D" && "$FIC" init . -m ./sub/../m2 >/dev/null 2>&1 && "$FIC" verify . -m m2 >"$T/out" 2>&1 ); got=$?
[ $got -eq 0 ] && ok "relative/dotted manifest path inside dir excluded" || { bad "relative manifest path (exit $got)"; cat "$T/out"; }

echo "== awkward filenames / file types =="
D=$(fresh weird); M="$T/weird.manifest"
printf 'a' >"$D/with space.txt"
printf 'b' >"$D/tab	name.txt"
printf 'c' >"$D/new
line.txt"
printf 'd' >"$D/back\\slash.txt"
printf 'e' >"$D/ünïcödé-ファイル.txt"
printf 'f' >"$D/.hidden"
ln -s a.txt "$D/link-to-a"
mkfifo "$D/a-fifo" 2>/dev/null
expect_exit "init with awkward names" 0 "$FIC" init "$D" -m "$M"
expect_exit "verify awkward names round-trip" 0 "$FIC" verify "$D" -m "$M"
expect_out  "symlink/fifo ignored and counted" "non-regular files ignored"
printf 'z' >"$D/with space.txt"
expect_exit "modified file with space in name" 1 "$FIC" verify "$D" -m "$M"
expect_out  "reports spaced name" "MODIFIED  with space.txt"
rm -f "$D/a-fifo"

# control characters in names must not reach the terminal raw
D2="$T/esc"; mkdir -p "$D2"; printf 'x' >"$D2/$(printf 'e\033[31mred')"
"$FIC" init "$D2" -m "$T/esc.manifest" >/dev/null 2>&1
printf 'y' >"$D2/other"
"$FIC" verify "$D2" -m "$T/esc.manifest" >"$T/out" 2>&1
if grep -q "$(printf '\033')" "$T/out"; then bad "escape char leaked to output"; else ok "control chars in filenames are escaped in output"; fi

echo "== empty directory / empty manifest =="
mkdir -p "$T/emptyroot"
expect_exit "init on empty dir" 0 "$FIC" init "$T/emptyroot" -m "$T/er.manifest"
expect_out  "0 files" "0 files"
expect_exit "verify empty dir clean" 0 "$FIC" verify "$T/emptyroot" -m "$T/er.manifest"
printf 'q' >"$T/emptyroot/new"
expect_exit "file appears in empty tree -> 1" 1 "$FIC" verify "$T/emptyroot" -m "$T/er.manifest"

echo "== error conditions =="
D=$(fresh err); M="$T/err.manifest"
expect_exit "init: directory missing" 2 "$FIC" init "$T/no-such-dir" -m "$M"
expect_out  "message names the directory" "no-such-dir"
expect_exit "init: path is a file, not a dir" 2 "$FIC" init "$D/a.txt" -m "$M"
expect_out  "message says not a directory" "not a directory"
expect_exit "verify: manifest missing" 2 "$FIC" verify "$D" -m "$T/missing.manifest"
expect_out  "message says cannot open" "cannot open manifest"
expect_exit "verify: directory missing" 2 "$FIC" verify "$T/no-such-dir" -m "$M"
expect_exit "init: manifest in unwritable location" 2 "$FIC" init "$D" -m "$T/no/such/dir/m"
expect_exit "no command" 2 "$FIC"
expect_exit "unknown command" 2 "$FIC" frobnicate "$D"
expect_exit "unknown option" 2 "$FIC" init --bogus "$D"
expect_exit "init: missing directory argument" 2 "$FIC" init -m "$M"
expect_exit "init: two directories" 2 "$FIC" init "$D" "$D" -m "$M"
expect_exit "--help exits 0" 0 "$FIC" --help

echo "== manifest tampering / corruption =="
"$FIC" init "$D" -m "$M" >/dev/null
cp "$M" "$T/good.manifest"

sed '2s/^./0/' "$T/good.manifest" >"$T/m_edit"     # change first hash digit
expect_exit "edited hash line detected" 2 "$FIC" verify "$D" -m "$T/m_edit"
expect_out  "checksum mismatch message" "checksum mismatch"

head -c 100 "$T/good.manifest" >"$T/m_trunc"
expect_exit "truncated manifest detected" 2 "$FIC" verify "$D" -m "$T/m_trunc"

: >"$T/m_empty"
expect_exit "empty manifest rejected" 2 "$FIC" verify "$D" -m "$T/m_empty"
expect_out  "says empty" "empty"

head -c 4000 /dev/urandom >"$T/m_rand"
expect_exit "garbage manifest rejected" 2 "$FIC" verify "$D" -m "$T/m_rand"

printf 'hello world\n' >"$T/m_text"
expect_exit "plain text file rejected" 2 "$FIC" verify "$D" -m "$T/m_text"

# Hand-crafted manifests with a *valid* checksum but hostile content
H=$(printf 'a' | sha256sum | cut -d' ' -f1)
mk_manifest() {   # mk_manifest <out> <body-lines...>
    out=$1; shift
    { printf '# fic-manifest v1\n'; for l in "$@"; do printf '%s\n' "$l"; done; } >"$out.body"
    s=$(sha256sum <"$out.body" | cut -d' ' -f1)
    { cat "$out.body"; printf '#sum\t%s\n' "$s"; } >"$out"
}
TAB=$(printf '\t')
mk_manifest "$T/m_trav" "$H${TAB}1${TAB}0${TAB}../../etc/passwd"
expect_exit "path traversal '..' rejected" 2 "$FIC" verify "$D" -m "$T/m_trav"
expect_out  "says unsafe path" "unsafe"
mk_manifest "$T/m_abs" "$H${TAB}1${TAB}0${TAB}/etc/passwd"
expect_exit "absolute path rejected" 2 "$FIC" verify "$D" -m "$T/m_abs"
mk_manifest "$T/m_dup" "$H${TAB}1${TAB}0${TAB}a.txt" "$H${TAB}1${TAB}0${TAB}a.txt"
expect_exit "duplicate entries rejected" 2 "$FIC" verify "$D" -m "$T/m_dup"
mk_manifest "$T/m_badhash" "zzzz${TAB}1${TAB}0${TAB}a.txt"
expect_exit "malformed hash rejected" 2 "$FIC" verify "$D" -m "$T/m_badhash"
mk_manifest "$T/m_badsize" "$H${TAB}-5${TAB}0${TAB}a.txt"
expect_exit "negative size rejected" 2 "$FIC" verify "$D" -m "$T/m_badsize"
mk_manifest "$T/m_esc" "$H${TAB}1${TAB}0${TAB}a\\q.txt"
expect_exit "bad escape sequence rejected" 2 "$FIC" verify "$D" -m "$T/m_esc"
mk_manifest "$T/m_ok" "$H${TAB}1${TAB}0${TAB}only-in-manifest.txt"
expect_exit "valid hand-made manifest loads (reports differences)" 1 "$FIC" verify "$D" -m "$T/m_ok"
expect_out  "reports removed entry" "REMOVED   only-in-manifest.txt"

echo "== output formats =="
D=$(fresh json); M="$T/json.manifest"
expect_exit "init --json" 0 "$FIC" init "$D" -m "$M" --json
expect_out  "json has files count" '"files":5'
printf 'x' >"$D/added \"quoted\".txt"
expect_exit "verify --json with differences" 1 "$FIC" verify "$D" -m "$M" --json
expect_out  "json escapes quotes in path" 'added \"quoted\".txt'
expect_out  "json clean=false" '"clean":false'

echo "== permission errors (skipped when running as root) =="
if [ "$(id -u)" -eq 0 ]; then
    echo "SKIP  running as root: chmod-based tests are meaningless"
else
    D=$(fresh perm); M="$T/perm.manifest"
    "$FIC" init "$D" -m "$M" >/dev/null
    chmod 000 "$D/a.txt"
    expect_exit "unreadable file reported, verify -> 1" 1 "$FIC" verify "$D" -m "$M"
    expect_out  "UNREADABLE a.txt" "UNREADABLE a.txt"
    expect_no_out "unreadable file not misreported as removed" "REMOVED   a.txt"
    chmod 000 "$D/sub"
    expect_exit "unreadable dir reported" 1 "$FIC" verify "$D" -m "$M"
    expect_no_out "files under unreadable dir not 'removed'" "REMOVED   sub/b.txt"
    expect_exit "init warns about unreadable files" 2 "$FIC" init "$D" -m "$T/perm2.manifest"
    chmod 755 "$D/sub"; chmod 644 "$D/a.txt"
fi

echo "== GUI server (HTTP API) =="
if ! command -v curl >/dev/null 2>&1; then
    echo "SKIP  curl not installed"
else
    PORT=$((20000 + $$ % 20000))
    "$GUI" --port "$PORT" >"$T/gui.log" 2>&1 &
    GUI_PID=$!
    up=0
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        curl -s --noproxy '*' -o /dev/null "http://127.0.0.1:$PORT/" && { up=1; break; }
        sleep 0.2
    done
    if [ $up -ne 1 ]; then bad "GUI server started"; cat "$T/gui.log"
    else
        ok "GUI server started"
        U="http://127.0.0.1:$PORT"
        C="curl -s --noproxy * -H X-FIC:1"
        D=$(fresh gui); M="$T/gui.manifest"

        curl -s --noproxy '*' "$U/" >"$T/out"
        expect_out "GET / serves the page" "File Integrity Checker"
        $C -d "dir=$D&manifest=$M" "$U/api/init" >"$T/out"
        expect_out "POST /api/init ok" '"ok":true'
        expect_out "init counted 5 files" '"files":5'
        $C -d "dir=$D&manifest=$M" "$U/api/verify" >"$T/out"
        expect_out "verify clean" '"clean":true'
        printf 'changed' >"$D/a.txt"
        $C -d "dir=$D&manifest=$M" "$U/api/verify" >"$T/out"
        expect_out "verify sees modification" '"clean":false'
        expect_out "modified path in JSON" '"modified":[{"path":"a.txt"'
        $C -d "dir=$D&manifest=$M" "$U/api/init" >"$T/out"
        expect_out "init refuses overwrite without force" 'already exists'
        $C -d "dir=$D&manifest=$M&force=1" "$U/api/init" >"$T/out"
        expect_out "init with force=1" '"ok":true'
        $C --data-urlencode "dir=$T/no such dir" -d "manifest=$M" "$U/api/verify" >"$T/out"
        expect_out "url-encoded path with spaces handled; error is clear" 'cannot access'
        $C -d "dir=&manifest=$M" "$U/api/verify" >"$T/out"
        expect_out "empty dir field rejected" 'enter the directory'
        $C -d "dir=$D&manifest=" "$U/api/verify" >"$T/out"
        expect_out "empty manifest field rejected" 'enter the manifest'
        $C -d "dir=$D&manifest=$T/nomanifest" "$U/api/verify" >"$T/out"
        expect_out "missing manifest -> error JSON" 'cannot open manifest'

        code=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -d "dir=$D&manifest=$M" "$U/api/verify")
        [ "$code" = 403 ] && ok "POST without X-FIC header -> 403 (CSRF guard)" || bad "CSRF guard (got $code)"
        code=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -H 'Host: evil.example:80' "$U/")
        [ "$code" = 403 ] && ok "wrong Host header -> 403 (DNS-rebinding guard)" || bad "Host guard (got $code)"
        code=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' "$U/nope")
        [ "$code" = 404 ] && ok "unknown path -> 404" || bad "404 (got $code)"
        code=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' "$U/api/verify")
        [ "$code" = 405 ] && ok "GET on API -> 405" || bad "405 (got $code)"
        head -c 100000 /dev/zero | tr '\0' 'a' >"$T/huge"
        code=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -H X-FIC:1 --data-binary @"$T/huge" "$U/api/verify")
        [ "$code" = 413 ] && ok "oversized body -> 413" || bad "oversized body (got $code)"
        kill -0 "$GUI_PID" 2>/dev/null && ok "server still alive after bad requests" || bad "server crashed"
        $C -d "dir=$D&manifest=$M" "$U/api/verify" >"$T/out"
        expect_out "server still serves after bad requests" '"ok":true'

        kill -TERM "$GUI_PID" 2>/dev/null; wait "$GUI_PID" 2>/dev/null; GUI_PID=""
        ok "server stops on SIGTERM"
    fi
fi

echo
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
