#!/bin/bash
# Called only by CI, after source scripts/env.sh. No engine execution.
set -euo pipefail
export DEVELOPER_DIR=/Applications/Xcode_16.4.app/Contents/Developer
export MACOSX_DEPLOYMENT_TARGET=12.0 SOURCE_DATE_EPOCH=1700000000 ZERO_AR_DATE=1 LC_ALL=C
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ $(uname -m) == arm64 ]]
xcodebuild -version
root=$PWD
out=$root/.tmp/inputs
mkdir -p "$out"
build=$(mktemp -d "$root/.tmp/openvpn.XXXXXX")
cd "$build"
lock=$root/components/components.lock.json
read_pin() { /usr/bin/plutil -extract "openvpn.$1" raw "$lock"; }
fetch() {
    curl -fsSL --retry 3 "$(read_pin "${1}source")" -o "$2.tar.gz"
    echo "$(read_pin "${1}source_sha256")  $2.tar.gz" | shasum -a 256 -c -
    mkdir "$2"
    tar -xf "$2.tar.gz" --strip-components=1 -C "$2"
}
fetch openssl. ssl
fetch '' vpn
(
    cd ssl
    ./Configure darwin64-arm64-cc no-shared no-module no-dso no-tests no-autoload-config \
        --prefix=/var/empty -O2 -ffile-prefix-map=..=.
    make -j3 build_libs
) >ssl.log || { tail -60 ssl.log; exit 1; }
(
    cd vpn
    # OpenVPN would embed BYDLO's revision when detecting the enclosing checkout.
    export GIT_CEILING_DIRECTORIES="$build"
    export OPENSSL_CFLAGS=-I"$build/ssl/include"
    export OPENSSL_LIBS="$build/ssl/libssl.a $build/ssl/libcrypto.a"
    export CFLAGS="-O2 -ffile-prefix-map=$build=."
    export LDFLAGS="-Wl,-no_uuid"
    ./configure --disable-plugins --disable-plugin-auth-pam --disable-plugin-down-root \
        --disable-lzo --disable-lz4 --disable-dco --disable-dns-updown-by-default \
        --disable-debug --disable-port-share --disable-ntlm
    make -j3 -C src/compat
    make -j3 -C src/openvpn
) >vpn.log || { tail -60 vpn.log; exit 1; }
cp vpn/src/openvpn/openvpn openvpn
strip -x openvpn
codesign --force --sign - --timestamp=none openvpn
codesign --verify --strict openvpn
lipo openvpn -verify_arch arm64
otool -L openvpn | tee deps
awk 'NR > 1 && $1 !~ /^\/(usr\/lib|System\/Library)\// {exit 1} END {if(NR < 2) exit 1}' deps
cat vpn/COPYING vpn/COPYRIGHT.GPL >LICENSE.txt
cp ssl/LICENSE.txt LICENSE-OpenSSL
shasum -a 256 openvpn
/usr/bin/python3 - "$out" "$lock" <<'PY'
import hashlib, json, pathlib, sys, tarfile
dest = pathlib.Path(sys.argv[1]) / 'openvpn-macos-aarch64.tar.gz'
with dest.open('wb') as output:
    import gzip
    with gzip.GzipFile(filename='', mode='wb', fileobj=output, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.USTAR_FORMAT) as tar:
            for name in ['openvpn', 'LICENSE.txt', 'LICENSE-OpenSSL']:
                info = tarfile.TarInfo(name)
                info.size = pathlib.Path(name).stat().st_size
                info.mode = 0o755 if name == 'openvpn' else 0o644
                with open(name, 'rb') as f:
                    tar.addfile(info, f)
pin = json.loads(pathlib.Path(sys.argv[2]).read_text())['openvpn']['assets'].get('macos-aarch64')
digest = hashlib.sha256(dest.read_bytes()).hexdigest()
print(dest.name, dest.stat().st_size, digest)
if pin and (pin['sha256'] != digest or pin['size'] != dest.stat().st_size):
    sys.exit('OpenVPN package differs from the lock file')
PY
cp ssl.tar.gz "$out/openssl-source.tar.gz"
