#!/usr/bin/env bash
set -euo pipefail

tag="${1:?usage: prepare-aur-package.sh TAG MODE WORK_DIR}"
mode="${2:?missing AUR mode}"
work_dir="${3:?missing work directory}"
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ||
      ( "$mode" != check && "$mode" != publish ) ]]; then
    echo "Expected a stable tag and either check or publish mode" >&2
    exit 1
fi
version="${tag#v}"

git clone --branch master --single-branch https://aur.archlinux.org/graftcp.git "$work_dir/pkg"
cd -- "$work_dir/pkg"
base_commit="$(git rev-parse HEAD)"
current_version="$(awk '$1 == "pkgver" && $2 == "=" {print $3; exit}' .SRCINFO)"
if [[ -z "$current_version" ]]; then
    echo "Missing pkgver in the AUR .SRCINFO" >&2
    exit 1
fi
if [[ "$mode" == publish ]] && (( $(vercmp "$version" "$current_version") <= 0 )); then
    echo "AUR version $current_version already covers $version"
    exit 0
fi

# Only update the stable source-archive recipe with a single SHA-256 checksum.
archive="graftcp-${version}.tar.gz"
source_url="https://github.com/hmgle/graftcp/archive/${tag}.tar.gz"
for field in pkgver pkgrel sha256sums; do
    if [[ "$(grep -c "^${field}=" PKGBUILD)" != 1 ]]; then
        echo "Expected one $field assignment in PKGBUILD" >&2
        exit 1
    fi
done
grep -Eq "^sha256sums=\('[a-f0-9]{64}'\)$" PKGBUILD
curl --fail --silent --show-error --location --retry 3 --output "$archive" "$source_url"
checksum="$(sha256sum "$archive" | cut -d ' ' -f 1)"
sed -i -e "s/^pkgver=.*/pkgver=$version/" -e 's/^pkgrel=.*/pkgrel=1/' \
    -e "s/^sha256sums=.*/sha256sums=('$checksum')/" PKGBUILD
makepkg --printsrcinfo > .SRCINFO
if [[ "$(awk '$1 == "source" && $2 == "=" {print $3}' .SRCINFO)" != "$archive::$source_url" ]]; then
    echo "Unexpected source list in the AUR recipe" >&2
    exit 1
fi

makepkg --cleanbuild --noconfirm
if [[ "$mode" == publish ]]; then
    mkdir -- "$work_dir/update"
    cp -- PKGBUILD .SRCINFO "$work_dir/update/"
    printf '%s\n' "$base_commit" > "$work_dir/update/base-commit"
fi
