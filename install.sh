#!/bin/sh
# Installs the latest `bebox` CLI release.
#
#   curl -fsSL https://raw.githubusercontent.com/j4crev/bebox/main/install.sh | sh
#
# Options (environment variables):
#   BEBOX_VERSION      a release tag such as v0.1.0 (default: latest)
#   BEBOX_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
#   BEBOX_VERIFY       whether to check the release's build attestation,
#                      which needs the GitHub CLI (`gh`), signed in:
#                      "auto" (the default) checks when `gh` can, 1 always
#                      checks and fails without `gh`, 0 never checks
#
# The checksum below guards against a broken download. It comes from the
# same release as the archive, so it can't tell whether the release itself
# was tampered with; the attestation can.
set -eu

repo="j4crev/bebox"
version="${BEBOX_VERSION:-latest}"
install_dir="${BEBOX_INSTALL_DIR:-$HOME/.local/bin}"

os=$(uname -s)
arch=$(uname -m)
case "$os" in
  Linux) os_part="unknown-linux-musl" ;;
  Darwin) os_part="apple-darwin" ;;
  *) echo "bebox: unsupported OS: $os (build from source: cargo install --git https://github.com/${repo} bebox)" >&2; exit 1 ;;
esac
case "$arch" in
  x86_64 | amd64) arch_part="x86_64" ;;
  arm64 | aarch64) arch_part="aarch64" ;;
  *) echo "bebox: unsupported architecture: $arch (build from source: cargo install --git https://github.com/${repo} bebox)" >&2; exit 1 ;;
esac
target="${arch_part}-${os_part}"
asset="bebox-${target}.tar.gz"

if [ "$version" = "latest" ]; then
  base="https://github.com/${repo}/releases/latest/download"
else
  base="https://github.com/${repo}/releases/download/${version}"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "bebox: downloading ${asset} (${version})"
curl -fsSL "${base}/${asset}" -o "${tmp}/${asset}"
curl -fsSL "${base}/${asset}.sha256" -o "${tmp}/${asset}.sha256"

expected=$(cut -d ' ' -f 1 "${tmp}/${asset}.sha256")
# macOS has `shasum` where Linux has `sha256sum`.
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "${tmp}/${asset}" | cut -d ' ' -f 1)
else
  actual=$(shasum -a 256 "${tmp}/${asset}" | cut -d ' ' -f 1)
fi
if [ "$expected" != "$actual" ]; then
  echo "bebox: checksum mismatch for ${asset}" >&2
  exit 1
fi

verify="${BEBOX_VERIFY:-auto}"
if [ "$verify" = "auto" ]; then
  if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    verify=1
  else
    verify=0
    echo "bebox: not checking the build attestation (it needs the GitHub CLI, signed in); set BEBOX_VERIFY=1 to require it"
  fi
fi

if [ "$verify" = "1" ]; then
  if ! command -v gh >/dev/null 2>&1; then
    echo "bebox: BEBOX_VERIFY=1 needs the GitHub CLI (https://cli.github.com)" >&2
    exit 1
  fi
  echo "bebox: verifying the build attestation"
  if ! gh attestation verify "${tmp}/${asset}" --repo "$repo" >/dev/null; then
    echo "bebox: ${asset} has no valid build attestation from ${repo}" >&2
    exit 1
  fi
fi

tar -xzf "${tmp}/${asset}" -C "$tmp"
mkdir -p "$install_dir"
install -m 755 "${tmp}/bebox" "${install_dir}/bebox"
echo "bebox: installed to ${install_dir}/bebox"

case ":$PATH:" in
  *":${install_dir}:"*) ;;
  *) echo "bebox: add ${install_dir} to your PATH" ;;
esac
"${install_dir}/bebox" --version
