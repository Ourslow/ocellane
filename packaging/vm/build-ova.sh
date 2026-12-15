#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Nicolas Malok
# build-ova.sh — Construit l'image OVA de Ocellane (docs/vm.md)
#
# Part de l'image cloud officielle Ubuntu 24.04, y place le dépôt, Docker et
# l'assistant de premier démarrage, puis produit un fichier .ova importable
# dans un hyperviseur. L'image ne contient ni secret ni mot de passe : tout est
# créé au premier démarrage, sur la machine de l'utilisateur.
#
# Prérequis (machine de construction Linux) : qemu-utils, libguestfs-tools, curl, git, tar
# Usage :
#   packaging/vm/build-ova.sh                 # dist/ocellane-<version>.ova
#   packaging/vm/build-ova.sh --disk-gb 80    # taille du disque virtuel (défaut : 60)
#   packaging/vm/build-ova.sh --ref v2.2.0    # version du dépôt à embarquer (défaut : HEAD)
#   packaging/vm/build-ova.sh --ovf-only DISQUE.vmdk   # ne refait que l'enveloppe OVA autour d'un disque
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$ROOT/packaging/vm"
VERSION="$(cat "$ROOT/VERSION")"
NAME="ocellane-$VERSION"
OUT="${OUT:-$ROOT/dist}"
WORK="$OUT/.build"
DISK_GB=60
REF="HEAD"
CPUS=4
MEMORY_MB=16384
OVF_ONLY=""
BASE_URL="${BASE_URL:-https://cloud-images.ubuntu.com/noble/current}"
BASE_IMG="noble-server-cloudimg-amd64.img"

while [ $# -gt 0 ]; do
  case "$1" in
    --disk-gb)  DISK_GB="${2:?--disk-gb attend un nombre}"; shift ;;
    --ref)      REF="${2:?--ref attend une référence git}"; shift ;;
    --ovf-only) OVF_ONLY="${2:?--ovf-only attend un fichier .vmdk}"; shift ;;
    -h|--help)  sed -n '4,17p' "$0"; exit 0 ;;
    *) echo "Option inconnue : $1 (voir --help)" >&2; exit 2 ;;
  esac
  shift
done

need() { command -v "$1" >/dev/null || { echo "✗ $1 manquant (paquet $2)" >&2; exit 1; }; }
step() { printf '\n== %s ==\n' "$1"; }

mkdir -p "$OUT" "$WORK"
VMDK="$WORK/$NAME-disk1.vmdk"

if [ -z "$OVF_ONLY" ]; then
  need qemu-img qemu-utils; need virt-customize libguestfs-tools; need curl curl; need git git

  step "1/4 Image de base Ubuntu 24.04"
  if [ ! -f "$WORK/$BASE_IMG" ]; then
    curl -fL --retry 3 -o "$WORK/$BASE_IMG.part" "$BASE_URL/$BASE_IMG"
    expected="$(curl -fsSL "$BASE_URL/SHA256SUMS" | awk -v f="$BASE_IMG" '{n=$2; sub(/^\*/, "", n)} n==f {print $1}')"
    actual="$(sha256sum "$WORK/$BASE_IMG.part" | cut -d' ' -f1)"
    [ -n "$expected" ] && [ "$expected" = "$actual" ] || { echo "✗ empreinte de l'image de base incorrecte" >&2; exit 1; }
    mv "$WORK/$BASE_IMG.part" "$WORK/$BASE_IMG"
  fi
  cp "$WORK/$BASE_IMG" "$WORK/$NAME.qcow2"
  qemu-img resize "$WORK/$NAME.qcow2" "${DISK_GB}G"

  step "2/4 Dépôt à embarquer ($REF)"
  git -C "$ROOT" archive --format=tar.gz -o "$WORK/src.tgz" "$REF"

  step "3/4 Préparation du système"
  # Compte « ocellane » verrouillé : son mot de passe est fixé par l'assistant.
  # cloud-init est neutralisé : aucune source de données n'est attendue au démarrage.
  virt-customize -a "$WORK/$NAME.qcow2" \
    --hostname ocellane \
    --run-command 'growpart /dev/sda 1 && resize2fs /dev/sda1 || true' \
    --run-command 'useradd -m -s /bin/bash ocellane && passwd -l ocellane' \
    --mkdir /opt/ocellane \
    --upload "$WORK/src.tgz:/tmp/src.tgz" \
    --run-command 'tar -xzf /tmp/src.tgz -C /opt/ocellane && rm /tmp/src.tgz && chown -R ocellane: /opt/ocellane' \
    --install python3,python3-venv,python3-pip,curl,git,make,openssl,ca-certificates \
    --run-command 'curl -fsSL https://get.docker.com | sh && usermod -aG docker,sudo ocellane' \
    --copy-in "$HERE/firstboot/ocellane-firstboot.service:/etc/systemd/system" \
    --copy-in "$HERE/firstboot/ocellane-hostkeys.service:/etc/systemd/system" \
    --run-command 'systemctl enable ocellane-firstboot.service ocellane-hostkeys.service docker.service' \
    --run-command 'u=/opt/ocellane/pro/firstboot/ocellane-unattended.service; if [ -f "$u" ]; then cp "$u" /etc/systemd/system/ && systemctl enable ocellane-unattended.service; fi' \
    --write '/etc/sysctl.d/99-ocellane.conf:vm.max_map_count=262144' \
    --touch /etc/cloud/cloud-init.disabled \
    --copy-in "$HERE/60-ocellane.yaml:/etc/netplan" \
    --run-command 'chmod 600 /etc/netplan/60-ocellane.yaml' \
    --run-command 'rm -f /etc/ssh/ssh_host_*' \
    --run-command 'apt-get clean && truncate -s 0 /etc/machine-id' \
    --run-command 'fstrim -av || true'

  step "4/4 Disque VMDK et enveloppe OVA"
  qemu-img convert -O vmdk -o subformat=streamOptimized,compat6 "$WORK/$NAME.qcow2" "$VMDK"
  rm -f "${WORK:?}/${NAME:?}.qcow2"
else
  VMDK="$OVF_ONLY"
  step "Enveloppe OVA autour de $VMDK"
fi

[ -f "$VMDK" ] || { echo "✗ disque introuvable : $VMDK" >&2; exit 1; }
DISK_FILE="$NAME-disk1.vmdk"
PKG="$(mktemp -d "$WORK/pkg.XXXXXX")"
cp "$VMDK" "$PKG/$DISK_FILE"
DISK_SIZE="$(stat -c %s "$PKG/$DISK_FILE")"
CAPACITY=$((DISK_GB * 1024 * 1024 * 1024))
if command -v qemu-img >/dev/null; then
  CAPACITY="$(qemu-img info --output=json "$PKG/$DISK_FILE" | python3 -c 'import json,sys; print(json.load(sys.stdin)["virtual-size"])')"
fi
sed -e "s/@NAME@/$NAME/g" -e "s/@VERSION@/$VERSION/g" -e "s/@DISK_FILE@/$DISK_FILE/g" \
    -e "s/@DISK_SIZE@/$DISK_SIZE/g" -e "s/@CAPACITY@/$CAPACITY/g" \
    -e "s/@CPUS@/$CPUS/g" -e "s/@MEMORY_MB@/$MEMORY_MB/g" \
    "$HERE/ocellane.ovf.in" > "$PKG/$NAME.ovf"
( cd "$PKG" && for f in "$NAME.ovf" "$DISK_FILE"; do printf 'SHA256(%s)= %s\n' "$f" "$(sha256sum "$f" | cut -d' ' -f1)"; done > "$NAME.mf" )
# Ordre imposé par le format : descripteur, manifeste, disque
tar -C "$PKG" --format=ustar -cf "$OUT/$NAME.ova" "$NAME.ovf" "$NAME.mf" "$DISK_FILE"
( cd "$OUT" && sha256sum "$NAME.ova" > "$NAME.ova.sha256" )
rm -r "${PKG:?}"
echo "✓ $OUT/$NAME.ova ($(du -h "$OUT/$NAME.ova" | cut -f1)) · empreinte dans $NAME.ova.sha256"
