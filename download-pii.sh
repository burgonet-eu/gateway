#!/bin/sh
# Copyright (c) 2025 Sébastien Campion, FOSS4
# SPDX-License-Identifier: AGPL-3.0-or-later

# Downloads what the gateway needs to detect personal data, about 370 MB: ONNX Runtime, from
# Microsoft (MIT), and the model of bardsai (Apache 2.0). See docs/pii-protection.md
#
#   ./download-pii.sh <directory>
set -eu

[ $# -eq 1 ] || { echo "Usage: $0 <directory>" >&2; exit 2; }

runtime=1.32.0
model=https://huggingface.co/bardsai/eu-pii-anonimization-multilang-v3/resolve/091984b5fbce4c161abc4776ed0f4e3206e1b374

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        platform=linux-x64 library=libonnxruntime.so
        checksum=bb169b7e374731730d2ae406fb39de7be4b315f413a9132efe896261c31bb503 ;;
    Linux-aarch64)
        platform=linux-aarch64 library=libonnxruntime.so
        checksum=81a46251dd90da4122f4b9ceb4433f836fbc79ee1eddffca7c09033af81a1939 ;;
    Darwin-arm64)
        platform=osx-arm64 library=libonnxruntime.dylib
        checksum=8ddca23f532b9d4fbb279ba9b08dab6c0ac94fdc9aec2eb44a1db7049216c043 ;;
    *) echo "No ONNX Runtime for $(uname -sm)" >&2; exit 1 ;;
esac

mkdir -p "$1"
cd "$1"
temporary=$(mktemp -d ./download.XXXXXX)
trap 'rm -rf "$temporary"' EXIT
trap 'exit 1' HUP INT TERM

if command -v sha256sum >/dev/null; then sha256=sha256sum; else sha256="shasum -a 256"; fi

# download <file> <checksum> <url>
download() {
    echo "$1"
    # Each attempt continues the previous one.
    for attempt in 1 2 3 4 5; do
        curl -fsSL --proto '=https' --speed-limit 1000 --speed-time 30 -C - \
            -o "$temporary/$1" "$3" && break
        [ "$attempt" = 5 ] || sleep 3
    done
    echo "$2  $temporary/$1" | $sha256 -c - >/dev/null || { echo "$1: incomplete or wrong" >&2; exit 1; }
}

archive=onnxruntime-$platform-$runtime
download "$archive.tgz" "$checksum" \
    "https://github.com/microsoft/onnxruntime/releases/download/v$runtime/$archive.tgz"
download model.onnx 762c851fd948915cc40c5b226f0c8d19dd3a48064a171368fbc56ba97a8d1ce5 \
    "$model/onnx/model_quantized.onnx"
download tokenizer.json 609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f \
    "$model/tokenizer.json"
download config.json 9f34718817db63125b1dcd85b0b6923381ea7c443802675e81dd163d1f12b06c \
    "$model/config.json"
download MODEL.md ead7d00318c6b9712acf5dd947ad76620146cd93ab73cfb91298204381ee2e2d \
    "$model/README.md"

tar -xzf "$temporary/$archive.tgz" -C "$temporary"
# The library may be a link.
cp -L "$temporary/$archive/lib/$library" "$temporary/$library"
mv "$temporary/$archive/LICENSE" "$temporary/ONNXRUNTIME-LICENSE"
mv "$temporary/$archive/ThirdPartyNotices.txt" "$temporary/ONNXRUNTIME-NOTICES.txt"
for file in "$library" model.onnx tokenizer.json config.json MODEL.md ONNXRUNTIME-LICENSE \
    ONNXRUNTIME-NOTICES.txt; do
    chmod 644 "$temporary/$file"
    mv -f "$temporary/$file" "$file"
done
echo "Ready in $(pwd)"
