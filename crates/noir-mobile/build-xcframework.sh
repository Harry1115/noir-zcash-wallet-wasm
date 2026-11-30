#!/usr/bin/env bash
# 构建 NoirCore.xcframework 与 Swift 绑定。产物在 dist/ 下。
set -euo pipefail
cd "$(dirname "$0")"

# 与工程的最低系统版本保持一致(Rust 与其中的 C 代码都按此编译,避免在旧系统上出现符号/指令不兼容)
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.6}"

TARGETS=(aarch64-apple-ios aarch64-apple-ios-sim)
LIB=libnoir_core.a
OUT=dist
GEN=$OUT/generated

rm -rf "$OUT"; mkdir -p "$GEN"

for t in "${TARGETS[@]}"; do
  cargo build --release --lib --target "$t"
done

# 从编译产物读取元数据生成 Swift 绑定
cargo run --release --features bindgen --bin uniffi-bindgen -- generate \
  --library "target/aarch64-apple-ios/release/$LIB" \
  --language swift --out-dir "$GEN"

# 头文件目录:uniffi 生成的 modulemap 需重命名为 module.modulemap
HDR=$OUT/headers; mkdir -p "$HDR"
cp "$GEN"/*.h "$HDR"/
cp "$GEN"/*.modulemap "$HDR/module.modulemap"

xcodebuild -create-xcframework \
  -library "target/aarch64-apple-ios/release/$LIB" -headers "$HDR" \
  -library "target/aarch64-apple-ios-sim/release/$LIB" -headers "$HDR" \
  -output "$OUT/NoirCore.xcframework"

mkdir -p "$OUT/Swift"; cp "$GEN"/*.swift "$OUT/Swift/"
echo "完成:$OUT/NoirCore.xcframework 与 $OUT/Swift/"
