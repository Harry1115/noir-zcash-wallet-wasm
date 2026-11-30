# noir-core（移动端绑定层）

iOS 签名器的 Rust 核心，通过 UniFFI 暴露给 Swift。**它不实现协议**：信封、DKG 分轮、Noise、签名会话、
分片备份、交易准入与审核都在同一仓库的共享 crate 里，这里只做 FFI 映射与平台能力（Keychain 之外的
内存加固、加密备份文件、UR 动态二维码）。

| 依赖 | 提供什么 |
| --- | --- |
| `../frost-vault-core` | 信封编解码、DKG 分轮（round 2 用 Noise KK）、签名会话状态机、分片备份、会话标记 |
| `../pczt-signer-core` | 准入（V6/Ironwood-only）、sighash 重算、`rk` 校验、真实花费集合、输出审查 |
| `../vault-keyset` | `ak + qsk` → FVK / 地址 / 指纹 |
| `../../librustzcash/*` | 通过 `[patch.crates-io]` 与仓库其余部分同源 |

## 构建

```sh
# 两个产物由同一次编译生成：静态库（→ xcframework）与 Swift 绑定
./build-xcframework.sh          # 输出 dist/NoirCore.xcframework 与 dist/Swift/noir_core.swift
```

要求 macOS + Xcode。Rust 工具链由 `rust-toolchain.toml` 固定（1.90.0），**不要**改用仓库根目录的
nightly：本 crate 走的是 UniFFI 的 unwind 路径，与 wasm 的构建配置无关。

## 测试

```sh
# macOS
cargo test --release
# Linux CI（仓库根的 .cargo/config.toml 默认目标是 wasm32，必须显式指定）
cargo test --release --target x86_64-unknown-linux-gnu
```

## 三条不能改的约束

1. **`panic` 不能是 `abort`。** UniFFI 靠 unwind 把 Rust panic 转成 Swift 错误；`panic = "abort"` 会让
   进程直接死掉而不是抛错。见 `Cargo.toml` 的 `[profile.release]`。
2. **清零分配器只能在这个 crate 里。** `src/zeroizing_alloc.rs` 注册的是全局分配器；如果它出现在
   wasm 依赖的公共 crate 里，浏览器包也会被换掉分配器。这个 crate 不在任何 wasm 目标的依赖图里。
3. **`.cargo/config.toml` 只覆盖 `build.target`。** 仓库根把默认目标设成 wasm32，这一层的覆盖让本目录
   的裸命令走 Apple 目标；显式 `--target` 仍然优先。

## 与共享 crate 的版本关系

本 crate 与上面四个 path 依赖以及 `librustzcash` 一起交付，跨端联调时两端必须锁同一个提交，否则
DKG round 2 会报 `unsupported DKG broadcast format`。改动共享 crate 后需要重新生成 `Cargo.lock`。

## 交接来源

源码来自 iOS 仓库的 `noir-core` @ `dd5c0e6`，按"原样迁移"的要求搬入，未改导出接口；唯一的行为变化是
`MaterialError::AlreadySigned` 新增了错误码 `already_signed`（共享 crate 比原来更严）。
