#!/usr/bin/env python3
"""Build a full wallet package for one target platform."""
import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
INCLUDE = ROOT / "native" / "include"
ANDROID = ROOT / "native" / "android"
LIBRARY = "zcash_wallet_wasm"


def run(*command, env=None):
    subprocess.run([str(part) for part in command], cwd=ROOT, env=env, check=True)


def cargo(target, target_dir, *, env=None, static=False):
    run("rustup", "target", "add", target)
    args = ["--locked", "--release", "--lib", "--no-default-features", "--features", "native-sdk",
            "--target", target, "--target-dir", target_dir]
    if static:
        run("cargo", "rustc", *args, "--crate-type", "staticlib", env=env)
    else:
        run("cargo", "build", *args, env=env)
    return target_dir / target / "release"


def apple_environment(sdk, deployment_var, minimum):
    env = os.environ.copy()
    env["SDKROOT"] = subprocess.check_output(
        ["xcrun", "--sdk", sdk, "--show-sdk-path"], text=True).strip()
    env[deployment_var] = env.get(deployment_var, minimum)
    return env


def build_macos(target_dir, output):
    env = apple_environment("macosx", "MACOSX_DEPLOYMENT_TARGET", "11.0")
    library = f"lib{LIBRARY}.dylib"
    slices = [cargo(f"{arch}-apple-darwin", target_dir, env=env) / library for arch in ("aarch64", "x86_64")]
    run("xcrun", "lipo", "-create", *slices, "-output", output / library)
    run("xcrun", "install_name_tool", "-id", f"@rpath/{library}", output / library)


def build_ios(target_dir, output):
    device = apple_environment("iphoneos", "IPHONEOS_DEPLOYMENT_TARGET", "15.0")
    sim = apple_environment("iphonesimulator", "IPHONEOS_DEPLOYMENT_TARGET", "15.0")
    library = f"lib{LIBRARY}.a"
    device_library = cargo("aarch64-apple-ios", target_dir, env=device, static=True) / library
    simulator_slices = [
        cargo(target, target_dir, env=sim, static=True) / library
        for target in ("aarch64-apple-ios-sim", "x86_64-apple-ios")
    ]
    simulator_library = output / library
    run("xcrun", "lipo", "-create", *simulator_slices, "-output", simulator_library)
    run("xcodebuild", "-create-xcframework", "-library", device_library, "-headers", INCLUDE,
        "-library", simulator_library, "-headers", INCLUDE, "-output", output / "ZcashWallet.xcframework")
    simulator_library.unlink()


def build_android(target_dir, output, api):
    ndk_home = os.environ.get("ANDROID_NDK_HOME") or os.environ.get("ANDROID_NDK_ROOT")
    if not ndk_home:
        raise SystemExit("Set ANDROID_NDK_HOME to the Android NDK installation (r28 or later).")
    host = {"Linux": "linux", "Darwin": "darwin", "Windows": "windows"}[platform.system()]
    bin_dir = Path(ndk_home).resolve() / "toolchains" / "llvm" / "prebuilt" / f"{host}-x86_64" / "bin"
    suffix = ".exe" if host == "windows" else ""
    clang = bin_dir / f"clang{suffix}"
    ar = bin_dir / f"llvm-ar{suffix}"
    if not clang.is_file():
        raise SystemExit(f"Android NDK compiler not found at {clang}")
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        classes = work / "classes"
        classes.mkdir()
        run("javac", "--release", "8", "-d", classes, ANDROID / "WalletSdk.java")
        run("jar", "cf", work / "classes.jar", "-C", classes, ".")
        aar = output / "zcash-wallet.aar"
        with zipfile.ZipFile(aar, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.write(work / "classes.jar", "classes.jar")
            archive.writestr(
                "AndroidManifest.xml",
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.noirwallet.zcash">'
                f'<uses-sdk android:minSdkVersion="{api}" />'
                '<uses-permission android:name="android.permission.INTERNET" /></manifest>',
            )
            archive.writestr("proguard.txt", "-keep class org.noirwallet.zcash.WalletSdk { *; }\n-keep class * implements org.noirwallet.zcash.WalletSdk$Checkpoint { public boolean persist(byte[], long); }\n")
            for target, abi in (("aarch64-linux-android", "arm64-v8a"), ("x86_64-linux-android", "x86_64")):
                clang_target = f"--target={target}{api}"
                alignment = "-Wl,-z,max-page-size=16384"
                env = os.environ.copy()
                target_suffix = target.replace("-", "_")
                env[f"CC_{target_suffix}"] = str(clang)
                env[f"AR_{target_suffix}"] = str(ar)
                env[f"CFLAGS_{target_suffix}"] = clang_target
                env[f"CARGO_TARGET_{target_suffix.upper()}_LINKER"] = str(clang)
                env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
                    [f"-Clink-arg={clang_target}", f"-Clink-arg={alignment}"])
                directory = cargo(target, target_dir, env=env)
                core = directory / f"lib{LIBRARY}.so"
                bridge = work / "libzcash_wallet_jni.so"
                run(clang, clang_target, alignment, "-shared", "-fPIC", "-I", INCLUDE,
                    ANDROID / "bridge.c", "-L", directory, f"-l{LIBRARY}",
                    "-Wl,-soname,libzcash_wallet_jni.so", "-Wl,--no-undefined", "-o", bridge)
                for library in (core, bridge):
                    archive.write(library, f"jni/{abi}/{library.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=("windows", "macos", "linux", "ios", "android"))
    parser.add_argument("--android-api", type=int, default=24, help="Android minimum API level (default: 24)")
    args = parser.parse_args()
    system = platform.system()
    expected = {"windows": "Windows", "linux": "Linux", "macos": "Darwin", "ios": "Darwin"}.get(args.platform)
    if expected and system != expected:
        parser.error(f"{args.platform} packages require a {expected} build host")
    if args.android_api < 24:
        parser.error("Android API must be at least 24")
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    destination = target_dir / "wallet-sdk" / args.platform
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        output = Path(temp)
        if args.platform == "macos":
            build_macos(target_dir, output)
        elif args.platform == "ios":
            build_ios(target_dir, output)
        elif args.platform == "android":
            build_android(target_dir, output, args.android_api)
        else:
            machine = platform.machine().lower()
            arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
            if arch not in ("x86_64", "aarch64"):
                parser.error(f"Unsupported build architecture {machine}")
            suffix = "pc-windows-msvc" if system == "Windows" else "unknown-linux-gnu"
            directory = cargo(f"{arch}-{suffix}", target_dir)
            names = (f"{LIBRARY}.dll", f"{LIBRARY}.dll.lib") if system == "Windows" else (f"lib{LIBRARY}.so",)
            for name in names:
                shutil.copy2(directory / name, output)
        if args.platform in ("windows", "linux", "macos"):
            shutil.copy2(INCLUDE / "zcash_wallet.h", output)
        destination.mkdir(exist_ok=True)
        for artifact in output.iterdir():
            existing = destination / artifact.name
            if existing.is_dir():
                shutil.rmtree(existing)
            shutil.move(artifact, existing)
    print(destination)


if __name__ == "__main__":
    main()
