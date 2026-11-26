package org.noirwallet.zcash;

public final class WalletSdk {
    static {
        System.loadLibrary("zcash_wallet_wasm");
        System.loadLibrary("zcash_wallet_jni");
    }

    private WalletSdk() {}

    public interface Checkpoint {
        // Return true after committing a voting checkpoint or accepting a wallet snapshot chunk.
        // A zero revision identifies a wallet snapshot chunk.
        boolean persist(byte[] snapshot, long revision);
    }

    public static native int abiVersion();

    // Call from the same background thread for the lifetime of the wallet.
    public static native byte[] call(long wallet, byte[] json, Checkpoint checkpoint);
}
