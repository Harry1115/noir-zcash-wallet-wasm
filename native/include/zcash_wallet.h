#ifndef ZCASH_WALLET_H
#define ZCASH_WALLET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t *ptr;
    size_t len;
} ZcashWalletBuffer;

/* The bytes are valid during the callback. Return 0 after storing a voting
 * checkpoint or accepting a wallet snapshot chunk. Revision 0 identifies a
 * wallet snapshot chunk.
 */
typedef int32_t (*ZcashWalletCheckpoint)(const uint8_t *bytes, size_t len,
                                        uint64_t revision, void *context);

uint32_t zcash_wallet_abi_version(void);

/* Pass 0 for wallet_open and for methods that do not use a wallet.
 * Open, call, and close each wallet on the same background thread.
 * A checkpoint runs synchronously on that thread and must not reenter the SDK.
 * Release every response with zcash_wallet_buffer_free.
 */
ZcashWalletBuffer zcash_wallet_call(uint64_t wallet, const uint8_t *json,
                                   size_t len, ZcashWalletCheckpoint checkpoint,
                                   void *context);
void zcash_wallet_buffer_free(ZcashWalletBuffer buffer);

#ifdef __cplusplus
}
#endif
#endif
