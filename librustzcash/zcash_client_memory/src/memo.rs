//! Reading memos out of the wallet.
//!
//! A memo reaches the wallet as opaque bytes: ZIP 302 tags its leading byte, but nothing stops a
//! sender from writing a "text" memo whose body is not valid UTF-8. Both note tables therefore
//! store the memo exactly as it was received, as the sqlite backend does, and decoding belongs to
//! the reader - so an unreadable memo costs its text and nothing else.

use zcash_protocol::memo::{Memo, MemoBytes};

/// Returns the displayable text of a stored memo.
///
/// `None` covers memos that are not text and text memos whose body cannot be decoded.
pub(crate) fn memo_text(memo: &MemoBytes) -> Option<String> {
    match Memo::try_from(memo) {
        Ok(Memo::Text(text)) => Some(text.to_string()),
        _ => None,
    }
}
