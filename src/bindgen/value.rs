#[cfg(not(all(feature = "native-sdk", not(target_arch = "wasm32"))))]
pub(crate) use {
    js_sys::Uint8Array as BindingBytes,
    serde_wasm_bindgen::{from_value, to_value},
    wasm_bindgen::JsValue as BindingValue,
};

#[cfg(all(feature = "native-sdk", not(target_arch = "wasm32")))]
pub(crate) use serde_json::{Value as BindingValue, from_value, to_value};
#[cfg(all(feature = "native-sdk", not(target_arch = "wasm32")))]
pub(crate) type BindingBytes = Vec<u8>;

pub(crate) fn is_absent(value: &BindingValue) -> bool {
    #[cfg(not(all(feature = "native-sdk", not(target_arch = "wasm32"))))]
    return value.is_null() || value.is_undefined();
    #[cfg(all(feature = "native-sdk", not(target_arch = "wasm32")))]
    value.is_null()
}
