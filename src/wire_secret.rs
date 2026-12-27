use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

pub(crate) fn canonical_device_secret(value: &str) -> bool {
    value.len() == 43
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32 && URL_SAFE_NO_PAD.encode(bytes) == value)
}
