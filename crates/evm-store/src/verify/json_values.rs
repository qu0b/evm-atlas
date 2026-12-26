//! How many values a JSON text has, before a parser makes them.

use anyhow::{Result, bail};

/// Most values that a bundle can have, together with those in the ABI files among its sources.
///
/// A text of 16 MiB takes 16 MiB, but `{"":0}` takes 7 bytes in a list and more than 600 in memory.
/// This is about 20 times what bundles and ABIs of verified contracts need: at most 802 of 2,466, and
/// 6,716 of 4,006.
pub(crate) const MAX_JSON_VALUES: usize = 1 << 17;

/// Take the values of `json` from what is `left`, or fail if there are more.
///
/// Every value but the first comes after one of `{`, `[`, `,` and `:`. If the text is not valid JSON, the
/// count is still right for the part before the mistake, which is all that a parser reads.
pub(crate) fn charge_json_values(json: &[u8], left: &mut usize) -> Result<()> {
    let mut in_text = false;
    let mut bytes = json.iter();
    while let Some(byte) = bytes.next() {
        match byte {
            b'"' => in_text = !in_text,
            // The next byte does not end the text, even if it is a quote.
            b'\\' if in_text => {
                bytes.next();
            }
            b'{' | b'[' | b',' | b':' if !in_text => {
                let Some(rest) = left.checked_sub(1) else {
                    bail!("bundle has more than {MAX_JSON_VALUES} JSON values");
                };
                *left = rest;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How many values are charged for `json`.
    fn charged(json: &str) -> usize {
        let mut left = 100;
        charge_json_values(json.as_bytes(), &mut left).unwrap();
        100 - left
    }

    #[test]
    fn only_what_becomes_a_value_is_charged() {
        assert_eq!(charged("7"), 0);
        assert_eq!(charged("[1, [2], {}]"), 5);
        assert_eq!(charged(r#"{"a": 1, "b": [2]}"#), 5);
        // Sources are full of these, and are one value each.
        assert_eq!(charged(r#"{"a": "{[,:]}"}"#), 2);
        assert_eq!(charged(r#"["\",,,", ","]"#), 2);
        assert_eq!(charged(r#"["\\", 1, 2]"#), 3);
        assert_eq!(charged(r#"["\\\",", 1]"#), 2);
    }

    #[test]
    fn a_text_that_ends_anywhere_does_not_panic() {
        let json = r#"{"a\\\"": ["\u00e9", -1.5e3, {"b": null}]}"#;
        for end in 0..=json.len() {
            charged(&json[..end]);
        }
        for byte in 0..=u8::MAX {
            charge_json_values(&[b'"', byte], &mut 1).unwrap();
        }
    }

    #[test]
    fn several_texts_share_what_is_left() {
        let mut left = 5;
        charge_json_values(b"[1,2]", &mut left).unwrap();
        charge_json_values(b"[1,2,3]", &mut left).unwrap();
        assert_eq!(left, 0);
        charge_json_values(b"1", &mut left).unwrap();
        let err = charge_json_values(b"[]", &mut left).unwrap_err();
        assert!(err.to_string().contains("JSON values"), "{err}");
    }
}
