//! The one thing the relay reads in an invoice itself: how long it can be paid.

const ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// The signature and the checksum. The invoice came from the relay's own node, so nothing here checks them.
const TAIL: usize = 104 + 6;

fn number(words: &[u8]) -> Option<u64> {
    words.iter().try_fold(0_u64, |number, word| number.checked_mul(32)?.checked_add(u64::from(*word)))
}

/// The end of an invoice's own time, in Unix seconds.
pub fn payable_until(invoice: &str) -> Option<u64> {
    let (_, data) = invoice.rsplit_once('1')?;
    let word = |byte| ALPHABET.iter().position(|symbol| *symbol == byte).map(|word| word as u8);
    let words = data.bytes().map(word).collect::<Option<Vec<_>>>()?;
    let (created, mut fields) = words.get(..words.len().checked_sub(TAIL)?)?.split_at_checked(7)?;
    let mut expiry = None;
    while let [tag, high, low, rest @ ..] = fields {
        let (field, next) = rest.split_at_checked(usize::from(*high) << 5 | usize::from(*low))?;
        if ALPHABET[usize::from(*tag)] == b'x' && expiry.is_none() {
            expiry = Some(number(field)?);
        }
        fields = next;
    }
    fields.is_empty().then_some(number(created)?.checked_add(expiry.unwrap_or(3600))?)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// An invoice as far as its time goes.
    pub fn invoice(created: u64, lifetime: u64) -> String {
        let symbols = |number: u64, count: u32| -> String {
            let word = |place| ALPHABET[(number >> (5 * place) & 31) as usize];
            (0..count).rev().map(|place| char::from(word(place))).collect()
        };
        format!("lnbc1{}xqy{}{}", symbols(created, 7), symbols(lifetime, 4), "q".repeat(TAIL))
    }

    #[test]
    fn an_invoice_tells_its_own_time() {
        // Two examples of BOLT 11: one with an expiry of a minute, and one that leaves it to the default.
        let minute = "lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwz\
                      qfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8\
                      j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgp\
                      fna3rh";
        assert_eq!(payable_until(minute), Some(1_496_314_658 + 60));
        let default = "lnbc1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqq\
                       qsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdpl2pkx2ctnv5sxxmmwwd5kgetjypeh2ursdae8g6twvus8g6rfwv\
                       s8qun0dfjkxaq9qrsgq357wnc5r2ueh7ck6q93dj32dlqnls087fxdwk8qakdyafkq3yap9us6v52vjjsrvywa6\
                       rt52cm9r9zqt8r2t7mlcwspyetp5h2tztugp9lfyql";
        assert_eq!(payable_until(default), Some(1_496_314_658 + 3600));
        assert_eq!(payable_until(&invoice(1_800_000_000, 900)), Some(1_800_000_900));
        // A field that reaches into the signature, a symbol that is none, and nothing at all.
        let whole = invoice(1_800_000_000, 900);
        for bad in [whole.replacen("xqy", "x7y", 1), whole.replace('x', "b"), "lnbc1".into(), "".into()] {
            assert_eq!(payable_until(&bad), None, "{bad}");
        }
    }
}
