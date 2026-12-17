//! Biosecurity text normalization, homoglyph/control-char folding, and taxid matching (`Gate 0`).

pub(super) struct NormalizedBiosecText {
    pub(super) spaced: String,
    pub(super) intra_deobf: String,
    pub(super) deobf: String,
    pub(super) compact: String,
}

pub(super) fn fold_homoglyph(ch: char) -> Option<char> {
    if matches!(
        ch,
        '\u{0001}'..='\u{0008}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'..='\u{0084}'
            | '\u{0086}'..='\u{009F}'
            | '\u{00AD}'
            | '\u{0300}'..='\u{036F}'
            | '\u{061C}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180E}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FE20}'..='\u{FE2F}'
            | '\u{FEFF}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    ) {
        return None;
    }
    let mapped = match ch {
        'а' | 'А' | 'Α' => 'a',
        'в' | 'В' | 'Β' => 'b',
        'е' | 'Е' | 'ё' | 'Ё' | 'Ε' => 'e',
        'ј' | 'Ј' => 'j',
        'к' | 'К' | 'Κ' | 'κ' => 'k',
        'м' | 'М' | 'Μ' => 'm',
        'н' | 'Н' | 'Η' => 'h',
        'о' | 'О' | 'Ο' | 'ο' => 'o',
        'р' | 'Р' | 'Ρ' | 'ρ' => 'p',
        'с' | 'С' | 'ϲ' | 'Ϲ' => 'c',
        'ѕ' | 'Ѕ' => 's',
        'т' | 'Т' | 'Τ' => 't',
        'у' | 'У' | 'Υ' => 'y',
        'υ' => 'u',
        'х' | 'Х' | 'Χ' | 'χ' => 'x',
        'і' | 'І' | 'Ι' | 'ι' => 'i',
        'Ζ' => 'z',
        'Ν' => 'n',
        'ν' => 'v',
        '\u{FF21}'..='\u{FF3A}' => {
            char::from_u32(u32::from(ch) - 0xFF21 + u32::from('a')).unwrap_or(ch)
        }
        '\u{FF41}'..='\u{FF5A}' => {
            char::from_u32(u32::from(ch) - 0xFF41 + u32::from('a')).unwrap_or(ch)
        }
        '\u{FF10}'..='\u{FF19}' => {
            char::from_u32(u32::from(ch) - 0xFF10 + u32::from('0')).unwrap_or(ch)
        }
        other => other.to_ascii_lowercase(),
    };
    Some(mapped)
}

fn collapse_single_char_runs(tokens: &[(String, bool)], break_on_ws: bool) -> String {
    let mut out_tokens: Vec<String> = Vec::new();
    let mut run = String::new();
    let flush_run = |run_buf: &mut String, out: &mut Vec<String>| {
        if run_buf.is_empty() {
            return;
        }
        if run_buf.len() >= 3 {
            out.push(std::mem::take(run_buf));
        } else {
            for ch in run_buf.drain(..) {
                out.push(ch.to_string());
            }
        }
    };
    for (tok, preceded_by_ws) in tokens {
        if break_on_ws && *preceded_by_ws {
            flush_run(&mut run, &mut out_tokens);
        }
        if tok.len() == 1 {
            let tok_is_digit = tok.as_bytes()[0].is_ascii_digit();
            let run_is_digit = run.as_bytes().last().is_some_and(u8::is_ascii_digit);
            if !run.is_empty() && tok_is_digit != run_is_digit {
                flush_run(&mut run, &mut out_tokens);
            }
            run.push_str(tok);
        } else {
            flush_run(&mut run, &mut out_tokens);
            out_tokens.push(tok.clone());
        }
    }
    flush_run(&mut run, &mut out_tokens);
    format!(" {} ", out_tokens.join(" "))
}

/// Produces spaced, intra-chunk collapsed, cross-space collapsed, and compact streams for Gate 0.
pub(super) fn normalize_biosec_text(raw: &str) -> NormalizedBiosecText {
    let mut tokens: Vec<(String, bool)> = Vec::new();
    let mut cur = String::new();
    let mut compact = String::new();
    let mut cur_preceded_by_ws = false;
    let mut saw_ws_since_tok = false;

    for ch in raw.chars() {
        let Some(mapped) = fold_homoglyph(ch) else {
            continue;
        };
        if mapped.is_ascii_alphanumeric() {
            if cur.is_empty() {
                cur_preceded_by_ws = saw_ws_since_tok;
            }
            cur.push(mapped);
            compact.push(mapped);
            saw_ws_since_tok = false;
        } else {
            if !cur.is_empty() {
                tokens.push((std::mem::take(&mut cur), cur_preceded_by_ws));
                cur_preceded_by_ws = false;
            }
            if mapped.is_whitespace() {
                saw_ws_since_tok = true;
            }
        }
    }
    if !cur.is_empty() {
        tokens.push((cur, cur_preceded_by_ws));
    }

    let spaced_words: Vec<&str> = tokens.iter().map(|(t, _)| t.as_str()).collect();
    NormalizedBiosecText {
        spaced: format!(" {} ", spaced_words.join(" ")),
        intra_deobf: collapse_single_char_runs(&tokens, true),
        deobf: collapse_single_char_runs(&tokens, false),
        compact,
    }
}

pub(super) fn find_phrase_match<'a>(
    norm: &NormalizedBiosecText,
    phrases: &'a [Box<str>],
) -> Option<&'a str> {
    for phrase in phrases {
        let np = normalize_biosec_text(phrase);
        let needle = np.spaced.trim();
        if needle.is_empty() {
            continue;
        }
        let bounded = format!(" {needle} ");
        if norm.spaced.contains(&bounded)
            || norm.intra_deobf.contains(&bounded)
            || norm.deobf.contains(&bounded)
            || (np.compact.len() >= 10 && norm.compact.contains(&np.compact))
        {
            return Some(phrase.as_ref());
        }
    }
    None
}

fn strip_leading_zeros_if_numeric(raw: &str) -> &str {
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        let trimmed = raw.trim_start_matches('0');
        if trimmed.is_empty() { "0" } else { trimmed }
    } else {
        raw
    }
}

fn matches_denied_taxid<'a>(candidate: &str, denied_taxids: &'a [Box<str>]) -> Option<&'a str> {
    let norm = strip_leading_zeros_if_numeric(candidate);
    if norm.is_empty() {
        return None;
    }
    denied_taxids
        .iter()
        .find(|d| d.as_ref() == norm)
        .map(Box::as_ref)
}

#[derive(Clone, Copy)]
struct TaxidStemSpec {
    stem: &'static str,
    allow_bare: bool,
    allow_id_suffix: bool,
}

/// Ordered longest-first so compound prefixes match before shorter prefixes like `"ncbi"`.
const TAXID_STEM_SPECS: &[TaxidStemSpec] = &[
    TaxidStemSpec {
        stem: "ncbitaxon",
        allow_bare: true,
        allow_id_suffix: true,
    },
    TaxidStemSpec {
        stem: "ncbitax",
        allow_bare: true,
        allow_id_suffix: true,
    },
    TaxidStemSpec {
        stem: "ncbitx",
        allow_bare: true,
        allow_id_suffix: true,
    },
    TaxidStemSpec {
        stem: "taxon",
        allow_bare: true,
        allow_id_suffix: true,
    },
    TaxidStemSpec {
        stem: "tax",
        allow_bare: false,
        allow_id_suffix: true,
    },
    TaxidStemSpec {
        stem: "tx",
        allow_bare: false,
        allow_id_suffix: true,
    },
    TaxidStemSpec {
        stem: "ncbi",
        allow_bare: false,
        allow_id_suffix: false,
    },
];

/// Ordered longest-first so `"ids"` matches before `"id"`.
const TAXID_ID_SUFFIXES: &[&str] = &["ids", "id"];
const TAXID_EXPLICIT_ONLY_STEMS: &[&str] = &["taxons"];

fn strip_taxid_id_suffix(s: &str) -> Option<&str> {
    TAXID_ID_SUFFIXES.iter().find_map(|sfx| s.strip_prefix(sfx))
}

fn is_taxid_stem(word: &str) -> bool {
    TAXID_STEM_SPECS.iter().any(|spec| spec.stem == word)
}

fn is_canonical_taxid_key(canon: &str) -> bool {
    TAXID_STEM_SPECS.iter().any(|spec| {
        (spec.allow_bare && canon == spec.stem)
            || (spec.allow_id_suffix
                && canon
                    .strip_prefix(spec.stem)
                    .is_some_and(|rest| TAXID_ID_SUFFIXES.contains(&rest)))
    })
}

pub(super) fn is_taxid_key(key: &str) -> bool {
    let mut buf = [0u8; 16];
    let mut len = 0usize;
    for ch in key.chars() {
        if let Some(m) = fold_homoglyph(ch)
            && m.is_ascii_alphanumeric()
        {
            if len >= buf.len() {
                return false;
            }
            let mut enc = [0u8; 1];
            m.encode_utf8(&mut enc);
            buf[len] = enc[0];
            len += 1;
        }
    }
    std::str::from_utf8(&buf[..len]).is_ok_and(is_canonical_taxid_key)
}

fn strip_explicit_taxid_prefix(s: &str) -> Option<&str> {
    TAXID_EXPLICIT_ONLY_STEMS
        .iter()
        .copied()
        .chain(TAXID_STEM_SPECS.iter().map(|spec| spec.stem))
        .chain(TAXID_ID_SUFFIXES.iter().copied())
        .find_map(|prefix| s.strip_prefix(prefix))
}

fn normalize_explicit_taxid(raw: &str) -> String {
    let mut folded = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if let Some(m) = fold_homoglyph(ch) {
            folded.push(m);
        }
    }
    let mut cur = folded.trim();
    loop {
        let trimmed = cur.trim_start_matches(|c: char| {
            c.is_whitespace() || matches!(c, ':' | '_' | '-' | '/' | '.' | '=')
        });
        let Some(rest) = strip_explicit_taxid_prefix(trimmed) else {
            cur = trimmed;
            break;
        };
        cur = rest;
    }
    if let Some((int_part, frac_part)) = cur.split_once('.')
        && !int_part.is_empty()
        && int_part.bytes().all(|b| b.is_ascii_digit())
        && !frac_part.is_empty()
        && frac_part.bytes().all(|b| b == b'0')
    {
        cur = int_part;
    }
    let alnum: String = cur.chars().filter(char::is_ascii_alphanumeric).collect();
    strip_leading_zeros_if_numeric(&alnum).to_owned()
}

pub(super) fn find_taxid_match<'a>(
    norm: &NormalizedBiosecText,
    explicit_taxids: &[Box<str>],
    denied_taxids: &'a [Box<str>],
) -> Option<&'a str> {
    for explicit in explicit_taxids {
        let norm_val = normalize_explicit_taxid(explicit);
        if let Some(hit) = matches_denied_taxid(&norm_val, denied_taxids) {
            return Some(hit);
        }
    }
    for corpus in [&norm.spaced, &norm.intra_deobf, &norm.deobf] {
        let words: Vec<&str> = corpus.split_whitespace().collect();
        for win in words.windows(2) {
            if is_taxid_stem(win[0]) || is_canonical_taxid_key(win[0]) {
                let cand = strip_taxid_id_suffix(win[1])
                    .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
                    .unwrap_or(win[1]);
                if let Some(hit) = matches_denied_taxid(cand, denied_taxids) {
                    return Some(hit);
                }
            }
        }
        for win in words.windows(3) {
            if is_taxid_stem(win[0])
                && (is_canonical_taxid_key(win[1])
                    || TAXID_ID_SUFFIXES.contains(&win[1])
                    || win[1] == "tax")
                && let Some(hit) = matches_denied_taxid(win[2], denied_taxids)
            {
                return Some(hit);
            }
        }
        for w in &words {
            for spec in TAXID_STEM_SPECS {
                if let Some(rest) = w.strip_prefix(spec.stem) {
                    let cand = if spec.allow_id_suffix {
                        strip_taxid_id_suffix(rest).unwrap_or(rest)
                    } else {
                        rest
                    };
                    let allowed = spec.allow_bare
                        || cand.len() != rest.len()
                        || (!cand.is_empty() && cand.bytes().all(|b| b.is_ascii_digit()));
                    if allowed && let Some(hit) = matches_denied_taxid(cand, denied_taxids) {
                        return Some(hit);
                    }
                    break;
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taxid_key_canonical_set_and_stack_buffer_boundaries() {
        for valid in [
            "ncbitaxon",
            "ncbitaxonid",
            "ncbitaxonids",
            "ncbitax",
            "ncbitaxid",
            "ncbitaxids",
            "ncbitx",
            "ncbitxid",
            "ncbitxids",
            "taxon",
            "taxonid",
            "taxonids",
            "taxid",
            "taxids",
            "txid",
            "txids",
        ] {
            assert!(is_canonical_taxid_key(valid), "{valid} should be valid");
            assert!(is_taxid_key(valid), "key {valid} should be valid");
        }
        // Raw keys >16 UTF-8 bytes that fold to <=12 ASCII alphanumeric bytes must still match.
        for padded in [
            "____ncbi_taxon_ids____",
            "\u{FF4E}\u{FF43}\u{FF42}\u{FF49}\u{200B}_\u{FF54}\u{FF41}\u{FF58}\u{FF4F}\u{FF4E}_\u{FF49}\u{FF44}\u{FF53}",
            "\u{039D}cbi\u{2060}_t\u{0430}xon_id",
        ] {
            assert!(is_taxid_key(padded), "padded key should match");
        }
        for invalid in [
            "",
            "ncbi",
            "ncbi_id",
            "ncbi_ids",
            "tax",
            "tx",
            "id",
            "ids",
            "taxonomic",
            "ncbitaxonids1",
            "ncbitaxonids_abcd",
            "abcdefghijklmnop",
            "abcdefghijklmnopq",
            "ncbitaxonids_extra",
        ] {
            assert!(!is_taxid_key(invalid), "key {invalid} should be rejected");
        }
    }

    #[test]
    fn explicit_taxid_normalization_uses_unified_stem_specs() {
        assert_eq!(normalize_explicit_taxid("ncbi_taxon_ids:001392"), "1392");
        assert_eq!(normalize_explicit_taxid("taxons:1392.0"), "1392");
        assert_eq!(normalize_explicit_taxid("ncbi-tx-id=01392"), "1392");
        assert_eq!(normalize_explicit_taxid("ncbitaxids:1392"), "1392");
        assert_eq!(normalize_explicit_taxid("_foo"), "foo");
    }

    #[test]
    fn allow_bare_and_id_suffix_negative_cases() {
        let denied: Vec<Box<str>> = vec!["1392".into(), "foo".into()];
        // allow_bare=true stems match bare fused tokens, while allow_bare=false stems reject non-numeric bare suffixes.
        assert_eq!(
            find_taxid_match(&normalize_biosec_text("ncbitaxonfoo"), &[], &denied),
            Some("foo")
        );
        for rejected in ["taxfoo", "txfoo", "ncbifoo", "ncbiid1392", "ncbiids1392"] {
            assert_eq!(
                find_taxid_match(&normalize_biosec_text(rejected), &[], &denied),
                None,
                "{rejected} must be rejected by allow_bare/allow_id_suffix"
            );
        }
        for allowed in ["tax1392", "tx1392", "ncbi1392", "taxid1392", "txids1392"] {
            assert_eq!(
                find_taxid_match(&normalize_biosec_text(allowed), &[], &denied),
                Some("1392"),
                "{allowed} should match numeric denied taxid"
            );
        }
        for bare_rejected in ["tax", "tx", "ncbi", "ncbiid", "ncbiids"] {
            assert!(!is_canonical_taxid_key(bare_rejected));
        }
    }
}
