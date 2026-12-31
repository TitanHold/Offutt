#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use offutt_core::omaha::{parse_omaha_request, parse_omaha_request_with_limit, MAX_OMAHA_APPS};
use offutt_core::{OffuttError, ReleaseVersion};
use proptest::prelude::*;

fn version_hash(v: &ReleaseVersion) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

fn arb_version_segments() -> impl Strategy<Value = Vec<u64>> {
    prop::collection::vec(0u64..=100_000u64, 1..=6)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn parse_omaha_request_never_panics_on_arbitrary_input(raw in "\\PC{0,512}") {
        let _ = parse_omaha_request(&raw);
    }

    #[test]
    fn parse_omaha_request_enforces_size_depth_apps_and_dtd_caps(
        pad_len in 65usize..=256usize,
        depth in 33usize..=48usize,
        extra_apps in (MAX_OMAHA_APPS + 1)..=(MAX_OMAHA_APPS + 8),
        dtd_kw in prop_oneof![Just("<!DOCTYPE"), Just("<!doctype"), Just("<!ENTITY"), Just("<!entity")],
    ) {
        let minimal_xml = r#"<request protocol="3.0"><app appid="a" version="1.0"><updatecheck/></app></request>"#;

        // 1. Byte size cap enforced strictly.
        let padded = format!("{}{minimal_xml}", " ".repeat(pad_len));
        let is_too_large = matches!(
            parse_omaha_request_with_limit(&padded, pad_len),
            Err(OffuttError::PayloadTooLarge)
        );
        prop_assert!(is_too_large);

        // 2. DTD / ENTITY declarations rejected case-insensitively.
        let with_dtd = format!("{dtd_kw} x>{minimal_xml}");
        prop_assert!(parse_omaha_request(&with_dtd).is_err());

        // 3. XML nesting depth cap enforced.
        let open_tags = "<x>".repeat(depth);
        let close_tags = "</x>".repeat(depth);
        let deep_xml = format!(
            r#"<request protocol="3.0">{open_tags}<app appid="a" version="1.0"/><updatecheck/>{close_tags}</request>"#
        );
        prop_assert!(parse_omaha_request(&deep_xml).is_err());

        // 4. MAX_OMAHA_APPS cap enforced.
        let mut many = String::from(r#"<request protocol="3.0">"#);
        for i in 0..extra_apps {
            many.push_str(&format!(r#"<app appid="a{i}" version="1.0"><updatecheck/></app>"#));
        }
        many.push_str("</request>");
        prop_assert!(parse_omaha_request(&many).is_err());
    }

    #[test]
    fn release_version_parse_never_panics_on_arbitrary_input(raw in "\\PC{0,128}") {
        let _ = ReleaseVersion::parse(&raw);
    }

    #[test]
    fn release_version_total_order_and_trailing_zero_invariance(
        a_segs in arb_version_segments(),
        b_segs in arb_version_segments(),
        c_segs in arb_version_segments(),
        zero_pad in 0usize..=2usize,
    ) {
        let format_segs = |s: &[u64]| -> String {
            s.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
        };
        let a = ReleaseVersion::parse(&format_segs(&a_segs)).expect("valid a");
        let b = ReleaseVersion::parse(&format_segs(&b_segs)).expect("valid b");
        let c = ReleaseVersion::parse(&format_segs(&c_segs)).expect("valid c");

        // Total order: reflexivity, antisymmetry, transitivity.
        prop_assert_eq!(a.cmp(&a), Ordering::Equal);
        prop_assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
        if a <= b && b <= c {
            prop_assert!(a <= c);
        }

        // Trailing-zero invariance across equality, ordering, canonical_key, and Hash.
        if a_segs.len() + zero_pad <= 8 {
            let mut padded = a_segs.clone();
            padded.resize(a_segs.len() + zero_pad, 0);
            let a_pad = ReleaseVersion::parse(&format_segs(&padded)).expect("valid padded");
            prop_assert_eq!(&a, &a_pad);
            prop_assert_eq!(a.cmp(&a_pad), Ordering::Equal);
            prop_assert_eq!(a.canonical_key(), a_pad.canonical_key());
            prop_assert_eq!(version_hash(&a), version_hash(&a_pad));
        }
    }
}
