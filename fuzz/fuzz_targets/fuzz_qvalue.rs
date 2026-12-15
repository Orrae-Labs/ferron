#![no_main]

use std::collections::BTreeSet;

use ferron_http::util::parse_q_value_header::parse_q_value_header;
use ferron_http::util::parse_q_value_header_grouped::parse_q_value_header_grouped;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Ok(s) = core::str::from_utf8(input) else {
        return;
    };

    let values = parse_q_value_header(s);
    let groups = parse_q_value_header_grouped(s);

    for group in &groups {
        assert!(
            !group.is_empty(),
            "parse_q_value_header_grouped must not produce empty groups"
        );
    }

    // Both parsers split and weigh the header the same way, so the grouped
    // result holds exactly the values of the flat result.
    let flat: BTreeSet<&String> = values.iter().collect();
    let grouped: BTreeSet<&String> = groups.iter().flatten().collect();
    assert_eq!(
        flat, grouped,
        "grouped and flat q-value parsers disagree on the values"
    );
});
