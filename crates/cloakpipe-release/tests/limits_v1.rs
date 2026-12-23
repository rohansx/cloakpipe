//! `loop:` and `max_calls` in a v1 manifest.

use cloakpipe_release::v1::{Limits, Manifest, Repeats};
use serde_json::{json, Value};
use std::path::Path;

fn parse(doc: &Value) -> Manifest {
    Manifest::parse_str(&doc.to_string(), Path::new(".")).unwrap()
}

#[test]
fn limits_are_read_and_part_of_the_digest() {
    let plain = json!({"release": "r", "version": "1", "tools": {"t": {}}});
    let limited = json!({
        "release": "r", "version": "1",
        "loop": {"max_steps": 40, "max_repeats": 3, "repeat_window": "5m"},
        "tools": {"t": {"max_calls": 2}},
    });
    assert!(parse(&plain).limits().is_empty());
    // As computed before limits existed.
    assert_eq!(parse(&plain).digest().to_string(), "sha256:5fb096033e1bf0295a01fb6eb508d3a60fd795d4343dc9bd96572722d4e67f2a");
    let m = parse(&limited);
    let expected = Limits {
        max_steps: Some(40),
        max_repeats: Some(Repeats { max: 3, window_secs: 300 }),
        max_calls: [("t".to_string(), 2)].into(),
    };
    assert_eq!(m.limits(), &expected);
    assert_ne!(m.digest(), parse(&plain).digest());
    let default = json!({"release": "r", "version": "1", "loop": {"max_repeats": 3}});
    assert_eq!(parse(&default).limits().max_repeats, Some(Repeats { max: 3, window_secs: 600 }));
}

#[test]
fn the_schema_and_the_loader_agree_on_limits() {
    let schema = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/cloakpipe.manifest.schema.json")).unwrap();
    let schema = jsonschema::validator_for(&serde_json::from_str(&schema).unwrap()).unwrap();
    for (ok, l) in [
        (true, json!({"max_steps": 1})),
        (true, json!({"max_repeats": 1, "repeat_window": "1h30m"})),
        (false, json!({})),
        (false, json!({"max_steps": -1})),
        (false, json!({"max_repeats": 0})),
        (false, json!({"max_steps": 1, "repeat_window": "5m"})),
    ] {
        let doc = json!({"release": "r", "version": "1", "loop": l});
        assert_eq!(schema.is_valid(&doc), ok, "schema: {doc}");
        assert_eq!(Manifest::parse_str(&doc.to_string(), Path::new(".")).is_ok(), ok, "loader: {doc}");
    }
}
