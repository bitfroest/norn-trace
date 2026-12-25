use super::*;
use std::collections::BTreeSet;

#[test]
fn every_source_has_a_reason_and_says_what_is_assumed() {
    let mut ids = BTreeSet::new();
    for q in table() {
        assert!(ids.insert(&q.id), "{}", q.id);
        assert!(q.question.ends_with('?') && q.yes != q.no, "{}", q.id);
        assert!((0..=60).contains(&q.within), "{}", q.id);
        assert!(q.sources.len() > 1, "{}", q.id);
        let mut own = BTreeSet::new();
        for s in &q.sources {
            assert!(own.insert(&s.id), "{} {}", q.id, s.id);
            assert!(s.why.ends_with('.'), "{}", s.id);
            assert!(!s.refs.is_empty() || s.assumed.is_some(), "{}", s.id);
            let learn = |r: &String| r.starts_with("https://learn.microsoft.com/en-us/");
            assert!(s.refs.iter().all(learn), "{}", s.id);
        }
    }
    let asked: Vec<&str> = table().iter().map(|q| q.id.as_str()).collect();
    assert_eq!(
        asked,
        [
            "app-installed",
            "update-installed",
            "user-signed-in",
            "restart-due"
        ]
    );
}
