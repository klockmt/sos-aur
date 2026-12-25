use super::*;
use crate::record::Record;
use crate::test_fakes::FakeRecords;

#[test]
fn admission_records_the_maintainer_even_over_a_broken_record() {
    for records in [FakeRecords::default(), FakeRecords::broken("corrupt")] {
        admitted(&records, "pkg", "m".into()).expect("save");
        let expected = Record {
            maintainer: Some("m".into()),
            ..Record::default()
        };
        assert_eq!(records.stored("pkg"), Some(expected));
    }
}
