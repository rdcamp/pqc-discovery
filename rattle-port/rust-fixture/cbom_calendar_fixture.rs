fn main() {
    for day in 0..146097 {
        let seconds = 951868800i64 + (day as i64) * 86400;
        let value = time::OffsetDateTime::from_unix_timestamp(seconds).unwrap().format(&time::format_description::well_known::Rfc3339).unwrap();
        println!("{}", value);
    }
}
