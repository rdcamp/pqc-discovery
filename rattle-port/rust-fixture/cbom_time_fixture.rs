fn stamp(seconds: i64, nanos: u32) -> String {
    time::OffsetDateTime::from_unix_timestamp(seconds).unwrap().replace_nanosecond(nanos).unwrap().format(&time::format_description::well_known::Rfc3339).unwrap()
}
fn main() {
    let cases: [(i64, u32); 10] = [(0,0), (0,1), (0,100000000), (0,123456789), (-1,0), (-1,999999999), (-62167219200,0), (253402300799,999999999), (951782400,0), (4107542400,1000000)];
    for (seconds, nanos) in cases { println!("{}", stamp(seconds, nanos)); }
    for i in 0..1000 { let seconds = -62167219200i64 + (i as i64) * 315569520; let nanos = ((i as u64 * 1234567) % 1000000000) as u32; println!("{}", stamp(seconds, nanos)); }
}
