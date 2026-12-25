//! Write a large made-up package of the usual kind, to measure memory with:
//! most lines of its logs say that all is well and are not kept. (The package
//! of `norn-trace gen-sample` is the other extreme: every line is kept.) The
//! same bytes every time, no name or value in it is real.
//!
//! cargo run --release -p norn-core --example quiet_package -- quiet.zip [LOGS]
//!
//! LOGS files of 4 MB each (default 250), every 400th line a warning.

use std::io::Write;

fn main() {
    let mut args = std::env::args().skip(1);
    let out = args.next().expect("output file");
    let logs: usize = args.next().map_or(250, |n| n.parse().expect("number"));
    let file = std::fs::File::create(out).expect("output file");
    let mut zip = zip::ZipWriter::new(std::io::BufWriter::new(file));
    let deflate = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(1));
    for n in 0..logs {
        let name = format!("(9) FoldersFiles Sample_Logs/service-{n:03}.log");
        zip.start_file(name, deflate).expect("zip");
        let mut text = String::new();
        let mut i = 0usize;
        while text.len() < 4 << 20 {
            let (h, m, s) = ((i / 3600) % 24, (i / 60) % 60, i % 60);
            let what = match i % 400 {
                399 => "Warning: the queue is slow",
                _ => "the queue is empty",
            };
            let day = 1 + n % 28;
            text += &format!(
                "2026-12-{day:02} {h:02}:{m:02}:{s:02} {what}, step {i} of worker {n}\r\n"
            );
            i += 1;
        }
        zip.write_all(text.as_bytes()).expect("zip");
    }
    zip.finish().expect("zip").flush().expect("zip");
}
