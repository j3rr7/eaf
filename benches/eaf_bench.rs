use eaf_core::{
    ChunkingProfile, CompressionLevel, archiver::Archiver, list_items, traversal::scan_path,
};
use std::fs;
use std::time::Instant;
use tempfile::tempdir;

struct WorkloadResult {
    name: &'static str,
    input_bytes: u64,
    archive_bytes: u64,
    archive_ms: f64,
    list_ms: f64,
    verify_ms: f64,
    extract_ms: f64,
    update_ms: f64,
    reproducible: bool,
}

fn gen_incompressible(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed.max(1);
    (0..len)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s as u8
        })
        .collect()
}

fn run_workload(
    name: &'static str,
    profile: ChunkingProfile,
    level: CompressionLevel,
    build_tree: impl Fn(&std::path::Path) -> u64,
) -> WorkloadResult {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    let input_bytes = build_tree(&src);

    let archive_a = tmp.path().join("a.eaf");
    let archive_b = tmp.path().join("b.eaf");
    let items = scan_path(&src).unwrap();

    let t0 = Instant::now();
    Archiver::new(&archive_a)
        .with_profile(profile)
        .with_compression(level)
        .archive(&items)
        .unwrap();
    let archive_ms = t0.elapsed().as_secs_f64() * 1000.0;

    Archiver::new(&archive_b)
        .with_profile(profile)
        .with_compression(level)
        .with_worker_count(1)
        .archive(&items)
        .unwrap();
    let reproducible = fs::read(&archive_a).unwrap() == fs::read(&archive_b).unwrap();
    let archive_bytes = fs::metadata(&archive_a).unwrap().len();

    let t_list = Instant::now();
    let _listed = list_items(&archive_a).unwrap();
    let list_ms = t_list.elapsed().as_secs_f64() * 1000.0;

    let t_verify = Instant::now();
    let _report = Archiver::new(&archive_a).verify().unwrap();
    let verify_ms = t_verify.elapsed().as_secs_f64() * 1000.0;

    let extract_dir = tmp.path().join("out");
    let t_ext = Instant::now();
    Archiver::new(&archive_a).extract_all(&extract_dir).unwrap();
    let extract_ms = t_ext.elapsed().as_secs_f64() * 1000.0;

    let t_upd = Instant::now();
    Archiver::new(&archive_a)
        .with_profile(profile)
        .with_compression(level)
        .update(&items)
        .unwrap();
    let update_ms = t_upd.elapsed().as_secs_f64() * 1000.0;

    WorkloadResult {
        name,
        input_bytes,
        archive_bytes,
        archive_ms,
        list_ms,
        verify_ms,
        extract_ms,
        update_ms,
        reproducible,
    }
}

fn main() {
    println!("EAF Next-Generation Benchmark Suite (Format v3 + Profiles)");
    println!(
        "{:<28} {:>9} {:>9} {:>7} {:>9} {:>9} {:>9} {:>8} {:>9} {:>5}",
        "Workload",
        "In (MiB)",
        "Out(MiB)",
        "Ratio",
        "Arch(ms)",
        "Ext(ms)",
        "Ver(ms)",
        "List(ms)",
        "Upd(ms)",
        "Repro"
    );
    println!("{}", "-".repeat(108));

    let workloads = vec![
        run_workload(
            "compressible_balanced_zstd3",
            ChunkingProfile::Balanced,
            CompressionLevel::Normal,
            |dir| {
                let chunk = "EAF benchmark compressible log line 0123456789\n".repeat(40_000);
                let mut total = 0u64;
                for i in 0..8 {
                    let p = dir.join(format!("log_{i}.txt"));
                    fs::write(&p, &chunk).unwrap();
                    total += chunk.len() as u64;
                }
                total
            },
        ),
        run_workload(
            "compressible_balanced_hard9",
            ChunkingProfile::Balanced,
            CompressionLevel::Hard,
            |dir| {
                let chunk = "EAF benchmark compressible log line 0123456789\n".repeat(40_000);
                let mut total = 0u64;
                for i in 0..8 {
                    let p = dir.join(format!("log_{i}.txt"));
                    fs::write(&p, &chunk).unwrap();
                    total += chunk.len() as u64;
                }
                total
            },
        ),
        run_workload(
            "incompressible_raw_bypass",
            ChunkingProfile::Balanced,
            CompressionLevel::Normal,
            |dir| {
                let data = gen_incompressible(16 * 1024 * 1024, 42);
                fs::write(dir.join("random.bin"), &data).unwrap();
                data.len() as u64
            },
        ),
        run_workload(
            "duplicate_heavy_balanced",
            ChunkingProfile::Balanced,
            CompressionLevel::Normal,
            |dir| {
                let base = gen_incompressible(2 * 1024 * 1024, 7);
                let mut total = 0u64;
                for i in 0..10 {
                    let p = dir.join(format!("copy_{i}.bin"));
                    fs::write(&p, &base).unwrap();
                    total += base.len() as u64;
                }
                total
            },
        ),
        run_workload(
            "small_files_500_solid",
            ChunkingProfile::Balanced,
            CompressionLevel::Normal,
            |dir| {
                let mut total = 0u64;
                for i in 0..500 {
                    let body = format!("small solid-packed file payload number {i:04}\n").repeat(8);
                    fs::write(dir.join(format!("s_{i:04}.txt")), &body).unwrap();
                    total += body.len() as u64;
                }
                total
            },
        ),
        run_workload(
            "small_files_500_dedup",
            ChunkingProfile::Dedup,
            CompressionLevel::Normal,
            |dir| {
                let mut total = 0u64;
                for i in 0..500 {
                    let body = format!("small inline file payload number {i:04}\n").repeat(8);
                    fs::write(dir.join(format!("s_{i:04}.txt")), &body).unwrap();
                    total += body.len() as u64;
                }
                total
            },
        ),
    ];

    for r in workloads {
        let in_mib = r.input_bytes as f64 / (1024.0 * 1024.0);
        let out_mib = r.archive_bytes as f64 / (1024.0 * 1024.0);
        let ratio = if r.input_bytes > 0 {
            r.archive_bytes as f64 / r.input_bytes as f64
        } else {
            1.0
        };
        println!(
            "{:<28} {:>9.2} {:>9.2} {:>6.2}x {:>9.1} {:>9.1} {:>9.1} {:>8.2} {:>9.1} {:>5}",
            r.name,
            in_mib,
            out_mib,
            ratio,
            r.archive_ms,
            r.extract_ms,
            r.verify_ms,
            r.list_ms,
            r.update_ms,
            if r.reproducible { "YES" } else { "NO" }
        );
        assert!(
            r.reproducible,
            "Benchmark workload {} was not reproducible!",
            r.name
        );
    }
}
