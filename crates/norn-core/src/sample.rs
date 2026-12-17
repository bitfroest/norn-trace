//! Synthetic diagnostics package for load tests (`norn-trace gen-sample`).
//!
//! The ZIP looks like an Intune "Collect diagnostics" package: CMTrace logs of
//! the Intune Management Extension, an ETL trace, the device facts of the
//! coordinates bar (dsregcmd, msinfo32, enrollment registry) and large binary
//! members. A few small logs in other folders (a user profile, an enrollment
//! folder named after the tenant) repeat an error of the IME log, so the same
//! finding has several sources and the path masking has something to do.
//! Every byte is generated here: no real device, user, tenant or network name
//! appears in it. The content is deterministic for a given size.

use crate::etw::synth::Builder;
use crate::etw::Guid;
use std::io::{Seek, Write};
use std::path::Path;

const MB: u64 = 1024 * 1024;
/// Uncompressed size of one text log member.
const LOG_MEMBER: u64 = 16 * MB;
/// Size of one binary filler member (stored, incompressible).
const BLOB_MEMBER: u64 = 64 * MB;

/// Known value-map events written into the ETL member (checked by the
/// end-to-end test and by hand in the window):
/// TPM provider event 1026: StatusInformation = 0x6 renders as
/// `ShutdownRequired|RebootRequired (0x6)`; AAD Cloud AP event 1014:
/// RequestType = 2 renders as `DeviceAuth (2)`.
pub const TPM_PROVIDER: &str = "7d5387b0-cbe0-11da-a94d-0800200c9a66";
pub const AAD_PROVIDER: &str = "05f02597-fe85-4e67-8542-69567ab8fd4f";

/// What was written.
#[derive(Debug, Default)]
pub struct Summary {
    pub bytes: u64,
    pub members: usize,
    pub log_bytes: u64,
    pub log_lines: usize,
    pub blob_bytes: u64,
    pub etl_events: usize,
}

/// Writer that publishes its current position (ZIP size so far).
struct Counting<W> {
    inner: W,
    pos: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
impl<W: Write> Write for Counting<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(b)?;
        self.pos
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
impl<W: Seek> Seek for Counting<W> {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let p = self.inner.seek(to)?;
        self.pos.store(p, std::sync::atomic::Ordering::Relaxed);
        Ok(p)
    }
}

/// Deterministic xorshift generator (no dependency, fast).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// Synthetic log lines: (component, type, text). Some match built-in rules.
const LINES: &[(&str, u8, &str)] = &[
    (
        "AppWorkload",
        1,
        "[Win32App] Checking applicability for app with id: 00000000-0000-4000-8000-0000000000{n}",
    ),
    (
        "AppWorkload",
        1,
        "[Win32App] Downloading app on session 0. App: 00000000-0000-4000-8000-0000000000{n}",
    ),
    ("AppWorkload", 1, "[Win32App] lpExitCode 0"),
    ("AppWorkload", 3, "[Win32App] lpExitCode 1603"),
    ("AppWorkload", 2, "[Win32App] lpExitCode 1618"),
    (
        "IntuneManagementExtension",
        1,
        "[PolicyEngine] Get policies = [{n}] from service",
    ),
    (
        "IntuneManagementExtension",
        1,
        "[Agent] Sync completed for user Sample User {n}",
    ),
    (
        "IntuneManagementExtension",
        2,
        "Failed to get AAD token, error 0x80070005 (sample {n})",
    ),
    (
        "HealthScripts",
        1,
        "[HS] remediation script finished with exit code 0",
    ),
    ("AgentExecutor", 1, "Powershell exit code is 0"),
];

fn log_member(rng: &mut Rng, size: u64, day: u32) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(size as usize + 512);
    let mut lines = 0usize;
    let mut sec: u64 = 0;
    while (out.len() as u64) < size {
        let (comp, ty, text) = LINES[rng.below(LINES.len() as u64) as usize];
        // errors are rare, as in real logs
        if ty > 1 && rng.below(40) != 0 {
            continue;
        }
        let n = rng.below(100);
        let text = text.replace("{n}", &format!("{n:02}"));
        sec += rng.below(3);
        let (h, m, s) = ((sec / 3600) % 24, (sec / 60) % 60, sec % 60);
        let ms = rng.below(1000);
        writeln!(
            out,
            "<![LOG[{text}]LOG]!><time=\"{h:02}:{m:02}:{s:02}.{ms:03}0000+000\" date=\"12-{day:02}-2026\" component=\"{comp}\" context=\"\" type=\"{ty}\" thread=\"{}\" file=\"\">",
            1 + rng.below(40)
        )
        .expect("write to memory");
        lines += 1;
    }
    (out, lines)
}

/// Synthetic device of the sample (coordinates bar, masking).
pub const SAMPLE_HOST: &str = "PC-SAMPLE-0042";
pub const SAMPLE_DOMAIN: &str = "contoso.example";
pub const SAMPLE_UPN: &str = "anna.muster@contoso.example";
pub const SAMPLE_TENANT_ID: &str = "00000000-aaaa-4bbb-8ccc-000000000001";
pub const SAMPLE_DEVICE_ID: &str = "00000000-dddd-4eee-8fff-000000000002";
pub const SAMPLE_INTUNE_ID: &str = "00000000-1111-4222-8333-000000000003";
/// Profile folder of the sample user (path masking).
pub const SAMPLE_USER: &str = "sample.user";

fn utf16_bom(s: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// dsregcmd /status, msinfo32 summary and enrollment registry export.
fn device_members() -> Vec<(String, Vec<u8>)> {
    let dsreg = format!(
        "\r\n+----------------------------------------------------------------------+\r\n| Device State                                                         |\r\n+----------------------------------------------------------------------+\r\n\r\n             AzureAdJoined : YES\r\n          EnterpriseJoined : NO\r\n              DomainJoined : NO\r\n               Device Name : {SAMPLE_HOST}.{SAMPLE_DOMAIN}\r\n\r\n+----------------------------------------------------------------------+\r\n| Device Details                                                       |\r\n+----------------------------------------------------------------------+\r\n\r\n                  DeviceId : {SAMPLE_DEVICE_ID}\r\n               TpmProtected : YES\r\n          DeviceAuthStatus : SUCCESS\r\n\r\n+----------------------------------------------------------------------+\r\n| Tenant Details                                                       |\r\n+----------------------------------------------------------------------+\r\n\r\n                TenantName : Contoso Sample\r\n                  TenantId : {SAMPLE_TENANT_ID}\r\n                    MdmUrl : https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc\r\n\r\n+----------------------------------------------------------------------+\r\n| SSO State                                                            |\r\n+----------------------------------------------------------------------+\r\n\r\n                AzureAdPrt : YES\r\n"
    );
    let msinfo = format!(
        "System Information report written at: 12/17/26 09:00:00\r\nSystem Name: {SAMPLE_HOST}\r\n[System Summary]\r\n\r\nItem\tValue\t\r\nOS Name\tMicrosoft Windows 11 Enterprise\t\r\nVersion\t10.0.26100 Build 26100\t\r\nSystem Name\t{SAMPLE_HOST}\t\r\nSystem Manufacturer\tContoso Devices\t\r\nSystem Model\tSample Book 14\t\r\n\r\n[Hardware Resources]\r\n\r\n"
    );
    let enroll = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\software\\microsoft\\enrollments\\0A0A0A0A-0000-4000-8000-00000000000A]\r\n\"EnrollmentState\"=dword:00000001\r\n\"EnrollmentType\"=dword:00000006\r\n\"ProviderID\"=\"MS DM Server\"\r\n\"UPN\"=\"{SAMPLE_UPN}\"\r\n\"AADTenantID\"=\"{SAMPLE_TENANT_ID}\"\r\n\r\n[HKEY_LOCAL_MACHINE\\software\\microsoft\\enrollments\\0A0A0A0A-0000-4000-8000-00000000000A\\DMClient\\MS DM Server]\r\n\"EntDMID\"=\"{SAMPLE_INTUNE_ID}\"\r\n\r\n"
    );
    vec![
        (
            "(31) Command windir_system32_Dsregcmd_exe_status output.log".to_string(),
            dsreg.into_bytes(),
        ),
        (
            "(75) FoldersFiles temp_MDMDiagnostics_msinfo32_log/msinfo32.log".to_string(),
            utf16_bom(&msinfo),
        ),
        (
            "(7) RegistryKey HKLM_Software_Microsoft_Enrollments export.reg".to_string(),
            utf16_bom(&enroll),
        ),
    ]
}

/// Small logs outside the IME folder with the same installer error as the IME
/// log (exit code 1603): an MSI log in the user's temp folder and an
/// AgentExecutor log in a folder named after the tenant ID.
pub fn source_members() -> Vec<(String, Vec<u8>)> {
    let msi = "=== Verbose logging started: 12/01/2026  00:05:00  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\n\
MSI (s) (A8:BC) [00:05:01:000]: Product: Contoso Sample Tool -- Installation failed.\r\n\
MSI (s) (A8:BC) [00:05:01:010]: Windows Installer installed the product. Product Name: Contoso Sample Tool. Product Version: 1.0.0. Installation success or error status: 1603.\r\n";
    let agent = "<![LOG[[Win32App] lpExitCode 1603]LOG]!><time=\"00:06:00.0000000+000\" date=\"12-01-2026\" component=\"AgentExecutor\" context=\"\" type=\"3\" thread=\"7\" file=\"\">\r\n";
    vec![
        (
            format!("(66) FoldersFiles Users_{SAMPLE_USER}_AppData_Local_Temp/MSI4f2a1.LOG"),
            msi.as_bytes().to_vec(),
        ),
        (
            format!("(71) FoldersFiles Enrollments_{SAMPLE_TENANT_ID}/AgentExecutor.log"),
            agent.as_bytes().to_vec(),
        ),
    ]
}

fn etl_member(rng: &mut Rng) -> (Vec<u8>, usize) {
    let tpm = Guid::parse(TPM_PROVIDER).expect("guid");
    let aad = Guid::parse(AAD_PROVIDER).expect("guid");
    let mut b = Builder::new(1);
    let mut n = 0usize;
    for i in 0..2000i64 {
        let ts = b.ts(i * 50);
        if i % 2 == 0 {
            // ErrorCode:i32, StatusInformation:u32 (bit map)
            let mut user = Vec::new();
            user.extend_from_slice(&0i32.to_le_bytes());
            user.extend_from_slice(&0x6u32.to_le_bytes());
            b.event(tpm, 1026, 0, 4, ts, 0, &[], &user);
        } else {
            // NoOfTargets:u32, RequestType:u32 (value map)
            let mut user = Vec::new();
            user.extend_from_slice(&(1 + rng.below(3) as u32).to_le_bytes());
            user.extend_from_slice(&2u32.to_le_bytes());
            b.event(aad, 1014, 0, 4, ts, 0, &[], &user);
        }
        n += 1;
    }
    (b.finish(), n)
}

fn write_blob<W: Write + Seek>(
    z: &mut zip::ZipWriter<W>,
    name: &str,
    size: u64,
    rng: &mut Rng,
) -> Result<(), String> {
    let opt = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored)
        .large_file(size >= 4 * 1024 * MB);
    z.start_file(name, opt).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; MB as usize];
    let mut left = size;
    while left > 0 {
        for c in buf.chunks_exact_mut(8) {
            c.copy_from_slice(&rng.next().to_le_bytes());
        }
        let k = left.min(MB) as usize;
        z.write_all(&buf[..k]).map_err(|e| e.to_string())?;
        left -= k as u64;
    }
    Ok(())
}

/// Write a synthetic package of about `size_mb` MB (ZIP size) to `out`.
pub fn generate(out: &Path, size_mb: u64) -> Result<Summary, String> {
    if size_mb == 0 {
        return Err("size must be at least 1 MB".into());
    }
    let target = size_mb * MB;
    let file = std::fs::File::create(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let pos = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut z = zip::ZipWriter::new(Counting {
        inner: std::io::BufWriter::with_capacity(4 * MB as usize, file),
        pos: pos.clone(),
    });
    let deflate = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(1));
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ size_mb);
    let mut s = Summary::default();
    let ime = "(64) FoldersFiles ProgramData_Microsoft_IntuneManagementExtension_Logs";

    // text logs: a quarter of the target (uncompressed), at most 256 MB
    let log_total = (target / 4).clamp(MB, 256 * MB);
    let mut k = 0u32;
    while s.log_bytes < log_total {
        let size = LOG_MEMBER.min(log_total - s.log_bytes).max(64 * 1024);
        let (data, lines) = log_member(&mut rng, size, 1 + (k % 28));
        let name = match k {
            0 => format!("{ime}/IntuneManagementExtension.log"),
            1 => format!("{ime}/AppWorkload.log"),
            _ => format!(
                "{ime}/IntuneManagementExtension-202612{:02}-{:06}.log",
                1 + (k % 28),
                k
            ),
        };
        z.start_file(name, deflate).map_err(|e| e.to_string())?;
        z.write_all(&data).map_err(|e| e.to_string())?;
        s.log_bytes += data.len() as u64;
        s.log_lines += lines;
        s.members += 1;
        k += 1;
    }

    for (name, data) in device_members().into_iter().chain(source_members()) {
        z.start_file(name, deflate).map_err(|e| e.to_string())?;
        z.write_all(&data).map_err(|e| e.to_string())?;
        s.members += 1;
    }

    let (etl, n) = etl_member(&mut rng);
    z.start_file(
        "(82) FoldersFiles windir_logs_SampleTrace/SampleTrace.etl",
        deflate,
    )
    .map_err(|e| e.to_string())?;
    z.write_all(&etl).map_err(|e| e.to_string())?;
    s.etl_events = n;
    s.members += 1;

    // binary filler until the target size is reached (stored members)
    let mut i = 0u32;
    loop {
        let written = pos.load(std::sync::atomic::Ordering::Relaxed);
        if written + MB / 2 >= target {
            break;
        }
        let size = BLOB_MEMBER.min(target - written);
        i += 1;
        write_blob(
            &mut z,
            &format!("(90) FoldersFiles windir_LiveKernelReports/SAMPLE-{i:03}.dmp"),
            size,
            &mut rng,
        )?;
        s.blob_bytes += size;
        s.members += 1;
    }
    let mut w = z.finish().map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;
    s.bytes = std::fs::metadata(out).map(|m| m.len()).unwrap_or(0);
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_sample_has_logs_etl_and_blobs() {
        let dir = std::env::temp_dir().join(format!("norn-sample-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("sample.zip");
        let s = generate(&p, 3).unwrap();
        assert!(s.bytes >= 2 * MB && s.bytes <= 4 * MB, "{s:?}");
        assert!(s.log_lines > 1000 && s.etl_events == 2000 && s.blob_bytes > 0);
        let z = zip::ZipArchive::new(std::fs::File::open(&p).unwrap()).unwrap();
        assert_eq!(z.len(), s.members);
        // deterministic
        let p2 = dir.join("sample2.zip");
        generate(&p2, 3).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), std::fs::read(&p2).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
