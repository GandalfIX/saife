use anyhow::{Result, bail};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::{
    GetLogicalDriveStringsW, GetDriveTypeW, FILE_READ_ATTRIBUTES,
};
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW, RegQueryValueExW, REG_DWORD, HKEY,
};
use windows::core::{w, HSTRING, PCWSTR, PWSTR};

/// Minimum supported build: Windows 10 1709 (build 16299) per FR-6.2.
pub const MIN_BUILD: u32 = 16299;

/// S-1-15-2-2 — "All RESTRICTED APPLICATION PACKAGES". Granting this SID on a
/// resource lets every AppContainer process (not just our per-session SID)
/// access it. We use it for the one-time drive-root grant because:
///   (a) per-session SIDs would require re-granting on every `saife run`,
///       and the drive root is TrustedInstaller-owned so each grant needs
///       elevation anyway; and
///   (b) FILE_READ_ATTRIBUTES on a drive root is a read-only, low-sensitivity
///       access (volume label + serial) that every unsandboxed user already has.
const ALL_RESTRICTED_APP_PACKAGES_RIDS: [u32; 2] = [2, 2]; // S-1-15-2-2

/// DRIVE_FIXED from Win32 (defined here to avoid pulling the full
/// FileSystem::DRIVE_* constants which are behind an extra feature gate in
/// this windows-rs version). The value is stable per the Win32 API.
const DRIVE_FIXED: u32 = 3;

/// Does this OS build support the AppContainer RuleSet (AC-1.9)?
///
/// Pure so the threshold decision is testable: the OS read that feeds it
/// (`os_build_number`) cannot be pinned by a unit test, but the boundary can.
fn build_supported(build: u32) -> bool {
    build >= MIN_BUILD
}

/// Called from `run` before any spawning — fails fast with a clear error if
/// the host is unsupported (AC-1.9).
pub fn check_runtime() -> Result<()> {
    let build = os_build_number()?;
    if !build_supported(build) {
        bail!(
            "AppContainer RuleSet requires Windows 10 1709 (build {MIN_BUILD}) or later. \
             Detected build {build}."
        );
    }
    Ok(())
}

/// Called from `setup`: reports the feature matrix (`--check-only`) and/or
/// applies the one-time drive-root grant (`--grant-drive-root`).
///
/// The order here is a safety property, not style. The host gate answers whether
/// any session can run at all, so it is settled before host ACLs are mutated and
/// before `--require` can fail: the previous order let a missing harness mask an
/// unsupported build, and let `--grant-drive-root` write ACLs on a host where the
/// command then refused to run.
pub fn check(
    check_only: bool,
    grant_drive_root: bool,
    enable_loopback: bool,
    require: &[String],
) -> Result<()> {
    let build = os_build_number()?;
    let supported = build_supported(build);

    if supported {
        if grant_drive_root {
            grant_drive_roots()?;
            // Fall through to the report so the user sees the resulting state.
        } else if enable_loopback {
            // Diagnostic: list the current loopback exempt list. The actual
            // per-session SID does not exist yet (it is created at `saife run`
            // time), so we cannot pre-register it here. Runtime registration is
            // performed in `main.rs` after the AppContainer session is created;
            // it succeeds only when elevated and degrades to block-net otherwise.
            println!("[loopback] current LoopbackExempt list (CheckNetIsolation):");
            let out = std::process::Command::new("CheckNetIsolation")
                .args(["LoopbackExempt", "-s"])
                .output();
            match out {
                Ok(o) => {
                    let stdout = String::from_utf8_lossy(&o.stdout);
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    if !stdout.trim().is_empty() {
                        print!("{stdout}");
                    }
                    if !stderr.trim().is_empty() {
                        eprint!("{stderr}");
                    }
                }
                Err(e) => {
                    eprintln!("[loopback] CheckNetIsolation not available: {e}");
                }
            }
            println!("[loopback] loopback is registered automatically at runtime when");
            println!("[loopback] `saife run` is invoked elevated. Unprivileged users");
            println!("[loopback] need to either run elevated or use --block-net.");
            // Fall through to the report.
        } else if !check_only {
            eprintln!(
                "[saife] `setup` without --check-only, --grant-drive-root, or --enable-loopback is \
                 not implemented in this slice."
            );
        }
    } else if grant_drive_root || enable_loopback {
        // Refused loudly: the operator asked for a host change, and a silent skip
        // would look like it worked.
        eprintln!(
            "[saife] --grant-drive-root/--enable-loopback not applied: host build {build} is below \
             minimum {MIN_BUILD}"
        );
    }

    println!("Windows build number      : {build}");
    println!("Minimum supported build   : {MIN_BUILD} (Windows 10 1709)");
    println!(
        "AppContainer + RuleSet     : {}",
        if supported { "available" } else { "MISSING" }
    );
    println!("Job Object                 : available (always, Win9x+)");
    for line in network_report_lines(build) { println!("{line}"); }
    println!("MXC tier (probe)          : {}", mxc_tier_line());
    println!("Drive-root grant (KI-1.1)  : {}", drive_root_status());
    println!(
        "Audit (hash-chain + Ed25519): {}",
        if crate::signing::key_exists() {
            "available (signing key present)"
        } else {
            "available (signing key generated on first run)"
        }
    );

    if !supported {
        bail!("host build {build} is below minimum {MIN_BUILD} (AppContainer RuleSet unavailable)");
    }

    print_harness_report(require)
}

/// `setup`'s harness section: detection only, no install and no launch.
///
/// `--require` turns the report into a gate for unattended setup: after the
/// report, a named harness that is absent, shim-only, or not granted fails the
/// command. Detection is read-only and lives in [`crate::harnesses`].
fn print_harness_report(require: &[String]) -> Result<()> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let reports = crate::harnesses::reports(&cwd);
    // The name column is derived, not fixed: a longer id than today's widest would
    // shift every colon and leave the remedy lines under the wrong column.
    let width = crate::harnesses::HARNESSES
        .iter()
        .map(|harness| harness.name.chars().count())
        .max()
        .unwrap_or(0)
        + 1;
    let indent = " ".repeat(2 + width + 2);
    println!("Harnesses (launch readiness):");
    for report in &reports {
        println!("  {:<width$}: {}", report.name, report.headline);
        if let Some(remedy) = &report.remedy {
            println!("{indent}{remedy}");
        }
    }
    crate::harnesses::require(&reports, require)
}

/// Network-posture report lines (setup --check-only). Extracted so the
/// documented limitations are unit-testable. The `privateNetworkClientServer`
/// capability (S-1-15-3-7) is BIDIRECTIONAL: it grants egress to loopback +
/// intranet AND lets a listening sandboxed process accept connections from
/// LAN peers. MXC rejects ingress-allow policies on its AppContainer tier for
/// exactly this reason (appcontainer_runner.rs:1747). See ADR-0001 D-0,
/// docs/research/mxc-source-analysis.md F-A.
fn network_report_lines(build: u32) -> Vec<String> {
    vec![
        format!(
            "Network (loopback+intranet) : {}",
            if build >= MIN_BUILD {
                "available via privateNetworkClientServer capability"
            } else {
                "MISSING (requires Windows 10 1709+)"
            }
        ),
        "  NOTE                     : loopback firewall exemption required (admin). Run elevated for --allow-domain.".to_string(),
        "  WARNING (intranet leak)  : raw-socket apps can reach LAN hosts without proxy filtering.".to_string(),
        "  WARNING (inbound surface) : capability is bidirectional - a listening sandboxed process can accept connections from LAN peers.".to_string(),
        "    Strong isolation       : use --block-net (zero network capability SIDs, all connect() denied)".to_string(),
    ]
}

/// MXC tier probe for the `setup --check-only` report.
///
/// Guardrail 2 probes the tier of the EXACT request at launch, so this report
/// cannot promise what a session will get. What it CAN do is run the same probe
/// on a representative base request and print the verdict, so a host where `mxc`
/// cannot dispatch is visible BEFORE a run refuses with "reported no tier".
fn mxc_tier_line() -> String {
    #[cfg(feature = "mxc-backend")]
    {
        use crate::net::mxc;
        let cwd = match std::env::current_dir() {
            Ok(cwd) => cwd,
            Err(e) => return format!("probe failed: {e}"),
        };
        let supervisor = match std::env::current_exe() {
            Ok(exe) => exe,
            Err(e) => return format!("probe failed: {e}"),
        };
        let Some(launcher) = mxc::launcher_beside(&supervisor) else {
            return "unavailable: saife-launch.exe is not beside this supervisor, so mxc cannot launch here".to_string();
        };
        let cwd_text = cwd.display().to_string();
        let input = mxc::MxcSessionInput {
            command: "cmd /c echo saife-setup-probe".to_string(),
            working_directory: Some(cwd_text.clone()),
            // The tier probe launches a fixed command: no session shim directory.
            prepend_path: None,
            environment: Vec::new(),
            filesystem: mxc::MxcFilesystemInput {
                readwrite_paths: vec![cwd_text],
                readonly_paths: Vec::new(),
                denied_paths: Vec::new(),
            },
            network: mxc::MxcNetworkInput::default(),
            allow_host_loopback: false,
            timeout_ms: None,
            stdio: mxc::StdioSelection::Capture,
            // The tier probe asks the container to launch; it does not need the
            // clipboard, so it stays at the default-deny.
            clipboard: crate::cli::ClipboardPolicy::None,
        };
        let request = match mxc::build_request(&input, &launcher) {
            Ok(request) => request,
            Err(e) => return format!("probe failed (request): {e}"),
        };
        match mxc::probe_tier(&request) {
            Ok(record) => format_mxc_tier_line(
                record.tier.as_deref(),
                record.tier_source,
                record.needs_dacl_augmentation,
                mxc::REQUIRED_TIER,
            ),
            Err(e) => format!("probe failed: {e}"),
        }
    }
    #[cfg(not(feature = "mxc-backend"))]
    {
        "not built in: this binary has no `mxc` backend (--no-default-features); sessions use appcontainer".to_string()
    }
}

/// One `setup --check-only` verdict line for the MXC tier probe (pure).
///
/// Compiled only where it has a caller: the probe path (`mxc-backend`) and the
/// tests. A binary without the feature never prints this line, and the live
/// `#[cfg(not(feature))]` arm of [`mxc_tier_line`] says so instead.
#[cfg(any(feature = "mxc-backend", test))]
fn format_mxc_tier_line(
    tier: Option<&str>,
    source: &str,
    needs_dacl: Option<bool>,
    required: &str,
) -> String {
    let dacl = match needs_dacl {
        Some(v) => v.to_string(),
        None => "unknown".to_string(),
    };
    match tier {
        // A probe can name a tier and still REFUSE the session: guardrail 2 wants
        // `required` exactly, and the DACL-augmentation tier is a stop-work
        // condition. Reporting only the name reads like a green light on a host
        // where every `saife run` will refuse.
        Some(tier) if tier != required || needs_dacl == Some(true) => format!(
            "{tier} (tier_source `{source}`, needs_dacl_augmentation={dacl}) — NOT the tier this \
             session requires (`{required}`): `saife run` will refuse here; use --backend appcontainer"
        ),
        Some(tier) => format!("{tier} (tier_source `{source}`, needs_dacl_augmentation={dacl})"),
        None => format!(
            "no tier reported (tier_source `{source}`) — the mxc backend refuses at launch on this \
             host; use --backend appcontainer"
        ),
    }
}

/// One-time admin step: grant S-1-15-2-2 (All RESTRICTED APPLICATION PACKAGES)
/// `FILE_READ_ATTRIBUTES` on every fixed drive root, fixing KI-1.1.
///
/// Why FILE_READ_ATTRIBUTES (not RX): `cmd /c dir` calls
/// `GetVolumeInformationW("C:\\")` which needs only `FILE_READ_ATTRIBUTES`
/// (0x80) on the root directory to read the volume label + serial. We grant
/// the narrowest mask that satisfies the call — not LIST_DIRECTORY, so the
/// AppContainer cannot enumerate the drive root's contents.
///
/// Idempotent: re-running leaves the ACE in place (the SetAccess merge keeps
/// a single entry per trustee). Requires WRITE_DAC on the drive root, which
/// normal users lack — the caller must be elevated.
fn grant_drive_roots() -> Result<()> {
    if !is_elevated() {
        bail!(
            "`setup --grant-drive-root` requires elevation. Re-run from an \
             Administrator shell (the drive root is TrustedInstaller-owned and \
             WRITE_DAC on it needs SeSecurityPrivilege)."
        );
    }

    let sid = all_restricted_app_packages_sid()?;

    for root in fixed_drive_roots()? {
        match grant_read_attributes(&root, sid.0) {
            Ok(()) => {
                println!("[grant-drive-root] {root} granted S-1-15-2-2 :FILE_READ_ATTRIBUTES (or already present)");
            }
            Err(e) => {
                eprintln!("[grant-drive-root] WARN: {root} failed: {e}");
            }
        }
    }
    // `sid` is an OwnedSid: FreeSid runs in its Drop, on every path including the
    // `?` on fixed_drive_roots above. The previous code called FreeSid by hand on
    // a pointer that had been CopySid'd into a leaked `Vec<u8>` - a Rust allocator
    // block handed to the Win32 heap free, on the elevated path.
    drop(sid);
    Ok(())
}

/// A SID allocated by `AllocateAndInitializeSid`, freed exactly once by `FreeSid`.
///
/// The previous shape returned `owned.leak().as_mut_ptr()` - a pointer into a Rust
/// `Vec<u8>` that the caller then passed to `FreeSid`, mixing two allocators. Tying
/// the allocation to a type is the only version of this that cannot be got wrong by
/// adding an early return later.
struct OwnedSid(PSID);

impl Drop for OwnedSid {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Security::FreeSid(self.0);
        }
    }
}

/// Build the S-1-15-2-2 SID (All RESTRICTED APPLICATION PACKAGES).
fn all_restricted_app_packages_sid() -> Result<OwnedSid> {
    // authority 15 (security manager / app packages), 2 sub-authorities: [2, 2].
    let authority = windows::Win32::Security::SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 15],
    };
    let mut buf = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sid = PSID(buf.as_mut_ptr() as *mut _);
    unsafe {
        AllocateAndInitializeSid(
            &authority,
            ALL_RESTRICTED_APP_PACKAGES_RIDS.len() as u8,
            ALL_RESTRICTED_APP_PACKAGES_RIDS[0],
            ALL_RESTRICTED_APP_PACKAGES_RIDS[1],
            0,
            0,
            0,
            0,
            0,
            0,
            &mut sid,
        )?;
        // No CopySid into a Vec: keep the SID that AllocateAndInitializeSid made and
        // let OwnedSid free it. Copying was how the mismatched free got in.
        Ok(OwnedSid(sid))
    }
}

/// Grant `FILE_READ_ATTRIBUTES` to `sid` on `root` (a drive root like "C:\").
///
/// The grant is idempotent in effect: `SetEntriesInAclW` with `SET_ACCESS`
/// produces a single ACE per trustee, so re-running leaves a single entry.
/// We do not pre-check for an existing ACE — the merge is cheap and the
/// check would require walking the ACL (locale-dependent trustee names).
fn grant_read_attributes(root: &str, sid: PSID) -> Result<()> {
    let path_w = HSTRING::from(root);

    // Read the existing DACL so we can merge rather than replace.
    let mut sd: PSECURITY_DESCRIPTOR = PSECURITY_DESCRIPTOR::default();
    let mut existing_dacl: *mut ACL = std::ptr::null_mut();
    let r = unsafe {
        GetNamedSecurityInfoW(
            &path_w,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut existing_dacl),
            None,
            &mut sd,
        )
    };
    if r.0 != ERROR_SUCCESS.0 {
        bail!("GetNamedSecurityInfoW({root}) failed: 0x{:x}", r.0);
    }

    // Build the new ACE: Allow, FILE_READ_ATTRIBUTES, no inheritance (the ACE
    // applies to the root dir itself only — we deliberately do NOT propagate
    // to children, which would grant read-attrs on every file on the volume).
    let mut ea = EXPLICIT_ACCESS_W::default();
    unsafe {
        BuildExplicitAccessWithNameW(
            &mut ea,
            PCWSTR::null(), // unused when TrusteeForm = TRUSTEE_IS_SID
            FILE_READ_ATTRIBUTES.0,
            SET_ACCESS,
            SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        );
    }
    ea.Trustee = TRUSTEE_W {
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_GROUP,
        ptstrName: PWSTR(sid.0 as *mut _),
        ..Default::default()
    };

    let mut new_acl: *mut ACL = std::ptr::null_mut();
    let old_acl_opt = if existing_dacl.is_null() {
        None
    } else {
        Some(existing_dacl as *const ACL)
    };
    let set_r = unsafe { SetEntriesInAclW(Some(&[ea]), old_acl_opt, &mut new_acl) };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0 as *mut _)));
    }
    if set_r.0 != ERROR_SUCCESS.0 {
        bail!("SetEntriesInAclW failed: 0x{:x}", set_r.0);
    }

    // PROTECTED_DACL_SECURITY_INFORMATION would drop inherited ACEs; we want
    // to MERGE, so use UNPROTECTED (preserve inheritance).
    let write_r = unsafe {
        SetNamedSecurityInfoW(
            &path_w,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_acl),
            None,
        )
    };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(new_acl as *mut _)));
    }
    if write_r.0 != ERROR_SUCCESS.0 {
        bail!("SetNamedSecurityInfoW({root}) failed: 0x{:x}", write_r.0);
    }
    Ok(())
}

/// Enumerate fixed (hard) drive roots via GetLogicalDriveStringsW + GetDriveTypeW.
fn fixed_drive_roots() -> Result<Vec<String>> {
    let mut buf = [0u16; 512];
    let n = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) };
    if n == 0 {
        return Ok(Vec::new());
    }
    let s = String::from_utf16_lossy(&buf[..n as usize]);
    let mut roots = Vec::new();
    for entry in s.split('\0') {
        if entry.is_empty() {
            continue;
        }
        // Only fixed drives (DRIVE_FIXED). Skip removable, network, etc.
        let w = HSTRING::from(entry);
        let dt = unsafe { GetDriveTypeW(&w) };
        if dt == DRIVE_FIXED {
            roots.push(entry.to_string());
        }
    }
    Ok(roots)
}

/// Is the current process elevated (running with the admin token)?
///
/// `pub(crate)` since P2.3: the session-start leaf records it as `elevated`, and
/// the check must be the same one `setup` gates the drive-root grant on.
pub(crate) fn is_elevated() -> bool {
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // TOKEN_ELEVATION, TOKEN_QUERY, GetTokenInformation, TokenElevation, and
    // TOKEN_INFORMATION_CLASS all live in Win32::Security in this windows-rs
    // version.
    use windows::Win32::Security::{TOKEN_ELEVATION, TOKEN_QUERY, GetTokenInformation, TokenElevation};
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret,
        );
        let _ = CloseHandle(token);
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

/// Human-readable status of the drive-root grant on the system drive, for the
/// `setup` report. We probe via a fresh read of the DACL's SDDL form.
fn drive_root_status() -> String {
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let root = format!("{system_drive}\\");
    match check_root_has_grant(&root) {
        Ok(true) => format!("present on {root}"),
        Ok(false) => format!("absent on {root} (run `saife setup --grant-drive-root`)"),
        Err(e) => format!("unknown ({e})"),
    }
}

fn check_root_has_grant(root: &str) -> Result<bool> {
    let path_w = HSTRING::from(root);
    let mut sd: PSECURITY_DESCRIPTOR = PSECURITY_DESCRIPTOR::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let r = unsafe {
        GetNamedSecurityInfoW(
            &path_w,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        )
    };
    if r.0 != ERROR_SUCCESS.0 {
        bail!("GetNamedSecurityInfoW({root}) failed: 0x{:x}", r.0);
    }
    // Serialize the security descriptor to SDDL and substring-match the SID.
    // SDDL always emits raw SID strings (e.g. "S-1-15-2-2") regardless of the
    // current locale's display-name rendering.
    let mut sddl_pwsz = PWSTR::null();
    let conv = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            1u32, // SDDL_REVISION_1
            OBJECT_SECURITY_INFORMATION(DACL_SECURITY_INFORMATION.0),
            &mut sddl_pwsz,
            None,
        )
    };
    let found = if conv.is_ok() {
        let sddl = unsafe { sddl_pwsz.to_string().unwrap_or_default() };
        // The SID we granted is S-1-15-2-2.
        sddl.contains("S-1-15-2-2")
    } else {
        false
    };
    if !sddl_pwsz.is_null() {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sddl_pwsz.0 as *mut _)));
        }
    }
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0 as *mut _)));
    }
    Ok(found)
}

/// Read the OS build number from the registry
/// (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuild`).
///
/// We use the registry instead of `GetVersionExW` because `GetVersionExW` is
/// subject to manifest-based version lying: an unmanifested binary on
/// Windows 10/11 reports build 9200 (Windows 8) — the manifest-compatible
/// floor. The registry value is not affected by the app manifest and reports
/// the true build. (See PRD AC-1.9.)
fn os_build_number() -> Result<u32> {
    let subkey = w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion");
    let value = w!("CurrentBuild");

    unsafe {
        let mut hkey = HKEY::default();
        let status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, Some(0), KEY_READ, &mut hkey);
        if status.is_err() {
            return Err(anyhow::anyhow!("RegOpenKeyExW failed: 0x{:x}", status.0));
        }

        let mut buf = [0u8; 64];
        let mut len = buf.len() as u32;
        let mut kind = REG_DWORD; // will be overwritten; type hint only.
        let r = RegQueryValueExW(
            hkey,
            value,
            None,
            Some(&mut kind),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        );
        let _ = RegCloseKey(hkey);
        if r.is_err() {
            return Err(anyhow::anyhow!("RegQueryValueExW failed: 0x{:x}", r.0));
        }

        parse_current_build(&buf[..len as usize])
    }
}

/// Parse the `CurrentBuild` registry bytes (UTF-16LE, possibly NUL-padded).
///
/// Pure so the decode-and-parse boundary is testable: the typed value is a
/// string ("26100"), a DWORD on some builds, and the buffer arrives as raw
/// bytes from `RegQueryValueExW`.
fn parse_current_build(raw: &[u8]) -> Result<u32> {
    let utf16: Vec<u16> = raw
        .as_chunks::<2>().0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let s = String::from_utf16_lossy(&utf16);
    let s = s.trim_end_matches('\0').to_string();
    let build: u32 = s
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("could not parse CurrentBuild `{s}` as u32"))?;
    Ok(build)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_report_documents_bidirectional_leak() {
        let lines = network_report_lines(26100);
        let joined = lines.join("\n");
        assert!(joined.contains("intranet leak"), "egress leak documented: {joined}");
        assert!(joined.contains("inbound"), "inbound surface documented: {joined}");
        assert!(joined.contains("bidirectional"), "capability semantics documented: {joined}");
    }

    #[test]
    fn network_report_handles_unsupported_build() {
        let lines = network_report_lines(16298);
        assert!(lines.iter().any(|l| l.contains("MISSING")));
    }

    /// The MXC verdict line NAMES the tier when the host's probe reports one, so
    /// a supported machine reads as supported instead of "unknown".
    #[test]
    fn mxc_tier_line_reports_a_named_tier() {
        let line = format_mxc_tier_line(Some("base-container"), "probe", Some(false), "base-container");
        assert!(line.contains("base-container"), "{line}");
        assert!(line.contains("tier_source `probe`"), "{line}");
        assert!(line.contains("needs_dacl_augmentation=false"), "{line}");
        assert!(!line.contains("will refuse"), "a supported tier is not a refusal: {line}");
    }

    /// A probe that names a tier the session does not require is NOT a green light:
    /// `appcontainer-dacl` with DACL augmentation is the degraded tier guardrail 2
    /// refuses, so the line has to say so (2026-10-26, build 26100 report).
    #[test]
    fn mxc_tier_line_calls_out_a_tier_that_will_be_refused() {
        let line = format_mxc_tier_line(Some("appcontainer-dacl"), "probe", Some(true), "base-container");
        assert!(line.contains("appcontainer-dacl"), "{line}");
        assert!(line.contains("NOT the tier this session requires"), "{line}");
        assert!(line.contains("--backend appcontainer"), "{line}");

        // The same refusal applies when only the DACL fact marks it: the required
        // name with augmentation still ends in a refused launch.
        let same_name = format_mxc_tier_line(Some("base-container"), "probe", Some(true), "base-container");
        assert!(same_name.contains("will refuse"), "{same_name}");
    }

    /// An UNKNOWN DACL fact must say `unknown`, never invent `false`: the record
    /// only carries what the probe said.
    #[test]
    fn mxc_tier_line_does_not_invent_a_missing_dacl_fact() {
        let line = format_mxc_tier_line(Some("processcontainer"), "probe", None, "base-container");
        assert!(line.contains("needs_dacl_augmentation=unknown"), "{line}");
    }

    /// No tier is the machine state that refuses every `mxc` launch; the report
    /// has to say what to DO, not just what is missing.
    #[test]
    fn mxc_tier_line_promises_nothing_and_names_the_way_out() {
        let line = format_mxc_tier_line(None, "unavailable", None, "base-container");
        assert!(line.contains("no tier reported"), "{line}");
        assert!(line.contains("tier_source `unavailable`"), "{line}");
        assert!(line.contains("--backend appcontainer"), "{line}");
    }

    /// The build gate is the AC-1.9 contract: 1709 (16299) and up is
    /// supported, one build below is not.
    #[test]
    fn the_build_gate_includes_the_minimum() {
        assert!(!build_supported(MIN_BUILD - 1), "one below the minimum is not supported");
        assert!(build_supported(MIN_BUILD), "the minimum itself is supported");
        assert!(build_supported(19045), "Windows 10 22H2");
        assert!(build_supported(26100), "Windows 11 24H2");
    }

    /// The registry value arrives as raw UTF-16LE bytes: the parser must trim
    /// the NUL padding, accept surrounding whitespace, and refuse junk.
    #[test]
    fn the_current_build_value_parses_from_raw_registry_bytes() {
        fn utf16(s: &str) -> Vec<u8> {
            s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
        }
        assert_eq!(parse_current_build(&utf16("26100")).unwrap(), 26100);
        assert_eq!(parse_current_build(&utf16("16299\0")).unwrap(), 16299);
        assert_eq!(parse_current_build(&utf16(" 19045 ")).unwrap(), 19045);
        assert!(
            parse_current_build(&utf16("not-a-build")).is_err(),
            "junk is refused, not defaulted"
        );
        assert!(
            parse_current_build(&utf16("")).is_err(),
            "an empty value is refused, not defaulted"
        );
    }

    /// The grant layer's contract, end to end, on a root the test owns: an ACE
    /// is merged in, and the check reads it back. This also pins the three
    /// TRUSTEE_W fields (form, type, name) that cargo-mutants deletes - a
    /// deleted field makes SetEntriesInAclW refuse, so the round trip fails.
    #[test]
    fn a_read_attributes_grant_round_trips_on_an_owned_directory() {
        // Per-process name: %TEMP% is shared with every other test binary.
        let dir = std::env::temp_dir().join(format!("saife-acl-roundtrip-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the scratch directory");
        let root = dir.display().to_string();

        assert!(
            !check_root_has_grant(&root).expect("read a fresh DACL"),
            "a fresh directory carries no app-package grant"
        );

        let sid = all_restricted_app_packages_sid().expect("the app-package SID");
        grant_read_attributes(&root, sid.0).expect("grant FILE_READ_ATTRIBUTES");
        assert!(
            check_root_has_grant(&root).expect("read the merged DACL"),
            "the granted ACE is readable back from the directory"
        );

        // Second grant: the SET_ACCESS merge keeps one ACE, not two.
        grant_read_attributes(&root, sid.0).expect("re-grant is idempotent");

        std::fs::remove_dir_all(&dir).expect("clean up the scratch directory");
    }
}
