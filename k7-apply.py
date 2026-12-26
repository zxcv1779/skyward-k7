import io, os, sys

root = sys.argv[1] if len(sys.argv) > 1 else "src"

def patch(path, old, new):
    p = os.path.join(root, path)
    txt = io.open(p, "r", encoding="utf-8").read()
    cnt = txt.count(old)
    assert cnt == 1, f"expected 1 occurrence in {path}, got {cnt}: {old[:80]!r}"
    txt = txt.replace(old, new, 1)
    io.open(p, "w", encoding="utf-8", newline="\n").write(txt)
    print(f"patched {path}: ok")

# 1. decrypt.rs: hook OPPO official libdecrypt engine via k7dec
patch(
    "crates/skyward/src/decrypt.rs",
    "                Job::Open => Ended::Opened(with_data_keys(data::open_without_credential)),",
    "                Job::Open if k7_mode() => Ended::Opened(k7_open()),\n                Job::Open => Ended::Opened(with_data_keys(data::open_without_credential)),"
)
patch(
    "crates/skyward/src/decrypt.rs",
    "                Job::Unlock { closed, user, credential } => Ended::Unlocked { user, still: unlock(&closed, user, &credential) },",
    "                Job::Unlock { user, .. } if k7_mode() => Ended::Unlocked { user, still: Ok(Vec::new()) },\n                Job::Unlock { closed, user, credential } => Ended::Unlocked { user, still: unlock(&closed, user, &credential) },"
)

extra = r'''
/// OPPO K7 (PCLM50) ColorOS 11 FBE v1 wrappedkey_v0 support: open the data
/// partition using the vendor libdecrypt_recovery.so engine via k7dec.
fn k7_mode() -> bool {
    Path::new("/system/bin/k7dec").exists() && Path::new("/system/bin/k7dec_once.sh").exists()
}

fn k7_open() -> Result<Opening, String> {
    use std::process::Command;
    let cleartext = || {
        fs::read_dir("/data/data")
            .map(|rd| rd.filter_map(|e| e.ok()).any(|e| e.file_name() == "android"))
            .unwrap_or(false)
    };
    if cleartext() {
        return Ok(Opening { mounted: None, closed: Vec::new() });
    }
    let out = Command::new("/system/bin/sh")
        .arg("/system/bin/k7dec_once.sh")
        .env("LD_LIBRARY_PATH", "/system/lib64:/vendor/lib64")
        .output()
        .map_err(|e| format!("failed to run k7dec_once.sh: {e}"))?;
    if cleartext() {
        let _ = fs::write("/proc/sys/vm/drop_caches", b"3");
        Ok(Opening { mounted: None, closed: Vec::new() })
    } else {
        let text = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        let start = lines.len().saturating_sub(6);
        Err(format!("OPPO keymaster decrypt failed (rc {:?}): {}", out.status.code(), lines[start..].join(" | ")))
    }
}
'''
dp = os.path.join(root, "crates/skyward/src/decrypt.rs")
with io.open(dp, "a", encoding="utf-8", newline="\n") as f:
    f.write(extra)
print("appended k7_open to decrypt.rs")

# 2. main.rs: non-A/B boot fix (do not abort recovery on missing slot)
patch(
    "crates/skyward/src/main.rs",
    "            programs.extend(prepare(&cfg, booted_slot()?)?);",
    "            if let Ok(slot) = booted_slot() {\n                programs.extend(prepare(&cfg, slot)?);\n            } else {\n                skyward_sys::kmsg(\"non-A/B phone: skipping slot super mapping\")?;\n            }"
)
print("ALL K7 PATCHES APPLIED OK")
