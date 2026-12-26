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

# 3. Cargo.toml: add lzma-rs for .ko.xz decompression (pure Rust, no C deps)
patch(
    "crates/skyward/Cargo.toml",
    'libc = { workspace = true }',
    'libc = { workspace = true }\nlzma-rs = "=0.3.0"'
)

# 4. wlan.rs: unpack qca_cld3_wlan.ko.xz, place firmware from vendor/modem, insmod
patch(
    "crates/skyward/src/wlan.rs",
    "fn bring_up(cfg: &Config, modules: &[PathBuf]) -> Result<()> {\n    let net = Path::new(\"/sys/class/net\").join(&cfg.interface);\n    if !net.exists() {\n",
    "fn bring_up(cfg: &Config, modules: &[PathBuf]) -> Result<()> {\n    let net = Path::new(\"/sys/class/net\").join(&cfg.interface);\n    if !net.exists() {\n        k7_prepare_wifi()?;\n"
)

wlan_extra = r'''
fn k7_mount_ro(dev: &str, dir: &str) -> bool {
    use std::process::Command;
    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    if mounts.lines().any(|l| l.split_whitespace().nth(1) == Some(dir)) {
        return true;
    }
    if !Path::new(dev).exists() {
        return false;
    }
    let _ = fs::create_dir_all(dir);
    let ok = Command::new("/system/bin/mount")
        .args(["-o", "ro", dev, dir])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        let _ = skyward_sys::kmsg(&format!("k7wlan: mounted {dev} at {dir}"));
    }
    ok
}

fn k7_is_fw_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.ends_with(".bin")
        || low.ends_with(".ini")
        || low.ends_with(".mbn")
        || low.contains("bdwlan")
        || low.contains("bd_wlan")
        || low.contains("wcnss")
        || low.contains("wlanmdsp")
        || low.contains("otp")
        || low.starts_with("bdw")
}

fn k7_copy_firmware(src: &Path, dst_root: &Path, depth: u32, budget: &mut usize) {
    if depth == 0 || *budget == 0 {
        return;
    }
    let Ok(rd) = fs::read_dir(src) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            k7_copy_firmware(&p, dst_root, depth - 1, budget);
        } else if k7_is_fw_name(&name) && *budget > 0 {
            if let Ok(bytes) = fs::read(&p) {
                let to = dst_root.join(&name);
                if !to.exists() {
                    if fs::write(&to, &bytes).is_ok() {
                        *budget -= 1;
                    }
                }
            }
        }
    }
}

fn k7_prepare_wifi() -> Result<()> {
    let xz_path = Path::new("/k7wlan/qca_cld3_wlan.ko.xz");
    if !xz_path.exists() {
        return Ok(());
    }
    let ko_dst = Path::new("/tmp/qca_cld3_wlan.ko");
    if !ko_dst.exists() {
        // 1. Gather Wi-Fi firmware from vendor, odm, and modem partition into /etc/firmware
        let etc_fw = Path::new("/etc/firmware");
        let _ = fs::create_dir_all(etc_fw);
        k7_mount_ro("/dev/block/mapper/vendor", "/vendor");
        if !Path::new("/vendor/etc/wifi").exists() {
            for d in ["dm-0", "dm-1", "dm-2", "dm-3", "dm-4"] {
                let dev = format!("/dev/block/{d}");
                if k7_mount_ro(&dev, "/vendor") && Path::new("/vendor/etc/wifi").exists() {
                    break;
                }
            }
        }
        k7_mount_ro("/dev/block/by-name/odm", "/odm");
        k7_mount_ro("/dev/block/mapper/odm", "/odm");
        k7_mount_ro("/dev/block/by-name/modem", "/tmp/modemfw");
        let mut budget = 400usize;
        for dir in [
            "/vendor/firmware",
            "/vendor/etc/wifi",
            "/odm/firmware",
            "/odm/etc/wifi",
            "/tmp/modemfw/image",
            "/tmp/modemfw",
            "/lib/firmware",
        ] {
            k7_copy_firmware(Path::new(dir), etc_fw, 3, &mut budget);
        }
        // Place WCNSS_qcom_cfg.ini where qca_cld looks for it on vendor
        if !Path::new("/vendor/etc/wifi/WCNSS_qcom_cfg.ini").exists() {
            if let Ok(b) = fs::read("/etc/firmware/WCNSS_qcom_cfg.ini") {
                let _ = fs::create_dir_all("/vendor/etc/wifi");
                let _ = fs::write("/vendor/etc/wifi/WCNSS_qcom_cfg.ini", b);
            }
        }

        // 2. Decompress qca_cld3_wlan.ko.xz and insmod it
        let xz = fs::read(xz_path).context("read /k7wlan/qca_cld3_wlan.ko.xz")?;
        let mut ko = Vec::new();
        lzma_rs::xz_decompress(&mut std::io::Cursor::new(xz), &mut ko)
            .map_err(|e| anyhow::anyhow!("decompress qca_cld3_wlan.ko.xz failed: {e}"))?;
        fs::write(ko_dst, &ko).context("write /tmp/qca_cld3_wlan.ko")?;
        let _ = skyward_sys::kmsg(&format!("k7wlan: insmod {} ({} bytes, copied {} fw files)", ko_dst.display(), ko.len(), 400 - budget));
        if let Err(e) = skyward_modules::insmod(ko_dst, "") {
            let dmesg = std::process::Command::new("/system/bin/dmesg")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).chars().collect::<Vec<char>>())
                .map(|chars| {
                    let n = chars.len();
                    chars[n.saturating_sub(30)..].iter().collect::<String>()
                })
                .unwrap_or_default();
            anyhow::bail!("insmod qca_cld3_wlan failed: {e:#} | dmesg: {}", dmesg.replace('\n', " | "));
        }
    }
    Ok(())
}
'''
dp_w = os.path.join(root, "crates/skyward/src/wlan.rs")
with io.open(dp_w, "a", encoding="utf-8", newline="\n") as f:
    f.write(wlan_extra)
print("appended k7_prepare_wifi to wlan.rs")

# 5. UI enums and state for K7 safe boot <-> bootbak swap
patch(
    "crates/skyward-ui/src/app/mod.rs",
    "    Relabel,\n    /// The partitions whose filesystems can be repaired or made afresh as",
    "    Relabel,\n    /// K7 swap of boot and bootbak slots without touching vbmeta.\n    K7Swap,\n    /// The partitions whose filesystems can be repaired or made afresh as"
)
patch(
    "crates/skyward-ui/src/app/mod.rs",
    "    Relabel,\n    /// Do to the partition the filesystem page shows what it chose.",
    "    Relabel,\n    /// Swap boot and bootbak on K7.\n    K7Swap,\n    /// Do to the partition the filesystem page shows what it chose."
)
# Add K7SwapBoot inside Effect enum only
modp = os.path.join(root, "crates/skyward-ui/src/app/mod.rs")
mt = io.open(modp, "r", encoding="utf-8").read()
es = mt.index("pub enum Effect {")
ee = mt.index("\npub struct", es) if "\npub struct" in mt[es:] else mt.index("\nimpl ", es)
seg = mt[es:ee]
old_arm = "    Relabel,\n"
assert seg.count(old_arm) == 1, f"Effect enum Relabel count={seg.count(old_arm)}"
seg = seg.replace(old_arm, "    Relabel,\n    K7SwapBoot,\n", 1)
mt = mt[:es] + seg + mt[ee:]
io.open(modp, "w", encoding="utf-8", newline="\n").write(mt)
print("patched Effect::K7SwapBoot")

patch(
    "crates/skyward-ui/src/app/state.rs",
    "    pub traffic: Traffic,",
    "    pub k7_swap_status: Option<String>,\n    pub traffic: Traffic,"
)
patch(
    "crates/skyward-ui/src/app/state.rs",
    "            traffic: Traffic::default(),",
    "            k7_swap_status: None,\n            traffic: Traffic::default(),"
)
patch(
    "crates/skyward-ui/src/app/split.rs",
    "        | Screen::Relabel\n",
    "        | Screen::Relabel\n        | Screen::K7Swap\n"
)
patch(
    "crates/skyward-ui/src/app/act.rs",
    "            Confirm::Relabel => match self.state.data {",
    "            Confirm::K7Swap => fx.push(Effect::K7SwapBoot),\n            Confirm::Relabel => match self.state.data {"
)

# pages.rs: route, confirm label, advanced row, and k7swap page
patch(
    "crates/skyward-ui/src/pages.rs",
    "        Screen::Relabel => relabel(cx),",
    "        Screen::Relabel => relabel(cx),\n        Screen::K7Swap => k7swap(cx),"
)
patch(
    "crates/skyward-ui/src/pages.rs",
    "        Confirm::Relabel => (confirm::FIX, true),",
    "        Confirm::Relabel => (confirm::FIX, true),\n        Confirm::K7Swap => (confirm::SWITCH, true),"
)
patch(
    "crates/skyward-ui/src/pages.rs",
    "        Row::new(l.pick(texts::page::UPDATE)).icon(GREEN, Icon::Layers).trail(Trail::Value(update_value(cx))),\n    ]);",
    "        Row::new(l.pick(texts::page::UPDATE)).icon(GREEN, Icon::Layers).trail(Trail::Value(update_value(cx))),\n        Row::new(\"双系统切换 (boot/bak)\").icon(PURPLE, Icon::Layers),\n    ]);"
)
patch(
    "crates/skyward-ui/src/pages.rs",
    "        Action::Open(Screen::Update),\n    ]);\n    Frame::new(t, c, out, l.pick(texts::page::ADVANCED), top)",
    "        Action::Open(Screen::Update),\n        Action::Open(Screen::K7Swap),\n    ]);\n    Frame::new(t, c, out, l.pick(texts::page::ADVANCED), top)"
)

k7swap_page = r'''pub fn k7swap(cx: &Ctx) -> Frame {
    let (t, f, s) = (cx.t, cx.f, cx.state);
    let mut c = page(cx);
    let mut out = Vec::new();
    let top = t.m.content_top;
    let mut y = widgets::paragraph(&mut c, t, f, top, "安全切换 K7 系统/内核槽：交换 boot 与 bootbak 的内容，自动清理 misc 启动恢复标志。绝不触碰 vbmeta、vbmetabak、dtbo（与旧 TWRP 导致红字退回 recovery 的错误做法不同）。");
    y = widgets::footnote(&mut c, t, f, y, "说明：K7 的 bootbak 是同一套 system 的另一套 boot/内核分区，不是独立的 super 系统。切换成功后点左上角返回 → 重启 → 系统 即可进入另一槽。若提示未检测到 bootbak，说明本机没有该分区。");
    if let Some(st) = &s.k7_swap_status {
        y = widgets::footnote(&mut c, t, f, y, st);
    }
    let (label, danger) = confirm_label(Confirm::K7Swap, cx.state);
    let track = widgets::confirm(&mut c, t, f, y + t.m.dp(24.0), label, danger, s.confirm);
    out.push(Hit { rect: track, action: Action::Confirm(Confirm::K7Swap) });
    return Frame::new(t, c, out, "双系统切换 (boot/bak)", top);
}

'''
patch(
    "crates/skyward-ui/src/pages.rs",
    "pub fn relabel(cx: &Ctx) -> Frame {",
    k7swap_page + "pub fn relabel(cx: &Ctx) -> Frame {"
)

# 6. Runtime implementation in ui.rs: swap boot<->bootbak with rollback and verify
patch(
    "crates/skyward/src/ui.rs",
    "            Effect::Relabel => self.relabel(now)?,",
    "            Effect::Relabel => self.relabel(now)?,\n            Effect::K7SwapBoot => self.k7_swap_boot(now)?,"
)

k7_swap_fn = r'''    fn k7_swap_boot(&mut self, now: u64) -> Result<()> {
        use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
        fn find_by_name(name: &str) -> Option<std::path::PathBuf> {
            let p = std::path::PathBuf::from(format!("/dev/block/by-name/{name}"));
            if p.exists() { return Some(p); }
            let mut stack = vec![std::path::PathBuf::from("/dev/block")];
            while let Some(d) = stack.pop() {
                if let Ok(rd) = std::fs::read_dir(&d) {
                    for e in rd.flatten() {
                        let p = e.path();
                        if p.file_name().map(|n| n == "by-name").unwrap_or(false) {
                            let cand = p.join(name);
                            if cand.exists() { return Some(cand); }
                        } else if p.is_dir() {
                            stack.push(p);
                        }
                    }
                }
            }
            None
        }
        fn read_blk(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
            let mut f = std::fs::File::open(path)?;
            let mut out = Vec::with_capacity(64 * 1024 * 1024);
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 { break; }
                out.extend_from_slice(&buf[..n]);
            }
            Ok(out)
        }
        fn write_blk(path: &std::path::Path, data: &[u8]) -> std::io::Result<Vec<u8>> {
            let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
            f.write_all(data)?;
            f.sync_all()?;
            drop(f);
            std::thread::sleep(std::time::Duration::from_millis(150));
            read_blk(path)
        }
        let msg: String;
        let b1 = find_by_name("boot");
        let b2 = find_by_name("bootbak");
        match (b1, b2) {
            (Some(p_boot), Some(p_bak)) => {
                let work = || -> std::result::Result<String, String> {
                    let orig_boot = read_blk(&p_boot).map_err(|e| format!("读取 boot 失败: {e}"))?;
                    let orig_bak = read_blk(&p_bak).map_err(|e| format!("读取 bootbak 失败: {e}"))?;
                    if orig_boot.len() < 4096 || orig_bak.len() < 4096 {
                        return Err(format!("分区读回长度异常 (boot={}B, bootbak={}B)", orig_boot.len(), orig_bak.len()));
                    }
                    // Write bootbak content into boot
                    let chk1 = write_blk(&p_boot, &orig_bak).map_err(|e| {
                        let _ = write_blk(&p_boot, &orig_boot);
                        format!("写入 boot 出错已回滚: {e}")
                    })?;
                    if chk1 != orig_bak {
                        let _ = write_blk(&p_boot, &orig_boot);
                        return Err("写入 boot 后回读校验不一致，已自动恢复原 boot".into());
                    }
                    // Write boot content into bootbak
                    let chk2 = write_blk(&p_bak, &orig_boot).map_err(|e| {
                        let _ = write_blk(&p_boot, &orig_boot);
                        let _ = write_blk(&p_bak, &orig_bak);
                        format!("写入 bootbak 出错已回滚两分区: {e}")
                    })?;
                    if chk2 != orig_boot {
                        let _ = write_blk(&p_boot, &orig_boot);
                        let _ = write_blk(&p_bak, &orig_bak);
                        return Err("写入 bootbak 后回读校验不一致，已回滚恢复原两分区".into());
                    }
                    // Clear misc BCB command (first 32 bytes) so bootloader boots system, not recovery
                    if let Some(pm) = find_by_name("misc") {
                        let mut f = std::fs::OpenOptions::new().read(true).write(true).open(&pm);
                        if let Ok(mut file) = f {
                            let mut head = [0u8; 32];
                            if file.read_exact(&mut head).is_ok() && head.iter().any(|&b| b != 0) {
                                if file.seek(SeekFrom::Start(0)).is_ok() && file.write_all(&[0u8; 32]).is_ok() {
                                    let _ = file.sync_all();
                                }
                            }
                        }
                    }
                    Ok("切换完成！boot ↔ bootbak 已交换并回读校验一致（未动 vbmeta，已清 misc 引导标记）。点左上角返回 → 重启 → 系统 进入新槽。".to_string())
                };
                match work() {
                    Ok(m) => msg = m,
                    Err(e) => msg = format!("切换失败：{e}"),
                }
            }
            _ => {
                msg = "未检测到双槽分区（需要 boot 与 bootbak 同时存在），未做任何修改。".to_string();
            }
        }
        let _ = skyward_sys::kmsg(&format!("k7_swap_boot: {msg}"));
        self.app.state.k7_swap_status = Some(msg.clone());
        self.app.report(&msg, now);
        Ok(())
    }

'''
patch(
    "crates/skyward/src/ui.rs",
    "    fn relabel(&mut self, now: u64) -> Result<()> {",
    k7_swap_fn + "    fn relabel(&mut self, now: u64) -> Result<()> {"
)
print("ALL K7 PATCHES APPLIED OK")
