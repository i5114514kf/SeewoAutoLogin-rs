use std::path::Path;
use std::process::Command;

fn main() {
    slint_build::compile("ui/app.slint").expect("slint build failed");

    // 嵌入图标与版本信息（GNU 工具链用 windres；找不到就跳过并给出 warning）
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let rc = Path::new("res/app.rc");
        if rc.exists() {
            println!("cargo:rerun-if-changed=res/app.rc");
            println!("cargo:rerun-if-changed=res/app.ico");
            let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
            let res = out_dir.join("app.res");
            let status = Command::new("windres")
                .args(["-I", "res", "-O", "coff", "-o"])
                .arg(&res)
                .arg(rc)
                .status();
            match status {
                Ok(s) if s.success() => println!("cargo:rustc-link-arg={}", res.display()),
                Ok(s) => println!("cargo:warning=windres 失败（{s}），跳过图标/版本资源"),
                Err(e) => println!("cargo:warning=找不到 windres（{e}），跳过图标/版本资源"),
            }
        }
    }
}
