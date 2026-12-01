use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo::rerun-if-changed=src/metal_ppr.m");
    println!("cargo::rerun-if-changed=shaders/csr_ppr.metal");
    println!("cargo::rerun-if-changed=kernels/csr_ppr.cu");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));

    if target_os == "macos" {
        let obj = out_dir.join("metal_ppr.o");
        let lib = out_dir.join("libaegis_metal_ppr.a");
        let status = Command::new("clang")
            .args([
                "-fobjc-arc",
                "-O3",
                "-Wall",
                "-Wextra",
                "-c",
                "src/metal_ppr.m",
                "-o",
            ])
            .arg(&obj)
            .status()
            .expect("failed to execute clang for Apple Metal ObjC bridge");
        assert!(
            status.success(),
            "clang failed to compile src/metal_ppr.m (exit {status:?})"
        );
        let ar_status = Command::new("ar")
            .arg("rcs")
            .arg(&lib)
            .arg(&obj)
            .status()
            .expect("failed to archive libaegis_metal_ppr.a");
        assert!(
            ar_status.success(),
            "ar failed to create libaegis_metal_ppr.a"
        );

        println!("cargo::rustc-link-search=native={}", out_dir.display());
        println!("cargo::rustc-link-lib=static=aegis_metal_ppr");
        println!("cargo::rustc-link-lib=framework=Metal");
        println!("cargo::rustc-link-lib=framework=Foundation");
    }

    if env::var_os("CARGO_FEATURE_CUDA").is_some() {
        let obj = out_dir.join("csr_ppr_cuda.o");
        let lib = out_dir.join("libaegis_cuda_ppr.a");
        let nvcc = env::var("NVCC").unwrap_or_else(|_| "nvcc".to_string());
        let status = Command::new(&nvcc)
            .args([
                "-O3",
                "-lineinfo",
                "--compiler-options",
                "-fPIC",
                "-c",
                "kernels/csr_ppr.cu",
                "-o",
            ])
            .arg(&obj)
            .status()
            .expect("CUDA feature enabled but nvcc could not be launched");
        assert!(
            status.success(),
            "nvcc failed to compile kernels/csr_ppr.cu"
        );

        let ar_status = Command::new("ar")
            .arg("rcs")
            .arg(&lib)
            .arg(&obj)
            .status()
            .expect("failed to archive libaegis_cuda_ppr.a");
        assert!(
            ar_status.success(),
            "ar failed to create libaegis_cuda_ppr.a"
        );

        println!("cargo::rustc-link-search=native={}", out_dir.display());
        println!("cargo::rustc-link-lib=static=aegis_cuda_ppr");
        println!("cargo::rustc-link-lib=dylib=cudart");
    }
}
