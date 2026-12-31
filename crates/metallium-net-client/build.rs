// The client sources are modules of the program SDK (they use its system calls), not a library of their own. `links` above lets the SDK's build script read
// where they are, as `DEP_METALLIUM_NET_CLIENT_DIR`.
fn main() {
    let dir = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../client");
    println!("cargo:dir={}", dir.display());
    println!("cargo:rerun-if-changed=build.rs");
}
