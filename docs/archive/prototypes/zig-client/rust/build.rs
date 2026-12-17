fn main() {
    println!("cargo:rerun-if-env-changed=BASE_URL");
    println!("cargo:rerun-if-env-changed=TOKEN");

    let base_url = std::env::var("BASE_URL").unwrap_or_default();
    let token = std::env::var("TOKEN").unwrap_or_default();

    println!("cargo:rustc-env=MUZZLE_BASE_URL={base_url}");
    println!("cargo:rustc-env=MUZZLE_TOKEN={token}");
}
