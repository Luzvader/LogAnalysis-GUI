pub struct Release {
    pub asset: &'static str,
    pub archive_sha: &'static str,
    pub binary_sha: &'static str,
}

pub fn release(os: &str, arch: &str) -> Option<Release> {
    let (asset, archive_sha, binary_sha) = match (os, arch) {
        ("windows", "x86_64") => (
            "x86_64-pc-windows-msvc.zip",
            "21b784caca5ade58b7db59ef91cd57d6ba453fe16f4416d47351526b0f65ae37",
            "534d29b27c25a83c7f3787d88af9b2a7fd068850fbd057bd90b7cc47d7b605ac",
        ),
        ("linux", "x86_64") => (
            "x86_64-unknown-linux-musl.tar.gz",
            "73a40ba6c7a1c4d2dc92f59976dfb043203e52d714d20efc906297a254a7a838",
            "faf20ef02acf73d62a9201936423a556f02ca4735277d87bea4523dcbc76daf2",
        ),
        ("linux", "aarch64") => (
            "aarch64-unknown-linux-musl.tar.gz",
            "0e36be83aaffe3e7d035547b5c7bd496c27c9b1d0956353ed47fcae39f9f3f08",
            "325b86dde226126c0accfa4730b7389affb2676c070f4244dd7b8e97415848a2",
        ),
        ("macos", "x86_64") => (
            "x86_64-apple-darwin.tar.gz",
            "30c5fb9f9a72008fc0b66788035157cce4d8ff27e8d48bc52ce135fdcc5a615e",
            "9b2d6f56fbc59be8fb34dad5f5527158f26ac6d5065a0371228e51827f9a3d1d",
        ),
        ("macos", "aarch64") => (
            "aarch64-apple-darwin.tar.gz",
            "a8914701b8b7406924b48f2427e819c79fc6e0a56c7f4ef871301cf4fe1b56cc",
            "38e4eaaddf0609656ad3c27f1d13f9c1e327925852b522d35c2aabc3a29c041d",
        ),
        _ => return None,
    };
    Some(Release {
        asset,
        archive_sha,
        binary_sha,
    })
}
