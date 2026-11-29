fn main() {
    // AppleMobileFileIntegrity is a private framework loaded with dlopen at
    // runtime, so it is not linked here. These three are public.
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
    println!("cargo:rustc-link-lib=framework=Security");
    println!("cargo:rustc-link-lib=dylib=objc");
}
