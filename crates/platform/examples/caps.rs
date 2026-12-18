//! Prints what the kernel can do for hot reload (`just test-linux` shows it before the tests).

fn main() {
    let caps = ircu3_platform::probe();
    println!("kTLS caps: {}", caps.summary());
}
