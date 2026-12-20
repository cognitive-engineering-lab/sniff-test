// Closures lexically inherit the enclosing unsafe block, so its `// SAFETY:`
// justification must flow into closure bodies.
#![warn(sniff_test::safety)]

unsafe fn dangerous() {}

pub fn justified_closure() {
    // SAFETY: dangerous has no requirements in this fixture.
    unsafe {
        (|| dangerous())();
    }
}

pub fn unjustified_closure() {
    unsafe {
        (|| dangerous())();
    }
}
