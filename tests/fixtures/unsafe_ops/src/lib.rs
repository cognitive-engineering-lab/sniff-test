//! ```bless
//! case unsafe_op_missing_justification_can_be_denied
//! args --manifest unsafe-op-missing-justification-can-be-denied.toml
//!
//! case unsafe_op_overrides_use_umbrella_fallback
//! args --manifest unsafe-op-overrides-use-umbrella-fallback.toml
//!
//! case unsafe_ops
//! ```

//! One unmarked unsafe operation per detected kind.

use std::arch::asm;

static mut COUNTER: u32 = 0;

unsafe extern "C" {
    static ENV_FLAG: u32;
}

pub union Bits {
    pub word: u32,
    pub bytes: [u8; 4],
}

pub fn deref_unjustified(ptr: *const u32) -> u32 {
    unsafe { *ptr }
}

pub fn mutable_static_unjustified() -> u32 {
    unsafe { COUNTER }
}

pub fn extern_static_unjustified() -> u32 {
    unsafe { ENV_FLAG }
}

pub fn union_read_unjustified(bits: &Bits) -> u32 {
    unsafe { bits.word }
}

pub fn asm_unjustified() {
    unsafe {
        asm!("nop");
    }
}
