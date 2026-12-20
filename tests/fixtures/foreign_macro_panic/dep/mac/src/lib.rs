#[macro_export]
macro_rules! impl_wrap {
    ($ty:ident) => {
        impl $ty {
            pub fn wrap_get(value: u8) -> Self {
                assert!(value != 0);
                $ty(value)
            }

            pub fn wrap_create(value: u8) -> Self {
                assert!(value != 0);
                $ty(value)
            }
        }
    };
}
