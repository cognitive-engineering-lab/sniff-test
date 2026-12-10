pub struct Key(pub u8);

foreign_macro_mac::impl_wrap!(Key);

pub fn both(value: u8) -> u8 {
    Key::wrap_get(value).0 + Key::wrap_create(value).0
}
