macro_rules! first {
    ($v:expr) => {
        *$v.first().unwrap()
    };
}

fn left(v: &[u8]) -> u8 {
    first!(v)
}

fn right(v: &[u8]) -> u8 {
    first!(v)
}

pub fn both(v: &[u8]) -> u8 {
    left(v) + right(v)
}
