#![allow(unused_must_use)]

macro_rules! first_two {
    ($v:expr) => {
        $v[0] + $v[1]
    };
}

pub fn sum_first_two(v: &[u32]) -> u32 {
    first_two!(v);
    first_two_fn(v)
}

fn first_two_fn(v: &[u32]) -> u32 {
    v[0] + v[1]
}
