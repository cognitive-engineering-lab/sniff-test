#[sniff_test::forbid(panic)]
mod forbidden_scope {
    #[sniff_test::allow(panic)]
    pub fn attempted_override() {}
}

fn main() {
    forbidden_scope::attempted_override();
}
