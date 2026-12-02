/// # Panics
/// Panics when the input is invalid.
fn documented() {}

fn shared() {
    documented();
}

fn left() {
    shared();
}

fn right() {
    shared();
}

fn join() {
    left();
    right();
}

pub fn root() {
    join();
}
