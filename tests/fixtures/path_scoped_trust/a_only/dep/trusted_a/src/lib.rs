pub fn dependency_effect() {
    dep_b::dependency_effect();
}

pub fn own_callback() {
    dep_b::consume(|| panic!("trusted A callback"));
}

pub fn safety_effect() {
    dep_b::safety_effect();
}

pub fn std_dependency_effect() {
    let mut map = std::collections::HashMap::new();
    map.insert(1_u8, 2_u8);
}
