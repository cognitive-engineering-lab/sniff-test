pub fn through_two_crates() {
    marker_instances_dep::generic::<u8>();
    marker_instances_dep::check_size::<u8>();

    marker_instances_left::instantiate();
}
