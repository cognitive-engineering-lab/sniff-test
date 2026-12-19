#[deny(sniff_test::file)]
pub fn write_through_dependency(path: &std::path::Path) -> std::io::Result<()> {
    attribute_dependency::write(path)
}
