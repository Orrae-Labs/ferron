#![forbid(unsafe_code)]

fn main() {
    ferron_entrypoint::init();
    ferron_entrypoint::main(ferron_entrypoint::default_profile());
}
