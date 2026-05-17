fn main() {
    tonic_prost_build::compile_protos("command_executor.proto").unwrap();
}
