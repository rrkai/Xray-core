fn main() {
    let protos = [
        "proto/common/serial/typed_message.proto",
        "proto/common/protocol/user.proto",
        "proto/common/net/address.proto",
        "proto/common/net/port.proto",
        "proto/common/net/network.proto",
        "proto/common/geodata/geodat.proto",
        "proto/core/config.proto",
        "proto/app/proxyman/command/command.proto",
        "proto/app/router/config.proto",
        "proto/app/router/command/command.proto",
        "proto/app/stats/command/command.proto",
        "proto/app/log/command/config.proto",
        "proto/app/observatory/command/command.proto",
    ];
    for p in protos {
        println!("cargo:rerun-if-changed={p}");
    }
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&protos, &["proto"])
        .expect("failed to compile protos");
}
