pub mod xray {
    pub mod common {
        pub mod serial {
            tonic::include_proto!("xray.common.serial");
        }
        pub mod protocol {
            tonic::include_proto!("xray.common.protocol");
        }
        pub mod net {
            tonic::include_proto!("xray.common.net");
        }
        pub mod geodata {
            tonic::include_proto!("xray.common.geodata");
        }
    }
    pub mod core {
        tonic::include_proto!("xray.core");
        pub mod app {
            pub mod observatory {
                pub mod command {
                    tonic::include_proto!("xray.core.app.observatory.command");
                }
            }
        }
    }
    pub mod app {
        pub mod proxyman {
            pub mod command {
                tonic::include_proto!("xray.app.proxyman.command");
            }
        }
        pub mod router {
            tonic::include_proto!("xray.app.router");
            pub mod command {
                tonic::include_proto!("xray.app.router.command");
            }
        }
        pub mod stats {
            pub mod command {
                tonic::include_proto!("xray.app.stats.command");
            }
        }
        pub mod log {
            pub mod command {
                tonic::include_proto!("xray.app.log.command");
            }
        }
    }
}
