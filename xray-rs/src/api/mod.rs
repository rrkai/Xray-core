pub mod payload;
pub mod services;

use crate::app::App;
use crate::pb;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::TcpListenerStream;

type HandlerServiceServer =
    pb::xray::app::proxyman::command::handler_service_server::HandlerServiceServer<
        services::HandlerSvc,
    >;
type RoutingServiceServer =
    pb::xray::app::router::command::routing_service_server::RoutingServiceServer<
        services::RoutingSvc,
    >;
type StatsServiceServer =
    pb::xray::app::stats::command::stats_service_server::StatsServiceServer<services::StatsSvc>;
type LoggerServiceServer =
    pb::xray::app::log::command::logger_service_server::LoggerServiceServer<
        services::LoggerSvc,
    >;
type ObservatoryServiceServer =
    pb::xray::core::app::observatory::command::observatory_service_server::ObservatoryServiceServer<
        services::ObservatorySvc,
    >;

pub async fn start_api(app: Arc<App>) -> Result<JoinHandle<()>, String> {
    let addr: SocketAddr = app
        .config
        .api
        .listen
        .parse()
        .map_err(|e| format!("invalid api.listen '{}': {}", app.config.api.listen, e))?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to listen on api {}: {}", addr, e))?;
    let incoming = TcpListenerStream::new(listener);
    let handler = HandlerServiceServer::new(services::HandlerSvc { app: app.clone() });
    let routing = RoutingServiceServer::new(services::RoutingSvc { app: app.clone() });
    let stats = StatsServiceServer::new(services::StatsSvc { app: app.clone() });
    let logger = LoggerServiceServer::new(services::LoggerSvc { app: app.clone() });
    let observatory =
        ObservatoryServiceServer::new(services::ObservatorySvc { app: app.clone() });
    let handle = tokio::spawn(async move {
        let result = tonic::transport::Server::builder()
            .add_service(handler)
            .add_service(routing)
            .add_service(stats)
            .add_service(logger)
            .add_service(observatory)
            .serve_with_incoming(incoming)
            .await;
        if let Err(e) = result {
            crate::log_error!("API server stopped: {}", e);
        }
    });
    crate::log_info!("API server listening on {}", addr);
    Ok(handle)
}
