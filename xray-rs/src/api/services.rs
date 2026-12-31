use crate::api::payload;
use crate::app::App;
use crate::pb;
use crate::router::{context_from_proto, context_to_proto};
use prost::Message as _;
use std::sync::Arc;
use tonic::{Request, Response, Status};

type PbTypedMessage = pb::xray::common::serial::TypedMessage;

pub struct HandlerSvc {
    pub app: Arc<App>,
}

fn status_from_err(err: String) -> Status {
    Status::invalid_argument(err)
}

#[tonic::async_trait]
impl pb::xray::app::proxyman::command::handler_service_server::HandlerService for HandlerSvc {
    async fn add_inbound(
        &self,
        request: Request<pb::xray::app::proxyman::command::AddInboundRequest>,
    ) -> Result<Response<pb::xray::app::proxyman::command::AddInboundResponse>, Status> {
        let req = request.into_inner();
        let inbound = req
            .inbound
            .ok_or_else(|| Status::invalid_argument("missing inbound config"))?;
        let spec = payload::inbound_from_handler(&inbound).map_err(status_from_err)?;
        self.app
            .add_runtime_inbound(spec, Some(inbound))
            .await
            .map_err(Status::internal)?;
        Ok(Response::new(Default::default()))
    }

    async fn remove_inbound(
        &self,
        request: Request<pb::xray::app::proxyman::command::RemoveInboundRequest>,
    ) -> Result<Response<pb::xray::app::proxyman::command::RemoveInboundResponse>, Status> {
        let tag = request.into_inner().tag;
        self.app
            .remove_inbound(&tag)
            .map_err(|e| Status::not_found(e))?;
        Ok(Response::new(Default::default()))
    }

    async fn alter_inbound(
        &self,
        request: Request<pb::xray::app::proxyman::command::AlterInboundRequest>,
    ) -> Result<Response<pb::xray::app::proxyman::command::AlterInboundResponse>, Status> {
        let req = request.into_inner();
        let (protocol_name, manager) = {
            let inbounds = self.app.inbounds.read().unwrap();
            let entry = inbounds
                .get(&req.tag)
                .ok_or_else(|| Status::not_found(format!("inbound {} not found", req.tag)))?;
            (
                entry.spec.protocol_name.clone(),
                payload::inbound_user_manager(&entry.spec),
            )
        };
        let op = req
            .operation
            .ok_or_else(|| Status::invalid_argument("missing operation"))?;
        match op.r#type.as_str() {
            "xray.app.proxyman.command.AddUserOperation" => {
                let parsed = pb::xray::app::proxyman::command::AddUserOperation::decode(
                    op.value.as_slice(),
                )
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
                let user = parsed
                    .user
                    .ok_or_else(|| Status::invalid_argument("AddUserOperation missing user"))?;
                let mgr = manager.ok_or_else(|| {
                    Status::invalid_argument(format!(
                        "inbound {} does not support user management",
                        req.tag
                    ))
                })?;
                let mut entry = payload::user_entry_from_proto_user(&protocol_name, &user)
                    .map_err(Status::invalid_argument)?;
                if protocol_name == "shadowsocks"
                    && entry.cipher.is_empty()
                    && crate::proto::ss2022::Ss2022Method::from_str(
                        &mgr
                            .all()
                            .first()
                            .map(|u| u.cipher.clone())
                            .unwrap_or_default(),
                    )
                    .is_some()
                {
                    entry.cipher = mgr
                        .all()
                        .first()
                        .map(|u| u.cipher.clone())
                        .unwrap_or_default();
                }
                mgr.add(entry).map_err(Status::invalid_argument)?;
                Ok(Response::new(Default::default()))
            }
            "xray.app.proxyman.command.RemoveUserOperation" => {
                let parsed = pb::xray::app::proxyman::command::RemoveUserOperation::decode(
                    op.value.as_slice(),
                )
                .map_err(|e| Status::invalid_argument(e.to_string()))?;
                let mgr = manager.ok_or_else(|| {
                    Status::invalid_argument(format!(
                        "inbound {} does not support user management",
                        req.tag
                    ))
                })?;
                mgr.remove_by_email(&parsed.email)
                    .map_err(Status::not_found)?;
                self.app.close_user_connections(&req.tag, &parsed.email);
                Ok(Response::new(Default::default()))
            }
            other => Err(Status::unimplemented(format!(
                "unsupported inbound operation type '{other}'"
            ))),
        }
    }

    async fn list_inbounds(
        &self,
        _request: Request<pb::xray::app::proxyman::command::ListInboundsRequest>,
    ) -> Result<Response<pb::xray::app::proxyman::command::ListInboundsResponse>, Status> {
        let mut inbounds: Vec<pb::xray::core::InboundHandlerConfig> = self
            .app
            .inbounds
            .read()
            .unwrap()
            .iter()
            .map(|(tag, entry)| {
                entry.raw.clone().unwrap_or(pb::xray::core::InboundHandlerConfig {
                    tag: tag.clone(),
                    receiver_settings: None,
                    proxy_settings: None,
                })
            })
            .collect();
        inbounds.sort_by(|a, b| a.tag.cmp(&b.tag));
        Ok(Response::new(
            pb::xray::app::proxyman::command::ListInboundsResponse { inbounds },
        ))
    }

    async fn get_inbound_users(
        &self,
        request: Request<pb::xray::app::proxyman::command::GetInboundUserRequest>,
    ) -> Result<Response<pb::xray::app::proxyman::command::GetInboundUserResponse>, Status> {
        let req = request.into_inner();
        let (protocol_name, manager) = {
            let inbounds = self.app.inbounds.read().unwrap();
            let entry = inbounds
                .get(&req.tag)
                .ok_or_else(|| Status::not_found(format!("inbound {} not found", req.tag)))?;
            (
                entry.spec.protocol_name.clone(),
                payload::inbound_user_manager(&entry.spec),
            )
        };
        let mut users = Vec::new();
        if let Some(mgr) = manager {
            if !req.email.is_empty() {
                if let Some(entry) = mgr.get_by_email(&req.email) {
                    users.push(
                        payload::proto_user_from_entry(&protocol_name, &entry)
                            .map_err(Status::internal)?,
                    );
                }
            } else {
                for entry in mgr.all() {
                    users.push(
                        payload::proto_user_from_entry(&protocol_name, &entry)
                            .map_err(Status::internal)?,
                    );
                }
            }
        }
        Ok(Response::new(
            pb::xray::app::proxyman::command::GetInboundUserResponse { users },
        ))
    }

    async fn get_inbound_users_count(
        &self,
        request: Request<pb::xray::app::proxyman::command::GetInboundUserRequest>,
    ) -> Result<Response<pb::xray::app::proxyman::command::GetInboundUsersCountResponse>, Status> {
        let tag = request.into_inner().tag;
        let count = {
            let inbounds = self.app.inbounds.read().unwrap();
            let entry = inbounds
                .get(&tag)
                .ok_or_else(|| Status::not_found(format!("inbound {tag} not found")))?;
            payload::inbound_user_manager(&entry.spec)
                .map(|m| m.count())
                .unwrap_or(0)
        };
        Ok(Response::new(
            pb::xray::app::proxyman::command::GetInboundUsersCountResponse { count },
        ))
    }

    async fn add_outbound(
        &self,
        request: Request<pb::xray::app::proxyman::command::AddOutboundRequest>,
    ) -> Result<Response<pb::xray::app::proxyman::command::AddOutboundResponse>, Status> {
        let req = request.into_inner();
        let outbound = req
            .outbound
            .ok_or_else(|| Status::invalid_argument("missing outbound config"))?;
        let spec = payload::outbound_from_handler(&outbound).map_err(status_from_err)?;
        self.app
            .add_runtime_outbound(spec, Some(outbound))
            .map_err(Status::internal)?;
        Ok(Response::new(Default::default()))
    }

    async fn remove_outbound(
        &self,
        request: Request<pb::xray::app::proxyman::command::RemoveOutboundRequest>,
    ) -> Result<Response<pb::xray::app::proxyman::command::RemoveOutboundResponse>, Status> {
        let tag = request.into_inner().tag;
        self.app
            .remove_outbound(&tag)
            .map_err(Status::not_found)?;
        Ok(Response::new(Default::default()))
    }

    async fn alter_outbound(
        &self,
        request: Request<pb::xray::app::proxyman::command::AlterOutboundRequest>,
    ) -> Result<Response<pb::xray::app::proxyman::command::AlterOutboundResponse>, Status> {
        let req = request.into_inner();
        let op = req
            .operation
            .ok_or_else(|| Status::invalid_argument("unknown operation"))?;
        match op.r#type.as_str() {
            "xray.app.proxyman.command.AddUserOperation"
            | "xray.app.proxyman.command.RemoveUserOperation" => {
                Err(Status::invalid_argument("not an outbound operation"))
            }
            other => Err(Status::invalid_argument(format!(
                "unknown operation: {other}"
            ))),
        }
    }

    async fn list_outbounds(
        &self,
        _request: Request<pb::xray::app::proxyman::command::ListOutboundsRequest>,
    ) -> Result<Response<pb::xray::app::proxyman::command::ListOutboundsResponse>, Status> {
        let order = self.app.outbound_tags();
        let raw = self.app.raw_outbounds.read().unwrap();
        let outbounds = order
            .iter()
            .map(|tag| {
                raw.get(tag)
                    .cloned()
                    .unwrap_or_else(|| pb::xray::core::OutboundHandlerConfig {
                        tag: tag.clone(),
                        sender_settings: None,
                        proxy_settings: None,
                        expire: 0,
                        comment: String::new(),
                    })
            })
            .collect();
        Ok(Response::new(
            pb::xray::app::proxyman::command::ListOutboundsResponse { outbounds },
        ))
    }
}

pub struct RoutingSvc {
    pub app: Arc<App>,
}

#[tonic::async_trait]
impl pb::xray::app::router::command::routing_service_server::RoutingService for RoutingSvc {
    type SubscribeRoutingStatsStream =
        tokio_stream::wrappers::ReceiverStream<Result<pb::xray::app::router::command::RoutingContext, Status>>;

    async fn subscribe_routing_stats(
        &self,
        _request: Request<pb::xray::app::router::command::SubscribeRoutingStatsRequest>,
    ) -> Result<Response<Self::SubscribeRoutingStatsStream>, Status> {
        let mut rx = self.app.routing_stats_tx.subscribe();
        let (tx, out_rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok((ctx, tag)) => {
                        let proto = context_to_proto(&ctx, &tag);
                        if tx.send(Ok(proto)).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            out_rx,
        )))
    }

    async fn test_route(
        &self,
        request: Request<pb::xray::app::router::command::TestRouteRequest>,
    ) -> Result<Response<pb::xray::app::router::command::RoutingContext>, Status> {
        let req = request.into_inner();
        let ctx = req
            .routing_context
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("Invalid routing request."))?;
        let route_ctx = context_from_proto(ctx);
        let decision = if req.publish_result {
            self.app
                .pick_route(&route_ctx)
                .await
                .map_err(Status::internal)?
        } else {
            self.app
                .router
                .pick_route_async(&route_ctx)
                .await
                .map_err(Status::internal)?
        };
        Ok(Response::new(context_to_proto(&route_ctx, &decision.outbound_tag)))
    }

    async fn get_balancer_info(
        &self,
        request: Request<pb::xray::app::router::command::GetBalancerInfoRequest>,
    ) -> Result<Response<pb::xray::app::router::command::GetBalancerInfoResponse>, Status> {
        let tag = request.into_inner().tag;
        let target = self
            .app
            .router
            .get_balancer_override(&tag)
            .map_err(Status::unknown)?;
        let principle = self
            .app
            .router
            .get_balancer_principle_target(&tag)
            .map_err(Status::unknown)?;
        Ok(Response::new(
            pb::xray::app::router::command::GetBalancerInfoResponse {
                balancer: Some(pb::xray::app::router::command::BalancerMsg {
                    r#override: Some(pb::xray::app::router::command::OverrideInfo { target }),
                    principle_target: Some(
                        pb::xray::app::router::command::PrincipleTargetInfo { tag: principle },
                    ),
                }),
            },
        ))
    }

    async fn override_balancer_target(
        &self,
        request: Request<pb::xray::app::router::command::OverrideBalancerTargetRequest>,
    ) -> Result<Response<pb::xray::app::router::command::OverrideBalancerTargetResponse>, Status> {
        let req = request.into_inner();
        self.app
            .router
            .set_balancer_override(&req.balancer_tag, &req.target)
            .map_err(Status::unknown)?;
        Ok(Response::new(Default::default()))
    }

    async fn add_rule(
        &self,
        request: Request<pb::xray::app::router::command::AddRuleRequest>,
    ) -> Result<Response<pb::xray::app::router::command::AddRuleResponse>, Status> {
        let req = request.into_inner();
        let tm = req
            .config
            .ok_or_else(|| Status::invalid_argument("missing routing config"))?;
        if tm.r#type != "xray.app.router.Config" {
            return Err(Status::invalid_argument(format!(
                "unexpected routing config type '{}'",
                tm.r#type
            )));
        }
        let cfg = pb::xray::app::router::Config::decode(tm.value.as_slice())
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        self.app
            .router
            .apply_proto_config(&cfg, req.should_append)
            .map_err(Status::invalid_argument)?;
        Ok(Response::new(Default::default()))
    }

    async fn remove_rule(
        &self,
        request: Request<pb::xray::app::router::command::RemoveRuleRequest>,
    ) -> Result<Response<pb::xray::app::router::command::RemoveRuleResponse>, Status> {
        let tag = request.into_inner().rule_tag;
        self.app
            .router
            .remove_rule(&tag)
            .map_err(Status::invalid_argument)?;
        Ok(Response::new(Default::default()))
    }

    async fn list_rule(
        &self,
        _request: Request<pb::xray::app::router::command::ListRuleRequest>,
    ) -> Result<Response<pb::xray::app::router::command::ListRuleResponse>, Status> {
        let rules = self
            .app
            .router
            .rules()
            .into_iter()
            .map(|r| pb::xray::app::router::command::ListRuleItem {
                tag: r
                    .outbound_tag
                    .clone()
                    .or_else(|| r.balancer_tag.clone())
                    .unwrap_or_default(),
                rule_tag: r.rule_tag.clone(),
            })
            .collect();
        Ok(Response::new(
            pb::xray::app::router::command::ListRuleResponse { rules },
        ))
    }
}

pub struct StatsSvc {
    pub app: Arc<App>,
}

#[tonic::async_trait]
impl pb::xray::app::stats::command::stats_service_server::StatsService for StatsSvc {
    async fn get_stats(
        &self,
        request: Request<pb::xray::app::stats::command::GetStatsRequest>,
    ) -> Result<Response<pb::xray::app::stats::command::GetStatsResponse>, Status> {
        let req = request.into_inner();
        let counter = self
            .app
            .stats
            .get_counter(&req.name)
            .ok_or_else(|| Status::not_found(format!("{} not found.", req.name)))?;
        let value = if req.reset {
            counter.swap(0, std::sync::atomic::Ordering::Relaxed)
        } else {
            counter.load(std::sync::atomic::Ordering::Relaxed)
        };
        Ok(Response::new(pb::xray::app::stats::command::GetStatsResponse {
            stat: Some(pb::xray::app::stats::command::Stat {
                name: req.name,
                value,
            }),
        }))
    }

    async fn get_stats_online(
        &self,
        request: Request<pb::xray::app::stats::command::GetStatsRequest>,
    ) -> Result<Response<pb::xray::app::stats::command::GetStatsResponse>, Status> {
        let req = request.into_inner();
        let map = self
            .app
            .stats
            .get_online_map(&req.name)
            .ok_or_else(|| Status::not_found(format!("{} not found.", req.name)))?;
        Ok(Response::new(pb::xray::app::stats::command::GetStatsResponse {
            stat: Some(pb::xray::app::stats::command::Stat {
                name: req.name,
                value: map.count(),
            }),
        }))
    }

    async fn query_stats(
        &self,
        request: Request<pb::xray::app::stats::command::QueryStatsRequest>,
    ) -> Result<Response<pb::xray::app::stats::command::QueryStatsResponse>, Status> {
        let req = request.into_inner();
        let stats = self
            .app
            .stats
            .query_stats(&req.pattern, req.reset)
            .into_iter()
            .map(|(name, value)| pb::xray::app::stats::command::Stat { name, value })
            .collect();
        Ok(Response::new(pb::xray::app::stats::command::QueryStatsResponse {
            stat: stats,
        }))
    }

    async fn get_sys_stats(
        &self,
        _request: Request<pb::xray::app::stats::command::SysStatsRequest>,
    ) -> Result<Response<pb::xray::app::stats::command::SysStatsResponse>, Status> {
        let uptime = self.app.start_time.elapsed().as_secs() as u32;
        Ok(Response::new(pb::xray::app::stats::command::SysStatsResponse {
            num_goroutine: 0,
            num_gc: 0,
            alloc: 0,
            total_alloc: 0,
            sys: 0,
            mallocs: 0,
            frees: 0,
            live_objects: 0,
            pause_total_ns: 0,
            uptime,
        }))
    }

    async fn get_stats_online_ip_list(
        &self,
        request: Request<pb::xray::app::stats::command::GetStatsRequest>,
    ) -> Result<
        Response<pb::xray::app::stats::command::GetStatsOnlineIpListResponse>,
        Status,
    > {
        let req = request.into_inner();
        let map = self
            .app
            .stats
            .get_online_map(&req.name)
            .ok_or_else(|| Status::not_found(format!("{} not found.", req.name)))?;
        let ips: std::collections::HashMap<String, i64> = map.snapshot().into_iter().collect();
        Ok(Response::new(
            pb::xray::app::stats::command::GetStatsOnlineIpListResponse {
                name: req.name,
                ips,
            },
        ))
    }

    async fn get_all_online_users(
        &self,
        _request: Request<pb::xray::app::stats::command::GetAllOnlineUsersRequest>,
    ) -> Result<Response<pb::xray::app::stats::command::GetAllOnlineUsersResponse>, Status>
    {
        Ok(Response::new(
            pb::xray::app::stats::command::GetAllOnlineUsersResponse {
                users: self.app.stats.get_all_online_users(),
            },
        ))
    }

    async fn get_users_stats(
        &self,
        request: Request<pb::xray::app::stats::command::GetUsersStatsRequest>,
    ) -> Result<Response<pb::xray::app::stats::command::GetUsersStatsResponse>, Status> {
        let req = request.into_inner();
        let users = self
            .app
            .stats
            .get_users_stats(req.include_traffic, req.reset)
            .into_iter()
            .map(|u| {
                let ips = u
                    .ips
                    .into_iter()
                    .map(|(ip, last_seen)| pb::xray::app::stats::command::OnlineIpEntry {
                        ip,
                        last_seen,
                    })
                    .collect();
                let traffic = if req.include_traffic {
                    Some(pb::xray::app::stats::command::TrafficUserStat {
                        uplink: u.uplink,
                        downlink: u.downlink,
                    })
                } else {
                    None
                };
                pb::xray::app::stats::command::UserStat {
                    email: u.email,
                    ips,
                    traffic,
                }
            })
            .collect();
        Ok(Response::new(
            pb::xray::app::stats::command::GetUsersStatsResponse { users },
        ))
    }
}

pub fn typed_message_type(tm: &PbTypedMessage) -> &str {
    tm.r#type.as_str()
}

pub struct LoggerSvc {
    pub app: Arc<App>,
}

#[tonic::async_trait]
impl pb::xray::app::log::command::logger_service_server::LoggerService for LoggerSvc {
    async fn restart_logger(
        &self,
        _request: Request<pb::xray::app::log::command::RestartLoggerRequest>,
    ) -> Result<Response<pb::xray::app::log::command::RestartLoggerResponse>, Status> {
        Ok(Response::new(Default::default()))
    }
}

pub struct ObservatorySvc {
    pub app: Arc<App>,
}

#[tonic::async_trait]
impl pb::xray::core::app::observatory::command::observatory_service_server::ObservatoryService
    for ObservatorySvc
{
    async fn get_outbound_status(
        &self,
        _request: Request<
            pb::xray::core::app::observatory::command::GetOutboundStatusRequest,
        >,
    ) -> Result<
        Response<pb::xray::core::app::observatory::command::GetOutboundStatusResponse>,
        Status,
    > {
        let snapshot = self.app.observatory.snapshot();
        let mut statuses: Vec<
            pb::xray::core::app::observatory::command::OutboundStatus,
        > = snapshot
            .into_values()
            .map(|s| {
                let health_ping = s.health.map(|h| {
                    pb::xray::core::app::observatory::command::HealthPingMeasurementResult {
                        all: h.all as i64,
                        fail: h.fail as i64,
                        deviation: h.deviation_ms.round() as i64,
                        average: h.average_ms.round() as i64,
                        max: h.max_ms.round() as i64,
                        min: h.min_ms.round() as i64,
                    }
                });
                pb::xray::core::app::observatory::command::OutboundStatus {
                    alive: s.alive,
                    delay: s.delay_ms,
                    last_error_reason: s.last_error,
                    outbound_tag: s.tag,
                    last_seen_time: s.last_seen_time,
                    last_try_time: s.last_try_time,
                    health_ping,
                }
            })
            .collect();
        statuses.sort_by(|a, b| a.outbound_tag.cmp(&b.outbound_tag));
        Ok(Response::new(
            pb::xray::core::app::observatory::command::GetOutboundStatusResponse {
                status: Some(
                    pb::xray::core::app::observatory::command::ObservationResult {
                        status: statuses,
                    },
                ),
            },
        ))
    }
}
