//! Own the upstream service on a dedicated runtime and report lifecycle events to the UI.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::Duration;

use shadowsocks::config::ServerSource;
use shadowsocks_service::{
    config::{Config, ServerInstanceConfig},
    local::Server,
    net::FlowStat,
};
use tokio::sync::{mpsc as async_mpsc, oneshot};

pub enum Event {
    Ready(Arc<FlowStat>),
    Switched(u64, Result<(), String>),
    Finished(Result<(), String>),
}

pub struct Worker {
    stop: Option<oneshot::Sender<()>>,
    events: Receiver<Event>,
    switches: async_mpsc::Sender<(u64, Vec<ServerInstanceConfig>)>,
}

impl Worker {
    pub fn start(
        config: Config,
        #[cfg(windows)] policy: crate::routing::Policy,
        #[cfg(windows)] system_proxy_port: Option<u16>,
    ) -> Result<Self, String> {
        let (stop, mut cancellation) = oneshot::channel();
        let (sender, events) = mpsc::channel();
        let (switches, mut requests) = async_mpsc::channel::<(u64, Vec<ServerInstanceConfig>)>(1);
        thread::Builder::new()
            .name("shadowsocks-local".into())
            .spawn(move || {
                let result = (|| {
                    // Parsing large rule databases belongs on the worker, not the UI thread.
                    #[cfg(windows)]
                    let (config, _acl_file) = crate::routing::configure(config, &policy)?;
                    #[cfg(windows)]
                    let router = {
                        use shadowsocks_service::{config::DnsConfig, local::dns::NameServerAddr};

                        let DnsConfig::LocalDns(NameServerAddr::SocketAddr(direct)) = &config.dns
                        else {
                            return Err("Missing configured direct DNS endpoint.".into());
                        };
                        policy.adaptive.router(*direct)
                    };
                    #[cfg(not(windows))]
                    let router = None;
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|_| "Unable to initialize the network runtime.".to_owned())?;

                    let result = runtime.block_on(async {
                        // Cancellation also covers initialization, which may perform network I/O.
                        let server = tokio::select! {
                            _ = &mut cancellation => return Ok(()),
                            result = tokio::time::timeout(
                                Duration::from_secs(15),
                                // Explicitly opt into single-source DNS even without a learner.
                                Server::new_with_adaptive_router(config, router),
                            ) => match result {
                                Ok(Ok(server)) => server,
                                Ok(Err(_)) => return Err(
                                    "Unable to start the local proxy. Check the ports and configuration."
                                        .to_owned(),
                                ),
                                Err(_) => return Err("Local proxy startup timed out.".to_owned()),
                            },
                        };

                        // Take ownership only after the HTTP listener is constructed.
                        #[cfg(windows)]
                        let lease = system_proxy_port
                            .map(crate::system_proxy::Lease::acquire)
                            .transpose()?;

                        let balancer = server.server_balancer().clone();
                        let flow = balancer.context().flow_stat();
                        if sender.send(Event::Ready(flow)).is_err() {
                            return Ok(());
                        }

                        // The upstream balancer swaps its context only after constructing the
                        // replacement; keep listeners and existing connections alive meanwhile.
                        let switch_task = async {
                            while let Some((id, servers)) = requests.recv().await {
                                let result = tokio::time::timeout(
                                    Duration::from_secs(15),
                                    balancer.reset_servers(servers, &[ServerSource::Default]),
                                )
                                .await;
                                let result = match result {
                                    Ok(Ok(())) => Ok(()),
                                    Ok(Err(_)) => Err("Unable to switch upstream proxy.".into()),
                                    Err(_) => Err("Proxy switch timed out.".into()),
                                };
                                if sender.send(Event::Switched(id, result)).is_err() {
                                    break;
                                }
                            }
                        };
                        let result = tokio::select! {
                            _ = &mut cancellation => Ok(()),
                            _ = switch_task => Ok(()),
                            result = server.run() => match result {
                                Ok(()) => Err("The local proxy stopped unexpectedly.".to_owned()),
                                Err(_) => Err("The local proxy failed while running.".to_owned()),
                            },
                        };
                        #[cfg(windows)]
                        if let Some(lease) = lease {
                            lease.release()?;
                        }
                        result
                    });

                    // Dropping the runtime ends background tasks before the UI permits a restart.
                    drop(runtime);
                    result
                })();

                let _ = sender.send(Event::Finished(result));
            })
            .map_err(|_| "Unable to start the network worker.".to_owned())?;

        Ok(Self {
            stop: Some(stop),
            events,
            switches,
        })
    }

    pub fn switch(&self, id: u64, config: Config) -> Result<(), String> {
        self.switches
            .try_send((id, config.server))
            .map_err(|_| "The proxy worker cannot accept a switch.".into())
    }

    pub fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    pub fn poll(&self) -> Option<Event> {
        match self.events.try_recv() {
            Ok(event) => Some(event),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Event::Finished(Err(
                "The network worker exited unexpectedly.".into(),
            ))),
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::config::{Profile, Secret};

    fn profile(port: u16) -> Config {
        let profile = Profile {
            address: format!("127.0.0.1:{port}"),
            password: Secret("test-only".into()),
            ..Profile::default()
        };
        let mut config = profile.build().unwrap();
        // Exercise the same DNS configuration path used by the application.
        // The server is numeric and the DNS listener is disabled: no external lookup.
        crate::dns::Settings::default()
            .apply(&mut config, 1080, 1081)
            .unwrap();
        // Request ephemeral listeners to avoid racing unrelated services on CI.
        for local in &mut config.local {
            local.config.addr = Some("127.0.0.1:0".parse().unwrap());
        }
        config
    }

    #[test]
    fn worker_starts_switches_and_stops_without_system_proxy() {
        let mut worker =
            Worker::start(profile(8388), crate::routing::Policy::default(), None).unwrap();
        let ready = worker.events.recv_timeout(Duration::from_secs(20)).unwrap();
        match ready {
            Event::Ready(_) => (),
            Event::Finished(result) => panic!("Worker exited before readiness: {result:?}"),
            Event::Switched(..) => panic!("Unexpected switch event before readiness"),
        }

        worker.switch(2, profile(8389)).unwrap();
        let switched = worker.events.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(matches!(switched, Event::Switched(2, Ok(()))));

        worker.stop();
        let finished = worker.events.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(matches!(finished, Event::Finished(Ok(()))));
    }
}
