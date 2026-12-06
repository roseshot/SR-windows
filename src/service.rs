//! Own the native service on a dedicated runtime and report lifecycle events to the UI.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::Duration;

use shadowsocks_service::{
    config::{Config, ServerInstanceConfig},
    net::FlowStat,
};
use tokio::sync::{mpsc as async_mpsc, oneshot};

pub enum Event {
    Ready(Arc<FlowStat>),
    Reconnected(Arc<FlowStat>),
    Reconnecting(String),
    #[cfg(target_os = "linux")]
    Blocked(String),
    Switched(u64, Result<(), String>),
    LearningReset(bool),
    Finished(Result<(), String>),
}

enum GenerationExit {
    Stop,
    Switch(u64, Vec<ServerInstanceConfig>),
    Network,
}

const MAX_RECOVERY_ATTEMPTS: u32 = 6;

fn retry_delay(attempt: u32) -> Duration {
    Duration::from_secs((1u64 << attempt.min(4)).min(15))
}

async fn retry_wait(attempt: u32, cancellation: &mut oneshot::Receiver<()>) -> bool {
    tokio::select! {
        biased;
        _ = cancellation => false,
        _ = tokio::time::sleep(retry_delay(attempt)) => true,
    }
}

pub struct Worker {
    stop: Option<oneshot::Sender<()>>,
    events: Receiver<Event>,
    switches: async_mpsc::Sender<(u64, Vec<ServerInstanceConfig>)>,
    learning: Option<Arc<crate::adaptive::LearningStats>>,
    routes: Option<Arc<crate::route_stats::RouteStats>>,
    resets: async_mpsc::Sender<()>,
}

impl Worker {
    pub fn start(
        config: Config,
        local_auth: crate::config::LocalAuth,
        dns: crate::dns::Settings,
        policy: crate::routing::Policy,
        system_proxy_port: Option<u16>,
        tun: crate::tun_ingress::Settings,
    ) -> Result<Self, String> {
        local_auth.validate()?;
        dns.ecs()?;
        tun.validate(system_proxy_port.is_some())?;
        #[cfg(not(windows))]
        if system_proxy_port.is_some() {
            return Err("Automatic system proxy is not implemented on this platform.".into());
        }
        let local_auth = Arc::new(local_auth);
        let (stop, mut cancellation) = oneshot::channel();
        let (sender, events) = mpsc::channel();
        let (switches, mut requests) = async_mpsc::channel::<(u64, Vec<ServerInstanceConfig>)>(1);
        let learning = policy
            .adaptive
            .enabled
            .then(|| Arc::new(crate::adaptive::LearningStats::default()));
        let generation_stats = learning.clone();
        let routes = policy
            .enabled
            .then(|| Arc::new(crate::route_stats::RouteStats::default()));
        let generation_routes = routes.clone();
        let (resets, mut reset_requests) = async_mpsc::channel::<()>(1);
        thread::Builder::new()
            .name("shadowsocks-local".into())
            .spawn(move || {
                #[cfg(target_os = "linux")]
                let guard = match tun
                    .kill_switch
                    .then(crate::kill_switch::Lease::acquire)
                    .transpose()
                {
                    Ok(guard) => guard,
                    Err(error) => {
                        let _ = sender.send(Event::Finished(Err(error.to_string())));
                        return;
                    }
                };
                #[cfg(target_os = "linux")]
                let mut stop_observed = false;
                let result = (|| {
                    // Keep only the small, uncompiled configuration between generations.
                    // Drop each runtime before allocating the next core, ACL, DNS cache
                    // or learner. No old tunnel observer can train a new generation.
                    let mut config = config;
                    let mut pending_switch = None;
                    let mut first = true;
                    let mut recovering = false;
                    let mut attempts = 0;
                    #[cfg(windows)]
                    let mut lease = None;

                    let result = loop {
                        if recovering {
                            if attempts == MAX_RECOVERY_ATTEMPTS {
                                break Err("Network recovery exhausted; reconnect manually.".into());
                            }
                            let wait = tokio::runtime::Builder::new_current_thread()
                                .enable_time()
                                .build()
                                .map_err(|_| "Unable to initialize recovery timer.".to_owned())?;
                            if !wait.block_on(retry_wait(attempts, &mut cancellation)) {
                                #[cfg(target_os = "linux")]
                                {
                                    stop_observed = true;
                                }
                                break Ok(());
                            }
                            attempts += 1;
                        }
                        if let Some(stats) = &generation_stats {
                            stats.reset();
                        }
                        if let Some(stats) = &generation_routes {
                            stats.reset();
                        }
                        let (mut generation_config, _acl_file) =
                            crate::routing::configure(config.clone(), &policy)?;
                        // Discover the actual physical egress before installing
                        // any capture routes, on every fresh generation.
                        let generation_tun = match tun.resolve_egress() {
                            Ok(settings) => settings,
                            Err(error) if recovering => {
                                if sender.send(Event::Reconnecting(error)).is_err() {
                                    break Ok(());
                                }
                                continue;
                            }
                            Err(error) => break Err(error),
                        };
                        generation_tun.apply_egress(&mut generation_config);
                        #[cfg(target_os = "linux")]
                        if let Some(guard) = &guard {
                            generation_config.outbound_fwmark = Some(guard.mark());
                        }
                        let router = {
                            use shadowsocks_service::{config::DnsConfig, local::dns::NameServerAddr};

                            let DnsConfig::LocalDns(NameServerAddr::SocketAddr(direct)) =
                                &generation_config.dns
                            else {
                                return Err("Missing configured direct DNS endpoint.".into());
                            };
                            let mut settings = policy.adaptive.clone();
                            #[cfg(windows)]
                            if crate::network::snapshot_excluding(None).is_none() {
                                // An unknown network must never authorize learned direct access.
                                settings.allow_direct_unknown = false;
                            }
                            // Until a platform supplies network identity, retain the
                            // existing unknown-network policy. Explicit routes are unaffected.
                            #[cfg(not(windows))]
                            {
                                settings.allow_direct_unknown = false;
                            }
                            let router = settings.router(*direct, generation_stats.clone());
                            if let Some(stats) = &generation_routes {
                                let endpoint = (policy.direct_geoip
                                    || !policy.direct.is_empty()
                                    || policy.default == crate::routing::DefaultRoute::Direct)
                                    .then_some(*direct);
                                Some(crate::geoip::wrap(
                                    endpoint,
                                    router,
                                    policy.direct_geoip,
                                    stats.clone(),
                                )?)
                            } else {
                                router
                            }
                        };

                        let baseline = crate::network::snapshot_excluding(None);
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .map_err(|_| "Unable to initialize the network runtime.".to_owned())?;

                        let exit = runtime.block_on(async {
                            let reset_router = router.clone();
                            let auth = local_auth.clone();
                            let generation = tokio::select! {
                                biased;
                                _ = &mut cancellation => {
                                    #[cfg(target_os = "linux")]
                                    { stop_observed = true; }
                                    return Ok(GenerationExit::Stop);
                                },
                                result = tokio::time::timeout(
                                    Duration::from_secs(15),
                                    crate::generation::Generation::bind(&mut generation_config, router, &dns, auth, &generation_tun),
                                ) => match result {
                                    Ok(Ok(server)) => server,
                                    Ok(Err(error)) => return Err(format!("Unable to connect network ingress: {error}")),
                                    Err(_) => return Err("Connection startup timed out.".to_owned()),
                                },
                            };

                            // Keep the lease throughout a reconnect. Do not temporarily
                            // restore direct system access while listeners are being rebuilt.
                            #[cfg(windows)]
                            if lease.is_none() {
                                lease = system_proxy_port
                                    .map(crate::system_proxy::Lease::acquire)
                                    .transpose()?;
                            }

                            #[cfg(target_os = "linux")]
                            if let Some(guard) = &guard {
                                let index = generation.network_exclusion.ok_or(
                                    "Kill Switch requires a generation-owned TUN index.",
                                )?;
                                guard.set_tunnel(Some(index)).map_err(|error| error.to_string())?;
                            }
                            let flow = generation.outbound.context.flow_stat();
                            recovering = false;
                            attempts = 0;
                            let event = if first {
                                Event::Ready(flow)
                            } else {
                                Event::Reconnected(flow)
                            };
                            if sender.send(event).is_err() {
                                return Ok(GenerationExit::Stop);
                            }
                            first = false;
                            if let Some(id) = pending_switch.take()
                                && sender.send(Event::Switched(id, Ok(()))).is_err()
                            {
                                return Ok(GenerationExit::Stop);
                            }

                            let exclusion = generation.network_exclusion;
                            let previous = if generation_tun.enabled && !generation_tun.automatic {
                                // A manual named device may already exist before bind.
                                crate::network::snapshot_excluding(exclusion)
                            } else {
                                baseline
                            };
                            let network_change =
                                crate::network::changed_excluding(previous, exclusion);

                            // Pin both long-lived futures once. Handling a reset
                            // must not cancel/recreate the server or network watcher.
                            let server_run = generation.run();
                            tokio::pin!(server_run, network_change);
                            loop {
                                let reset = reset_requests.recv();
                                tokio::select! {
                                    biased;
                                    _ = &mut cancellation => {
                                        #[cfg(target_os = "linux")]
                                        { stop_observed = true; }
                                        break Ok(GenerationExit::Stop);
                                    },
                                    request = requests.recv() => break Ok(match request {
                                        Some((id, servers)) => GenerationExit::Switch(id, servers),
                                        None => GenerationExit::Stop,
                                    }),
                                    _ = &mut network_change => break Ok(GenerationExit::Network),
                                    request = reset => {
                                        if request.is_none() {
                                            break Ok(GenerationExit::Stop);
                                        }
                                        let cleared = reset_router.as_ref().is_some_and(|router| router.reset_learning());
                                        if sender.send(Event::LearningReset(cleared)).is_err() {
                                            break Ok(GenerationExit::Stop);
                                        }
                                    },
                                    result = &mut server_run => break match result {
                                        Ok(()) => Err("The local proxy stopped unexpectedly.".to_owned()),
                                        Err(_) => Err("The local proxy failed while running.".to_owned()),
                                    },
                                }
                            }
                        });

                        // Shutdown cancels all spawned tasks and releases their sockets,
                        // per-generation DNS caches, UDP associations and observers.
                        #[cfg(target_os = "linux")]
                        let close_gate =
                            guard.as_ref().map(|guard| guard.set_tunnel(None)).transpose();
                        drop(runtime);
                        #[cfg(target_os = "linux")]
                        close_gate.map_err(|error| error.to_string())?;
                        match exit {
                            Ok(GenerationExit::Stop) => break Ok(()),
                            Ok(GenerationExit::Switch(id, servers)) => {
                                config.server = servers;
                                pending_switch = Some(id);
                            }
                            Ok(GenerationExit::Network) => {
                                recovering = true;
                                attempts = 0;
                                if sender.send(Event::Reconnecting(
                                    "Network changed; rebuilding connection.".into(),
                                )).is_err() {
                                    break Ok(());
                                }
                            }
                            Err(error) if recovering => {
                                if sender.send(Event::Reconnecting(error)).is_err() {
                                    break Ok(());
                                }
                            }
                            Err(error) => break Err(error),
                        }
                    };
                    #[cfg(windows)]
                    if let Some(lease) = lease {
                        lease.release()?;
                    }
                    result
                })();

                #[cfg(target_os = "linux")]
                let result = if let Some(guard) = guard {
                    if !stop_observed && let Err(error) = &result {
                        // Keep the kernel filter installed after terminal failure.
                        // Only explicit Disconnect/Quit (or owner drop) releases it.
                        let _ = sender.send(Event::Blocked(error.clone()));
                        let _ = cancellation.blocking_recv();
                    }
                    guard.release().map_err(|error| error.to_string()).and(result)
                } else {
                    result
                };
                let _ = sender.send(Event::Finished(result));
            })
            .map_err(|_| "Unable to start the network worker.".to_owned())?;

        Ok(Self {
            stop: Some(stop),
            events,
            switches,
            learning,
            routes,
            resets,
        })
    }

    pub fn learning_summary(&self) -> Option<String> {
        self.learning.as_ref().map(|stats| stats.summary())
    }

    pub fn route_summary(&self) -> Option<String> {
        self.routes.as_ref().map(|stats| stats.summary())
    }

    pub fn reset_learning(&self) -> Result<(), String> {
        if self.learning.is_none() {
            return Err("Learner is inactive.".into());
        }
        self.resets
            .try_send(())
            .map_err(|_| "Learning reset is unavailable or already queued.".into())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Profile, Secret, fixture_secret};

    fn profile(port: u16) -> Config {
        let profile = Profile {
            address: format!("127.0.0.1:{port}"),
            password: Secret(fixture_secret()),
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

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root in a disposable network namespace"]
    fn privileged_failed_connection_retains_guard_until_disconnect() {
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        // A fresh isolated namespace has no physical default route.
        let tun = crate::tun_ingress::Settings {
            enabled: true,
            automatic: true,
            kill_switch: true,
            ..Default::default()
        };
        let mut worker = Worker::start(
            profile(8388),
            Default::default(),
            Default::default(),
            crate::routing::Policy::default(),
            None,
            tun,
        )
        .unwrap();
        assert!(matches!(
            worker.events.recv_timeout(Duration::from_secs(20)).unwrap(),
            Event::Blocked(_)
        ));
        assert!(crate::kill_switch::Lease::acquire().is_err());
        worker.stop();
        assert!(matches!(
            worker.events.recv_timeout(Duration::from_secs(20)).unwrap(),
            Event::Finished(Err(_))
        ));
        crate::kill_switch::Lease::acquire()
            .unwrap()
            .release()
            .unwrap();
    }

    #[tokio::test]
    async fn recovery_delay_is_bounded_and_cancelable() {
        assert_eq!(retry_delay(0), Duration::from_secs(1));
        assert_eq!(retry_delay(2), Duration::from_secs(4));
        assert_eq!(retry_delay(100), Duration::from_secs(15));
        let (stop, mut cancellation) = oneshot::channel();
        stop.send(()).unwrap();
        assert!(!retry_wait(100, &mut cancellation).await);
    }

    #[test]
    fn worker_starts_switches_and_stops_without_system_proxy() {
        let mut worker = Worker::start(
            profile(8388),
            Default::default(),
            Default::default(),
            crate::routing::Policy::default(),
            None,
            Default::default(),
        )
        .unwrap();
        let ready = worker.events.recv_timeout(Duration::from_secs(20)).unwrap();
        let previous_flow = match ready {
            Event::Ready(flow) => flow,
            Event::Finished(result) => panic!("Worker exited before readiness: {result:?}"),
            #[cfg(target_os = "linux")]
            Event::Blocked(reason) => panic!("Unexpected blocked state: {reason}"),
            Event::Switched(..)
            | Event::Reconnected(_)
            | Event::Reconnecting(_)
            | Event::LearningReset(_) => {
                panic!("Unexpected reconnect event before readiness")
            }
        };

        worker.switch(2, profile(8389)).unwrap();
        let reconnected = worker.events.recv_timeout(Duration::from_secs(20)).unwrap();
        let Event::Reconnected(new_flow) = reconnected else {
            panic!("Expected a new core generation");
        };
        assert!(!Arc::ptr_eq(&previous_flow, &new_flow));
        let switched = worker.events.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(matches!(switched, Event::Switched(2, Ok(()))));

        worker.stop();
        let finished = worker.events.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(matches!(finished, Event::Finished(Ok(()))));
    }

    #[test]
    fn manual_learning_reset_keeps_worker_generation() {
        let policy = crate::routing::Policy {
            enabled: true,
            adaptive: crate::adaptive::Settings {
                enabled: true,
                allow_direct_unknown: false,
            },
            ..crate::routing::Policy::default()
        };
        let mut worker = Worker::start(
            profile(8388),
            Default::default(),
            Default::default(),
            policy,
            None,
            Default::default(),
        )
        .unwrap();
        let Event::Ready(flow) = worker.events.recv_timeout(Duration::from_secs(20)).unwrap()
        else {
            panic!("Expected initial generation");
        };
        let previous = Arc::downgrade(&flow);
        drop(flow);
        worker.reset_learning().unwrap();
        assert!(matches!(
            worker.events.recv_timeout(Duration::from_secs(20)).unwrap(),
            Event::LearningReset(true)
        ));
        assert!(previous.upgrade().is_some());
        worker.stop();
        assert!(matches!(
            worker.events.recv_timeout(Duration::from_secs(20)).unwrap(),
            Event::Finished(Ok(()))
        ));
        assert!(previous.upgrade().is_none());
    }

    // This benchmark uses the optimized test executable, not the GUI binary.
    // Sample while waiting for actual worker lifecycle events, then after a
    // fixed settle period. Do not treat its peak as the client release gate.
    #[cfg(windows)]
    #[test]
    #[ignore = "release-only lifecycle benchmark; run with --ignored --nocapture"]
    fn worker_lifecycle_memory_benchmark() {
        use std::sync::mpsc::RecvTimeoutError;
        use std::time::Instant;

        fn sample(peak: &mut usize) -> usize {
            let bytes = crate::memory::test_private_bytes();
            *peak = (*peak).max(bytes);
            bytes
        }

        fn event(worker: &Worker, peak: &mut usize) -> Event {
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                sample(peak);
                match worker.events.recv_timeout(Duration::from_millis(20)) {
                    Ok(event) => {
                        sample(peak);
                        return event;
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        assert!(Instant::now() < deadline, "Worker event timed out");
                    }
                    Err(RecvTimeoutError::Disconnected) => panic!("Worker disconnected"),
                }
            }
        }

        fn settled(cycle: usize, phase: &str, peak: &mut usize) -> usize {
            let mut last = sample(peak);
            for _ in 0..10 {
                thread::sleep(Duration::from_millis(100));
                last = sample(peak);
            }
            println!("worker_memory cycle={cycle} phase={phase} private_bytes={last}");
            last
        }

        let mut peak = 0;
        let baseline = settled(0, "initial", &mut peak);
        let mut stopped = baseline;
        for cycle in 1..=6 {
            let policy = crate::routing::Policy {
                enabled: true,
                adaptive: crate::adaptive::Settings {
                    enabled: true,
                    allow_direct_unknown: false,
                },
                ..crate::routing::Policy::default()
            };
            let mut worker = Worker::start(
                profile(8388),
                Default::default(),
                Default::default(),
                policy,
                None,
                Default::default(),
            )
            .unwrap();
            let Event::Ready(flow) = event(&worker, &mut peak) else {
                panic!("Expected ready");
            };
            let mut previous = Arc::downgrade(&flow);
            drop(flow);
            settled(cycle, "ready", &mut peak);
            for id in 2..=4 {
                worker.switch(id, profile(8389)).unwrap();
                let Event::Reconnected(flow) = event(&worker, &mut peak) else {
                    panic!("Expected reconnect");
                };
                assert!(previous.upgrade().is_none());
                previous = Arc::downgrade(&flow);
                drop(flow);
                assert!(matches!(
                    event(&worker, &mut peak),
                    Event::Switched(current, Ok(())) if current == id
                ));
                settled(cycle, "switched", &mut peak);
            }
            worker.reset_learning().unwrap();
            assert!(matches!(
                event(&worker, &mut peak),
                Event::LearningReset(true)
            ));
            assert!(previous.upgrade().is_some());
            worker.stop();
            assert!(matches!(event(&worker, &mut peak), Event::Finished(Ok(()))));
            assert!(previous.upgrade().is_none());
            drop(worker);
            stopped = settled(cycle, "stopped", &mut peak);
        }
        println!(
            "worker_memory cycles=6 switches=18 baseline_private_bytes={baseline} final_private_bytes={stopped} sampled_peak_private_bytes={peak}"
        );
    }

    #[test]
    fn repeated_generations_release_previous_flow_owners() {
        for _ in 0..3 {
            let policy = crate::routing::Policy {
                enabled: true,
                adaptive: crate::adaptive::Settings {
                    enabled: true,
                    allow_direct_unknown: false,
                },
                ..crate::routing::Policy::default()
            };
            let mut worker = Worker::start(
                profile(8388),
                Default::default(),
                Default::default(),
                policy,
                None,
                Default::default(),
            )
            .unwrap();
            let Event::Ready(flow) = worker.events.recv_timeout(Duration::from_secs(20)).unwrap()
            else {
                panic!("Expected initial generation");
            };
            let mut previous = Arc::downgrade(&flow);
            drop(flow);

            for id in 2..=4 {
                worker.switch(id, profile(8389)).unwrap();
                let Event::Reconnected(flow) =
                    worker.events.recv_timeout(Duration::from_secs(20)).unwrap()
                else {
                    panic!("Expected replacement generation");
                };
                assert!(previous.upgrade().is_none(), "Old flow still retained");
                previous = Arc::downgrade(&flow);
                drop(flow);
                let switched = worker.events.recv_timeout(Duration::from_secs(20)).unwrap();
                assert!(matches!(switched, Event::Switched(current, Ok(())) if current == id));
            }

            worker.stop();
            let finished = worker.events.recv_timeout(Duration::from_secs(20)).unwrap();
            assert!(matches!(finished, Event::Finished(Ok(()))));
            assert!(previous.upgrade().is_none(), "Stopped flow still retained");
        }
    }
}
