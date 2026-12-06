//! TUN ingress is an IP-stack adapter, not a second routing engine.
//! The owning generation also owns the device and every forwarding task.

use crate::{dns_engine::relay::Relay, inbound::ListenerRun, outbound::Outbound};
use serde::{Deserialize, Serialize};
use shadowsocks_service::config::Config;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

// The immutable address plan belongs to exactly one TUN generation.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AddressPlan {
    pub(crate) local4: Ipv4Addr,
    pub(crate) peer4: Option<Ipv4Addr>,
    pub(crate) v6: Option<(Ipv6Addr, Ipv6Addr)>,
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
impl AddressPlan {
    fn candidate(ipv6: bool, seed4: u32, seed6: u64) -> Self {
        let network = 0xc612_0000 | (seed4 & 0x0001_fffc);
        let v6 = ipv6.then(|| {
            // Locally assigned ULA: random 40-bit global ID, subnet zero.
            let network = (0xfdu128 << 120) | (u128::from(seed6 & 0xff_ffff_ffff) << 80);
            (Ipv6Addr::from(network | 1), Ipv6Addr::from(network | 2))
        });
        Self {
            local4: Ipv4Addr::from(network | 1),
            peer4: Some(Ipv4Addr::from(network | 2)),
            v6,
        }
    }

    pub(crate) fn allocate(
        ipv6: bool,
        mut available: impl FnMut(Self) -> io::Result<bool>,
    ) -> io::Result<Self> {
        for _ in 0..8 {
            let plan = Self::candidate(ipv6, rand::random(), rand::random());
            if available(plan)? {
                return Ok(plan);
            }
        }
        Err(io::Error::other(
            "No conflict-free virtual address pair found",
        ))
    }

    pub(crate) fn dns_peer(self) -> Ipv4Addr {
        self.peer4.expect("automatic address plan has a peer")
    }

    fn manual(settings: &Settings) -> Self {
        let local4 = settings.address.expect("validated manual IPv4 address");
        let host = u32::from(local4) & 3;
        let peer4 = (settings.prefix == 30 && matches!(host, 1 | 2))
            .then(|| Ipv4Addr::from(u32::from(local4) ^ 3));
        let v6 = settings
            .ipv6_address
            .filter(|_| settings.ipv6)
            .map(|local| (local, Ipv6Addr::from(u128::from(local) ^ 3)));
        Self { local4, peer4, v6 }
    }

    #[cfg(test)]
    pub(crate) fn fixture(ipv6: bool) -> Self {
        Self::candidate(ipv6, 0x1234, 0x12_3456_7890)
    }
}

// Route lookups only: no traffic is sent to these addresses. The second
// lookup exercises the upper half of the IPv6 address space.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) const IPV6_PROBES: [std::net::Ipv6Addr; 2] = [
    std::net::Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    std::net::Ipv6Addr::new(0x9000, 0, 0, 0, 0, 0, 0, 1),
];

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_address: Option<Ipv6Addr>,
    pub prefix: u8,
    pub mtu: u16,
    pub outbound_interface: String,
    pub automatic: bool,
    pub kill_switch: bool,
    pub ipv6: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            name: String::new(),
            address: None,
            ipv6_address: None,
            prefix: 30,
            mtu: 1500,
            outbound_interface: String::new(),
            automatic: false,
            kill_switch: false,
            ipv6: false,
        }
    }
}

impl Settings {
    fn device_name(&self) -> &str {
        if !self.name.is_empty() {
            return &self.name;
        }
        if cfg!(windows) {
            "Silvroute"
        } else if cfg!(target_os = "linux") {
            "silvroute0"
        } else {
            // macOS chooses a free utun unit when no name is provided.
            ""
        }
    }

    pub fn validate(&self, system_proxy: bool) -> Result<(), String> {
        if self.kill_switch
            && (!cfg!(target_os = "linux") || !self.enabled || !self.automatic || system_proxy)
        {
            return Err("Kill Switch requires Linux automatic TUN mode.".into());
        }
        if !self.enabled {
            return Ok(());
        }
        if !cfg!(any(windows, target_os = "linux", target_os = "macos")) {
            return Err("TUN ingress is not implemented on this platform.".into());
        }
        if system_proxy {
            return Err("Select either TUN or automatic system proxy.".into());
        }
        if self.automatic
            && (!self.name.is_empty()
                || self.address.is_some()
                || self.ipv6_address.is_some()
                || self.prefix != 30
                || self.mtu < 576)
        {
            return Err(
                "Automatic TUN requires an unnamed interface, no explicit addresses, /30 and MTU >= 576.".into(),
            );
        }
        if self.ipv6 && self.mtu < 1280 {
            return Err("IPv6 TUN requires an MTU of at least 1280.".into());
        }
        let outbound = self.outbound_interface.trim();
        if (outbound.is_empty() && !self.automatic)
            || outbound.contains('\0')
            || (!outbound.is_empty() && outbound.eq_ignore_ascii_case(self.device_name()))
        {
            return Err("Specify a physical outbound interface distinct from TUN.".into());
        }
        if !self.automatic {
            let address = self
                .address
                .ok_or("Manual TUN requires an explicit IPv4 address.")?;
            if address.is_unspecified()
                || address.is_loopback()
                || address.is_multicast()
                || address.is_broadcast()
            {
                return Err("Invalid manual IPv4 TUN address.".into());
            }
            if self.ipv6
                && !self.ipv6_address.is_some_and(|address| {
                    address.octets()[0] == 0xfd
                        && matches!(u128::from(address) & u128::from(u64::MAX), 1 | 2)
                })
            {
                return Err("Manual IPv6 requires an explicit ULA /64 host ::1 or ::2.".into());
            }
        }
        if self.name.contains('\0') || !(1..=32).contains(&self.prefix) || self.mtu < 68 {
            return Err("Invalid IPv4 TUN interface configuration.".into());
        }
        Ok(())
    }

    pub(crate) fn resolve_egress(&self) -> Result<Self, String> {
        let mut resolved = self.clone();
        if self.enabled && self.outbound_interface.trim().is_empty() {
            #[cfg(target_os = "linux")]
            let name = crate::tun_system::discover_egress();
            #[cfg(target_os = "macos")]
            let name = crate::tun_macos::discover_egress();
            #[cfg(windows)]
            let name = crate::tun_windows::discover_egress();
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            let name: io::Result<String> = Err(io::Error::other("Unsupported TUN platform"));
            resolved.outbound_interface =
                name.map_err(|error| format!("Unable to select physical IPv4 egress: {error}"))?;
        }
        resolved.validate(false)?;
        Ok(resolved)
    }

    pub(crate) fn apply_egress(&self, config: &mut Config) {
        if self.enabled {
            // Official Direct, Proxy, UDP and bootstrap sockets all inherit
            // this binding. A missing interface is an I/O error, not a bypass.
            config.outbound_bind_interface = Some(self.outbound_interface.trim().to_owned());
        }
    }

    fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::MAX << (32 - u32::from(self.prefix)))
    }
}

pub(crate) struct Ingress {
    pub(crate) run: ListenerRun,
    pub(crate) network_exclusion: Option<u64>,
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) use plane::bind;

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[path = "tun_icmp.rs"]
mod icmp;

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub(crate) fn bind(_: &Settings, _: Arc<Outbound>, _: Arc<Relay>) -> io::Result<Ingress> {
    Err(io::Error::other(
        "TUN ingress is unavailable on this platform",
    ))
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod plane {
    use super::*;
    use crate::outbound::Tunnel;
    use futures::{Sink, SinkExt, Stream, StreamExt};
    use lru_time_cache::LruCache;
    use netstack_smoltcp::{StackBuilder, TcpListener, UdpSocket, udp::WriteHalf};
    use shadowsocks::relay::Address;
    use shadowsocks_service::local::net::{UdpAssociationManager, UdpInboundWrite};
    use std::{ffi::CString, net::SocketAddr, sync::OnceLock};
    use tokio::{sync::Mutex, task::JoinSet, time};
    use tun::AbstractDevice;
    #[cfg(windows)]
    use windows_sys::Win32::NetworkManagement::IpHelper::if_nametoindex;

    // Resolve the same interface name used by the official socket binding.
    fn interface_index(name: &str) -> io::Result<u32> {
        let name = CString::new(name).map_err(io::Error::other)?;
        // SAFETY: CString contains a valid, live NUL-terminated name.
        #[cfg(windows)]
        let index = unsafe { if_nametoindex(name.as_ptr().cast()) };
        // SAFETY: same CString lifetime and NUL termination on Unix.
        #[cfg(unix)]
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::other("Physical outbound interface not found"));
        }
        Ok(index)
    }

    pub(crate) fn bind(
        settings: &Settings,
        outbound: Arc<Outbound>,
        dns: Arc<Relay>,
    ) -> io::Result<Ingress> {
        settings.validate(false).map_err(io::Error::other)?;
        let egress = interface_index(settings.outbound_interface.trim())?;
        let addresses = if settings.automatic {
            #[cfg(target_os = "linux")]
            let available = crate::tun_system::addresses_available;
            #[cfg(target_os = "macos")]
            let available = crate::tun_macos::addresses_available;
            #[cfg(windows)]
            let available = crate::tun_windows::addresses_available;
            AddressPlan::allocate(settings.ipv6, available)?
        } else {
            AddressPlan::manual(settings)
        };
        let mut config = tun::Configuration::default();
        config
            .address(std::net::IpAddr::V4(addresses.local4))
            .netmask(std::net::IpAddr::V4(settings.netmask()))
            .mtu(settings.mtu)
            .layer(tun::Layer::L3)
            .up();
        #[cfg(target_os = "linux")]
        if settings.automatic {
            // Kernel allocates a new interface, never attaches to an existing
            // named persistent TUN. Its lifetime owns all automatic changes.
            config.tun_name(crate::tun_system::NAME_TEMPLATE);
        } else if !settings.device_name().is_empty() {
            config.tun_name(settings.device_name());
        }
        #[cfg(windows)]
        if settings.automatic {
            crate::tun_windows::check_egress(egress)?;
            crate::tun_windows::configure_device(&mut config, addresses)?;
        } else if !settings.device_name().is_empty() {
            config.tun_name(settings.device_name());
        }
        #[cfg(target_os = "macos")]
        if settings.automatic {
            crate::tun_macos::check_egress(settings.outbound_interface.trim())?;
            config.destination(std::net::IpAddr::V4(addresses.dns_peer()));
        } else if !settings.device_name().is_empty() {
            config.tun_name(settings.device_name());
        }
        #[cfg(target_os = "macos")]
        config.platform_config(|platform| {
            platform.enable_routing(false);
        });
        // Do not let the loader search a mutable working directory or PATH.
        // The library's signature verification feature is enabled.
        #[cfg(windows)]
        {
            let executable = std::env::current_exe()?;
            let dll = executable
                .parent()
                .ok_or_else(|| io::Error::other("Missing executable directory"))?
                .join("wintun.dll");
            if !dll.is_file() {
                return Err(io::Error::other(
                    "Install the official signed wintun.dll beside Silvroute",
                ));
            }
            config.platform_config(|platform| platform.wintun_file(dll));
        }
        // Creating the interface never replaces the physical default route.
        // Automatic capture is installed only on the newly owned link.
        let device = tun::create_as_async(&config).map_err(io::Error::other)?;
        let index = device.tun_index().map_err(io::Error::other)?;
        if u32::try_from(index).ok() == Some(egress) {
            return Err(io::Error::other("Outbound interface resolves to TUN"));
        }
        #[cfg(windows)]
        let luid = {
            use tun::AbstractDeviceExt;
            Some(device.tun_luid())
        };
        let mtu = device.mtu().map_err(io::Error::other)?;
        if mtu < 68 || (settings.ipv6 && mtu < 1280) {
            return Err(io::Error::other("Invalid TUN device MTU"));
        }
        let (stack, runner, udp, tcp) = StackBuilder::default()
            .enable_tcp(true)
            .enable_udp(true)
            .mtu(usize::from(mtu))
            .build()?;
        let runner = runner.ok_or_else(|| io::Error::other("Missing TUN stack runner"))?;
        let tcp = tcp.ok_or_else(|| io::Error::other("Missing TUN TCP listener"))?;
        let udp = udp.ok_or_else(|| io::Error::other("Missing TUN UDP socket"))?;
        #[cfg(target_os = "linux")]
        if settings.automatic {
            let name = device.tun_name().map_err(io::Error::other)?;
            let index = u32::try_from(index).map_err(io::Error::other)?;
            crate::tun_system::acquire(
                &name,
                index,
                settings.outbound_interface.trim(),
                addresses,
            )?;
        }
        #[cfg(windows)]
        let lease = if settings.automatic {
            let index = u32::try_from(index).map_err(io::Error::other)?;
            Some(crate::tun_windows::acquire(
                luid.expect("Windows TUN LUID"),
                index,
                egress,
                addresses,
            )?)
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        let lease = if settings.automatic {
            let name = device.tun_name().map_err(io::Error::other)?;
            Some(crate::tun_macos::acquire(
                &name,
                settings.outbound_interface.trim(),
                addresses,
            )?)
        } else {
            None
        };
        let ipv6 = settings.ipv6;
        let echo = super::icmp::LocalEcho::new(addresses, mtu);
        let icmp = (
            outbound.clone(),
            settings.outbound_interface.trim().to_owned(),
        );
        let device = device.into_framed();
        let run: ListenerRun = Box::pin(async move {
            #[cfg(any(windows, target_os = "macos"))]
            let _lease = lease;
            let pump_run = pump(device, stack, ipv6, echo, icmp, mtu);
            tokio::select! {
                result = runner => result,
                result = pump_run => result,
                result = tcp_flows(tcp, outbound.clone(), dns.clone()) => result,
                result = udp_flows(udp, outbound, dns, mtu) => result,
            }
        });
        Ok(Ingress {
            run,
            #[cfg(windows)]
            network_exclusion: luid,
            #[cfg(unix)]
            network_exclusion: Some(u64::try_from(index).map_err(io::Error::other)?),
        })
    }

    // The upstream stack dispatches on the base IP header's protocol. Reject
    // extension headers, fragments and jumbograms before stack dispatch.
    // Malformed UDP must be dropped here rather than closing its stream.
    fn supported_packet(bytes: &[u8], ipv6: bool) -> bool {
        let Some(version) = bytes.first().map(|byte| byte >> 4) else {
            return false;
        };
        let (protocol, payload) = match version {
            4 if bytes.len() >= 20 => {
                let header = usize::from(bytes[0] & 15) * 4;
                let length = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
                if header < 20
                    || length != bytes.len()
                    || header > length
                    || u16::from_be_bytes([bytes[6], bytes[7]]) & 0x3fff != 0
                {
                    return false;
                }
                (bytes[9], &bytes[header..])
            }
            6 if ipv6 && bytes.len() >= 40 => {
                let length = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
                if length == 0 || length + 40 != bytes.len() {
                    return false;
                }
                for field in [&bytes[8..24], &bytes[24..40]] {
                    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(field).unwrap());
                    // Raw IP frames carry no link-local scope ID. Mapped
                    // addresses are transport representations, not IPv6 flows.
                    if ip.is_unicast_link_local()
                        || ip.to_ipv4_mapped().is_some()
                        || ip.is_unspecified()
                        || ip.is_multicast()
                    {
                        return false;
                    }
                }
                (bytes[6], &bytes[40..])
            }
            _ => return false,
        };
        match protocol {
            6 => smoltcp::wire::TcpPacket::new_checked(payload).is_ok(),
            17 => {
                smoltcp::wire::UdpPacket::new_checked(payload).is_ok()
                    && payload.len() >= 8
                    && usize::from(u16::from_be_bytes([payload[4], payload[5]])) == payload.len()
                    && (version == 4 || payload[6..8] != [0, 0])
            }
            _ => false,
        }
    }

    fn udp_payload_limit(mtu: u16, address: SocketAddr) -> usize {
        let header = if address.is_ipv4() { 20 } else { 40 };
        usize::from(mtu).saturating_sub(header + 8)
    }

    async fn pump<D, S>(
        device: D,
        stack: S,
        ipv6: bool,
        echo: super::icmp::LocalEcho,
        icmp: (Arc<Outbound>, String),
        mtu: u16,
    ) -> io::Result<()>
    where
        D: Stream<Item = io::Result<Vec<u8>>> + Sink<Vec<u8>, Error = io::Error> + Unpin,
        S: Stream<Item = io::Result<Vec<u8>>> + Sink<Vec<u8>, Error = io::Error> + Unpin,
    {
        let (mut device_tx, mut device_rx) = device.split();
        let (mut stack_tx, mut stack_rx) = stack.split();
        // Both local ICMP replies and stack packets share the device writer.
        // Backpressure is bounded; no detached task or second device owner.
        let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
        let (icmp_tx, icmp_rx) = tokio::sync::mpsc::channel(32);
        let icmp_worker = super::icmp::direct::run(icmp_rx, reply_tx.clone(), icmp.0, icmp.1);
        // Independent directions: backpressure on one must not block the
        // other. Both futures are cancelled when their generation stops.
        tokio::select! {
            result = icmp_worker => result,
            result = async {
                while let Some(packet) = device_rx.next().await {
                    let packet = packet?;
                    if packet.len() > usize::from(mtu) {
                        // Oversized frames must never enter the TCP/UDP stack
                        // or the remote ICMP worker. Only local MTU is known.
                        if let Some(reply) = echo.mtu_error(&packet) {
                            let _ = reply_tx.try_send(reply);
                        }
                        continue;
                    }
                    if let Some(reply) = echo.reply(&packet) {
                        // A congested local control channel must not block
                        // ordinary transport ingress.
                        let _ = reply_tx.try_send(reply);
                        continue;
                    }
                    if supported_packet(&packet, ipv6) {
                        stack_tx.send(packet).await?;
                        continue;
                    }
                    if let Some(request) = super::icmp::direct::Request::parse(&packet, echo) {
                        // ICMP overload must not stall TCP/UDP ingress.
                        let _ = icmp_tx.try_send(request);
                    }
                }
                Err(io::Error::other("TUN device closed"))
            } => result,
            result = async {
                loop {
                    let packet = tokio::select! {
                        packet = stack_rx.next() => {
                            packet.ok_or_else(|| io::Error::other("TUN IP stack closed"))??
                        }
                        reply = reply_rx.recv() => {
                            reply.ok_or_else(|| io::Error::other("TUN ICMP reply channel closed"))?
                        }
                    };
                    if packet.len() <= usize::from(mtu) {
                        device_tx.send(packet).await?;
                    }
                }
            } => result,
        }
    }

    async fn tcp_flows(
        mut tcp: TcpListener,
        outbound: Arc<Outbound>,
        dns: Arc<Relay>,
    ) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                stream = tcp.next() => {
                    let Some((stream, _, destination)) = stream else {
                        return Err(io::Error::other("TUN TCP listener closed"));
                    };
                    let outbound = outbound.clone();
                    let relay = dns.clone();
                    tasks.spawn(async move {
                        if destination.port() == 53 {
                            let _ = relay.tcp(stream).await;
                        } else if let Ok(tunnel) =
                            Tunnel::connect(&outbound, Address::SocketAddress(destination)).await
                        {
                            let _ = tunnel.relay(stream).await;
                        }
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    }

    type Flow = (SocketAddr, SocketAddr);
    type Pins = Arc<OnceLock<Mutex<LruCache<Flow, bool>>>>;
    type PacketWriter = Arc<Mutex<WriteHalf>>;

    #[derive(Clone)]
    struct Writer {
        direct: bool,
        pins: Pins,
        output: PacketWriter,
        mtu: u16,
    }

    impl UdpInboundWrite for Writer {
        async fn send_to(&self, peer: SocketAddr, remote: &Address, data: &[u8]) -> io::Result<()> {
            // Normalize mapped IPv4 only into IPv4 flows. Native IPv6
            // stays IPv6; no cross-family or unpinned replies may be injected.
            let Address::SocketAddress(remote) = remote else {
                return Ok(());
            };
            let remote = match remote {
                SocketAddr::V6(address) => match address.ip().to_ipv4_mapped() {
                    Some(ip) => SocketAddr::new(ip.into(), address.port()),
                    None => *remote,
                },
                SocketAddr::V4(_) => *remote,
            };
            if peer.is_ipv4() != remote.is_ipv4() || data.len() > udp_payload_limit(self.mtu, peer)
            {
                return Ok(());
            }
            let pins = self
                .pins
                .get()
                .ok_or_else(|| io::Error::other("TUN UDP pins unavailable"))?;
            if pins.lock().await.get(&(peer, remote)).copied() != Some(self.direct) {
                return Ok(());
            }
            self.output
                .lock()
                .await
                .send((data.to_vec(), remote, peer))
                .await
        }
    }

    async fn udp_flows(
        udp: UdpSocket,
        outbound: Arc<Outbound>,
        dns: Arc<Relay>,
        mtu: u16,
    ) -> io::Result<()> {
        let (mut input, output) = udp.split();
        let output = Arc::new(Mutex::new(output));
        // The official manager owns the encrypted sessions. A flow pins only
        // its selected egress, expiring with the association's idle lifetime.
        let mut tasks = JoinSet::new();
        let pins = Arc::new(OnceLock::new());
        let (mut proxied, interval, mut proxy_keepalive) = UdpAssociationManager::new(
            outbound.context.clone(),
            Writer {
                direct: false,
                pins: pins.clone(),
                output: output.clone(),
                mtu,
            },
            None,
            None,
            outbound.proxy.clone(),
        );
        let (mut direct, _, mut direct_keepalive) = UdpAssociationManager::new(
            outbound.context.clone(),
            Writer {
                direct: true,
                pins: pins.clone(),
                output: output.clone(),
                mtu,
            },
            None,
            None,
            outbound.direct.clone(),
        );
        // Use the official association lifetime instead of a separate quota.
        pins.set(Mutex::new(LruCache::with_expiry_duration(interval)))
            .map_err(|_| io::Error::other("TUN UDP pins already initialized"))?;
        let pins = pins.get().expect("TUN UDP pins initialized");
        let mut timer = time::interval(interval);
        loop {
            tokio::select! {
                packet = input.next() => {
                    let Some((payload, peer, destination)) = packet else {
                        return Err(io::Error::other("TUN UDP listener closed"));
                    };
                    if destination.port() == 53 {
                        let relay = dns.clone();
                        let output = output.clone();
                        tasks.spawn(async move {
                            let limit = udp_payload_limit(mtu, peer);
                            if let Ok(response) = relay.udp(&payload, limit).await {
                                let _ = output.lock().await.send((response, destination, peer)).await;
                            }
                        });
                        continue;
                    }
                    let address = Address::SocketAddress(destination);
                    let flow = (peer, destination);
                    let existing = pins.lock().await.get(&flow).copied();
                    let bypass = match existing {
                        Some(bypass) => bypass,
                        None => {
                            let Ok(plan) = outbound.engine.plan(
                                &address, false, outbound.context.connect_opts_ref(),
                            ).await else { continue; };
                            // Numeric TUN flows cannot be silently retargeted.
                            if plan.targets.as_slice() != std::slice::from_ref(&address) {
                                continue;
                            }
                            let bypass = plan.decision.is_direct();
                            pins.lock().await.insert(flow, bypass);
                            bypass
                        }
                    };
                    outbound.engine.observe_quic(&address, bypass, &payload);
                    if bypass {
                        let _ = direct.send_to(peer, address, &payload).await;
                    } else {
                        let _ = proxied.send_to(peer, address, &payload).await;
                    }
                }
                _ = timer.tick() => {
                    proxied.cleanup_expired().await;
                    direct.cleanup_expired().await;
                    pins.lock().await.iter();
                }
                peer = proxy_keepalive.recv() => {
                    if let Some(peer) = peer { proxied.keep_alive(&peer).await; }
                }
                peer = direct_keepalive.recv() => {
                    if let Some(peer) = peer { direct.keep_alive(&peer).await; }
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn packet(protocol: u8, payload: &[u8]) -> Vec<u8> {
            let mut packet = vec![0; 20];
            packet[0] = 0x45;
            let length = u16::try_from(20 + payload.len()).unwrap();
            packet[2..4].copy_from_slice(&length.to_be_bytes());
            packet[8] = 64;
            packet[9] = protocol;
            packet[12..16].copy_from_slice(&[198, 18, 0, 1]);
            packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
            packet.extend_from_slice(payload);
            packet
        }

        #[test]
        fn rejects_malformed_and_fragmented_packets_without_stopping_stack() {
            let udp = [0, 1, 0, 53, 0, 8, 0, 0];
            let valid = packet(17, &udp);
            assert!(supported_packet(&valid, true));
            assert!(!supported_packet(&valid[..valid.len() - 1], true));
            assert!(!supported_packet(&packet(17, &udp[..7]), true));
            let mut fragment = valid.clone();
            fragment[6] = 0x20;
            assert!(!supported_packet(&fragment, true));
            assert!(supported_packet(&valid, true));
        }

        fn packet_v6(
            protocol: u8,
            payload: &[u8],
            source: Ipv6Addr,
            destination: Ipv6Addr,
        ) -> Vec<u8> {
            let mut packet = vec![0; 40];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
            packet[6] = protocol;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&destination.octets());
            packet.extend_from_slice(payload);
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&source.octets());
            pseudo.extend_from_slice(&destination.octets());
            pseudo.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, protocol]);
            pseudo.extend_from_slice(payload);
            let mut sum = 0u32;
            for pair in pseudo.chunks(2) {
                sum += u32::from(u16::from_be_bytes([
                    pair[0],
                    pair.get(1).copied().unwrap_or(0),
                ]));
            }
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let checksum = !(sum as u16);
            let checksum = if checksum == 0 { 0xffff } else { checksum };
            let offset = if protocol == 17 { 46 } else { 56 };
            packet[offset..offset + 2].copy_from_slice(&checksum.to_be_bytes());
            packet
        }

        fn udp_datagram(port: u16, payload: &[u8]) -> Vec<u8> {
            let mut datagram = vec![0x12, 0x34];
            datagram.extend_from_slice(&port.to_be_bytes());
            datagram.extend_from_slice(&(8 + payload.len() as u16).to_be_bytes());
            datagram.extend_from_slice(&[0, 0]);
            datagram.extend_from_slice(payload);
            datagram
        }

        #[test]
        fn ipv6_packet_validation_and_family_specific_mtu() {
            let src = "fd00::1".parse().unwrap();
            let dst = "2001:db8::1".parse().unwrap();
            let udp = udp_datagram(53, b"dns");
            let valid = packet_v6(17, &udp, src, dst);
            assert!(supported_packet(&valid, true));
            assert!(!supported_packet(&valid, false));
            assert!(!supported_packet(&valid[..valid.len() - 1], true));
            for next_header in [0, 43, 44, 50, 51, 58, 60] {
                let mut unsupported = valid.clone();
                unsupported[6] = next_header;
                assert!(!supported_packet(&unsupported, true));
            }
            let mut malformed = valid.clone();
            malformed[44..46].copy_from_slice(&8u16.to_be_bytes());
            assert!(!supported_packet(&malformed, true));
            malformed = valid.clone();
            malformed[46..48].fill(0);
            assert!(!supported_packet(&malformed, true));
            malformed = valid.clone();
            let mapped = "::ffff:192.0.2.1".parse::<Ipv6Addr>().unwrap();
            malformed[24..40].copy_from_slice(&mapped.octets());
            assert!(!supported_packet(&malformed, true));
            assert_eq!(udp_payload_limit(1280, "[::1]:53".parse().unwrap()), 1232);
            assert_eq!(
                udp_payload_limit(1280, "127.0.0.1:53".parse().unwrap()),
                1252
            );
            let mut tcp = [0; 20];
            tcp[12] = 0x50;
            let syn = packet_v6(6, &tcp, src, dst);
            assert!(supported_packet(&syn, true));
            let mut malformed = syn;
            malformed[52] = 0x40;
            assert!(!supported_packet(&malformed, true));
        }

        #[tokio::test]
        async fn tun_udp_uses_native_direct_route_without_a_local_proxy_hop() {
            for bind in ["127.0.0.1:0", "[::1]:0"] {
                direct_udp_roundtrip(bind).await;
            }
        }

        async fn direct_udp_roundtrip(bind: &str) {
            use crate::config::{Profile, Secret, fixture_secret};
            use crate::routing::{DefaultRoute, Policy};

            let echo = tokio::net::UdpSocket::bind(bind).await.unwrap();
            let destination = echo.local_addr().unwrap();
            let profile = Profile {
                address: "127.0.0.1:8388".into(),
                password: Secret(fixture_secret()),
                ..Profile::default()
            };
            let mut config = profile.build().unwrap();
            crate::dns::Settings::default()
                .apply(&mut config, 1080, 1081)
                .unwrap();
            let policy = Policy {
                enabled: true,
                default: DefaultRoute::Direct,
                ..Policy::default()
            };
            let (mut config, _acl) = crate::routing::configure(config, &policy).unwrap();
            let outbound = Outbound::new(&mut config, None, Default::default())
                .await
                .unwrap();
            let (mut stack, _, udp, _) = StackBuilder::default().enable_udp(true).build().unwrap();
            let dns = crate::dns::Settings::default();
            let relay = Relay::new(outbound.clone(), dns.direct, dns.remote);
            let worker = tokio::spawn(udp_flows(udp.unwrap(), outbound, relay, 1500));
            let payload = b"routed-tun-udp";
            let datagram = udp_datagram(destination.port(), payload);
            let source_v6 = "fd00::1".parse::<Ipv6Addr>().unwrap();
            let incoming = match destination {
                SocketAddr::V4(addr) => {
                    let mut incoming = packet(17, &datagram);
                    incoming[16..20].copy_from_slice(&addr.ip().octets());
                    incoming
                }
                SocketAddr::V6(addr) => packet_v6(17, &datagram, source_v6, *addr.ip()),
            };
            assert!(supported_packet(&incoming, true));
            stack.send(incoming).await.unwrap();
            let mut buf = [0; 128];
            let deadline = std::time::Duration::from_secs(5);
            let (n, peer) = time::timeout(deadline, echo.recv_from(&mut buf))
                .await
                .expect("TUN request did not reach Direct egress")
                .unwrap();
            assert_eq!(&buf[..n], payload);
            echo.send_to(&buf[..n], peer).await.unwrap();
            let reply = time::timeout(deadline, stack.next())
                .await
                .expect("Direct UDP response did not return to TUN")
                .unwrap()
                .unwrap();
            match destination {
                SocketAddr::V4(addr) => {
                    assert_eq!(reply[0] >> 4, 4);
                    assert_eq!(&reply[12..16], &addr.ip().octets());
                    assert_eq!(&reply[16..20], &[198, 18, 0, 1]);
                }
                SocketAddr::V6(addr) => {
                    assert_eq!(reply[0] >> 4, 6);
                    assert_eq!(&reply[8..24], &addr.ip().octets());
                    assert_eq!(&reply[24..40], &source_v6.octets());
                }
            }
            assert!(reply.ends_with(payload));
            worker.abort();
            let _ = worker.await;
        }

        fn tcp_segment(port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
            let mut segment = vec![0; 20];
            segment[..2].copy_from_slice(&0x1234u16.to_be_bytes());
            segment[2..4].copy_from_slice(&port.to_be_bytes());
            segment[4..8].copy_from_slice(&seq.to_be_bytes());
            segment[8..12].copy_from_slice(&ack.to_be_bytes());
            segment[12] = 0x50;
            segment[13] = flags;
            segment[14..16].copy_from_slice(&65535u16.to_be_bytes());
            segment.extend_from_slice(payload);
            segment
        }

        #[tokio::test]
        async fn tun_ipv6_tcp_reaches_native_direct_transport() {
            use crate::config::{Profile, Secret, fixture_secret};
            use crate::routing::{DefaultRoute, Policy};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let echo = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
            let port = echo.local_addr().unwrap().port();
            let profile = Profile {
                address: "127.0.0.1:8388".into(),
                password: Secret(fixture_secret()),
                ..Profile::default()
            };
            let mut config = profile.build().unwrap();
            let dns = crate::dns::Settings::default();
            dns.apply(&mut config, 1080, 1081).unwrap();
            let policy = Policy {
                enabled: true,
                default: DefaultRoute::Direct,
                ..Policy::default()
            };
            let (mut config, _acl) = crate::routing::configure(config, &policy).unwrap();
            let outbound = Outbound::new(&mut config, None, dns.ecs().unwrap())
                .await
                .unwrap();
            let relay = Relay::new(outbound.clone(), dns.direct, dns.remote);
            let (mut stack, runner, _, tcp) = StackBuilder::default()
                .enable_tcp(true)
                .mtu(1500)
                .build()
                .unwrap();
            let mut tasks = JoinSet::new();
            tasks.spawn(runner.unwrap());
            tasks.spawn(tcp_flows(tcp.unwrap(), outbound, relay));

            let src = "fd00::1".parse::<Ipv6Addr>().unwrap();
            let dst = Ipv6Addr::LOCALHOST;
            let syn = tcp_segment(port, 100, 0, 0x02, b"");
            let frame = packet_v6(6, &syn, src, dst);
            assert!(supported_packet(&frame, true));
            stack.send(frame).await.unwrap();

            time::timeout(std::time::Duration::from_secs(10), async {
                let reply = stack.next().await.unwrap().unwrap();
                assert_eq!(reply[0] >> 4, 6);
                assert_eq!(&reply[8..24], &dst.octets());
                assert_eq!(&reply[24..40], &src.octets());
                assert_eq!(reply[53] & 0x12, 0x12);
                let ack = u32::from_be_bytes(reply[44..48].try_into().unwrap()).wrapping_add(1);
                let data = tcp_segment(port, 101, ack, 0x18, b"ping");
                stack.send(packet_v6(6, &data, src, dst)).await.unwrap();

                let (mut stream, _) = echo.accept().await.unwrap();
                let mut input = [0; 4];
                stream.read_exact(&mut input).await.unwrap();
                assert_eq!(&input, b"ping");
                stream.write_all(b"pong").await.unwrap();
                loop {
                    let reply = stack.next().await.unwrap().unwrap();
                    assert_eq!(reply[0] >> 4, 6);
                    assert_eq!(&reply[8..24], &dst.octets());
                    assert_eq!(&reply[24..40], &src.octets());
                    if reply.ends_with(b"pong") {
                        break;
                    }
                }
            })
            .await
            .unwrap();
            tasks.shutdown().await;
        }

        #[tokio::test]
        async fn captured_dns_uses_shared_relay_without_loopback_listener() {
            use crate::config::{Profile, Secret, fixture_secret};
            use crate::dns_engine::{candidates::dns_query, stream_query};
            use crate::routing::{DefaultRoute, Policy};
            use hickory_resolver::proto::{
                op::{Message, Query, ResponseCode},
                rr::{DNSClass, Name, RecordType},
            };

            let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dns = crate::dns::Settings {
                enabled: false,
                direct: upstream.local_addr().unwrap(),
                ..Default::default()
            };
            let profile = Profile {
                address: "127.0.0.1:8388".into(),
                password: Secret(fixture_secret()),
                ..Profile::default()
            };
            let mut config = profile.build().unwrap();
            dns.apply(&mut config, 1080, 1081).unwrap();
            let policy = Policy {
                enabled: true,
                default: DefaultRoute::Direct,
                ..Policy::default()
            };
            let (mut config, _acl) = crate::routing::configure(config, &policy).unwrap();
            let outbound = Outbound::new(&mut config, None, dns.ecs().unwrap())
                .await
                .unwrap();
            let relay = Relay::new(outbound.clone(), dns.direct, dns.remote);
            let fixture = tokio::spawn(async move {
                let mut buffer = [0; 512];
                for _ in 0..3 {
                    let (n, peer) = upstream.recv_from(&mut buffer).await.unwrap();
                    let request = Message::from_vec(&buffer[..n]).unwrap();
                    assert_eq!(request.queries[0].name().to_ascii(), "captured.invalid.");
                    let mut answer = Message::response(request.id, request.op_code);
                    answer.add_query(request.queries[0].clone());
                    answer.metadata.response_code = ResponseCode::NXDomain;
                    upstream
                        .send_to(&answer.to_vec().unwrap(), peer)
                        .await
                        .unwrap();
                }
            });

            let mut query = Query::new();
            query.set_name(Name::from_ascii("captured.invalid.").unwrap());
            query.set_query_class(DNSClass::IN);
            query.set_query_type(RecordType::A);
            let request = dns_query(&query, None);
            let payload = request.to_vec().unwrap();
            let mut datagram = vec![0x12, 0x34, 0, 53];
            datagram.extend_from_slice(&(8 + payload.len() as u16).to_be_bytes());
            datagram.extend_from_slice(&[0, 0]);
            datagram.extend_from_slice(&payload);
            let (mut stack, _, udp, _) = StackBuilder::default().enable_udp(true).build().unwrap();
            let mut tasks = JoinSet::new();
            tasks.spawn(udp_flows(udp.unwrap(), outbound, relay.clone(), 1500));
            let (mut client, server) = tokio::io::duplex(4096);
            tasks.spawn(async move { relay.tcp(server).await });

            // The packet names a different DNS destination; its original
            // source/port must be restored on reply, not used as the resolver.
            stack.send(packet(17, &datagram)).await.unwrap();
            time::timeout(std::time::Duration::from_secs(5), async {
                let reply = stack.next().await.unwrap().unwrap();
                assert_eq!(&reply[12..16], &[192, 0, 2, 1]);
                assert_eq!(&reply[16..20], &[198, 18, 0, 1]);
                assert_eq!(&reply[20..24], &[0, 53, 0x12, 0x34]);
                let response = Message::from_vec(&reply[28..]).unwrap();
                assert_eq!(response.id, request.id);
                assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
                let src = "fd00::1".parse::<Ipv6Addr>().unwrap();
                let dst = "2001:db8::53".parse::<Ipv6Addr>().unwrap();
                let incoming = packet_v6(17, &datagram, src, dst);
                assert!(supported_packet(&incoming, true));
                stack.send(incoming).await.unwrap();
                let reply = stack.next().await.unwrap().unwrap();
                assert_eq!(reply[0] >> 4, 6);
                assert_eq!(&reply[8..24], &dst.octets());
                assert_eq!(&reply[24..40], &src.octets());
                assert_eq!(&reply[40..44], &[0, 53, 0x12, 0x34]);
                let response = Message::from_vec(&reply[48..]).unwrap();
                assert_eq!(response.id, request.id);
                assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
                let response = stream_query(&mut client, &request).await.unwrap();
                assert_eq!(response.id, request.id);
                assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
                fixture.await.unwrap();
            })
            .await
            .unwrap();
            tasks.shutdown().await;
        }

        #[tokio::test]
        async fn udp_writer_matches_mapped_ipv4_and_rejects_unpinned_responses() {
            use futures::FutureExt;

            let (mut stack, _, udp, _) = StackBuilder::default().enable_udp(true).build().unwrap();
            let (_input, output) = udp.unwrap().split();
            let peer: SocketAddr = "198.18.0.1:4660".parse().unwrap();
            let remote: SocketAddr = "192.0.2.1:443".parse().unwrap();
            let mapped = Address::SocketAddress("[::ffff:192.0.2.1]:443".parse().unwrap());
            let mut cache = LruCache::with_expiry_duration(std::time::Duration::from_secs(60));
            cache.insert((peer, remote), true);
            let peer_v6: SocketAddr = "[fd00::1]:4660".parse().unwrap();
            let remote_v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
            cache.insert((peer_v6, remote_v6), true);
            let pins = Arc::new(OnceLock::new());
            assert!(pins.set(Mutex::new(cache)).is_ok());
            let writer = Writer {
                direct: true,
                pins,
                output: Arc::new(Mutex::new(output)),
                mtu: 1500,
            };
            let wrong_egress = Writer {
                direct: false,
                ..writer.clone()
            };
            wrong_egress
                .send_to(peer, &mapped, b"wrong route")
                .await
                .unwrap();
            let unrelated = Address::SocketAddress("192.0.2.2:443".parse().unwrap());
            writer
                .send_to(peer, &unrelated, b"unrelated")
                .await
                .unwrap();
            let ipv6 = Address::SocketAddress("[2001:db8::1]:443".parse().unwrap());
            writer.send_to(peer, &ipv6, b"IPv6").await.unwrap();
            let domain = Address::DomainNameAddress("example.invalid".into(), 443);
            writer.send_to(peer, &domain, b"domain").await.unwrap();
            assert!(stack.next().now_or_never().is_none());

            writer
                .send_to(peer_v6, &mapped, b"wrong family")
                .await
                .unwrap();
            wrong_egress
                .send_to(peer_v6, &ipv6, b"wrong route")
                .await
                .unwrap();
            writer.send_to(peer_v6, &ipv6, &[0; 1453]).await.unwrap();
            assert!(stack.next().now_or_never().is_none());
            writer.send_to(peer_v6, &ipv6, b"valid v6").await.unwrap();
            let reply = time::timeout(std::time::Duration::from_secs(1), stack.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(reply[0] >> 4, 6);
            let src = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
            let dst = "fd00::1".parse::<Ipv6Addr>().unwrap();
            assert_eq!(&reply[8..24], &src.octets());
            assert_eq!(&reply[24..40], &dst.octets());
            assert!(reply.ends_with(b"valid v6"));

            for address in [Address::SocketAddress(remote), mapped] {
                writer.send_to(peer, &address, b"valid").await.unwrap();
                let reply = time::timeout(std::time::Duration::from_secs(1), stack.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(reply[0] >> 4, 4);
                assert_eq!(&reply[12..16], &[192, 0, 2, 1]);
                assert_eq!(&reply[16..20], &[198, 18, 0, 1]);
                assert!(reply.ends_with(b"valid"));
            }
        }

        #[tokio::test]
        async fn packet_stack_preserves_udp_source_destination_and_payload() {
            let (mut stack, _, udp, _) = StackBuilder::default().enable_udp(true).build().unwrap();
            let (mut input, mut output) = udp.unwrap().split();
            let payload = b"tun";
            let mut datagram = vec![0x12, 0x34, 0, 53, 0, 11, 0, 0];
            datagram.extend_from_slice(payload);
            let incoming = packet(17, &datagram);
            stack.send(incoming).await.unwrap();
            let (data, source, destination) = input.next().await.unwrap();
            assert_eq!(source, "198.18.0.1:4660".parse().unwrap());
            assert_eq!(destination, "192.0.2.1:53".parse().unwrap());
            assert_eq!(data, payload);
            output.send((data, destination, source)).await.unwrap();
            let reply = stack.next().await.unwrap().unwrap();
            assert_eq!(&reply[12..16], &[192, 0, 2, 1]);
            assert_eq!(&reply[16..20], &[198, 18, 0, 1]);
            assert!(reply.ends_with(payload));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_requires_supported_automatic_tun() {
        let mut settings = Settings {
            kill_switch: true,
            ..Settings::default()
        };
        assert!(settings.validate(false).is_err());
        settings.enabled = true;
        assert!(settings.validate(false).is_err());
        settings.automatic = true;
        assert_eq!(settings.validate(false).is_ok(), cfg!(target_os = "linux"));
        assert!(settings.validate(true).is_err());
    }

    #[test]
    fn generated_pairs_have_valid_subnets_and_retry_conflicts() {
        let first = AddressPlan::candidate(true, 0, 1);
        let last = AddressPlan::candidate(true, u32::MAX, u64::MAX);
        assert_eq!(first.local4, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(last.local4, Ipv4Addr::new(198, 19, 255, 253));
        assert_eq!(last.dns_peer(), Ipv4Addr::new(198, 19, 255, 254));
        assert_eq!(first.v6.unwrap().0.octets()[0], 0xfd);
        assert_ne!(first.v6, last.v6);
        let mut attempts = 0;
        let plan = AddressPlan::allocate(true, |_| {
            attempts += 1;
            Ok(attempts == 3)
        })
        .unwrap();
        assert_eq!(attempts, 3);
        assert!(plan.v6.is_some());
        assert!(AddressPlan::allocate(false, |_| Ok(false)).is_err());
        assert!(
            AddressPlan::allocate(false, |_| Ok(true))
                .unwrap()
                .v6
                .is_none()
        );
    }

    #[test]
    fn tun_is_opt_in_and_does_not_rewrite_disabled_egress() {
        let settings = Settings::default();
        assert!(!settings.enabled);
        assert!(settings.validate(true).is_ok());
        let mut config = Config::new(shadowsocks_service::config::ConfigType::Local);
        config.outbound_bind_interface = Some("existing".into());
        settings.apply_egress(&mut config);
        assert_eq!(config.outbound_bind_interface.as_deref(), Some("existing"));
    }

    #[test]
    fn automatic_capture_requires_supported_platform_and_fresh_default_interface() {
        let mut settings = Settings {
            enabled: true,
            automatic: true,
            outbound_interface: "physical-test".into(),
            ..Settings::default()
        };
        assert_eq!(
            settings.validate(false).is_ok(),
            cfg!(any(windows, target_os = "linux", target_os = "macos"))
        );
        settings.name = "existing".into();
        assert!(settings.validate(false).is_err());
        settings.name.clear();
        settings.address = Some(Ipv4Addr::new(198, 19, 1, 1));
        assert!(settings.validate(false).is_err());
        settings.address = None;
        settings.prefix = 31;
        assert!(settings.validate(false).is_err());
    }

    #[test]
    fn ipv6_requires_minimum_link_mtu() {
        let mut settings = Settings {
            enabled: true,
            ipv6: true,
            outbound_interface: "physical-test".into(),
            mtu: 1279,
            automatic: true,
            ..Settings::default()
        };
        assert!(settings.validate(false).is_err());
        settings.mtu = 1280;
        assert!(settings.validate(false).is_ok());
    }

    #[test]
    fn automatic_capture_can_defer_egress_selection_until_connection() {
        let mut settings = Settings {
            enabled: true,
            automatic: true,
            ..Default::default()
        };
        assert!(settings.validate(false).is_ok());
        settings.automatic = false;
        assert!(settings.validate(false).is_err());
        settings.outbound_interface = "physical-test".into();
        settings.address = Some(Ipv4Addr::new(198, 19, 1, 1));
        assert_eq!(
            settings.resolve_egress().unwrap().outbound_interface,
            "physical-test"
        );
    }

    #[test]
    fn enabled_tun_requires_distinct_egress() {
        let mut settings = Settings {
            enabled: true,
            ..Settings::default()
        };
        assert!(settings.validate(false).is_err());
        settings.name = "silvroute-test".into();
        settings.outbound_interface = settings.name.clone();
        assert!(settings.validate(false).is_err());
        settings.outbound_interface = "physical-test".into();
        settings.address = Some(Ipv4Addr::new(198, 19, 1, 1));
        assert!(settings.validate(true).is_err());
        settings.validate(false).unwrap();
        let mut config = Config::new(shadowsocks_service::config::ConfigType::Local);
        settings.apply_egress(&mut config);
        assert_eq!(
            config.outbound_bind_interface.as_deref(),
            Some("physical-test")
        );
        assert_eq!(settings.netmask(), Ipv4Addr::new(255, 255, 255, 252));
    }
}
