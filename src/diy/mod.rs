// hbbs 定制改动集中在本目录：UDP 打洞（NAT 测试、经 UDP 到达的打洞回执）、按地域挑中转（relay.rs）。
// 本模块是 rendezvous_server.rs 的子模块（该文件用 #[path] 挂载），可直接调用其私有方法；官方文件里只留几行调用，
// 均带 `// DIY` 标记（grep DIY 可找全）。
// hbbs customisations live in this directory: UDP hole punching (NAT test, punch receipts arriving over UDP) and
// region-based relay selection (relay.rs).
// This is a child module of rendezvous_server.rs (mounted there with #[path]), so it can call that file's private
// methods; the official file only keeps a few calls, each marked `// DIY` (grep DIY finds them all).

use super::*;

mod relay;
pub(super) use relay::pick_relay;

impl RendezvousServer {
    /// 被控端经 UDP 发来的打洞回执：其来源地址就是被控端新 UDP 套接字的公网映射，经主控端已有的 TCP 连接转告
    /// （不以 UDP 回发，不构成反射/放大）。只接受与该 ID 注册地址同 IP 的来源，防止伪造。
    /// A punch receipt sent by the controlled side over UDP: its source address is the public mapping of that side's
    /// fresh UDP socket, passed to the controller over the controller's existing TCP connection (never sent back over UDP,
    /// so no reflection/amplification). Only accepted from the IP the ID registered with, to stop forged receipts.
    pub(super) async fn diy_udp_hole_sent(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let registered = match self.pm.get_in_memory(&phs.id).await {
            Some(peer) => Some(peer.read().await.socket_addr),
            None => None,
        };
        if registered.is_some_and(|reg| same_source_ip(reg, addr)) {
            self.handle_hole_sent(phs, addr, None, true).await?;
        }
        Ok(())
    }
}

/// UDP NAT 测试的回复：回报来源端口，主控端以此作为 UDP 打洞端口（纯函数）。回复只含端口，不比请求大多少。
/// Reply to a UDP NAT test: report the source port, which the controller uses as its UDP punch port (pure). It only
/// carries the port and is barely larger than the request.
pub(super) fn test_nat_response(addr: SocketAddr) -> RendezvousMessage {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_test_nat_response(TestNatResponse {
        port: addr.port() as _,
        ..Default::default()
    });
    msg_out
}

/// 两地址是否同一来源 IP（IPv4 映射地址按 IPv4 比较，纯函数）。
/// Whether two addresses share the source IP (IPv4-mapped addresses compared as IPv4; pure).
fn same_source_ip(a: SocketAddr, b: SocketAddr) -> bool {
    try_into_v4(a).ip() == try_into_v4(b).ip()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_source_ip_ignores_port_and_v4_mapping() {
        let reg: SocketAddr = "1.2.3.4:21116".parse().unwrap();
        assert!(same_source_ip(reg, "1.2.3.4:5000".parse().unwrap()));
        assert!(same_source_ip(reg, "[::ffff:1.2.3.4]:5000".parse().unwrap()));
        assert!(!same_source_ip(reg, "1.2.3.5:21116".parse().unwrap()));
    }

    #[test]
    fn test_nat_response_reports_source_port() {
        let msg = test_nat_response("5.6.7.8:40123".parse().unwrap());
        assert_eq!(msg.test_nat_response().port, 40123);
    }
}
