// 按地域挑中转：两端公网 IP 都落在某条规则的网段内时用该规则的中转，否则用 default；
// 所选中转不在当前可用列表（-r 配置且通过存活检测）时返回 None，交回官方轮询。
// 规则文件 diy_relay.conf 放在 hbbs 工作目录，启动后首次分配中转时读取一次，改动需重启 hbbs；文件不存在则完全走官方逻辑。
// Pick a relay by region: when both public IPs fall inside a rule's networks use that rule's relay, otherwise the
// default one; if the chosen relay is not in the current alive list (configured with -r and passing the health check)
// return None and leave it to the upstream rotation.
// The rule file diy_relay.conf lives in the hbbs working directory and is read once on the first relay pick; changes
// need an hbbs restart. Without the file the upstream logic is used unchanged.
//
// 格式 / format:
//   rule    <中转 relay>  <网段 CIDR 或网段文件 file>...   # 两端都在其中才命中 / both ends must match
//   default <中转 relay>                                   # 都不命中时 / when no rule matches

use hbb_common::{config::RELAY_PORT, log};
use ipnetwork::Ipv4Network;
use once_cell::sync::Lazy;
use std::net::{IpAddr, Ipv4Addr};

/// 规则文件名（相对 hbbs 工作目录）/ Rule file name, relative to the hbbs working directory.
const CONF_FILE: &str = "diy_relay.conf";

/// 一条规则：两端都在 nets 内时用 relay。/ One rule: use relay when both ends are inside nets.
#[derive(Debug, Default, PartialEq)]
struct Rule {
    relay: String,
    nets: Vec<Ipv4Network>,
}

/// 全部规则与兜底中转。/ All rules plus the fallback relay.
#[derive(Debug, Default, PartialEq)]
struct Rules {
    rules: Vec<Rule>,
    default: Option<String>,
}

static RULES: Lazy<Rules> = Lazy::new(load);

/// 为 A、B 两端挑中转；None 表示交回官方轮询。
/// Pick the relay for ends A and B; None hands the choice back to the upstream rotation.
pub(crate) fn pick_relay(alive: &[String], a: IpAddr, b: IpAddr) -> Option<String> {
    choose(&RULES, alive, a, b)
}

/// 从工作目录读取规则（IO），网段文件相对工作目录。
/// Read the rules from the working directory (IO); network files are relative to it.
fn load() -> Rules {
    let Ok(text) = std::fs::read_to_string(CONF_FILE) else {
        return Rules::default();
    };
    let rules = parse(&text, |name| std::fs::read_to_string(name).ok());
    for r in &rules.rules {
        log::info!("diy relay rule: {} ({} nets)", r.relay, r.nets.len());
    }
    log::info!("diy relay default: {:?}", rules.default);
    rules
}

/// 解析规则文本（纯函数，读网段文件的方式经 read_file 注入）。
/// Parse the rule text (pure; reading network files is injected through read_file).
fn parse(text: &str, read_file: impl Fn(&str) -> Option<String>) -> Rules {
    let mut out = Rules::default();
    for line in text.lines() {
        let mut fields = strip_comment(line).split_whitespace();
        match (fields.next(), fields.next()) {
            (Some("default"), Some(relay)) => out.default = Some(relay.to_owned()),
            (Some("rule"), Some(relay)) => {
                let mut nets = Vec::new();
                for item in fields {
                    if let Ok(net) = item.parse::<Ipv4Network>() {
                        nets.push(net);
                    } else if let Some(body) = read_file(item) {
                        nets.extend(parse_nets(&body));
                    } else {
                        log::warn!("diy relay: cannot read {}", item);
                    }
                }
                out.rules.push(Rule {
                    relay: relay.to_owned(),
                    nets,
                });
            }
            (None, _) => {}
            _ => log::warn!("diy relay: ignored line {:?}", line),
        }
    }
    out
}

/// 解析网段文件：每行一个 CIDR，# 后为注释（纯函数）。
/// Parse a network file: one CIDR per line, `#` starts a comment (pure).
fn parse_nets(body: &str) -> Vec<Ipv4Network> {
    body.lines()
        .filter_map(|line| strip_comment(line).trim().parse().ok())
        .collect()
}

/// 去掉行内 # 注释（纯函数）。/ Drop the `#` comment from a line (pure).
fn strip_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or_default()
}

/// 挑选中转（纯函数）：先找两端都命中的规则，再用 default；只返回当前可用列表里的写法。
/// Choose a relay (pure): the first rule both ends match, else the default; only returns an entry of the alive list.
fn choose(rules: &Rules, alive: &[String], a: IpAddr, b: IpAddr) -> Option<String> {
    let wanted = rules
        .rules
        .iter()
        .find(|r| in_nets(&r.nets, a) && in_nets(&r.nets, b))
        .map(|r| &r.relay)
        .or(rules.default.as_ref())?;
    let wanted = with_port(wanted);
    alive.iter().find(|x| with_port(x) == wanted).cloned()
}

/// IP 是否在网段内；内网/回环地址视为在任何规则内（与 hbbs 同处局域网）（纯函数）。
/// Whether the IP is inside the networks; private/loopback addresses count as inside every rule (same LAN as hbbs) (pure).
fn in_nets(nets: &[Ipv4Network], ip: IpAddr) -> bool {
    let v4: Option<Ipv4Addr> = match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    v4.is_some_and(|v4| v4.is_private() || v4.is_loopback() || nets.iter().any(|n| n.contains(v4)))
}

/// 补全默认中转端口，便于比较（纯函数）。/ Add the default relay port for comparison (pure).
fn with_port(relay: &str) -> String {
    if relay.contains(':') {
        relay.to_owned()
    } else {
        format!("{relay}:{RELAY_PORT}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn sample() -> Rules {
        let conf = "# 注释 / comment\nrule cd.example:21117 cn.txt 10.9.0.0/16\ndefault hk.example\n";
        parse(conf, |name| (name == "cn.txt").then(|| "# cn\n1.2.0.0/16\n5.6.7.0/24 # x\n".to_owned()))
    }

    #[test]
    fn parses_rules_files_and_default() {
        let r = sample();
        assert_eq!(r.rules.len(), 1);
        assert_eq!(r.rules[0].relay, "cd.example:21117");
        assert_eq!(r.rules[0].nets.len(), 3);
        assert_eq!(r.default.as_deref(), Some("hk.example"));
    }

    #[test]
    fn both_ends_in_rule_use_rule_relay_else_default() {
        let r = sample();
        let alive = vec!["cd.example:21117".to_owned(), "hk.example".to_owned()];
        let cd = Some("cd.example:21117".to_owned());
        let hk = Some("hk.example".to_owned());
        assert_eq!(choose(&r, &alive, ip("1.2.3.4"), ip("5.6.7.8")), cd);
        assert_eq!(choose(&r, &alive, ip("1.2.3.4"), ip("::ffff:5.6.7.8")), cd);
        assert_eq!(choose(&r, &alive, ip("1.2.3.4"), ip("192.168.1.2")), cd);
        assert_eq!(choose(&r, &alive, ip("1.2.3.4"), ip("9.9.9.9")), hk);
        assert_eq!(choose(&r, &alive, ip("1.2.3.4"), ip("2001:db8::1")), hk);
    }

    #[test]
    fn dead_or_unlisted_relay_falls_back_to_upstream() {
        let r = sample();
        let alive = vec!["hk.example:21117".to_owned()];
        assert_eq!(choose(&r, &alive, ip("1.2.3.4"), ip("5.6.7.8")), None);
        assert_eq!(
            choose(&r, &alive, ip("1.2.3.4"), ip("9.9.9.9")),
            Some("hk.example:21117".to_owned())
        );
        assert_eq!(choose(&Rules::default(), &alive, ip("1.2.3.4"), ip("9.9.9.9")), None);
    }
}
