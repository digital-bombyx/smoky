//! TCP-соединения (аналог `Get-IRNetworkData`): только Listen и Established.

use netstat2::{
    get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState as NsState,
};
use smoky_core::snapshot::{Connection, TcpState};

/// `None` — таблицу соединений прочитать не удалось.
pub fn collect() -> Option<Vec<Connection>> {
    let af = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let sockets = get_sockets_info(af, ProtocolFlags::TCP).ok()?;
    let mut out = Vec::new();
    for s in sockets {
        let ProtocolSocketInfo::Tcp(tcp) = s.protocol_socket_info else {
            continue;
        };
        let state = match tcp.state {
            NsState::Listen => TcpState::Listen,
            NsState::Established => TcpState::Established,
            _ => continue,
        };
        for pid in &s.associated_pids {
            out.push(Connection {
                pid: *pid,
                local_addr: tcp.local_addr.to_string(),
                local_port: tcp.local_port,
                remote_addr: tcp.remote_addr.to_string(),
                remote_port: tcp.remote_port,
                state,
            });
        }
    }
    Some(out)
}
