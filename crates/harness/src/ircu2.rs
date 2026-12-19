//! A real ircu2 server as a P10 peer of a test network's gateway: the `ircd.conf` it runs with
//! ([`render_conf`]) and the image it comes from. The container itself is one of the cluster's extra containers
//! (`DockerCluster::add_ircu2`).
//!
//! The image is ircu2 built from source (`docker build --target runtime-tree -t ircu2:conf ../ircu2`, `just
//! gateway-ircu2`): its entrypoint runs `/opt/ircu/bin/ircd -f /opt/ircu/lib/ircd.conf -n` as the `ircu` user.

/// Env var: the ircu2 image; [`DEFAULT_IMAGE`] when unset or blank.
pub const IMAGE_ENV: &str = "IRCU3_IRCU2_IMAGE";
/// The ircu2 image `just gateway-ircu2` builds.
pub const DEFAULT_IMAGE: &str = "ircu2:conf";
/// Where the image's entrypoint reads `ircd.conf` from.
pub const CONF_DIR: &str = "/opt/ircu/lib";
/// The ircu2 client port (plaintext), published on the host.
pub const CLIENT_PORT: u16 = 6667;
/// Docker port key of [`CLIENT_PORT`].
pub const CLIENT_PORT_KEY: &str = "6667/tcp";

/// The image from an `IRCU3_IRCU2_IMAGE` value.
pub fn image_from(value: Option<&str>) -> String {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_IMAGE)
        .to_string()
}

/// The P10 server ircu2 links to (a `Connect` block): the mesh's P10 server, reached on its gateway's `p10_listen`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ircu2Uplink {
    /// `[p10] name`: the server name the gateway's `SERVER` line carries.
    pub name: String,
    /// The gateway's IP address (ircu2 resolves no names here: `NODNS`).
    pub host: String,
    /// The gateway's `p10_listen` port.
    pub port: u16,
    /// The link password (`[[p10_link]]`'s password file).
    pub password: String,
}

/// What [`render_conf`] needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ircu2Conf {
    /// The server's name: the `[[p10_link]]` name the gateway accepts.
    pub name: String,
    /// The server's P10 numeric: free on the P10 side (the mesh uses `[p10] numeric + member id`).
    pub numeric: u16,
    pub description: String,
    pub uplink: Ircu2Uplink,
    /// `UWorld` servers (IRCu's U:lines), e.g. the mesh's P10 server so that its account logins apply.
    pub uworld: Vec<String>,
    /// A global operator: name and plaintext password.
    pub oper: (String, String),
    /// `FEATURES NETWORK`, the network's name.
    pub network: String,
    /// `FEATURES NETWORK_FEATURES`: the P10 extensions older ircu2 releases cannot parse.
    pub network_features: bool,
    /// Head-in-sand off for what the test networks show (`HisEntry::OFF`): server names in WHOIS, WHO, MAP and
    /// LINKS, the WHOIS idle time and remote queries. The other `HIS_*` features keep IRCu's defaults, as the mesh's.
    pub servers_visible: bool,
}

/// The `ircd.conf` of [`Ircu2Conf`]: one client port ([`CLIENT_PORT`]), a `Server` class pinging every 90 s (the
/// gateway's `ping_freq_secs` default), a `Connect` block to the gateway without autoconnect (the test connects
/// with the operator's `CONNECT`), the operator, and the features. No DNS lookups (`NODNS`), operator commands on
/// (`CONFIG_OPERCMDS`, for `GLINE`), no input lag for scripted clients (`maxflood` above `CLIENT_FLOOD`), and no
/// reconnect throttling (`IPCheck` exempts every IPv4 address: every test client connects from the test host).
pub fn render_conf(c: &Ircu2Conf) -> String {
    let flag = |b: bool| if b { "TRUE" } else { "FALSE" };
    let mut out = format!(
        "General {{\n\
         \tname = \"{name}\";\n\
         \tvhost = \"0.0.0.0\";\n\
         \tdescription = \"{description}\";\n\
         \tnumeric = {numeric};\n\
         }};\n\n\
         Admin {{\n\
         \tLocation = \"Test Network\";\n\
         \tLocation = \"ircu2 peer\";\n\
         \tContact = \"test@testnet\";\n\
         }};\n\n\
         Class {{\n\
         \tname = \"Server\";\n\
         \tpingfreq = 90 seconds;\n\
         \tconnectfreq = 5 minutes;\n\
         \tsendq = 9 megabytes;\n\
         \tmaxlinks = 10;\n\
         }};\n\n\
         Class {{\n\
         \tname = \"Local\";\n\
         \tpingfreq = 1 minutes 30 seconds;\n\
         \tsendq = 160000;\n\
         \tmaxflood = 262144;\n\
         \tmaxlinks = 100;\n\
         }};\n\n\
         Client {{ ip = \"*\"; class = \"Local\"; maxlinks = 100; }};\n\n\
         IPCheck {{ except \"0.0.0.0/0\"; }};\n\n\
         Connect {{\n\
         \tname = \"{up_name}\";\n\
         \thost = \"{up_host}\";\n\
         \tport = {up_port};\n\
         \tpassword = \"{up_password}\";\n\
         \tclass = \"Server\";\n\
         \thub;\n\
         \tautoconnect = no;\n\
         }};\n\n",
        name = c.name,
        description = c.description,
        numeric = c.numeric,
        up_name = c.uplink.name,
        up_host = c.uplink.host,
        up_port = c.uplink.port,
        up_password = c.uplink.password,
    );
    for u in &c.uworld {
        out.push_str(&format!("UWorld {{ name = \"{u}\"; }};\n\n"));
    }
    out.push_str(&format!(
        "Operator {{\n\
         \tlocal = no;\n\
         \tclass = \"Local\";\n\
         \thost = \"*@*\";\n\
         \tpassword = \"$PLAIN${password}\";\n\
         \tname = \"{name}\";\n\
         }};\n\n\
         Port {{ port = {CLIENT_PORT}; }};\n\n\
         Features {{\n\
         \t\"NODNS\" = \"TRUE\";\n\
         \t\"CONFIG_OPERCMDS\" = \"TRUE\";\n\
         \t\"NETWORK\" = \"{network}\";\n\
         \t\"NETWORK_FEATURES\" = \"{features}\";\n\
         \t\"HIS_SERVERNAME\" = \"*.{network}\";\n\
         \t\"HIS_SERVERINFO\" = \"The {network} Underworld\";\n",
        name = c.oper.0,
        password = c.oper.1,
        network = c.network,
        features = flag(c.network_features),
    ));
    if c.servers_visible {
        for f in [
            "HIS_WHOIS_SERVERNAME",
            "HIS_WHO_SERVERNAME",
            "HIS_WHO_HOPCOUNT",
            "HIS_MAP",
            "HIS_LINKS",
            "HIS_WHOIS_IDLETIME",
            "HIS_REMOTE",
        ] {
            out.push_str(&format!("\t\"{f}\" = \"FALSE\";\n"));
        }
    }
    out.push_str("};\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(features: bool) -> Ircu2Conf {
        Ircu2Conf {
            name: "ircu2.testnet".into(),
            numeric: 60,
            description: "ircu2 peer".into(),
            uplink: Ircu2Uplink {
                name: "mesh.testnet".into(),
                host: "172.20.0.9".into(),
                port: 4400,
                password: "pw".into(),
            },
            uworld: vec!["mesh.testnet".into()],
            oper: ("admin".into(), "admin-secret".into()),
            network: "testnet".into(),
            network_features: features,
            servers_visible: true,
        }
    }

    #[test]
    fn the_conf_links_to_the_gateway_as_a_hub_without_autoconnect() {
        let text = render_conf(&conf(false));
        for want in [
            "name = \"ircu2.testnet\";",
            "numeric = 60;",
            "name = \"mesh.testnet\";",
            "host = \"172.20.0.9\";",
            "port = 4400;",
            "password = \"pw\";",
            "hub;",
            "autoconnect = no;",
            "UWorld { name = \"mesh.testnet\"; };",
            "password = \"$PLAIN$admin-secret\";",
            "Port { port = 6667; };",
            "\"NETWORK\" = \"testnet\";",
            "\"NETWORK_FEATURES\" = \"FALSE\";",
            "\"HIS_SERVERNAME\" = \"*.testnet\";",
            "\"HIS_MAP\" = \"FALSE\";",
            "\"HIS_WHOIS_SERVERNAME\" = \"FALSE\";",
            "IPCheck { except \"0.0.0.0/0\"; };",
        ] {
            assert!(text.contains(want), "{want} missing from:\n{text}");
        }
        // Only the server-hiding features are turned off: the rest keep IRCu's defaults, as on the mesh.
        assert!(!text.contains("HIS_NETSPLIT"), "{text}");
        assert!(render_conf(&conf(true)).contains("\"NETWORK_FEATURES\" = \"TRUE\";"));
    }

    #[test]
    fn hidden_servers_keep_the_his_defaults() {
        let mut c = conf(false);
        c.servers_visible = false;
        c.uworld.clear();
        let text = render_conf(&c);
        assert!(
            !text.contains("HIS_MAP") && !text.contains("UWorld"),
            "{text}"
        );
    }

    #[test]
    fn the_image_defaults_unless_named() {
        assert_eq!(image_from(None), DEFAULT_IMAGE);
        assert_eq!(image_from(Some("  ")), DEFAULT_IMAGE);
        assert_eq!(image_from(Some("ircu2:mine")), "ircu2:mine");
    }
}
