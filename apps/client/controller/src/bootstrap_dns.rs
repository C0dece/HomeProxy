use std::{
    collections::HashMap,
    error::Error,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::Duration,
};

use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name as DnsName, RData, RecordType},
};
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    header::{ACCEPT, CONTENT_TYPE},
    Client,
};

use crate::windows_tun::{DOH_ADDRESSES, DOH_NAME};

const DNS_MEDIA_TYPE: &str = "application/dns-message";
const DOH_PROVIDERS: [(&str, &str, [&str; 4]); 3] = [
    ("https://dns.quad9.net/dns-query", DOH_NAME, DOH_ADDRESSES),
    (
        "https://cloudflare-dns.com/dns-query",
        "cloudflare-dns.com",
        [
            "1.1.1.1",
            "1.0.0.1",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
        ],
    ),
    (
        "https://dns.google/dns-query",
        "dns.google",
        [
            "8.8.8.8",
            "8.8.4.4",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
        ],
    ),
];

type DnsError = Box<dyn Error + Send + Sync>;

#[derive(Clone)]
struct DohEndpoint {
    url: &'static str,
    client: Client,
}

pub(crate) struct BootstrapDns {
    providers: Vec<DohEndpoint>,
    system_fallback: bool,
    cache: Arc<Mutex<HashMap<String, Vec<SocketAddr>>>>,
}

impl BootstrapDns {
    pub(crate) fn new() -> Result<Self, reqwest::Error> {
        Self::build(false)
    }

    pub(crate) fn new_tun_safe() -> Result<Self, reqwest::Error> {
        Self::build(true)
    }

    fn build_client(name: &str, ips: [&str; 4]) -> Result<Client, reqwest::Error> {
        let addresses = ips.map(|ip| SocketAddr::new(ip.parse().expect("static DoH IP"), 443));
        Client::builder()
            .no_proxy()
            .https_only(true)
            .http2_prior_knowledge()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .resolve_to_addrs(name, &addresses)
            .build()
    }

    fn build(system_fallback: bool) -> Result<Self, reqwest::Error> {
        let count = if system_fallback {
            DOH_PROVIDERS.len()
        } else {
            1
        };
        let mut providers = Vec::with_capacity(count);
        for &(url, name, ips) in &DOH_PROVIDERS[..count] {
            providers.push(DohEndpoint {
                url,
                client: Self::build_client(name, ips)?,
            });
        }
        Ok(Self {
            providers,
            system_fallback,
            cache: Arc::new(Mutex::new(HashMap::new())),
        })
    }
}

fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b == 18 || b == 19)
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfc00,
    }
}

fn is_local_domain(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    !trimmed.contains('.')
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".lan")
        || trimmed.ends_with(".home")
        || trimmed.ends_with(".internal")
}

fn system_resolve_real(host: &str) -> Vec<SocketAddr> {
    let Ok(addrs) = (host, 0u16).to_socket_addrs() else {
        return Vec::new();
    };
    addrs.filter(|addr| !is_fake_ip(addr.ip())).collect()
}

async fn query(
    endpoint: &DohEndpoint,
    name: DnsName,
    kind: RecordType,
) -> Result<Vec<SocketAddr>, DnsError> {
    let question = Query::query(name, kind);
    let mut request = Message::new();
    request
        .set_id(0)
        .set_recursion_desired(true)
        .add_query(question.clone());
    let mut response = endpoint
        .client
        .post(endpoint.url)
        .header(ACCEPT, DNS_MEDIA_TYPE)
        .header(CONTENT_TYPE, DNS_MEDIA_TYPE)
        .body(request.to_vec()?)
        .send()
        .await?
        .error_for_status()?;
    if response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        != Some(DNS_MEDIA_TYPE)
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid DoH content type").into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > u16::MAX as usize {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "Oversized DoH response").into(),
            );
        }
        body.extend_from_slice(&chunk);
    }
    decode_answer(&body, &question)
}

fn decode_answer(data: &[u8], question: &Query) -> Result<Vec<SocketAddr>, DnsError> {
    let response = Message::from_vec(data)?;
    if response.message_type() != MessageType::Response
        || response.id() != 0
        || response.truncated()
        || response.response_code() != ResponseCode::NoError
        || response.queries() != std::slice::from_ref(question)
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Unexpected DoH response").into());
    }

    let mut name = question.name();
    for _ in 0..=response.answers().len() {
        let records = || {
            response
                .answers()
                .iter()
                .filter(|record| record.name() == name)
        };
        let addresses: Vec<_> = records()
            .filter_map(|record| match (question.query_type(), record.data()) {
                (RecordType::A, RData::A(ip)) => Some(SocketAddr::new(IpAddr::V4(ip.0), 0)),
                (RecordType::AAAA, RData::AAAA(ip)) => Some(SocketAddr::new(IpAddr::V6(ip.0), 0)),
                _ => None,
            })
            .collect();
        if !addresses.is_empty() {
            return Ok(addresses);
        }
        match records().find_map(|record| match record.data() {
            RData::CNAME(alias) => Some(&alias.0),
            _ => None,
        }) {
            Some(alias) => name = alias,
            None => return Ok(addresses),
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "Cyclic DoH answer").into())
}

impl Resolve for BootstrapDns {
    fn resolve(&self, name: Name) -> Resolving {
        let providers = self.providers.clone();
        let system_fallback = self.system_fallback;
        let cache = self.cache.clone();
        Box::pin(async move {
            let host = name.as_str().trim_end_matches('.');
            let cache_key = host.to_ascii_lowercase();
            if host.eq_ignore_ascii_case("localhost") {
                return Ok(Box::new(
                    [
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        IpAddr::V6(Ipv6Addr::LOCALHOST),
                    ]
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, 0)),
                ) as Addrs);
            }
            if system_fallback && is_local_domain(host) {
                let local_addrs = system_resolve_real(host);
                if !local_addrs.is_empty() {
                    return Ok(Box::new(local_addrs.into_iter()) as Addrs);
                }
            }
            let mut dns_name = DnsName::from_ascii(name.as_str())?;
            dns_name.set_fqdn(true);
            for endpoint in &providers {
                let (ipv4, ipv6) = futures_util::future::join(
                    query(endpoint, dns_name.clone(), RecordType::A),
                    query(endpoint, dns_name.clone(), RecordType::AAAA),
                )
                .await;
                if std::env::var_os("HOMEPROXY_DIAGNOSTIC_CORE_STDERR").is_some() {
                    for error in [&ipv4, &ipv6]
                        .into_iter()
                        .filter_map(|result| result.as_ref().err())
                    {
                        eprintln!("DoH ({}): {error:?}", endpoint.url);
                    }
                }
                let addresses: Vec<_> = ipv4
                    .into_iter()
                    .chain(ipv6)
                    .flatten()
                    .filter(|addr| !is_fake_ip(addr.ip()))
                    .collect();
                if !addresses.is_empty() {
                    if let Ok(mut map) = cache.lock() {
                        map.insert(cache_key, addresses.clone());
                    }
                    return Ok(Box::new(addresses.into_iter()) as Addrs);
                }
            }
            if system_fallback {
                let fallback = system_resolve_real(host);
                if !fallback.is_empty() {
                    if let Ok(mut map) = cache.lock() {
                        map.insert(cache_key, fallback.clone());
                    }
                    return Ok(Box::new(fallback.into_iter()) as Addrs);
                }
                if let Some(cached) = cache
                    .lock()
                    .ok()
                    .and_then(|map| map.get(&cache_key).cloned())
                {
                    if !cached.is_empty() {
                        return Ok(Box::new(cached.into_iter()) as Addrs);
                    }
                }
            }
            Err(io::Error::new(io::ErrorKind::NotFound, "No address from bootstrap DoH").into())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{
        rdata::{A, CNAME},
        Record,
    };

    #[test]
    fn answers_follow_only_the_requested_name_and_its_alias() {
        let host = DnsName::from_ascii("management.homeproxy.test.").unwrap();
        let alias = DnsName::from_ascii("edge.homeproxy.test.").unwrap();
        let question = Query::query(host.clone(), RecordType::A);
        let mut response = Message::new();
        response
            .set_message_type(MessageType::Response)
            .add_query(question.clone())
            .add_answer(Record::from_rdata(
                host,
                60,
                RData::CNAME(CNAME(alias.clone())),
            ))
            .add_answer(Record::from_rdata(
                alias,
                60,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 25))),
            ))
            .add_answer(Record::from_rdata(
                DnsName::from_ascii("unrelated.homeproxy.test.").unwrap(),
                60,
                RData::A(A(Ipv4Addr::new(192, 0, 2, 26))),
            ));
        assert_eq!(
            decode_answer(&response.to_vec().unwrap(), &question).unwrap(),
            ["192.0.2.25:0".parse::<SocketAddr>().unwrap()]
        );
        response.set_id(1);
        assert!(decode_answer(&response.to_vec().unwrap(), &question).is_err());
    }

    #[test]
    fn filters_fake_ip_and_detects_local_domains() {
        assert!(is_fake_ip("198.18.1.145".parse().unwrap()));
        assert!(is_fake_ip("198.19.0.1".parse().unwrap()));
        assert!(is_fake_ip("fc00::1".parse().unwrap()));
        assert!(!is_fake_ip("172.16.0.3".parse().unwrap()));
        assert!(!is_fake_ip("173.211.40.175".parse().unwrap()));
        assert!(!is_fake_ip("127.0.0.1".parse().unwrap()));

        assert!(is_local_domain("codeceserver"));
        assert!(is_local_domain("home.local"));
        assert!(is_local_domain("router.lan"));
        assert!(is_local_domain("nas.home."));
        assert!(is_local_domain("api.internal"));
        assert!(!is_local_domain("codeceserver.myftp.org"));
    }
}
