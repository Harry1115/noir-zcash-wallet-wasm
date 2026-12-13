use super::{BlockHeight, BranchId, Error, Network, NetworkUpgrade, Parameters, service};
use std::collections::BTreeMap;
use std::net::IpAddr;
use tonic::codegen::http::Uri;
use zcash_protocol::consensus::NetworkType;

pub(crate) fn nu8_activation_height(network: Network) -> Option<BlockHeight> {
    network.activation_height(NetworkUpgrade::Nu8).or(match network {
        Network::TestNetwork => Some(BlockHeight::from_u32(4_726_000)),
        Network::MainNetwork => None,
    })
}

pub(crate) fn group_lightwalletd_endpoints(urls: &[String]) -> Vec<Vec<usize>> {
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (index, url) in urls.iter().enumerate() {
        let Ok(uri) = url.parse::<Uri>() else { continue };
        let Some(host) = uri.host() else { continue };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        // Keep regional endpoints of the same operator together. Using the last two
        // labels can also group unrelated domains under a multi-label public suffix.
        let domain = if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
            &host
        } else {
            host.rmatch_indices('.').nth(1).map_or(host.as_str(), |(index, _)| &host[index + 1..])
        };
        groups.entry(domain.to_owned()).or_default().push(index);
    }
    groups.into_values().collect()
}

#[derive(Clone, Copy)]
pub(super) struct SendParameters {
    network: Network,
    nu8_height: Option<BlockHeight>,
}

impl SendParameters {
    pub(super) fn new(network: Network, nu8_height: Option<BlockHeight>) -> Self {
        Self { network, nu8_height }
    }
}

impl Parameters for SendParameters {
    fn network_type(&self) -> NetworkType {
        self.network.network_type()
    }

    fn activation_height(&self, upgrade: NetworkUpgrade) -> Option<BlockHeight> {
        match upgrade {
            NetworkUpgrade::Nu8 => nu8_activation_height(self.network).or(self.nu8_height),
            _ => self.network.activation_height(upgrade),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Nu8Report {
    Unscheduled,
    Scheduled(BlockHeight),
    ActiveBy(BlockHeight),
}

#[cfg(feature = "bonsai")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BonsaiStatus {
    Inactive,
    Unknown,
    PqUnavailable,
    Ready(BlockHeight),
}

#[cfg(feature = "bonsai")]
impl BonsaiStatus {
    pub(crate) fn height(self) -> Result<BlockHeight, Error> {
        match self {
            Self::Ready(height) => Ok(height),
            Self::Inactive => Err(Error::BonsaiInactive),
            Self::Unknown => Err(Error::BonsaiActivationUnknown),
            Self::PqUnavailable => Err(Error::BonsaiPqUnavailable),
        }
    }
}

impl Nu8Report {
    pub(super) fn from_lightd_info(network: Network, info: service::LightdInfo) -> Option<Self> {
        let previous_upgrade = network.activation_height(NetworkUpgrade::Nu7)?;
        let tip = BlockHeight::try_from(info.block_height).ok()?;
        let branch = info
            .consensus_branch_id
            .strip_prefix("0x")
            .or_else(|| info.consensus_branch_id.strip_prefix("0X"))
            .unwrap_or(&info.consensus_branch_id);
        let branch = u32::from_str_radix(branch, 16).ok().and_then(|id| BranchId::try_from(id).ok());

        if branch == Some(BranchId::Nu8) {
            return (tip > previous_upgrade).then_some(Self::ActiveBy(tip));
        }
        if branch != Some(BranchId::for_height(&network, tip)) {
            return None;
        }
        if info.upgrade_name.eq_ignore_ascii_case("NU8") {
            let height = BlockHeight::try_from(info.upgrade_height).ok()?;
            return (height > previous_upgrade && height > tip && branch == Some(BranchId::Nu7)).then_some(Self::Scheduled(height));
        }
        Some(Self::Unscheduled)
    }
}

#[derive(Default)]
pub(super) struct Nu8Consensus {
    pub(super) reports: Vec<Nu8Report>,
    pub(super) operator_count: usize,
}

pub(super) fn operator_quorum(operator_count: usize) -> usize {
    (operator_count / 2 + 1).max(2)
}

impl Nu8Consensus {
    #[cfg(feature = "bonsai")]
    pub(super) fn confirms_inactive_at(&self, tip: BlockHeight) -> bool {
        let quorum = operator_quorum(self.operator_count);
        self.reports.iter().any(|report| {
            let inactive = match report {
                Nu8Report::Unscheduled => true,
                Nu8Report::Scheduled(height) => *height > tip,
                Nu8Report::ActiveBy(_) => false,
            };
            inactive && self.reports.iter().filter(|other| *other == report).count() >= quorum
        })
    }

    pub(super) fn parameters(&self, network: Network, target: BlockHeight) -> Result<SendParameters, Error> {
        let mut params = SendParameters::new(network, None);
        if nu8_activation_height(network).is_some() {
            return Ok(params);
        }
        let quorum = operator_quorum(self.operator_count);
        let mut active_by = Vec::new();
        let mut scheduled = Vec::new();
        let mut unscheduled = 0;
        for &report in &self.reports {
            match report {
                Nu8Report::Unscheduled => unscheduled += 1,
                Nu8Report::Scheduled(height) => scheduled.push(height),
                Nu8Report::ActiveBy(tip) => active_by.push(tip),
            }
        }
        if let Some(&height) = scheduled
            .iter()
            .find(|&&height| scheduled.iter().filter(|&&other| other == height).count() >= quorum)
        {
            params.nu8_height = Some(height);
            return Ok(params);
        }
        if unscheduled >= quorum {
            return Ok(params);
        }
        // After activation the RPC only reports the current branch. A quorum of bound
        // observations is sufficient for targets at or above those reported tips.
        let activation_indicated = !active_by.is_empty() || scheduled.iter().any(|&height| target >= height);
        if !active_by.is_empty() {
            let mut bounds = active_by;
            bounds.extend(scheduled.iter().copied());
            bounds.sort_unstable();
            if let Some(&height) = bounds.get(quorum - 1) {
                if target < height {
                    return Err(Error::Generic(
                        "Sync the wallet to confirm the NU8 consensus branch at the transaction height.".into(),
                    ));
                }
                params.nu8_height = Some(height);
                return Ok(params);
            }
        }
        if activation_indicated {
            return Err(Error::Generic("Unable to confirm NU8 activation with the configured RPC providers.".into()));
        }
        Ok(params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nu8_rpc_groups_count_regional_endpoints_once() {
        let urls = [
            "https://a.deltarpc.com",
            "https://b.deltarpc.com:443/rpc",
            "https://zjs.zec.rocks",
            "https://rpc.example.org",
        ]
        .map(str::to_owned);
        assert_eq!(group_lightwalletd_endpoints(&urls), vec![vec![0, 1], vec![3], vec![2]]);
    }

    #[test]
    fn nu8_single_report_cannot_override_the_network_schedule() {
        let activation = BlockHeight::from_u32(4_726_000);
        let consensus = Nu8Consensus {
            reports: vec![Nu8Report::ActiveBy(activation + 10)],
            operator_count: 1,
        };
        let params = consensus.parameters(Network::TestNetwork, activation).unwrap();
        assert_eq!(BranchId::for_height(&params, activation - 1), BranchId::Nu7);
        assert_eq!(BranchId::for_height(&params, activation), BranchId::Nu8);
        assert!(consensus.parameters(Network::MainNetwork, activation + 11).is_err());
    }

    #[test]
    fn nu8_uses_quorum_for_active_and_conflicting_reports() {
        let network = Network::MainNetwork;
        let height = network.activation_height(NetworkUpgrade::Nu7).unwrap() + 100;
        let branch = |reports, target| {
            Nu8Consensus { reports, operator_count: 3 }
                .parameters(network, target)
                .map(|params| BranchId::for_height(&params, target))
                .ok()
        };
        assert_eq!(
            branch(vec![Nu8Report::ActiveBy(height), Nu8Report::ActiveBy(height + 2)], height + 3),
            Some(BranchId::Nu8),
        );
        assert_eq!(branch(vec![Nu8Report::ActiveBy(height), Nu8Report::ActiveBy(height + 2)], height + 1), None);
        assert_eq!(branch(vec![Nu8Report::Scheduled(height), Nu8Report::Scheduled(height + 1)], height + 2), None);
        assert_eq!(
            branch(vec![Nu8Report::ActiveBy(height), Nu8Report::Unscheduled, Nu8Report::Unscheduled], height + 1),
            Some(BranchId::Nu7),
        );
    }

    #[test]
    fn nu8_ignores_invalid_or_unrelated_schedules() {
        let network = Network::TestNetwork;
        let nu7 = network.activation_height(NetworkUpgrade::Nu7).unwrap();
        let info = service::LightdInfo {
            block_height: nu7.into(),
            consensus_branch_id: format!("{:08x}", u32::from(BranchId::Nu7)),
            upgrade_name: "NU8".into(),
            upgrade_height: nu7.into(),
            ..Default::default()
        };
        assert_eq!(Nu8Report::from_lightd_info(network, info.clone()), None);
        let unrelated = service::LightdInfo {
            upgrade_name: "NU9".into(),
            upgrade_height: (nu7 + 1).into(),
            ..info
        };
        assert_eq!(Nu8Report::from_lightd_info(network, unrelated), Some(Nu8Report::Unscheduled));
    }
}
