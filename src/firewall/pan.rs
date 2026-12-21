use super::Fields;
use std::{collections::HashMap, sync::LazyLock};

// Prefix positions match the original case index. The extension names also
// resolve legacy field_N keys without rewriting the evidence.
struct Schema {
    columns: HashMap<&'static str, Vec<String>>,
    aliases: HashMap<String, Fields>,
}

static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
    let base = "future_use receive_time serial type subtype _ time_generated ";
    let net = "src dst natsrc natdst rule srcuser dstuser app vsys from to inbound_if outbound_if log_action _ sessionid repeatcnt sport dport natsport natdport flags proto action ";
    let hierarchy =
        "dg_hier_level_1 dg_hier_level_2 dg_hier_level_3 dg_hier_level_4 vsys_name device_name ";
    let source = "src_category src_profile src_model src_vendor src_osfamily src_osversion src_host src_mac ";
    let devices = format!(
        "{source}dst_category dst_profile dst_model dst_vendor dst_osfamily dst_osversion dst_host dst_mac "
    );
    let containers = "container_id pod_namespace pod_name src_edl dst_edl ";
    let identity = format!("dynusergroup_name xff_ip {devices}{containers}hostid serialnumber ");
    let application = "subcategory_of_app category_of_app technology_of_app risk_of_app characteristic_of_app container_of_app ";
    let saas = "is_saas_of_app sanctioned_state_of_app ";
    let apps = format!("{application}tunneled_app {saas}");
    let threat = format!(
        "{hierarchy}_ src_uuid dst_uuid http_method tunnel_id/imsi monitortag/imei parent_session_id parent_start_time tunnel thr_category contentver _ assoc_id ppid "
    );
    let web = format!(
        "url_category_list rule_uuid http2_connection {identity}domain_edl src_dag dst_dag partial_hash high_res_timestamp reason justification nssai_sst {apps}cloud_reportid "
    );

    let mut columns = HashMap::new();
    let mut aliases = HashMap::new();
    let threat_prefix = format!(
        "{base}{net}url_filename threatid category severity direction seqno actionflags srcloc dstloc _ contenttype pcap_id filedigest cloud url_idx user_agent filetype xff referer sender subject recipient reportid"
    );
    for (kind, prefix, tail) in [
        (
            "TRAFFIC",
            format!(
                "{base}{net}bytes bytes_sent bytes_received packets start elapsed category _ seqno actionflags srcloc dstloc _ pkts_sent pkts_received session_end_reason dg_hier_level_1 dg_hier_level_2 dg_hier_level_3 dg_hier_level_4 vsys_name device_name action_source"
            ),
            format!(
                "src_uuid dst_uuid tunnelid/imsi monitortag/imei parent_session_id parent_start_time tunnel assoc_id chunks chunks_sent chunks_received rule_uuid http2_connection link_change_count policy_id link_switches sdwan_cluster sdwan_device_type sdwan_cluster_type sdwan_site {identity}src_dag dst_dag session_owner high_res_timestamp nssai_sst nssai_sd {apps}offloaded flow_type cluster_name ai_traffic ai_fwd_error k8s_cluster_id tcp_rtt_c2s tcp_rtt_s2c total_n_ooseq_c2s total_n_ooseq_s2c tcp_retransit_cnt_c2s tcp_retransit_cnt_s2c tcp_zero_window_cnt_c2s tcp_zero_window_cnt_s2c src_adv_dev_id dst_adv_dev_id tos"
            ),
        ),
        (
            "THREAT",
            threat_prefix.clone(),
            format!("{threat}http_headers {web}flow_type cluster_name"),
        ),
        (
            "URL",
            threat_prefix.clone(),
            format!(
                "{threat}request_headers response_headers http_status_code {web}cluster_name flow_type"
            ),
        ),
        (
            "SYSTEM",
            format!("{base}vsys eventid object _ _ module severity description seqno actionflags"),
            format!("{hierarchy}_ _ high_res_timestamp"),
        ),
        (
            "CONFIG",
            format!(
                "{base}host vsys command admin client result path before_change after_change seqno actionflags"
            ),
            format!("{hierarchy}dg_id comment _ high_res_timestamp"),
        ),
        (
            "AUTHENTICATION",
            format!(
                "{base}vsys src user normalized_user object auth_policy repeatcnt auth_id vendor log_action server_profile description client_type event_type factor_number seqno actionflags"
            ),
            format!(
                "{hierarchy}vsys_id authproto rule_uuid high_res_timestamp {source}region _ user_agent sessionid cluster_name"
            ),
        ),
        (
            "USERID",
            format!(
                "{base}vsys src user data_source_name eventid repeatcnt timeout sport dport datasource data_source_type seqno actionflags"
            ),
            format!(
                "{hierarchy}vsys_id factortype factorcompletiontime factorno ugflags userbysource tag_name high_res_timestamp origindatasource _ cluster_name"
            ),
        ),
        (
            "HIPMATCH",
            format!(
                "{base}srcuser vsys machine_name os src hip repeatcnt hip_type _ _ seqno actionflags"
            ),
            format!(
                "{hierarchy}vsys_id srcipv6 hostid serialnumber mac high_res_timestamp cluster_name"
            ),
        ),
        (
            "GLOBALPROTECT",
            format!(
                "{base}vsys eventid stage auth_method tunnel_type srcuser src_region machine_name public_ip public_ipv6 private_ip private_ipv6 hostid client_serial client_ver client_os client_os_ver repeatcnt reason error description status location login_duration connect_method error_code portal seqno actionflags"
            ),
            format!(
                "high_res_timestamp selection_type response_time priority attempted_gateways gateway {hierarchy}vsys_id cluster_name"
            ),
        ),
        (
            "DECRYPTION",
            format!("{base}{net}tunnel _ _ src_vm_uuid dst_vm_uuid rule_uuid"),
            format!(
                "hs_stage_c2f hs_stage_f2s tls_version tls_keyxchg tls_enc tls_auth policy_name ec_curve err_index root_status chain_status proxy_type cert_serial fingerprint notbefore notafter cert_ver cert_size cn_len issuer_len rootcn_len sni_len cert_flags cn issuer_cn root_cn sni error {containers}src_dag dst_dag high_res_timestamp {devices}seqno actionflags {hierarchy}vsys_id {application}{saas}cluster_name"
            ),
        ),
    ] {
        let mut names = Vec::new();
        let mut legacy = Fields::new();
        let start = prefix.split_whitespace().count();
        for (i, key) in prefix
            .split_whitespace()
            .chain(tail.split_whitespace())
            .enumerate()
        {
            let pos = i + 1;
            let name = match (kind, pos, key) {
                ("DECRYPTION", 6, "_") => "config_version".into(),
                ("DECRYPTION", 22, "_") => "time_received".into(),
                (_, _, "_") => format!("future_use_{pos}"),
                _ => key.to_owned(),
            };
            if i >= start || key == "_" {
                legacy.insert(format!("field_{pos}"), name.clone());
            }
            names.push(name);
        }
        columns.insert(kind, names);
        aliases.insert(kind.to_owned(), legacy);
    }
    for (short, full) in [("URLFILTERING", "URL"), ("AUTH", "AUTHENTICATION")] {
        columns.insert(short, columns[full].clone());
        aliases.insert(short.to_owned(), aliases[full].clone());
    }
    Schema { columns, aliases }
});

pub fn pan_aliases() -> &'static HashMap<String, Fields> {
    &SCHEMA.aliases
}

pub(super) fn columns(kind: &str) -> Option<&'static [String]> {
    SCHEMA.columns.get(kind).map(Vec::as_slice)
}
