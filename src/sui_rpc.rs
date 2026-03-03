// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result};
use move_binary_format::file_format::CompiledModule;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug)]
pub enum SuiNetwork {
    Mainnet,
    Testnet,
    Devnet,
}

impl SuiNetwork {
    pub fn beta_graphql_url(self) -> &'static str {
        match self {
            SuiNetwork::Mainnet => "https://graphql.mainnet.sui.io/graphql",
            SuiNetwork::Testnet => "https://graphql.testnet.sui.io/graphql",
            SuiNetwork::Devnet => "https://graphql.devnet.sui.io/graphql",
        }
    }

    pub fn grpc_url(self) -> &'static str {
        match self {
            SuiNetwork::Mainnet => "https://fullnode.mainnet.sui.io:443",
            SuiNetwork::Testnet => "https://fullnode.testnet.sui.io:443",
            SuiNetwork::Devnet => "https://fullnode.devnet.sui.io:443",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PackageVersionRecord {
    pub address: String,
    pub version: Option<u64>,
    pub digest: Option<String>,
    pub previous_transaction_digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphQLError {
    message: String,
}

#[derive(Debug, Deserialize)]
struct GraphQLResponse<T> {
    data: Option<T>,
    errors: Option<Vec<GraphQLError>>,
}

#[derive(Debug, Serialize)]
struct GraphQLRequest<'a, V> {
    query: &'a str,
    variables: V,
}

#[derive(Debug, Serialize)]
struct PackageVersionsVars<'a> {
    address: &'a str,
    first: i32,
    after: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PackageVersionsData {
    #[serde(rename = "packageVersions")]
    package_versions: MovePackageConnection,
}

#[derive(Debug, Deserialize)]
struct MovePackageConnection {
    nodes: Vec<MovePackageNode>,
    #[serde(rename = "pageInfo")]
    page_info: PageInfo,
}

#[derive(Debug, Deserialize)]
struct MovePackageNode {
    address: String,
    version: Option<u64>,
    digest: Option<String>,
    #[serde(rename = "previousTransaction")]
    previous_transaction: Option<TransactionBlock>,
}

#[derive(Debug, Deserialize)]
struct TransactionBlock {
    digest: String,
}

#[derive(Debug, Deserialize)]
struct PageInfo {
    #[serde(rename = "hasNextPage")]
    has_next_page: bool,
    #[serde(rename = "endCursor")]
    end_cursor: Option<String>,
}

const PACKAGE_VERSIONS_QUERY: &str = r#"
query PackageVersions($address: SuiAddress!, $first: Int!, $after: String) {
  packageVersions(address: $address, first: $first, after: $after) {
    nodes {
      address
      version
      digest
      previousTransaction {
        digest
      }
    }
    pageInfo {
      hasNextPage
      endCursor
    }
  }
}
"#;

pub fn fetch_all_package_versions(
    client: &reqwest::blocking::Client,
    network: SuiNetwork,
    package_id: &str,
    page_size: usize,
    max_results: Option<usize>,
) -> Result<Vec<PackageVersionRecord>> {
    let endpoint = network.beta_graphql_url();
    let mut after: Option<String> = None;
    let mut out: Vec<PackageVersionRecord> = Vec::new();
    let first = i32::try_from(page_size).context("page_size exceeds i32")?;

    loop {
        let req = GraphQLRequest {
            query: PACKAGE_VERSIONS_QUERY,
            variables: PackageVersionsVars {
                address: package_id,
                first,
                after: after.clone(),
            },
        };

        let response = client
            .post(endpoint)
            .json(&req)
            .send()
            .with_context(|| format!("failed to call beta GraphQL endpoint: {endpoint}"))?
            .error_for_status()
            .with_context(|| {
                format!("beta GraphQL endpoint returned non-success status: {endpoint}")
            })?
            .json::<GraphQLResponse<PackageVersionsData>>()
            .context("failed to decode GraphQL response body")?;

        if let Some(errors) = response.errors {
            let joined = errors
                .into_iter()
                .map(|e| e.message)
                .collect::<Vec<_>>()
                .join("; ");
            anyhow::bail!("GraphQL query failed: {joined}");
        }

        let data = response
            .data
            .context("GraphQL response had neither data nor errors")?;

        let count_before = out.len();
        for node in data.package_versions.nodes {
            out.push(PackageVersionRecord {
                address: node.address,
                version: node.version,
                digest: node.digest,
                previous_transaction_digest: node.previous_transaction.map(|tx| tx.digest),
            });
        }

        if let Some(limit) = max_results {
            if out.len() >= limit {
                out.truncate(limit);
                break;
            }
        }

        let page_info = data.package_versions.page_info;
        if !page_info.has_next_page || out.len() == count_before {
            break;
        }
        after = page_info.end_cursor;
        if after.is_none() {
            break;
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Fetch package bytecode modules via gRPC (LedgerService/GetObject)
// ---------------------------------------------------------------------------

/// Fetch all bytecode modules for a package from the Sui gRPC API and
/// return them as deserialized `CompiledModule`s.
pub fn fetch_package_modules(
    _client: &reqwest::blocking::Client,
    network: SuiNetwork,
    package_id: &str,
) -> Result<Vec<CompiledModule>> {
    let rt = tokio::runtime::Runtime::new().context("failed to create tokio runtime")?;
    rt.block_on(fetch_package_modules_async(network, package_id))
}

async fn fetch_package_modules_async(
    network: SuiNetwork,
    package_id: &str,
) -> Result<Vec<CompiledModule>> {
    use sui_rpc::proto::sui::rpc::v2::GetObjectRequest;

    let mut client =
        sui_rpc::Client::new(network.grpc_url()).context("failed to create gRPC client")?;

    let mut request = GetObjectRequest::default();
    request.object_id = Some(package_id.to_string());
    request.read_mask = Some(prost_types::FieldMask {
        paths: vec!["package".to_string()],
    });

    let response = client
        .ledger_client()
        .get_object(request)
        .await
        .context("gRPC GetObject call failed")?
        .into_inner();

    let object = response.object.context("GetObject returned no object")?;
    let package = object
        .package
        .with_context(|| format!("object {package_id} is not a Move package or does not exist"))?;

    let mut modules = Vec::with_capacity(package.modules.len());
    for gm in package.modules {
        let name = gm.name.as_deref().unwrap_or("<unknown>");
        let contents = gm
            .contents
            .with_context(|| format!("module {name} has no contents"))?;
        let compiled = CompiledModule::deserialize_with_defaults(&contents)
            .map_err(|e| anyhow::anyhow!("failed to deserialize module {name}: {e}"))?;
        modules.push(compiled);
    }

    Ok(modules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beta_urls_match_expected_hosts() {
        assert_eq!(
            SuiNetwork::Mainnet.beta_graphql_url(),
            "https://graphql.mainnet.sui.io/graphql"
        );
        assert_eq!(
            SuiNetwork::Testnet.beta_graphql_url(),
            "https://graphql.testnet.sui.io/graphql"
        );
        assert_eq!(
            SuiNetwork::Devnet.beta_graphql_url(),
            "https://graphql.devnet.sui.io/graphql"
        );
    }

    #[test]
    fn parses_package_versions_payload() {
        let payload = r#"
        {
          "data": {
            "packageVersions": {
              "nodes": [
                {
                  "address": "0xabc",
                  "version": 2,
                  "digest": "digest_2",
                  "previousTransaction": { "digest": "tx_2" }
                },
                {
                  "address": "0xabc",
                  "version": 1,
                  "digest": "digest_1",
                  "previousTransaction": null
                }
              ],
              "pageInfo": {
                "hasNextPage": false,
                "endCursor": null
              }
            }
          }
        }
        "#;

        let decoded: GraphQLResponse<PackageVersionsData> = serde_json::from_str(payload).unwrap();
        let data = decoded.data.unwrap();
        assert_eq!(data.package_versions.nodes.len(), 2);
        assert_eq!(data.package_versions.nodes[0].version, Some(2));
        assert_eq!(
            data.package_versions.nodes[0]
                .previous_transaction
                .as_ref()
                .map(|tx| tx.digest.as_str()),
            Some("tx_2")
        );
        assert!(!data.package_versions.page_info.has_next_page);
    }
}
