pub mod vfs;

use crate::config::S3Config;
use anyhow::{Context, Result};
use opendal::services::S3;
use opendal::Operator;

pub fn build_s3_operator(cfg: &S3Config) -> Result<Operator> {
    let mut builder = S3::default()
        .endpoint(&cfg.endpoint)
        .region(&cfg.region)
        .bucket(&cfg.bucket)
        .root(&cfg.root_prefix);

    if !cfg.access_key_id.is_empty() {
        builder = builder.access_key_id(&cfg.access_key_id);
    }
    if !cfg.secret_access_key.is_empty() {
        builder = builder.secret_access_key(&cfg.secret_access_key);
    }

    Operator::new(builder).context("failed to build OpenDAL S3 operator")
}
