use std::error::Error;
use std::num::{NonZeroU64, NonZeroUsize};

use ferron_core::config::ServerConfigurationBlock;

/// Shifts each `<name>.N` to `<name>.N+1`, oldest first, then renames
/// `<name>` to `<name>.1`. Only the unbroken run `<name>.1`, `<name>.2`, ...
/// is shifted. With `Keep::Last(n)`, when that run reaches `<name>.n`, that
/// file is deleted before the shift. With `Keep::Delete`, `<name>` is deleted
/// and nothing is shifted.
///
/// # Errors
///
/// Returns the first filesystem error, including when `<name>` does not exist.
/// Files shifted before the error stay shifted.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn rotate_log_file(
    log_filename: &str,
    keep: Keep,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let keep_limit = match keep {
        Keep::Delete => {
            tokio::fs::remove_file(log_filename).await?;
            return Ok(());
        }
        Keep::Unlimited => None,
        Keep::Last(count) => Some(count.get()),
    };

    let mut oldest_log_file_suffix = 0;
    while keep_limit.is_none_or(|k| oldest_log_file_suffix < k)
        && tokio::fs::try_exists(format!("{log_filename}.{}", oldest_log_file_suffix + 1)).await?
    {
        oldest_log_file_suffix += 1;
    }

    if keep_limit.is_some_and(|k| oldest_log_file_suffix >= k) {
        tokio::fs::remove_file(format!("{log_filename}.{oldest_log_file_suffix}")).await?;
        oldest_log_file_suffix -= 1;
    }

    for i in (0..=oldest_log_file_suffix).rev() {
        tokio::fs::rename(
            format!(
                "{log_filename}{}",
                if i == 0 {
                    String::new()
                } else {
                    format!(".{i}")
                }
            ),
            format!("{log_filename}.{}", i + 1),
        )
        .await?;
    }

    Ok(())
}

#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Rotation {
    /// A write rotates the file first when it already holds at least this many bytes.
    pub(crate) size: NonZeroU64,
    pub(crate) keep: Keep,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Keep {
    Unlimited,
    /// A keep count of 0: the log file is deleted instead of rotated.
    Delete,
    Last(NonZeroUsize),
}

impl Rotation {
    /// Returns `None` unless the size directive holds a positive number: a
    /// keep count alone does not enable rotation. A keep count that is not a
    /// valid `usize` (a negative number) keeps every rotated file.
    pub(crate) fn read_from_config(
        log_config: &ServerConfigurationBlock,
        rotate_size_directive: &str,
        rotate_keep_directive: &str,
    ) -> Option<Self> {
        let size = log_config
            .get_value(rotate_size_directive)
            .and_then(ferron_core::config::ServerConfigurationValue::as_number)
            .and_then(|v| u64::try_from(v).ok())
            .and_then(NonZeroU64::new)?;

        let keep = log_config
            .get_value(rotate_keep_directive)
            .and_then(ferron_core::config::ServerConfigurationValue::as_number)
            .and_then(|v| usize::try_from(v).ok())
            .map_or(Keep::Unlimited, |count| {
                NonZeroUsize::new(count).map_or(Keep::Delete, Keep::Last)
            });

        Some(Self { size, keep })
    }
}

#[cfg(test)]
mod tests {
    use ferron_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};

    use crate::FileWriter;

    use super::*;

    fn keep_last(count: usize) -> Keep {
        Keep::Last(NonZeroUsize::new(count).unwrap())
    }

    fn config_with(directives: &[(&str, i64)]) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                directives
                    .iter()
                    .map(|&(name, value)| {
                        (
                            name.to_string(),
                            vec![ServerConfigurationDirectiveEntry {
                                args: vec![ServerConfigurationValue::Number(value, None)],
                                children: None,
                                span: None,
                            }],
                        )
                    })
                    .collect(),
            ),
            matchers: std::collections::HashMap::default(),
            span: None,
        }
    }

    fn read(directives: &[(&str, i64)]) -> Option<Rotation> {
        Rotation::read_from_config(&config_with(directives), "size", "keep")
    }

    // Requirement: rotation is enabled by a positive size; a keep count alone
    // does not enable it.
    #[test]
    fn read_from_config_requires_a_positive_size() {
        assert!(read(&[]).is_none());
        assert!(read(&[("keep", 3)]).is_none());
        assert!(read(&[("size", 0), ("keep", 3)]).is_none());
        assert!(read(&[("size", -1), ("keep", 3)]).is_none());

        let rotation = read(&[("size", 10), ("keep", 3)]).unwrap();
        assert_eq!(rotation.size.get(), 10);
        assert_eq!(rotation.keep, keep_last(3));
    }

    // Requirement: no keep count keeps every rotated file, and a keep count of
    // 0 deletes the log file instead of rotating it.
    #[test]
    fn read_from_config_maps_keep_count() {
        assert_eq!(read(&[("size", 10)]).unwrap().keep, Keep::Unlimited);
        assert_eq!(
            read(&[("size", 10), ("keep", 0)]).unwrap().keep,
            Keep::Delete
        );
        assert_eq!(
            read(&[("size", 10), ("keep", -1)]).unwrap().keep,
            Keep::Unlimited
        );
    }

    #[tokio::test]
    async fn test_rotate_log_file_multiple_rotations() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");

        tokio::fs::write(&log_path, b"first").await.unwrap();
        let path_str = log_path.to_string_lossy().to_string();
        rotate_log_file(&path_str, keep_last(5)).await.unwrap();

        tokio::fs::write(&log_path, b"second").await.unwrap();
        rotate_log_file(&path_str, keep_last(5)).await.unwrap();

        let r1 = tokio::fs::read(format!("{path_str}.1")).await.unwrap();
        let r2 = tokio::fs::read(format!("{path_str}.2")).await.unwrap();
        assert_eq!(r1, b"second");
        assert_eq!(r2, b"first");
    }

    #[tokio::test]
    async fn test_rotate_log_file_keep_zero() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        tokio::fs::write(&log_path, b"should be deleted")
            .await
            .unwrap();

        let path_str = log_path.to_string_lossy().to_string();
        rotate_log_file(&path_str, Keep::Delete).await.unwrap();

        assert!(!tokio::fs::try_exists(&log_path).await.unwrap());
        assert!(
            !tokio::fs::try_exists(format!("{path_str}.1"))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_rotate_log_file_no_limit() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let path_str = log_path.to_string_lossy().to_string();

        for content in [b"a", b"b", b"c", b"d", b"e"] {
            tokio::fs::write(&log_path, content).await.unwrap();
            rotate_log_file(&path_str, Keep::Unlimited).await.unwrap();
        }

        for i in 1..=5 {
            assert!(
                tokio::fs::try_exists(format!("{path_str}.{i}"))
                    .await
                    .unwrap(),
                "Expected {path_str}.{i} to exist"
            );
        }
    }

    #[tokio::test]
    async fn test_rotate_log_file_nonexistent() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("nonexistent.log");
        let path_str = log_path.to_string_lossy().to_string();

        // Requirement: rotating a log file that does not exist fails because
        // the file is not found.
        let error = rotate_log_file(&path_str, keep_last(3)).await.unwrap_err();
        let io_error = error.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(io_error.kind(), std::io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn test_file_writer_multiple_rotations() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let path_str = log_path.to_string_lossy().to_string();

        let rotation = Some(Rotation {
            size: NonZeroU64::new(3).unwrap(),
            keep: keep_last(5),
        });

        let mut writer = FileWriter::new();

        for chunk in [b"aaa", b"bbb", b"ccc"] {
            writer
                .write_to_file(&path_str, chunk, rotation)
                .await
                .unwrap();
        }
        writer.flush_all().await.unwrap();

        assert!(
            tokio::fs::try_exists(format!("{path_str}.1"))
                .await
                .unwrap()
        );
        assert!(
            tokio::fs::try_exists(format!("{path_str}.2"))
                .await
                .unwrap()
        );

        let r1 = tokio::fs::read(format!("{path_str}.1")).await.unwrap();
        let r2 = tokio::fs::read(format!("{path_str}.2")).await.unwrap();
        assert_eq!(r1, b"bbb");
        assert_eq!(r2, b"aaa");
    }

    #[tokio::test]
    async fn test_file_writer_current_size_reset_after_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let path_str = log_path.to_string_lossy().to_string();

        let rotation = Some(Rotation {
            size: NonZeroU64::new(4).unwrap(),
            keep: keep_last(3),
        });

        let mut writer = FileWriter::new();

        writer
            .write_to_file(&path_str, b"1234", rotation)
            .await
            .unwrap();
        writer.flush_all().await.unwrap();

        let handle = writer.handles.get(&path_str).unwrap();
        assert_eq!(handle.current_size, 4);

        writer
            .write_to_file(&path_str, b"next", rotation)
            .await
            .unwrap();
        writer.flush_all().await.unwrap();

        let handle = writer.handles.get(&path_str).unwrap();
        assert_eq!(handle.current_size, 4);
    }

    #[tokio::test]
    async fn test_file_writer_existing_file_size_tracked() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let path_str = log_path.to_string_lossy().to_string();

        tokio::fs::write(&log_path, b"pre-existing content")
            .await
            .unwrap();

        let rotation = Some(Rotation {
            size: NonZeroU64::new(25).unwrap(),
            keep: keep_last(3),
        });

        let mut writer = FileWriter::new();
        writer
            .write_to_file(&path_str, b"more", rotation)
            .await
            .unwrap();
        writer.flush_all().await.unwrap();

        let handle = writer.handles.get(&path_str).unwrap();
        assert_eq!(handle.current_size, 24);
    }

    #[tokio::test]
    async fn test_file_writer_rotation_respects_keep_limit() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("access.log");
        let path_str = log_path.to_string_lossy().to_string();

        let rotation = Some(Rotation {
            size: NonZeroU64::new(3).unwrap(),
            keep: keep_last(2),
        });

        let mut writer = FileWriter::new();

        for chunk in [b"aaa", b"bbb", b"ccc", b"ddd"] {
            writer
                .write_to_file(&path_str, chunk, rotation)
                .await
                .unwrap();
        }
        writer.flush_all().await.unwrap();

        assert!(
            !tokio::fs::try_exists(format!("{path_str}.3"))
                .await
                .unwrap()
        );
        assert!(
            tokio::fs::try_exists(format!("{path_str}.1"))
                .await
                .unwrap()
        );
        assert!(
            tokio::fs::try_exists(format!("{path_str}.2"))
                .await
                .unwrap()
        );
    }
}
