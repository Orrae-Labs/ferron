use std::error::Error;
use std::path::PathBuf;
use zincio::fs;

#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
pub(crate) async fn get_executable(
    execute_pathbuf: &PathBuf,
) -> Result<Vec<String>, Box<dyn Error + Send + Sync>> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = fs::metadata(&execute_pathbuf).await?;
    let permissions = metadata.permissions();
    let is_executable = permissions.mode() & 0o111 != 0;

    if !is_executable {
        Err(anyhow::anyhow!("The CGI program is not executable"))?;
    }

    let executable_params_vector = vec![execute_pathbuf.to_string_lossy().to_string()];
    Ok(executable_params_vector)
}

#[cfg(not(unix))]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
pub(crate) async fn get_executable(
    execute_pathbuf: &PathBuf,
) -> Result<Vec<String>, Box<dyn Error + Send + Sync>> {
    let magic_signature_buffer = vec![0u8; 2].into_boxed_slice();
    let open_file = fs::File::open(&execute_pathbuf).await?;
    let open_file_result = open_file.read_exact_at(magic_signature_buffer, 0).await;
    if open_file_result.0.is_err() {
        Err(anyhow::anyhow!("Failed to read the CGI program signature"))?;
    }

    match bytes::Bytes::from_owner(open_file_result.1).as_ref() {
        b"PE" => {
            // Windows executables
            let executable_params_vector = vec![execute_pathbuf.to_string_lossy().to_string()];
            Ok(executable_params_vector)
        }
        b"#!" => {
            // Scripts with a shebang line
            let mut shebang_line_bytes = Vec::new();
            let mut shebang_bytes_read = 0;
            loop {
                let buf = vec![0u8; 1024].into_boxed_slice();
                let read_result = open_file.read_at(buf, shebang_bytes_read).await;
                let read = read_result.0?;
                let mut buf = bytes::Bytes::from_owner(read_result.1);
                buf.truncate(read);
                if read == 0 {
                    break;
                }

                shebang_bytes_read += read as u64;
                let line_end = memchr::memchr(b'\n', &buf).or_else(|| memchr::memchr(b'\r', &buf));
                if let Some(line) = line_end.and_then(|index| buf.get(..=index)) {
                    shebang_line_bytes.extend_from_slice(line);
                    break;
                }
                shebang_line_bytes.extend_from_slice(&buf);
            }
            let shebang_line = String::from_utf8_lossy(&shebang_line_bytes);

            // The buffer starts with `#!`, so the command follows it.
            let shebang_command = shebang_line
                .strip_prefix("#!")
                .unwrap_or(&shebang_line)
                .trim_end_matches(['\r', '\n']);
            let mut command_begin = shlex::split(shebang_command)
                .ok_or_else(|| anyhow::anyhow!("The CGI program shebang line is malformed"))?;
            if command_begin.is_empty() {
                Err(anyhow::anyhow!("The CGI program shebang line is empty"))?;
            }
            command_begin.push(execute_pathbuf.to_string_lossy().to_string());
            Ok(command_begin)
        }
        _ => {
            // It's not executable
            Err(anyhow::anyhow!("The CGI program is not executable"))?
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SendWrapBody<B> {
    inner: send_wrapper::SendWrapper<std::pin::Pin<Box<B>>>,
}

impl<B> SendWrapBody<B> {
    #[inline]
    pub(crate) fn new(inner: B) -> Self {
        Self {
            inner: send_wrapper::SendWrapper::new(Box::pin(inner)),
        }
    }
}

impl<B> http_body::Body for SendWrapBody<B>
where
    B: http_body::Body + 'static,
{
    type Data = B::Data;
    type Error = B::Error;

    #[inline]
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.inner.as_mut().poll_frame(cx)
    }
}
