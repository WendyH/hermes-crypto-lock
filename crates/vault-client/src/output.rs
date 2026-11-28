//! The only place in the process that writes to stdout.

use std::io::Write;

use hcl_core::payload::ClientOutput;

use crate::api::ClientError;
use crate::guard::SensitiveBytes;

/// Writes exactly one compact JSON object followed by a single newline, then
/// flushes and wipes the buffer. Called at most once per process.
pub fn emit(mut output: ClientOutput) -> Result<(), ClientError> {
    let mut buffer = render(&output)?;
    write_stdout(&buffer)?;
    output.zeroize_now();
    drop(output);
    buffer.zeroize_now();
    Ok(())
}

/// Writes one compact JSON object followed by a single newline for the broker
/// call modes (`--token`, `--secrets`). Same discipline as [`emit`]: one write,
/// flushed, then the buffer is wiped.
pub fn emit_serialized<T: serde::Serialize>(value: &T) -> Result<(), ClientError> {
    let mut buffer = SensitiveBytes::with_capacity(512);
    serde_json::to_writer(&mut buffer, value)
        .map_err(|err| ClientError::Internal(format!("cannot serialize output: {err}")))?;
    buffer.push(b'\n');
    write_stdout(&buffer)?;
    buffer.zeroize_now();
    Ok(())
}

/// Writes and flushes the buffer, keeping its pages pinned when `mem-lock` is on.
/// The lock is advisory: a host that refuses `mlock`/`VirtualLock` still gets
/// its secrets, only without the swap guarantee.
fn write_stdout(buffer: &[u8]) -> Result<(), ClientError> {
    #[cfg(feature = "mem-lock")]
    let locked = crate::proc::lock_pages(buffer);
    let result = (|| {
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        lock.write_all(buffer)
            .map_err(|err| ClientError::Internal(format!("cannot write stdout: {err}")))?;
        lock.flush()
            .map_err(|err| ClientError::Internal(format!("cannot flush stdout: {err}")))
    })();
    #[cfg(feature = "mem-lock")]
    if locked {
        crate::proc::unlock_pages(buffer);
    }
    result
}

/// Serializes the one stdout object: compact, sorted keys, one trailing newline.
pub fn render(output: &ClientOutput) -> Result<SensitiveBytes, ClientError> {
    let capacity = 128
        + output
            .secrets
            .iter()
            .map(|(key, value)| key.len() + value.len() + 8)
            .sum::<usize>()
        + output
            .proxies
            .iter()
            .map(|(route, lease)| route.len() + lease.base_url.len() + lease.lease_token.len() + 48)
            .sum::<usize>();
    let mut buffer = SensitiveBytes::with_capacity(capacity);
    serde_json::to_writer(&mut buffer, output)
        .map_err(|err| ClientError::Internal(format!("cannot serialize output: {err}")))?;
    buffer.push(b'\n');
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn output() -> ClientOutput {
        ClientOutput {
            lease_expires_at: None,
            proxies: BTreeMap::new(),
            secrets: [
                ("B".to_string(), "2".to_string()),
                ("A".to_string(), "1".to_string()),
            ]
            .into_iter()
            .collect(),
        }
    }

    #[test]
    fn renders_one_compact_line_with_a_single_newline() {
        let buffer = render(&output()).unwrap();
        let bytes: &[u8] = &buffer;
        assert_eq!(bytes.first(), Some(&b'{'));
        assert_eq!(bytes.last(), Some(&b'\n'));
        assert_eq!(bytes.iter().filter(|byte| **byte == b'\n').count(), 1);
        assert!(!bytes.starts_with(&[0xef, 0xbb, 0xbf]));
        let text = std::str::from_utf8(bytes).unwrap();
        assert_eq!(
            text,
            "{\"lease_expires_at\":null,\"proxies\":{},\"secrets\":{\"A\":\"1\",\"B\":\"2\"}}\n"
        );
        assert!(!text.contains(": "));
    }

    #[test]
    fn wipes_the_serialized_buffer_on_demand() {
        let mut buffer = render(&output()).unwrap();
        assert!(buffer.iter().any(|byte| *byte != 0));
        buffer.zeroize_now();
        assert!(buffer.iter().all(|byte| *byte == 0));
    }
}
