use futures::{AsyncRead, AsyncReadExt};

pub async fn capped(body: impl AsyncRead + Unpin, limit: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut read = Vec::new();
    body.take(limit as u64 + 1).read_to_end(&mut read).await?;
    Ok((read.len() <= limit).then_some(read))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bodies_over_the_cap_are_not_read() {
        let body = br#"{"metadata":{"name":"web"}}"#;
        assert_eq!(capped(&body[..], body.len()).await.unwrap().as_deref(), Some(&body[..]));
        assert_eq!(capped(&body[..], body.len() - 1).await.unwrap(), None);
        let limit = 5 << 20;
        let oversized = vec![b' '; limit + 1];
        assert_eq!(capped(&oversized[..], limit).await.unwrap(), None);
    }
}
