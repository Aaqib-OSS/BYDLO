use super::*;

/// Own one connection until the caller sends (or drops) shutdown.
/// Only unexpected exits consume the retry budget. Never retry a failed
/// cleanup, a safety refusal, or a configuration error.
pub async fn run_connection(
    mut engine: impl Engine,
    connection: &Connection<'_>,
    retries: u8,
    delay: Duration,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<(), Error> {
    let mut state = engine.state();
    for attempt in 0..=retries {
        if attempt != 0 {
            tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                _ = tokio::time::sleep(delay) => (),
            }
        }
        let started = tokio::select! {
            biased;
            _ = &mut shutdown => None,
            result = engine.start(connection) => Some(result),
        };
        let Some(result) = started else {
            return engine.stop().await;
        };
        result?;
        let terminal = tokio::select! {
            biased;
            _ = &mut shutdown => None,
            result = state.wait_for(|s| matches!(s, State::Stopped | State::Failed(_))) =>
                Some(result.map(|s| *s).unwrap_or(State::Failed(Error::Process))),
        };
        engine.stop().await?;
        match terminal {
            Some(State::Failed(Error::Exited)) if attempt < retries => continue,
            Some(State::Failed(error)) => return Err(error),
            _ => return Ok(()),
        }
    }
    Err(Error::Exited)
}
