use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Until anonymous tokens exist, running it takes saying so out loud.
    if std::env::var("SIGILO_DEV_NO_TOKENS").as_deref() != Ok("1") {
        return Err("no anonymous tokens yet: set SIGILO_DEV_NO_TOKENS=1, for development only".into());
    }
    let database = std::env::var("SIGILO_DATABASE_URL")?;
    let listen = std::env::var("SIGILO_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let pool = PgPoolOptions::new().max_connections(10).connect(&database).await?;
    let app = sigilo_server::app(pool).await?;
    // Plain WebSocket: TLS 1.3 is terminated in front of it (spec/05 §5.2).
    axum::serve(tokio::net::TcpListener::bind(&listen).await?, app).await?;
    Ok(())
}
