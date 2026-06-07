module.exports = {
  apps: [{
    name: 'ai-ca',
    script: './target/release/ai-ca-server',
    env: {
      DATABASE_URL: 'postgres://azureuser:password@localhost/ai_ca',
      BIND_ADDR: '0.0.0.0:8181',
      RUST_LOG: 'ai_ca=debug,tower_http=info'
    }
  }]
}
