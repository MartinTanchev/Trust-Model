// pm2 config. Secrets (DATABASE_URL, ADMIN_TOKEN) live in .env next to this
// file, which the server loads on start. See .env.example.
module.exports = {
  apps: [{
    name: 'ai-ca',
    cwd: __dirname,
    script: './target/release/ai-ca-server',
    args: 'serve',
    env: {
      RUST_LOG: 'ai_ca=info,tower_http=info'
    }
  }]
}
