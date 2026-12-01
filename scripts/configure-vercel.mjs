import { writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const input = process.argv[2]
let url
try {
  url = new URL(input)
  if (url.protocol !== 'https:' || url.pathname !== '/' || url.username || url.password || url.search || url.hash) throw new Error()
} catch {
  console.error('Usage: node scripts/configure-vercel.mjs <HTTPS Render origin>')
  process.exit(2)
}
const config = {
  $schema: 'https://openapi.vercel.sh/vercel.json',
  framework: 'vite',
  installCommand: 'npm ci',
  buildCommand: 'npm run build',
  outputDirectory: 'dist',
  rewrites: [
    { source: '/api/v1/:path*', destination: url.origin + '/api/v1/:path*' },
    { source: '/((?!api/|assets/|.*\\.).*)', destination: '/index.html' },
  ],
  headers: [{ source: '/(.*)', headers: [
    { key: 'X-Content-Type-Options', value: 'nosniff' },
    { key: 'X-Frame-Options', value: 'DENY' },
    { key: 'Referrer-Policy', value: 'no-referrer' },
  ] }],
}
const path = fileURLToPath(new URL('../frontend/vercel.json', import.meta.url))
writeFileSync(path, JSON.stringify(config, null, 2) + '\n')
console.log('Created frontend/vercel.json')
