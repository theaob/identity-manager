// A small application that signs people in through Identity Manager, with the library openid-client.
// Use it to try things out, or as an example. Create a web application with the sign-in address
// http://localhost:3000/callback and the sign-out address http://localhost:3000/, then run:
//   ISSUER=http://localhost:8080 CLIENT_ID=... CLIENT_SECRET=... node sample-app.mjs
import { createServer } from 'node:http'
import { randomUUID } from 'node:crypto'
import * as oidc from 'openid-client'

const { ISSUER, CLIENT_ID, CLIENT_SECRET, PORT = '3000' } = process.env
const home = `http://localhost:${PORT}/`
const issuer = new URL(ISSUER)
const config = await oidc.discovery(issuer, CLIENT_ID, CLIENT_SECRET, undefined, {
  // Only so that this sample also runs without https.
  execute: issuer.protocol === 'http:' ? [oidc.allowInsecureRequests] : [],
})
// Real applications keep their sessions in a better place.
const sessions = new Map()

const escape = (value) => String(value).replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`)
const page = (body) => `<!doctype html><html lang="en"><meta charset="utf-8"><title>Sample application</title>
<body style="font: 16px system-ui; margin: 3rem auto; max-width: 40rem"><h1>Sample application</h1>${body}`

async function answer(request, response) {
  const url = new URL(request.url, home)
  const id = /(?:^|; )sample=([\w-]+)/.exec(request.headers.cookie ?? '')?.[1]
  const session = sessions.get(id)
  const redirect = (to, cookie) => response.writeHead(302, { Location: String(to), ...(cookie && { 'Set-Cookie': cookie }) }).end()

  if (url.pathname === '/sign-in') {
    const [verifier, state, nonce, newId] = [oidc.randomPKCECodeVerifier(), oidc.randomState(), oidc.randomNonce(), randomUUID()]
    sessions.set(newId, { verifier, state, nonce })
    const address = oidc.buildAuthorizationUrl(config, {
      redirect_uri: `${home}callback`,
      scope: 'openid profile email groups',
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
      state,
      nonce,
      ...Object.fromEntries(url.searchParams), // For example ?prompt=login
    })
    return redirect(address, `sample=${newId}; HttpOnly; SameSite=Lax; Path=/`)
  }
  if (url.pathname === '/callback' && session) {
    // Checks the state, the nonce, and the signature and the other claims of the ID token.
    const tokens = await oidc.authorizationCodeGrant(config, url, { pkceCodeVerifier: session.verifier, expectedState: session.state, expectedNonce: session.nonce, idTokenExpected: true })
    sessions.set(id, { tokens, idToken: tokens.id_token, claims: tokens.claims(), refreshed: 0 })
    return redirect(home)
  }
  if (url.pathname === '/refresh' && session?.tokens) {
    const tokens = await oidc.refreshTokenGrant(config, session.tokens.refresh_token)
    const info = await oidc.fetchUserInfo(config, tokens.access_token, session.claims.sub)
    sessions.set(id, { ...session, tokens, claims: { ...session.claims, ...info }, refreshed: session.refreshed + 1 })
    return redirect(home)
  }
  if (url.pathname === '/sign-out' && session?.tokens) {
    sessions.delete(id)
    return redirect(oidc.buildEndSessionUrl(config, { id_token_hint: session.idToken, post_logout_redirect_uri: home }))
  }
  response.setHeader('Content-Type', 'text/html; charset=utf-8')
  if (!session?.claims) return response.end(page('<p>You are not signed in.</p><p><a href="/sign-in">Sign in</a>'))
  const { name, email, groups } = session.claims
  response.end(page(`<p>Hello, ${escape(name)} (${escape(email)}).</p><p>Your groups: ${escape(groups.join(', ') || 'none')}.</p><p>Refreshed ${session.refreshed} times.</p>
<p><a href="/refresh">Refresh</a> <a href="/sign-out">Sign out</a>`))
}

createServer((request, response) =>
  answer(request, response).catch((e) => {
    response.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' })
    response.end(page(`<p>This did not work: ${escape(e.error ?? e.message)}</p><p><a href="/sign-in">Sign in</a>`))
  }),
).listen(Number(PORT), 'localhost', () => console.log(`The sample application runs at ${home}`))
