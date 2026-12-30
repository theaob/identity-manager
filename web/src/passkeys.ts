import { ApiError, type Settings } from './api'

// Browsers got their own conversion from and to JSON only recently, so this file does it by hand.
const toBytes = (text: string) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
const toText = (bytes: ArrayBuffer | null) => bytes && btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

type Json = Record<string, any>
/** What the server gets to see of a passkey. */
export type PasskeyAnswer = Json

/** Passkeys belong to one address, so they do not work when the page is opened at another one. */
export const passkeysWork = (settings: Settings) => !!window.PublicKeyCredential && window.location.origin === settings.passkeyOrigin

export async function createPasskey(options: Json): Promise<PasskeyAnswer> {
  const publicKey = {
    ...options,
    challenge: toBytes(options.challenge),
    user: { ...options.user, id: toBytes(options.user.id) },
    excludeCredentials: options.excludeCredentials.map((c: Json) => ({ ...c, id: toBytes(c.id) })),
  } as unknown as PublicKeyCredentialCreationOptions
  const credential = await ask(() => navigator.credentials.create({ publicKey }))
  const response = credential.response as AuthenticatorAttestationResponse
  return wrap(credential, {
    clientDataJSON: toText(response.clientDataJSON),
    attestationObject: toText(response.attestationObject),
    transports: response.getTransports?.() ?? [],
  })
}

export async function getPasskey(options: Json): Promise<PasskeyAnswer> {
  const publicKey = { ...options, challenge: toBytes(options.challenge) } as unknown as PublicKeyCredentialRequestOptions
  const credential = await ask(() => navigator.credentials.get({ publicKey }))
  const response = credential.response as AuthenticatorAssertionResponse
  return wrap(credential, {
    clientDataJSON: toText(response.clientDataJSON),
    authenticatorData: toText(response.authenticatorData),
    signature: toText(response.signature),
    userHandle: toText(response.userHandle),
  })
}

const wrap = (credential: PublicKeyCredential, response: Json) => ({ id: credential.id, rawId: credential.id, type: credential.type, response, clientExtensionResults: {} })

async function ask(action: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
  try {
    const credential = await action()
    if (credential) return credential as PublicKeyCredential
  } catch (e) {
    if ((e as Error).name === 'InvalidStateError') throw new ApiError(0, 'passkey_exists', 'This device already has a passkey for your account.')
  }
  throw new ApiError(0, 'passkey_cancelled', 'No passkey was used. Try again when you are ready.')
}
