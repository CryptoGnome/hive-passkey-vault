export type Bytes = Uint8Array<ArrayBuffer>

export function randomBytes(length: number): Bytes {
  const out = new Uint8Array(new ArrayBuffer(length))
  crypto.getRandomValues(out)
  return out
}

export function wipeBytes(bytes: Uint8Array): void {
  bytes.fill(0)
}

export function toUint8Array(input: ArrayBuffer | ArrayBufferView): Bytes {
  if (ArrayBuffer.isView(input)) {
    const out = new Uint8Array(new ArrayBuffer(input.byteLength))
    out.set(new Uint8Array(input.buffer, input.byteOffset, input.byteLength))
    return out
  }
  const out = new Uint8Array(new ArrayBuffer(input.byteLength))
  out.set(new Uint8Array(input))
  return out
}

export function asBufferBytes(bytes: Uint8Array): Bytes {
  return toUint8Array(bytes)
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i])
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

export function fromBase64Url(encoded: string): Bytes {
  const clean = encoded.trim().replace(/-/g, '+').replace(/_/g, '/')
  const padLen = (4 - (clean.length % 4)) % 4
  const padded = clean + '='.repeat(padLen)
  const binary = atob(padded)
  const out = new Uint8Array(new ArrayBuffer(binary.length))
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i)
  }
  return out
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('')
}

export function utf8ToBytes(text: string): Bytes {
  const encoded = new TextEncoder().encode(text)
  return toUint8Array(encoded)
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes)
}
