import { describe, expect, it } from 'vitest'
import { createProjectKey, openValue, sealValue } from './e2e'

const decode = (text: string) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0))

describe('browser encryption', () => {
  it('returns the value byte for byte', async () => {
    const { key } = await createProjectKey('synthetic-password', 1)
    for (const value of ['', '\ufeffvalue', 'a\r\nb', '\u{1f600}', 'sekvyr-e2e-v1 '])
      expect(await openValue(key, await sealValue(key, value))).toBe(value)
  })

  it('refuses the password check string in place of a value', async () => {
    const { key, wrap } = await createProjectKey('synthetic-password', 1)
    const parts = [...decode(wrap.verifier_nonce), ...decode(wrap.verifier)]
    const blob = 'e2e1:' + btoa(String.fromCharCode(...parts))
    await expect(openValue(key, blob)).rejects.toThrow()
    await expect(sealValue(key, 'sekvyr-e2e-v1')).rejects.toThrow()
  })

  it('refuses an unpaired surrogate instead of replacing it', async () => {
    const { key } = await createProjectKey('synthetic-password', 1)
    await expect(sealValue(key, 'a\ud800b')).rejects.toThrow()
  })
})
