export const VERSION_HOST = '0xfDaE7D7C32b1A2Edf73C6f54aC7f8A83e0A27732';
export const PAGE_KECCAK = '0x0e4a07498ae0687c9f57c6cae80520ce4b5865299787453a2dd76ee37743d8a2';
export const PAGE_BYTES = 211583;
export const PAGE_CHUNKS = 9;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
