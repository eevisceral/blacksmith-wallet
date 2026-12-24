export const VERSION_HOST = '0xedd5359b8d3687dF87b820bBcB4BA0E7807B69cD';
export const PAGE_KECCAK = '0xe2521e29989dcfa127094ab4a4b5eeb4d390d9c4c33b981a4edd9e35f6286ea0';
export const PAGE_BYTES = 236268;
export const PAGE_CHUNKS = 10;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
