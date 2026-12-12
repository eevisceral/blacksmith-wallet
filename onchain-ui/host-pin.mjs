export const VERSION_HOST = '0xB1193235aA3AceAF7bf131Ae3476Cc6038d46bf7';
export const PAGE_KECCAK = '0xa4ca34cac63e891b786281f0d06a528da5b17747732a0a15ed6648abb679c72e';
export const PAGE_BYTES = 209862;
export const PAGE_CHUNKS = 9;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
