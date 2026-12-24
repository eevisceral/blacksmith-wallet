export const VERSION_HOST = '0xe8Bc2a3b7C21C6162EB3A048d46085e409a5a756';
export const PAGE_KECCAK = '0xd1a36ee37d97f7ced61b3aec2dbc80db7659be8439487bab97f01020e4eeacc8';
export const PAGE_BYTES = 234231;
export const PAGE_CHUNKS = 10;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
