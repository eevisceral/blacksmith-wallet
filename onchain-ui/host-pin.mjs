export const VERSION_HOST = '0x6296320133452287EBE7e2d8D00e95Db44E4A68F';
export const PAGE_KECCAK = '0x1446bfe66d7b952a892226383213eda607785cf6a06ab4951ed50e2aceecce67';
export const PAGE_BYTES = 224826;
export const PAGE_CHUNKS = 10;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
