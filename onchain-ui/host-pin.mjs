export const VERSION_HOST = '0x8cFE5bE35360744f0344fF469229499688921891';
export const PAGE_KECCAK = '0xb4d3945a3e033e297ad90f0c7056f6f80b586fae900d488e07396af5cf98a41f';
export const PAGE_BYTES = 218891;
export const PAGE_CHUNKS = 9;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
