export const VERSION_HOST = '0x02C7180FeD5d7977B8286dA00f9Ec0a6e874d978';
export const PAGE_KECCAK = '0xd427a9f8d6e7dea02721c3479871c42da5781e58780f5b9f08f51daf0efefaaf';
export const PAGE_BYTES = 146810;
export const PAGE_CHUNKS = 6;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
