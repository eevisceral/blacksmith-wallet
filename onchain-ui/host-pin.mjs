export const VERSION_HOST = '0x9Ce96BAb19f62db22ad8cF7e91f9d9F17FBd7BbB';
export const PAGE_KECCAK = '0x050761577280243792d4607aadfe1d4ac5d1af7334aa7fa98e828749e262d86b';
export const PAGE_BYTES = 234415;
export const PAGE_CHUNKS = 10;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
