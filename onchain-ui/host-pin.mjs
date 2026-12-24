export const VERSION_HOST = '0x12323ff488c4bc524F9cc8B0592428D73A99F80C';
export const PAGE_KECCAK = '0xd586f66550a7c1802cc932981cf449ed34aea25bd4dd7a337399981e5fd06212';
export const PAGE_BYTES = 233677;
export const PAGE_CHUNKS = 10;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
