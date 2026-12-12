export const VERSION_HOST = '0x45d2F02153255B5969DEb002fe91811609d1A6ba';
export const PAGE_KECCAK = '0x87c43cfcadc55e66c9ac0e54b710cc8bb9b33575177991f628a2e07afe98513a';
export const PAGE_BYTES = 215665;
export const PAGE_CHUNKS = 9;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
