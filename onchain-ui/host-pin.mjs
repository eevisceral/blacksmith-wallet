export const VERSION_HOST = '0x8C6e057180cBe6338BfcDAe30f2DD6ACCB25b180';
export const PAGE_KECCAK = '0x640168d5e9c0cc1ac0792e29af9e0f2c83c5a4cc44ec502e5bf79e264f2d91c9';
export const PAGE_BYTES = 220386;
export const PAGE_CHUNKS = 9;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
