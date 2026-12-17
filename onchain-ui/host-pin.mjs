export const VERSION_HOST = '0xBFA711d6F01e74E2C1cc562E3dC7356B140976c8';
export const PAGE_KECCAK = '0xabc06d921ce3f1a0e80caa5c9e81e1a6db9726251180c021df78973746580672';
export const PAGE_BYTES = 228976;
export const PAGE_CHUNKS = 10;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
