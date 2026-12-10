export const VERSION_HOST = '0xe6469F80224CEbD33998014Be33d50C43CC094b1';
export const PAGE_KECCAK = '0x3a778e376b7caa5cb3d59df71e9a1395f99454450be8216c6130fe40e0033adc';
export const PAGE_BYTES = 210204;
export const PAGE_CHUNKS = 9;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
