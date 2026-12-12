export const VERSION_HOST = '0x0F6D7E6b64932785A8d01f0cCB0Add198d634cB5';
export const PAGE_KECCAK = '0xc6d4bdf318f07d9e689eb5976985bc014bf75deed52013187dd0d0d9283ff1d0';
export const PAGE_BYTES = 209836;
export const PAGE_CHUNKS = 9;

export function gatewayUrl(chain) {
  const label = chain === 8453 ? '8453' : '1';
  return `https://${VERSION_HOST}.${label}.w3link.io/`;
}
