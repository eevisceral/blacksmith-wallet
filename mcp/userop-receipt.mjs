import { ENTRY_POINT, USER_OP_TOPIC, parseUserOpEventData } from '../onchain-ui/kernel.mjs';

// handleOps can succeed while the individual operation reverts.
export function operationStatus(receipt, txHash, userOpHash) {
  if (!receipt) return 'PENDING';
  if (String(receipt.transactionHash).toLowerCase() !== txHash.toLowerCase()) {
    throw new Error('Transaction receipt hash mismatch.');
  }
  if (receipt.status === '0x0') return 'FAILED';
  if (receipt.status !== '0x1') throw new Error('Unknown transaction receipt status.');
  const event = receipt.logs?.find(log =>
    !log.removed && log.address?.toLowerCase() === ENTRY_POINT.toLowerCase() &&
    log.topics?.[0]?.toLowerCase() === USER_OP_TOPIC &&
    log.topics?.[1]?.toLowerCase() === userOpHash.toLowerCase()
  );
  const parsed = event && parseUserOpEventData(event.data);
  if (!parsed) throw new Error('Missing matching UserOperationEvent.');
  return parsed.ok ? 'CONFIRMED' : 'FAILED';
}
