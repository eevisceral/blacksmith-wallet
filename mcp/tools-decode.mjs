import { EXECUTE_SEL, EXECUTE_BATCH_SEL } from '../onchain-ui/kernel.mjs';

export const TRANSFER_SEL = 'a9059cbb';
export const APPROVE_SEL = '095ea7b3';
export const INCREASE_SEL = '39509351';
export const TRANSFER_FROM_SEL = '23b872dd';
export const PERMIT_SEL = 'd505accf';
export const WITHDRAW_SEL = '205c2878';
export const DISABLE_SEL = '8fc925aa';

const ZERO_ADDR_PREFIX = '0'.repeat(24);
const MAX_BATCH_CALLS = 256n;
const MAX_NESTING_DEPTH = 4;

function stripHexStrict(h) {
  const s = String(h || '')
    .replace(/^0x/i, '')
    .toLowerCase();
  if (s.length % 2 !== 0 || (s.length > 0 && !/^[0-9a-f]+$/.test(s))) {
    throw new Error('callData must be valid even-length hex.');
  }
  return s;
}

function readWord(hex, charOffset, errMsg) {
  if (charOffset < 0 || charOffset + 64 > hex.length) {
    throw new Error(errMsg);
  }
  return hex.slice(charOffset, charOffset + 64);
}

function readCleanAddress(wordHex, label) {
  if (wordHex.length !== 64) {
    throw new Error(`truncated ${label} address word.`);
  }
  if (wordHex.slice(0, 24) !== ZERO_ADDR_PREFIX) {
    throw new Error(`${label} has non-zero upper bits in address word.`);
  }
  return '0x' + wordHex.slice(24);
}

function readU256(wordHex) {
  return BigInt('0x' + wordHex);
}

function checkZeroPadding(hex, dataEndChar, paddedEndChar, label) {
  if (paddedEndChar > hex.length) {
    throw new Error(`truncated ${label} callData: missing ABI padding bytes.`);
  }
  for (let i = dataEndChar; i < paddedEndChar; i++) {
    if (hex[i] !== '0') {
      throw new Error(`non-canonical ${label} callData: non-zero bytes padding.`);
    }
  }
}

export function decodeCallData(callData) {
  const h = stripHexStrict(callData);
  if (h.length < 8) throw new Error('callData is too short.');
  const sel = h.slice(0, 8);
  const body = h.slice(8);

  if (sel === EXECUTE_SEL) {
    if (body.length < 256) throw new Error('truncated execute callData.');
    const to = readCleanAddress(body.slice(0, 64), 'execute.to');
    const value = readU256(body.slice(64, 128));
    const bOffBytes = readU256(body.slice(128, 192));
    const opBig = readU256(body.slice(192, 256));
    const operation = opBig > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(opBig);

    if (bOffBytes * 2n + 64n > BigInt(body.length)) {
      throw new Error('truncated execute callData.');
    }
    if (bOffBytes !== 0x80n) {
      throw new Error(`non-canonical execute bytes offset 0x${bOffBytes.toString(16)} (expected 0x80).`);
    }

    const bOff = 256;
    const lenBytes = readU256(readWord(body, bOff, 'truncated execute callData.'));
    const dataStart = bOff + 64;
    if (BigInt(dataStart) + lenBytes * 2n > BigInt(body.length)) {
      throw new Error('truncated execute callData: declared bytes length exceeds body.');
    }
    const paddedBytes = ((lenBytes + 31n) / 32n) * 32n;
    const paddedEndBig = BigInt(dataStart) + paddedBytes * 2n;
    if (paddedEndBig > BigInt(body.length)) {
      throw new Error('truncated execute callData: declared bytes padding exceeds body.');
    }
    const dataEnd = dataStart + Number(lenBytes) * 2;
    const paddedEnd = Number(paddedEndBig);
    checkZeroPadding(body, dataEnd, paddedEnd, 'execute');
    if (paddedEnd !== body.length) {
      throw new Error('non-canonical execute callData: unexpected trailing bytes.');
    }

    return {
      kind: 'execute',
      operation,
      calls: [{ to, value, data: '0x' + body.slice(dataStart, dataEnd) }],
    };
  }

  if (sel === EXECUTE_BATCH_SEL) {
    if (body.length < 64) throw new Error('truncated executeBatch callData.');
    const arrOffBytes = readU256(body.slice(0, 64));
    if (arrOffBytes * 2n + 64n > BigInt(body.length)) {
      throw new Error('truncated executeBatch callData.');
    }
    if (arrOffBytes !== 0x20n) {
      throw new Error(`non-canonical executeBatch array offset 0x${arrOffBytes.toString(16)} (expected 0x20).`);
    }

    const countBig = readU256(readWord(body, 64, 'truncated executeBatch callData.'));
    if (countBig > MAX_BATCH_CALLS) {
      throw new Error(`executeBatch call count ${countBig} exceeds limit ${MAX_BATCH_CALLS}.`);
    }
    const count = Number(countBig);
    const base = 128;
    if (base + count * 64 > body.length) {
      throw new Error('truncated executeBatch callData.');
    }

    const calls = [];
    let expectedRelBytes = countBig * 32n;
    for (let i = 0; i < count; i++) {
      const relBytes = readU256(readWord(body, base + i * 64, 'truncated executeBatch callData.'));
      if (BigInt(base) + relBytes * 2n + 192n > BigInt(body.length)) {
        throw new Error('truncated executeBatch callData.');
      }
      if (relBytes !== expectedRelBytes) {
        throw new Error(
          `non-canonical or aliased executeBatch element ${i} offset 0x${relBytes.toString(16)} (expected 0x${expectedRelBytes.toString(16)}).`,
        );
      }

      const cs = base + Number(relBytes) * 2;
      const to = readCleanAddress(body.slice(cs, cs + 64), `executeBatch[${i}].to`);
      const value = readU256(body.slice(cs + 64, cs + 128));
      const dOffBytes = readU256(body.slice(cs + 128, cs + 192));
      if (BigInt(cs) + dOffBytes * 2n + 64n > BigInt(body.length)) {
        throw new Error('truncated executeBatch callData.');
      }
      if (dOffBytes !== 0x60n) {
        throw new Error(
          `non-canonical executeBatch[${i}] data offset 0x${dOffBytes.toString(16)} (expected 0x60).`,
        );
      }

      const lenPos = cs + 192;
      const lenBytes = readU256(readWord(body, lenPos, 'truncated executeBatch callData.'));
      const dataStart = lenPos + 64;
      if (BigInt(dataStart) + lenBytes * 2n > BigInt(body.length)) {
        throw new Error('truncated executeBatch callData: declared bytes length exceeds body.');
      }
      const paddedBytes = ((lenBytes + 31n) / 32n) * 32n;
      const paddedEndBig = BigInt(dataStart) + paddedBytes * 2n;
      if (paddedEndBig > BigInt(body.length)) {
        throw new Error('truncated executeBatch callData: declared bytes padding exceeds body.');
      }
      const dataEnd = dataStart + Number(lenBytes) * 2;
      const paddedEnd = Number(paddedEndBig);
      checkZeroPadding(body, dataEnd, paddedEnd, `executeBatch[${i}]`);

      calls.push({ to, value, data: '0x' + body.slice(dataStart, dataEnd) });
      expectedRelBytes += 96n + 32n + paddedBytes;
    }

    const totalEnd = base + Number(expectedRelBytes) * 2;
    if (totalEnd !== body.length) {
      throw new Error('non-canonical executeBatch callData: unexpected trailing bytes.');
    }

    return { kind: 'executeBatch', calls };
  }

  return { kind: 'other', selector: '0x' + sel, calls: [] };
}

/**
 * Strictly decode known inner call selectors (ERC-20 transfer/approve/increaseAllowance/
 * transferFrom/permit, EntryPoint withdrawTo, SessionKeyValidator disable, and nested
 * Kernel execute/executeBatch). Throws on malformed lengths, dirty address high bits,
 * or non-canonical nested ABI encodings.
 */
export function decodeKnownInnerCall(data, depth = 0) {
  const h = stripHexStrict(data || '0x');
  if (!h) return { kind: 'empty', selector: '' };
  if (h.length < 8) {
    throw new Error(`inner calldata length ${h.length / 2} bytes is shorter than a 4-byte selector.`);
  }
  const sel = h.slice(0, 8);

  if (sel === TRANSFER_SEL) {
    if (h.length !== 136) {
      throw new Error(`invalid transfer calldata length (${h.length / 2} bytes, expected 68).`);
    }
    return {
      kind: 'transfer',
      selector: sel,
      to: readCleanAddress(h.slice(8, 72), 'transfer.to'),
      amount: readU256(h.slice(72, 136)),
    };
  }

  if (sel === APPROVE_SEL) {
    if (h.length !== 136) {
      throw new Error(`invalid approve calldata length (${h.length / 2} bytes, expected 68).`);
    }
    return {
      kind: 'approve',
      selector: sel,
      spender: readCleanAddress(h.slice(8, 72), 'approve.spender'),
      amount: readU256(h.slice(72, 136)),
    };
  }

  if (sel === INCREASE_SEL) {
    if (h.length !== 136) {
      throw new Error(`invalid increaseAllowance calldata length (${h.length / 2} bytes, expected 68).`);
    }
    return {
      kind: 'increaseAllowance',
      selector: sel,
      spender: readCleanAddress(h.slice(8, 72), 'increaseAllowance.spender'),
      amount: readU256(h.slice(72, 136)),
    };
  }

  if (sel === TRANSFER_FROM_SEL) {
    if (h.length !== 200) {
      throw new Error(`invalid transferFrom calldata length (${h.length / 2} bytes, expected 100).`);
    }
    return {
      kind: 'transferFrom',
      selector: sel,
      from: readCleanAddress(h.slice(8, 72), 'transferFrom.from'),
      to: readCleanAddress(h.slice(72, 136), 'transferFrom.to'),
      amount: readU256(h.slice(136, 200)),
    };
  }

  if (sel === PERMIT_SEL) {
    if (h.length !== 456) {
      throw new Error(`invalid permit calldata length (${h.length / 2} bytes, expected 228).`);
    }
    const vBig = readU256(h.slice(264, 328));
    if (vBig > 255n) {
      throw new Error('permit.v has non-zero upper bits for uint8.');
    }
    return {
      kind: 'permit',
      selector: sel,
      owner: readCleanAddress(h.slice(8, 72), 'permit.owner'),
      spender: readCleanAddress(h.slice(72, 136), 'permit.spender'),
      amount: readU256(h.slice(136, 200)),
      deadline: readU256(h.slice(200, 264)),
      v: Number(vBig),
    };
  }

  if (sel === WITHDRAW_SEL) {
    if (h.length !== 136) {
      throw new Error(`invalid withdrawTo calldata length (${h.length / 2} bytes, expected 68).`);
    }
    return {
      kind: 'withdrawTo',
      selector: sel,
      to: readCleanAddress(h.slice(8, 72), 'withdrawTo.to'),
      amount: readU256(h.slice(72, 136)),
    };
  }

  if (sel === DISABLE_SEL) {
    const body = h.slice(8);
    if (body.length < 128) {
      throw new Error('truncated disable(bytes) calldata.');
    }
    return {
      kind: 'disable',
      selector: sel,
      data: '0x' + body,
    };
  }

  if (sel === EXECUTE_SEL || sel === EXECUTE_BATCH_SEL) {
    if (depth >= MAX_NESTING_DEPTH) {
      throw new Error(`nested execute/executeBatch exceeds max depth ${MAX_NESTING_DEPTH}.`);
    }
    const nested = decodeCallData('0x' + h);
    return {
      kind: 'nested',
      selector: sel,
      nested,
    };
  }

  return { kind: 'other', selector: sel, argsHex: h.slice(8) };
}
