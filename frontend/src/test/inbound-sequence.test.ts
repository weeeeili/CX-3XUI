import { describe, expect, it } from 'vitest';

import { displaySequenceNumber } from '@/pages/inbounds/list/helpers';

describe('displaySequenceNumber', () => {
  it('numbers the first page 1..N', () => {
    expect(displaySequenceNumber(1, 10, 0)).toBe(1);
    expect(displaySequenceNumber(1, 10, 9)).toBe(10);
  });

  it('continues across pages instead of restarting', () => {
    expect(displaySequenceNumber(2, 10, 0)).toBe(11);
    expect(displaySequenceNumber(3, 5, 4)).toBe(15);
  });

  it('clamps degenerate pagination input to page 1, size 1', () => {
    expect(displaySequenceNumber(0, 0, 0)).toBe(1);
    expect(displaySequenceNumber(-2, -5, 2)).toBe(3);
  });
});
