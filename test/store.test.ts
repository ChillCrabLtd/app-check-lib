import { describe, expect, it } from 'vitest';
import { MemoryStore } from '../src/index';

describe('MemoryStore', () => {
  it('expires entries', async () => {
    let clock = 0;
    const store = new MemoryStore(() => clock);
    await store.put('a', '1', { ttlSeconds: 10 });
    await store.put('b', '2');
    clock = 9_999;
    expect(await store.get('a')).toBe('1');
    clock = 10_000;
    expect(await store.get('a')).toBeNull();
    expect(await store.get('b')).toBe('2');
  });

  it('adds a key only while it is absent or expired', async () => {
    let clock = 0;
    const store = new MemoryStore(() => clock);
    expect(await store.add('k', '1', { ttlSeconds: 5 })).toBe(true);
    expect(await store.add('k', '2', { ttlSeconds: 5 })).toBe(false);
    expect(await store.get('k')).toBe('1');
    clock = 5_000;
    expect(await store.add('k', '3', { ttlSeconds: 5 })).toBe(true);
    expect(await store.get('k')).toBe('3');
    await store.delete('k');
    expect(await store.add('k', '4')).toBe(true);
  });

  it('drops expired entries nobody reads again, a few with each write', async () => {
    let clock = 0;
    const store = new MemoryStore(() => clock);
    const size = () => (store as unknown as { entries: Map<string, unknown> }).entries.size;
    for (let i = 0; i < 1000; i++) await store.put(`old:${i}`, 'x', { ttlSeconds: 10 });
    await store.put('kept', 'x');
    expect(size()).toBe(1001);

    clock = 11_000;
    for (let i = 0; i < 1000; i++) await store.add(`new:${i}`, 'x', { ttlSeconds: 3600 });
    // The expired entries are gone without any of them being read; the others stay.
    expect(size()).toBe(1001);
    expect(await store.get('kept')).toBe('x');
    expect(await store.get('new:0')).toBe('x');
    expect(await store.add('new:999', 'y')).toBe(false);
  });
});
