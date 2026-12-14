/**
 * Waits for `promise` at most `ms` milliseconds: its value, wrapped, or `undefined` when
 * the time is up. For work another request started: where a cancelled request may take
 * its pending I/O with it (as on Cloudflare Workers), such a promise may never settle.
 */
export async function settleWithin<T>(promise: Promise<T>, ms: number): Promise<{ value: T } | undefined> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<undefined>((resolve) => {
    timer = setTimeout(resolve, Math.max(0, ms), undefined);
  });
  try {
    return await Promise.race([promise.then((value) => ({ value })), expired]);
  } finally {
    clearTimeout(timer);
  }
}
