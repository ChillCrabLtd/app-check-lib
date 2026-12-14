/**
 * Reads a request body, giving up as soon as it is known to exceed `limit` bytes:
 * a declared Content-Length over the limit is refused before reading, a streamed
 * body as soon as the running total passes it.
 */
export async function readBytes(request: Request, limit: number, tooLarge: () => Error): Promise<Uint8Array> {
  if (Number(request.headers.get('content-length')) > limit) throw tooLarge();
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  // The first chunk as it came, or else a buffer that doubles as more arrive. The chunks
  // themselves are not kept: a body can come in far more pieces than it has kilobytes.
  let buffer: Uint8Array | undefined;
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value.length === 0) continue;
    const length = total + value.length;
    if (length > limit) {
      // Not awaited: on a cloned request this is one branch of a tee, whose cancel
      // only settles once the other branch is cancelled too.
      reader.cancel().catch(() => undefined);
      throw tooLarge();
    }
    if (!buffer) {
      buffer = value;
    } else {
      // The first chunk is exactly full, so it is copied here and never written to.
      if (length > buffer.length) {
        const grown = new Uint8Array(Math.min(limit, Math.max(length, buffer.length * 2)));
        grown.set(buffer.subarray(0, total));
        buffer = grown;
      }
      buffer.set(value, total);
    }
    total = length;
  }
  if (!buffer) return new Uint8Array(0);
  return buffer.length === total ? buffer : buffer.subarray(0, total);
}
