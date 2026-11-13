import { concatBytes } from './bytes';

/**
 * Reads a request body, giving up as soon as it is known to exceed `limit` bytes:
 * a declared Content-Length over the limit is refused before reading, a streamed
 * body as soon as the running total passes it.
 */
export async function readBytes(request: Request, limit: number, tooLarge: () => Error): Promise<Uint8Array> {
  if (Number(request.headers.get('content-length')) > limit) throw tooLarge();
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) {
      // Not awaited: on a cloned request this is one branch of a tee, whose cancel
      // only settles once the other branch is cancelled too.
      reader.cancel().catch(() => undefined);
      throw tooLarge();
    }
    chunks.push(value);
  }
  return concatBytes(...chunks);
}
