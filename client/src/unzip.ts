/**
 * Reading a received ZIP without unpacking it into memory.
 *
 * A bundle can be 5 GB, so nothing here reads the whole archive. The index is
 * parsed from the tail (end-of-central-directory, then the central directory),
 * and each entry is produced by slicing the Blob - which the browser keeps
 * backed by disk. Extracting one file out of a large archive costs about as
 * much as that one file.
 *
 * Handles the archives QSFT itself produces (all STOREd, ZIP64 past 4 GiB) and
 * ordinary deflated ones.
 */

const EOCD_SIG = 0x06054b50;
const CENTRAL_SIG = 0x02014b50;
const LOCAL_SIG = 0x04034b50;
const ZIP64_EOCD_SIG = 0x06064b50;
const ZIP64_LOCATOR_SIG = 0x07064b50;
const ZIP64_EXTRA_ID = 0x0001;
const ZIP64_EOCD_LEN = 56;
const ZIP64_LOCATOR_LEN = 20;

/** A 16/32-bit field holding all ones means "the real value is in a ZIP64 record". */
const U16_SENTINEL = 0xffff;
const U32_SENTINEL = 0xffffffff;

const METHOD_STORE = 0;
const METHOD_DEFLATE = 8;

/** EOCD is 22 bytes plus a comment of up to 64 KiB. */
const TAIL_SCAN_BYTES = 22 + 0xffff;
/** A selection this large is not something a person picked by hand. */
const MAX_ENTRIES = 20_000;

export interface ZipEntry {
  name: string;
  /** Uncompressed size. */
  size: number;
  compressedSize: number;
  method: number;
  /** Offset of the local file header. */
  offset: number;
}

async function readSlice(blob: Blob, start: number, end: number): Promise<DataView> {
  const buffer = await blob.slice(start, end).arrayBuffer();
  return new DataView(buffer);
}

/** Little-endian u64 without BigInt; throws past 2^53 rather than rounding. */
function u64(dv: DataView, at: number): number {
  const high = dv.getUint32(at + 4, true);
  if (high >= 0x200000) throw new Error('ZIP64 value out of range');
  return high * 0x100000000 + dv.getUint32(at, true);
}

/** Bounds of the ZIP64 extra field's payload within an extra block, or null. */
function zip64Extra(dv: DataView, start: number, length: number): { at: number; end: number } | null {
  const end = start + length;
  for (let at = start; at + 4 <= end;) {
    const id = dv.getUint16(at, true);
    const len = dv.getUint16(at + 2, true);
    if (at + 4 + len > end) return null;
    if (id === ZIP64_EXTRA_ID) return { at: at + 4, end: at + 4 + len };
    at += 4 + len;
  }
  return null;
}

/**
 * Parse the archive index, or return null when this is not a ZIP we can read.
 * Callers treat null as "just hand the user the whole file".
 */
export async function readZipIndex(blob: Blob): Promise<ZipEntry[] | null> {
  try {
    if (blob.size < 22) return null;

    // Find the end-of-central-directory record, scanning back from the tail.
    const tailStart = Math.max(0, blob.size - TAIL_SCAN_BYTES);
    const tail = await readSlice(blob, tailStart, blob.size);
    let eocd = -1;
    for (let i = tail.byteLength - 22; i >= 0; i--) {
      if (tail.getUint32(i, true) === EOCD_SIG) { eocd = i; break; }
    }
    if (eocd === -1) return null;

    let count = tail.getUint16(eocd + 10, true);
    let centralSize = tail.getUint32(eocd + 12, true);
    let centralOffset = tail.getUint32(eocd + 16, true);

    // ZIP64 leaves sentinels here; the real values are in a ZIP64 end record,
    // found through the locator that sits immediately before this one.
    if (count === U16_SENTINEL || centralSize === U32_SENTINEL || centralOffset === U32_SENTINEL) {
      const locator = eocd - ZIP64_LOCATOR_LEN;
      if (locator < 0 || tail.getUint32(locator, true) !== ZIP64_LOCATOR_SIG) return null;
      const recordStart = u64(tail, locator + 8);
      const record = await readSlice(blob, recordStart, recordStart + ZIP64_EOCD_LEN);
      if (record.byteLength < ZIP64_EOCD_LEN || record.getUint32(0, true) !== ZIP64_EOCD_SIG) return null;
      count = u64(record, 32);
      centralSize = u64(record, 40);
      centralOffset = u64(record, 48);
    }
    if (count === 0 || count > MAX_ENTRIES) return null;
    if (centralOffset + centralSize > blob.size) return null;

    const central = await readSlice(blob, centralOffset, centralOffset + centralSize);
    const decoder = new TextDecoder();
    const entries: ZipEntry[] = [];
    let p = 0;

    for (let i = 0; i < count; i++) {
      if (p + 46 > central.byteLength) return null;
      if (central.getUint32(p, true) !== CENTRAL_SIG) return null;

      const method = central.getUint16(p + 10, true);
      let compressedSize = central.getUint32(p + 20, true);
      let size = central.getUint32(p + 24, true);
      const nameLen = central.getUint16(p + 28, true);
      const extraLen = central.getUint16(p + 30, true);
      const commentLen = central.getUint16(p + 32, true);
      let offset = central.getUint32(p + 42, true);
      if (p + 46 + nameLen + extraLen > central.byteLength) return null;

      const nameBytes = new Uint8Array(central.buffer, central.byteOffset + p + 46, nameLen);
      const name = decoder.decode(nameBytes);

      // Only the fields holding a sentinel appear in the ZIP64 extra, in this order.
      if (size === U32_SENTINEL || compressedSize === U32_SENTINEL || offset === U32_SENTINEL) {
        const extra = zip64Extra(central, p + 46 + nameLen, extraLen);
        if (!extra) return null;
        let at = extra.at;
        const next = (): number => {
          if (at + 8 > extra.end) throw new Error('Truncated ZIP64 extra field');
          const value = u64(central, at);
          at += 8;
          return value;
        };
        if (size === U32_SENTINEL) size = next();
        if (compressedSize === U32_SENTINEL) compressedSize = next();
        if (offset === U32_SENTINEL) offset = next();
      }

      // Directory markers carry no data and are not offered as files.
      if (!name.endsWith('/')) {
        entries.push({ name, size, compressedSize, method, offset });
      }
      p += 46 + nameLen + extraLen + commentLen;
    }

    return entries.length ? entries : null;
  } catch {
    return null;
  }
}

/** Produce one entry's bytes as a Blob, decompressing only if it was deflated. */
export async function extractEntry(blob: Blob, entry: ZipEntry): Promise<Blob> {
  // The local header repeats the name and extra fields, and its lengths can
  // differ from the central directory's - so the data offset comes from here.
  const header = await readSlice(blob, entry.offset, entry.offset + 30);
  if (header.getUint32(0, true) !== LOCAL_SIG) {
    throw new Error(`"${entry.name}" is not where the archive index said it would be`);
  }
  const nameLen = header.getUint16(26, true);
  const extraLen = header.getUint16(28, true);
  const start = entry.offset + 30 + nameLen + extraLen;
  const raw = blob.slice(start, start + entry.compressedSize);

  if (entry.method === METHOD_STORE) return raw;

  if (entry.method === METHOD_DEFLATE) {
    if (typeof DecompressionStream !== 'function') {
      throw new Error(`"${entry.name}" is compressed and this browser cannot decompress it`);
    }
    const stream = raw.stream().pipeThrough(
      new DecompressionStream('deflate-raw') as unknown as ReadableWritablePair<Uint8Array, Uint8Array>,
    );
    return await new Response(stream as unknown as BodyInit).blob();
  }

  throw new Error(`"${entry.name}" uses an unsupported compression method (${entry.method})`);
}

/** Cheap check before committing to a parse. */
export function looksLikeZip(name: string, type: string): boolean {
  return type === 'application/zip' || /\.zip$/i.test(name);
}
