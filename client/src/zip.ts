/**
 * Streaming ZIP writer, used to bundle a multi-file selection into one transfer.
 *
 * Entries are STOREd, never deflated. The whole bundle is already gzipped (when
 * the user leaves compression on) and then encrypted, so compressing twice would
 * burn CPU on a phone for nothing.
 *
 * It streams: entries are emitted as their bytes are read, so a 5 GB selection
 * never lands in memory. That means the CRC and sizes are not known when a local
 * header is written, which is exactly what ZIP data descriptors are for - the
 * real values follow each entry, and the central directory at the end carries
 * them too, which is what extractors actually read.
 *
 * A 5 GB transfer can overflow the format's 32-bit size and offset fields, so
 * ZIP64 records are written exactly where a value would not fit and nowhere
 * else: an archive under 4 GiB is plain ZIP, byte for byte. Every size is known
 * before streaming starts, so that decision is made up front, in `layout`.
 */

import { crc32Update } from './util/crc32.js';
import { fileReadable } from './chunker.js';

const LOCAL_HEADER_SIG = 0x04034b50;
const DESCRIPTOR_SIG = 0x08074b50;
const CENTRAL_HEADER_SIG = 0x02014b50;
const EOCD_SIG = 0x06054b50;

const LOCAL_HEADER_LEN = 30;
const DESCRIPTOR_LEN = 16;
const CENTRAL_HEADER_LEN = 46;
const EOCD_LEN = 22;

const ZIP64_EOCD_SIG = 0x06064b50;
const ZIP64_LOCATOR_SIG = 0x07064b50;
const ZIP64_EXTRA_ID = 0x0001;
const ZIP64_EOCD_LEN = 56;
const ZIP64_LOCATOR_LEN = 20;
const DESCRIPTOR64_LEN = 24;
/** Local-header ZIP64 extra: id, length, then 8-byte uncompressed and compressed sizes. */
const LOCAL_ZIP64_EXTRA_LEN = 20;
/** A 16/32-bit field holding all ones means "the real value is in a ZIP64 record". */
const U16_SENTINEL = 0xffff;
const U32_SENTINEL = 0xffffffff;

/** bit 3: sizes/CRC follow the data. bit 11: the name is UTF-8. */
const FLAG_DATA_DESCRIPTOR = 0x0008;
const FLAG_UTF8 = 0x0800;
const METHOD_STORE = 0;
const VERSION_NEEDED = 20;
const VERSION_ZIP64 = 45;

interface Entry {
  name: string;
  nameBytes: Uint8Array;
  file: Blob;
  size: number;
  lastModified: number;
}

class Writer {
  private parts: Uint8Array[] = [];

  u16(value: number): void {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, value, true);
    this.parts.push(b);
  }

  u32(value: number): void {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, value >>> 0, true);
    this.parts.push(b);
  }

  /** Split into two u32s rather than BigInt, which older mobile Safari lacks. */
  u64(value: number): void {
    this.u32(value % 0x100000000);
    this.u32(Math.floor(value / 0x100000000));
  }

  raw(bytes: Uint8Array): void {
    this.parts.push(bytes);
  }

  take(): Uint8Array {
    const total = this.parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of this.parts) { out.set(p, off); off += p.length; }
    this.parts = [];
    return out;
  }
}

/** MS-DOS timestamp: 2-second resolution, epoch 1980. */
function dosDateTime(ms: number): { time: number; date: number } {
  const d = new Date(ms);
  const year = d.getFullYear();
  if (year < 1980) return { time: 0, date: 33 }; // 1980-01-01
  return {
    time: (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1),
    date: ((year - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate(),
  };
}

/**
 * Strip anything path-like and keep names unique. Two files called photo.jpg
 * from different folders would otherwise collide silently inside the archive.
 */
function uniqueNames(files: File[]): string[] {
  const seen = new Map<string, number>();
  return files.map((file, index) => {
    const base = (file.name.split(/[/\\]/).pop() ?? '').trim() || `file-${index + 1}`;
    const key = base.toLowerCase();
    const count = seen.get(key) ?? 0;
    seen.set(key, count + 1);
    if (count === 0) return base;

    const dot = base.lastIndexOf('.');
    return dot > 0
      ? `${base.slice(0, dot)} (${count})${base.slice(dot)}`
      : `${base} (${count})`;
  });
}

function toEntries(files: File[]): Entry[] {
  const names = uniqueNames(files);
  const encoder = new TextEncoder();
  return files.map((file, i) => ({
    name: names[i],
    nameBytes: encoder.encode(names[i]),
    file,
    size: file.size,
    lastModified: file.lastModified || Date.now(),
  }));
}

interface Planned {
  entry: Entry;
  /** Where its local header starts. */
  offset: number;
  /** Sizes need 64 bits: ZIP64 extra in both headers, 8-byte descriptor sizes. */
  bigSize: boolean;
  /** The local header starts past 4 GiB: its offset goes in the central ZIP64 extra. */
  bigOffset: boolean;
}

interface Layout {
  planned: Planned[];
  centralOffset: number;
  centralSize: number;
  /** An end-record field overflowed, so a ZIP64 end record and locator precede it. */
  zip64End: boolean;
  total: number;
}

function centralExtraLen(p: Planned): number {
  const fields = (p.bigSize ? 2 : 0) + (p.bigOffset ? 1 : 0);
  return fields ? 4 + 8 * fields : 0;
}

/**
 * Where every record lands. Every field is fixed width and entries are stored
 * uncompressed, so the whole archive is laid out before a byte is read.
 */
function layout(entries: Entry[]): Layout {
  const planned: Planned[] = [];
  let offset = 0;
  for (const entry of entries) {
    const bigSize = entry.size >= U32_SENTINEL;
    planned.push({ entry, offset, bigSize, bigOffset: offset >= U32_SENTINEL });
    offset += LOCAL_HEADER_LEN + entry.nameBytes.length + (bigSize ? LOCAL_ZIP64_EXTRA_LEN : 0)
      + entry.size + (bigSize ? DESCRIPTOR64_LEN : DESCRIPTOR_LEN);
  }

  let centralSize = 0;
  for (const p of planned) centralSize += CENTRAL_HEADER_LEN + p.entry.nameBytes.length + centralExtraLen(p);

  const centralOffset = offset;
  const zip64End = planned.length >= U16_SENTINEL
    || centralSize >= U32_SENTINEL
    || centralOffset >= U32_SENTINEL;
  const total = centralOffset + centralSize
    + (zip64End ? ZIP64_EOCD_LEN + ZIP64_LOCATOR_LEN : 0) + EOCD_LEN;
  return { planned, centralOffset, centralSize, zip64End, total };
}

/**
 * Exact archive length, known before a byte is read - which lets a
 * store-and-forward upload declare its size up front.
 */
export function zipSize(files: File[]): number {
  return layout(toEntries(files)).total;
}

/** A sensible archive name for a bundle of `n` files. */
export function bundleName(files: File[]): string {
  const stamp = new Date().toISOString().slice(0, 10);
  return `qsft-${files.length}-files-${stamp}.zip`;
}

/** Streams the archive. Entry bytes are read lazily, one file at a time. */
export function zipStream(files: File[]): ReadableStream<Uint8Array> {
  const plan = layout(toEntries(files));
  const { planned } = plan;
  const crcs: number[] = [];
  let index = 0;

  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  let current: { p: Planned; crc: number; written: number } | null = null;

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      // Mid-entry: keep draining the current file.
      if (current && reader) {
        const { done, value } = await reader.read();
        if (!done) {
          current.crc = crc32Update(value, current.crc);
          current.written += value.length;
          controller.enqueue(value);
          return;
        }

        reader.releaseLock();
        reader = null;

        // The layout was planned from this size; a file that changed underneath
        // would shift every later offset.
        const { entry, bigSize } = current.p;
        if (current.written !== entry.size) {
          controller.error(new Error(
            `"${entry.name}" changed while it was being read `
            + `(expected ${entry.size} bytes, got ${current.written}). Re-select it and try again.`,
          ));
          return;
        }

        const w = new Writer();
        w.u32(DESCRIPTOR_SIG);
        w.u32(current.crc);
        if (bigSize) {
          w.u64(current.written);
          w.u64(current.written);
        } else {
          w.u32(current.written);
          w.u32(current.written);
        }
        crcs.push(current.crc);
        current = null;
        controller.enqueue(w.take());
        return;
      }

      // Start the next entry.
      if (index < planned.length) {
        const p = planned[index++];
        const { entry, bigSize } = p;
        const { time, date } = dosDateTime(entry.lastModified);

        const w = new Writer();
        w.u32(LOCAL_HEADER_SIG);
        w.u16(bigSize ? VERSION_ZIP64 : VERSION_NEEDED);
        w.u16(FLAG_DATA_DESCRIPTOR | FLAG_UTF8);
        w.u16(METHOD_STORE);
        w.u16(time);
        w.u16(date);
        w.u32(0); // crc, in the descriptor
        // Sizes are in the descriptor. ZIP64 entries mark them as 64-bit, which
        // is what tells a streaming reader the descriptor carries 8-byte sizes.
        w.u32(bigSize ? U32_SENTINEL : 0);
        w.u32(bigSize ? U32_SENTINEL : 0);
        w.u16(entry.nameBytes.length);
        w.u16(bigSize ? LOCAL_ZIP64_EXTRA_LEN : 0);
        w.raw(entry.nameBytes);
        if (bigSize) {
          w.u16(ZIP64_EXTRA_ID);
          w.u16(LOCAL_ZIP64_EXTRA_LEN - 4);
          w.u64(0);
          w.u64(0);
        }

        current = { p, crc: 0, written: 0 };
        reader = fileReadable(entry.file).getReader();
        controller.enqueue(w.take());
        return;
      }

      // Central directory, then end-of-central-directory.
      const w = new Writer();
      planned.forEach((p, i) => {
        const { entry, bigSize, bigOffset } = p;
        const { time, date } = dosDateTime(entry.lastModified);
        const version = bigSize || bigOffset ? VERSION_ZIP64 : VERSION_NEEDED;
        const extraLen = centralExtraLen(p);
        w.u32(CENTRAL_HEADER_SIG);
        w.u16(version); // version made by
        w.u16(version);
        w.u16(FLAG_DATA_DESCRIPTOR | FLAG_UTF8);
        w.u16(METHOD_STORE);
        w.u16(time);
        w.u16(date);
        w.u32(crcs[i]);
        w.u32(bigSize ? U32_SENTINEL : entry.size);
        w.u32(bigSize ? U32_SENTINEL : entry.size);
        w.u16(entry.nameBytes.length);
        w.u16(extraLen);
        w.u16(0); // comment
        w.u16(0); // disk number
        w.u16(0); // internal attributes
        w.u32(0); // external attributes
        w.u32(bigOffset ? U32_SENTINEL : p.offset);
        w.raw(entry.nameBytes);
        if (extraLen) {
          // Only the fields that overflowed, in this fixed order.
          w.u16(ZIP64_EXTRA_ID);
          w.u16(extraLen - 4);
          if (bigSize) {
            w.u64(entry.size);
            w.u64(entry.size);
          }
          if (bigOffset) w.u64(p.offset);
        }
      });
      const centralBytes = w.take();

      const { centralOffset, centralSize } = plan;
      const count = planned.length;
      const e = new Writer();
      if (plan.zip64End) {
        e.u32(ZIP64_EOCD_SIG);
        e.u64(ZIP64_EOCD_LEN - 12); // size of the rest of this record
        e.u16(VERSION_ZIP64); // version made by
        e.u16(VERSION_ZIP64);
        e.u32(0); // this disk
        e.u32(0); // disk with the central directory
        e.u64(count);
        e.u64(count);
        e.u64(centralSize);
        e.u64(centralOffset);

        e.u32(ZIP64_LOCATOR_SIG);
        e.u32(0); // disk with the ZIP64 end record
        e.u64(centralOffset + centralSize); // where that record starts
        e.u32(1); // total disks
      }
      e.u32(EOCD_SIG);
      e.u16(0); // this disk
      e.u16(0); // disk with the central directory
      e.u16(Math.min(count, U16_SENTINEL));
      e.u16(Math.min(count, U16_SENTINEL));
      e.u32(Math.min(centralSize, U32_SENTINEL));
      e.u32(Math.min(centralOffset, U32_SENTINEL));
      e.u16(0); // comment length

      controller.enqueue(centralBytes);
      controller.enqueue(e.take());
      controller.close();
    },

    async cancel(reason) {
      await reader?.cancel(reason).catch(() => {});
    },
  });
}
