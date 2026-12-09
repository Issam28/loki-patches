/*
 * Copyright (C) 2026 Lokesh Sparrow
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package app.linkedin.extension;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Schema-less reader for the protobuf blobs inside SDUI components.
 *
 * <p>We never have the .proto files, and part of each payload is an opaque CompactAny, so the reader
 * guesses: a length-delimited value that decodes as clean UTF-8 text is a string, anything else is
 * tried as an embedded message. Callers only need the strings (labels, URNs, URLs) and the images.
 *
 * <p>An image is recognised by the shape of LinkedIn's digitalmedia Image message: field 1 is the
 * root URL and every field 2 is a rendition carrying its width in field 1 and the URL suffix in 3.
 */
final class ProtoScanner {
    /** Deeper nesting than this is treated as garbage rather than risking the stack. */
    private static final int DEPTH_LIMIT = 48;
    private static final String DMS_IMAGE_ROOT = "https://media.licdn.com/dms/image/";
    /** Varints are at most ten bytes long. */
    private static final int VARINT_MAX_BYTES = 10;
    /** Shortest framed string the fallback scan accepts; shorter hits are mostly noise. */
    private static final int SALVAGE_MIN_LENGTH = 8;

    /** One image: its root plus the full URLs of the widest and narrowest renditions. */
    static final class ImageRef {
        final String root;
        final String largestUrl;
        final int largestWidth;
        final String smallestUrl;

        ImageRef(String root, String largestUrl, int largestWidth, String smallestUrl) {
            this.root = root;
            this.largestUrl = largestUrl;
            this.largestWidth = largestWidth;
            this.smallestUrl = smallestUrl;
        }
    }

    /** Every string found, in document order. */
    final List<String> strings = new ArrayList<>();
    /** Every image found; inner images come before the message that contains them. */
    final List<ImageRef> images = new ArrayList<>();

    private ProtoScanner() {
    }

    static ProtoScanner scan(byte[] data) {
        if (data == null) return new ProtoScanner();
        return scan(data, 0, data.length);
    }

    static ProtoScanner scan(byte[] data, int from, int to) {
        ProtoScanner out = new ProtoScanner();
        if (data == null || from < 0 || to > data.length || from >= to) return out;
        ScanState state = new ScanState();
        Node root = readMessage(data, from, to, 0, state);
        if (root != null) {
            out.strings.addAll(root.texts);
            out.images.addAll(root.pictures);
        }
        return out;
    }

    /** Whether one of the decoded strings is exactly one of {@code values}. */
    static boolean hasExactString(byte[] data, String... values) {
        if (data == null) return false;
        return hasExactString(data, 0, data.length, values);
    }

    /**
     * Whether one of the decoded strings in {@code data[from, to)} is exactly one of {@code values}.
     * Cheap byte search runs first so payloads that do not contain any candidate never pay for a full decode.
     */
    static boolean hasExactString(byte[] data, int from, int to, String... values) {
        if (data == null || values == null || values.length == 0) return false;
        if (!containsAny(data, from, to, values)) return false;
        return containsExactString(scan(data, from, to).strings, values);
    }

    /** Checks an already-decoded string list for any exact match in {@code values}. */
    static boolean containsExactString(List<String> strings, String... values) {
        if (strings == null || strings.isEmpty()) return false;
        for (String wanted : values) {
            if (strings.contains(wanted)) return true;
        }
        return false;
    }

    /** Whether any of {@code values} appears as raw UTF-8 bytes in {@code data[from, to)}. */
    static boolean containsAny(byte[] data, int from, int to, String... values) {
        for (String wanted : values) {
            if (containsText(data, from, to, wanted)) return true;
        }
        return false;
    }

    /**
     * Plain byte search without decoding or allocating. Good enough for markers that cannot occur by
     * accident, such as URNs, and much cheaper than a full scan.
     */
    static boolean containsAscii(byte[] data, String needle) {
        if (data == null) return false;
        return containsAscii(data, 0, data.length, needle);
    }

    /** Allocation-free ASCII byte search in {@code data[from, to)}. */
    static boolean containsAscii(byte[] data, int from, int to, String needle) {
        if (data == null || needle == null) return false;
        int len = needle.length();
        if (len == 0) return true;
        int lastStart = to - len;
        if (from < 0 || to > data.length || from > lastStart) return false;
        byte first = (byte) needle.charAt(0);
        for (int pos = from; pos <= lastStart; pos++) {
            if (data[pos] != first) continue;
            int k = 1;
            while (k < len && data[pos + k] == (byte) needle.charAt(k)) k++;
            if (k == len) return true;
        }
        return false;
    }

    /** Byte search for ASCII or UTF-8 text inside {@code data[from, to)}. */
    private static boolean containsText(byte[] data, int from, int to, String needle) {
        if (needle == null) return false;
        for (int i = 0; i < needle.length(); i++) {
            if (needle.charAt(i) >= 0x80) {
                return containsBytes(data, from, to, needle.getBytes(StandardCharsets.UTF_8));
            }
        }
        return containsAscii(data, from, to, needle);
    }

    private static boolean containsBytes(byte[] data, int from, int to, byte[] pattern) {
        int len = pattern.length;
        if (len == 0) return true;
        int lastStart = to - len;
        if (from < 0 || to > data.length || from > lastStart) return false;
        byte first = pattern[0];
        for (int pos = from; pos <= lastStart; pos++) {
            if (data[pos] != first) continue;
            int k = 1;
            while (k < len && data[pos + k] == pattern[k]) k++;
            if (k == len) return true;
        }
        return false;
    }

    /** Reusable scratch state for one {@link #scan} call, avoiding per-message and per-string allocations. */
    private static final class ScanState {
        final int[] cursor = new int[1];
        private CharsetDecoder utf8;

        String decodeUtf8(byte[] b, int from, int to) {
            if (utf8 == null) {
                utf8 = StandardCharsets.UTF_8.newDecoder();
                utf8.onMalformedInput(CodingErrorAction.REPORT);
                utf8.onUnmappableCharacter(CodingErrorAction.REPORT);
            } else {
                utf8.reset();
            }
            try {
                return utf8.decode(ByteBuffer.wrap(b, from, to - from)).toString();
            } catch (CharacterCodingException notUtf8) {
                return null;
            }
        }
    }

    /**
     * What one successfully decoded message contributed, plus the few fields needed to tell
     * whether it is an Image (or one of an Image's renditions).
     */
    private static final class Node {
        final List<String> texts = new ArrayList<>();
        final List<ImageRef> pictures = new ArrayList<>();
        final List<Node> repeatedTwo = new ArrayList<>();
        String textOne;
        String textThree;
        long numberOne = -1;
    }

    /**
     * Decodes b[from, to) as a message. Returns null as soon as anything does not fit the wire
     * format, so a wrong guess costs nothing but the attempt.
     */
    private static Node readMessage(byte[] b, int from, int to, int depth, ScanState state) {
        if (depth > DEPTH_LIMIT) return null;
        Node node = new Node();
        int[] cursor = state.cursor;
        int pos = from;
        while (pos < to) {
            cursor[0] = pos;
            long key = readVarint(b, cursor, to);
            if (cursor[0] < 0) return null;
            pos = cursor[0];
            int number = (int) (key >>> 3);
            if (number <= 0) return null;
            int wireType = (int) key & 7;
            if (wireType == 0) {
                cursor[0] = pos;
                long value = readVarint(b, cursor, to);
                if (cursor[0] < 0) return null;
                pos = cursor[0];
                if (number == 1) node.numberOne = value;
            } else if (wireType == 1) {
                pos += 8;
            } else if (wireType == 5) {
                pos += 4;
            } else if (wireType == 2) {
                cursor[0] = pos;
                long size = readVarint(b, cursor, to);
                if (cursor[0] < 0) return null;
                int start = cursor[0];
                if (size < 0 || size > to - start) return null;
                int stop = start + (int) size;
                readValue(b, start, stop, depth, number, node, state);
                pos = stop;
            } else {
                // Groups (3/4) never show up in these payloads, and 6/7 are not valid at all.
                return null;
            }
            if (pos > to) return null;
        }
        ImageRef image = imageOf(node);
        if (image != null) node.pictures.add(image);
        return node;
    }

    /** Handles one length-delimited value b[start, stop) of field {@code number} of {@code node}. */
    private static void readValue(byte[] b, int start, int stop, int depth, int number, Node node, ScanState state) {
        String text = cleanText(b, start, stop, state);
        if (text != null) {
            node.texts.add(text);
            if (number == 1) node.textOne = text;
            else if (number == 3) node.textThree = text;
            return;
        }
        Node inner = readMessage(b, start, stop, depth + 1, state);
        // Some embedded messages carry one leading 0x00 byte; retry without it.
        if (inner == null && stop - start >= 2 && b[start] == 0) {
            inner = readMessage(b, start + 1, stop, depth + 1, state);
        }
        if (inner == null) {
            salvage(b, start, stop, node.texts, state);
            return;
        }
        node.texts.addAll(inner.texts);
        node.pictures.addAll(inner.pictures);
        if (number == 2) node.repeatedTwo.add(inner);
    }

    /**
     * Fallback for bytes that are not a clean message (LinkedIn frames some values its own way).
     * Looks for single-byte length-delimited tags followed by a length whose bytes are exactly a
     * printable string; the length prefix gives the exact string boundaries.
     */
    private static void salvage(byte[] b, int from, int to, List<String> sink, ScanState state) {
        int at = from;
        int[] cursor = state.cursor;
        while (at < to - 2) {
            int lead = b[at] & 0xff;
            String hit = null;
            int next = at + 1;
            if (lead >= 8 && (lead & 7) == 2) {
                cursor[0] = at + 1;
                long size = readVarint(b, cursor, to);
                if (cursor[0] >= 0 && size >= SALVAGE_MIN_LENGTH && size <= to - (long) cursor[0]) {
                    int textEnd = cursor[0] + (int) size;
                    hit = cleanText(b, cursor[0], textEnd, state);
                    next = textEnd;
                }
            }
            if (hit != null) {
                sink.add(hit);
                at = next;
            } else {
                at++;
            }
        }
    }

    /** The Image this node describes, or null when its shape does not match. */
    private static ImageRef imageOf(Node node) {
        String root = node.textOne;
        if (root == null || !root.startsWith(DMS_IMAGE_ROOT)) return null;
        Node widest = null;
        Node narrowest = null;
        long widestWidth = -1;
        long narrowestWidth = Long.MAX_VALUE;
        for (Node rendition : node.repeatedTwo) {
            long width = rendition.numberOne;
            if (width <= 0 || rendition.textThree == null) continue;
            if (width > widestWidth) {
                widestWidth = width;
                widest = rendition;
            }
            if (width < narrowestWidth) {
                narrowestWidth = width;
                narrowest = rendition;
            }
        }
        if (widest == null) return null;
        String smallSuffix = narrowest == null ? null : narrowest.textThree;
        return new ImageRef(root, root + widest.textThree, (int) widestWidth, root + smallSuffix);
    }

    /**
     * Reads a varint at cursor[0]. On success cursor[0] moves past it; when the bytes run out
     * first, or the varint is longer than ten bytes, cursor[0] becomes -1.
     */
    private static long readVarint(byte[] b, int[] cursor, int limit) {
        int at = cursor[0];
        long value = 0;
        for (int i = 0; i < VARINT_MAX_BYTES; i++) {
            if (at >= limit) break;
            int octet = b[at++];
            value |= (long) (octet & 0x7f) << (7 * i);
            if ((octet & 0x80) == 0) {
                cursor[0] = at;
                return value;
            }
        }
        cursor[0] = -1;
        return 0;
    }

    /**
     * b[from, to) as text, or null. Any control byte disqualifies it: a nested message usually
     * starts with tag 0x0A, a newline, and would otherwise pass for text. The values we want are
     * URLs and short labels, so nothing is lost.
     */
    private static String cleanText(byte[] b, int from, int to, ScanState state) {
        if (to <= from) return null;
        boolean ascii = true;
        for (int i = from; i < to; i++) {
            int unsigned = b[i] & 0xff;
            if (unsigned < 0x20 || unsigned == 0x7f) return null;
            if (unsigned >= 0x80) ascii = false;
        }
        if (ascii) {
            return new String(b, from, to - from, StandardCharsets.ISO_8859_1);
        }
        return state.decodeUtf8(b, from, to);
    }
}
