package org.reminstant.crypto;

import java.util.Arrays;
import java.util.stream.IntStream;

public final class Bits {
  private Bits() {
  }

  public static final byte FULL_MASK = (byte) 0xFF;

  // region --- String view ---

  public static String toBinaryString(byte data) {
    return String
        .format("%8s", Integer.toBinaryString(Byte.toUnsignedInt(data)))
        .replace(' ', '0');
  }

  public static String toBinaryString(byte[] data) {
    return toBinaryString(data, "");
  }

  public static String toBinaryString(byte[] data, String separator) {
    StringBuilder builder = new StringBuilder().append(toBinaryString(data[0]));
    for (int i = 1; i < data.length; ++i) {
      builder.append(separator).append(toBinaryString(data[i]));
    }
    return builder.toString();
  }

  public static String toHexString(byte data) {
    return String.format("%02x", data);
  }

  public static String toHexString(byte[] data) {
    return toHexString(data, "");
  }

  public static String toHexString(byte[] data, String separator) {
    StringBuilder builder = new StringBuilder().append(toHexString(data[0]));
    for (int i = 1; i < data.length; ++i) {
      builder.append(separator).append(toHexString(data[i]));
    }
    return builder.toString().toUpperCase();
  }

  public static byte[] fromHexString(String str) {
    if (str.length() % 2 != 0) {
      throw new IllegalArgumentException("Invalid hex representation of data");
    }
    byte[] data = new byte[str.length() / 2];
    for (int i = 0; i < data.length; ++i) {
      data[i] = (byte) Integer.parseInt(str.substring(2 * i, 2 * i + 2), 16);
    }
    return data;
  }

  // endregion --- String view ----

  // region --- Logical operations ---

  public static byte shiftLeft(byte b, int shift) {
    if (shift < 0) {
      return shiftRightUnsigned(b, -shift);
    }
    return (byte) (Byte.toUnsignedInt(b) << shift);
  }

  public static byte shiftLeftMasked(byte b, int shift, byte mask) {
    if (shift < 0) {
      return shiftRightUnsignedMasked(b, -shift, mask);
    }
    return (byte) ((Byte.toUnsignedInt(b) << shift) & Byte.toUnsignedInt(mask));
  }

  public static byte shiftRightUnsigned(byte b, int shift) {
    if (shift < 0) {
      return shiftLeft(b, -shift);
    }
    return (byte) (Byte.toUnsignedInt(b) >>> shift);
  }

  public static byte shiftRightUnsignedMasked(byte b, int shift, byte mask) {
    if (shift < 0) {
      return shiftLeftMasked(b, -shift, mask);
    }
    return (byte) ((Byte.toUnsignedInt(b) >>> shift) & Byte.toUnsignedInt(mask));
  }

  public static byte[] xor(byte[] lhs, byte[] rhs) {
    requireEqualLength(lhs, rhs);
    byte[] result = Arrays.copyOf(lhs, lhs.length);
    xorInPlace(result, 0, rhs, 0, result.length);
    return result;
  }

  public static void xorInPlace(byte[] out, byte[] in) {
    requireEqualLength(out, in);
    xorInPlace(out, 0, in, 0, out.length);
  }

  public static void xorInPlace(byte[] out, int outFrom, byte[] in, int inFrom, int count) {
    for (int i = 0; i < count; ++i) {
      out[outFrom + i] ^= in[inFrom + i];
    }
  }

  public static int[] xor(int[] lhs, int[] rhs) {
    requireEqualLength(lhs, rhs);
    int[] result = Arrays.copyOf(lhs, lhs.length);
    xorInPlace(result, 0, rhs, 0, result.length);
    return result;
  }

  public static void xorInPlace(int[] out, int[] in) {
    requireEqualLength(out, in);
    xorInPlace(out, 0, in, 0, out.length);
  }

  public static void xorInPlace(int[] out, int outFrom, int[] in, int inFrom, int count) {
    for (int i = 0; i < count; ++i) {
      out[outFrom + i] ^= in[inFrom + i];
    }
  }

  // endregion --- Logical operations ---

  // region --- Slicing & permuting & merging ---

  public static byte[] permute(byte[] data, int[] permutationRule, BitNumbering numbering) {
    byte[] res = new byte[permutationRule.length / Byte.SIZE];
    int setShift = (numbering == BitNumbering.LSB1_FIRST || numbering == BitNumbering.MSB1_FIRST) ? 1 : 0;
    for(int i = 0; i < permutationRule.length; ++i) {
      try {
        if (numbering.getBit(data, permutationRule[i])) {
          numbering.setBit(res, i + setShift);
        }
      } catch (IndexOutOfBoundsException e) {
        throw new IllegalArgumentException("Arguments are inconsistent", e);
      }
    }
    return res;
  }

  public static byte[] permuteBytes(byte[] data, int[] permutationRule) {
    byte[] res = new byte[permutationRule.length];
    for(int i = 0; i < permutationRule.length; ++i) {
      try {
        res[i] = data[permutationRule[i]];
      } catch (IndexOutOfBoundsException e) {
        throw new IllegalArgumentException("Arguments are inconsistent", e);
      }
    }
    return res;
  }

  public static byte[] merge(byte[] bytesLeft, byte[] bytesRight) {
    byte[] res = Arrays.copyOf(bytesLeft, bytesLeft.length + bytesRight.length);
    System.arraycopy(bytesRight, 0, res, bytesLeft.length, bytesRight.length);
    return res;
  }

  public static byte[] extractBits(byte[] bytes, long fromBit, long bitCount) {
    int resultLength = (int) ((bitCount + Byte.SIZE - 1) / Byte.SIZE);
    byte[] res = new byte[resultLength];
    extractBitsInto(bytes, fromBit, res, 0, bitCount);
    return res;
  }

  public static void extractBitsInto(byte[] in, long inFromBit, byte[] out, long outFromBit, long bitCount) {
    int inFrom = Math.toIntExact(inFromBit / Byte.SIZE);
    int outFrom = Math.toIntExact(outFromBit / Byte.SIZE);
    int inShift = (int) (inFromBit % Byte.SIZE);
    int outShift = (int) (outFromBit % Byte.SIZE);
    int inByteCount = (int) ((inShift + bitCount + Byte.SIZE - 1) / Byte.SIZE);
    int outByteCount = (int) ((outShift + bitCount + Byte.SIZE - 1) / Byte.SIZE);

    if (bitCount == 0) {
      return;
    }

    byte outOriginalLastByte = out[outFrom + outByteCount - 1];

    byte outFirstByteMask = shiftRightUnsigned(FULL_MASK, outShift);
    byte outOriginalFirstByteMask = shiftLeft(FULL_MASK, Byte.SIZE - outShift);
    out[outFrom] &= outOriginalFirstByteMask;

    if (inShift == outShift) {
      out[outFrom] |= (byte) (in[inFrom] & outFirstByteMask);
      for (int i = 1; i + 1 < outByteCount; ++i) {
        out[outFrom + i] = in[inFrom + i];
      }
      out[outFrom + outByteCount - 1] = in[inFrom + outByteCount - 1];
    }
    else if (inShift > outShift) {
      int curShift = inShift - outShift;
      int nextShift = (Byte.SIZE - inShift) + outShift;

      out[outFrom] |= shiftLeftMasked(in[inFrom], curShift, outFirstByteMask);
      if (outByteCount > 1) {
        out[outFrom] |= shiftRightUnsigned(in[inFrom + 1], nextShift);
      }

      for (int i = 1; i + 1 < outByteCount; ++i) {
        out[outFrom + i] = shiftLeft(in[inFrom + i], curShift);
        out[outFrom + i] |= shiftRightUnsigned(in[inFrom + i + 1], nextShift);
      }

      out[outFrom + outByteCount - 1] = shiftLeft(in[inFrom + outByteCount - 1], curShift);
      if (inByteCount > outByteCount) {
        out[outFrom + outByteCount - 1] |= shiftRightUnsigned(in[inFrom + outByteCount], nextShift);
      }
    }
    else {
      int prevShift = inShift + (Byte.SIZE - outShift);
      int curShift = outShift - inShift;

      out[outFrom] |= shiftRightUnsignedMasked(in[inFrom], curShift, outFirstByteMask);

      for (int i = 1; i + 1 < inByteCount; ++i) {
        out[outFrom + i] = shiftLeft(in[inFrom + i - 1], prevShift);
        out[outFrom + i] |= shiftRightUnsigned(in[inFrom + i], curShift);
      }

      if (outByteCount >= 2) {
        out[outFrom + outByteCount - 1] = shiftLeft(in[inFrom + outByteCount - 2], prevShift);
        if (inByteCount == outByteCount) {
          out[outFrom + outByteCount - 1] |= shiftRightUnsigned(in[inFrom + outByteCount - 1], curShift);
        }
      }
    }

    int outOriginalLastBlockShift = (int) ((outShift + bitCount - 1) % Byte.SIZE) + 1;
    byte outLastByteMask = shiftLeft(FULL_MASK, Byte.SIZE - outOriginalLastBlockShift);
    byte outOriginalLastByteMask = shiftRightUnsigned(FULL_MASK, outOriginalLastBlockShift);

    outOriginalLastByte &= outOriginalLastByteMask;
    out[outFrom + outByteCount - 1] &= outLastByteMask;
    out[outFrom + outByteCount - 1] |= outOriginalLastByte;
  }

  // endregion --- Slicing & permuting & merging ---

  // region --- PACKING byte[] -> int/long ---

  public static long packToLong(byte[] bytes) {
    if (bytes.length > 8) {
      throw new IllegalArgumentException("Too much bytes for long");
    } else {
      long res = 0L;
      for(int i = 0; i < bytes.length; ++i) {
        res += Byte.toUnsignedLong(bytes[i]) << 8 * (bytes.length - 1 - i);
      }
      return res;
    }
  }

  public static int packBigEndianToInt(byte[] bytes, int offset) {
    if (offset + 3 >= bytes.length) {
      throw new IllegalArgumentException("Not enough bytes for int");
    }
    int res = Byte.toUnsignedInt(bytes[offset]) << 24;
    res += Byte.toUnsignedInt(bytes[offset + 1]) << 16;
    res += Byte.toUnsignedInt(bytes[offset + 2]) << 8;
    res += Byte.toUnsignedInt(bytes[offset + 3]);
    return res;
  }

  public static long packBigEndianToLong(byte[] bytes, int offset) {
    if (offset + 7 >= bytes.length) {
      throw new IllegalArgumentException("Not enough bytes for long");
    }
    int highPart = packBigEndianToInt(bytes, offset);
    int lowPart = packBigEndianToInt(bytes, offset + 4);
    return Integer.toUnsignedLong(highPart) << 32 | lowPart;
  }

  public static int packLittleEndianToInt(byte[] bytes, int offset) {
    if (offset + 3 >= bytes.length) {
      throw new IllegalArgumentException("Not enough bytes for int");
    }
    int res = Byte.toUnsignedInt(bytes[offset]);
    res += Byte.toUnsignedInt(bytes[offset + 1]) << 8;
    res += Byte.toUnsignedInt(bytes[offset + 2]) << 16;
    res += Byte.toUnsignedInt(bytes[offset + 3]) << 24;
    return res;
  }

  public static long packLittleEndianToLong(byte[] bytes, int offset) {
    if (offset + 7 >= bytes.length) {
      throw new IllegalArgumentException("Not enough bytes for long");
    }
    int highPart = packBigEndianToInt(bytes, offset + 4);
    int lowPart = packBigEndianToInt(bytes, offset);
    return Integer.toUnsignedLong(highPart) << 32 | lowPart;
  }

  // endregion --- PACKING byte[] -> int/long ---

  // region --- UNPACKING int/long -> byte[] ---

  public static byte[] unpackLong(long value, int byteCount) {
    if (value != 0 && Long.numberOfTrailingZeros(Long.highestOneBit(value)) + 1 > 8 * byteCount) {
      throw new IllegalArgumentException(
          String.format("Number %d cannot be presented as %d bytes", value, byteCount));
    } else {
      byte[] res = new byte[byteCount];
      for(int i = 0; i < byteCount; ++i) {
        res[i] = (byte)((int)(value >>> 8 * (byteCount - 1 - i)));
      }
      return res;
    }
  }

  public static void unpackIntToBigEndian(int value, byte[] bytes, int offset) {
    requireEnoughSpaceToUnpackInt(bytes, offset);
    bytes[offset    ] = (byte) (value >>> 24);
    bytes[offset + 1] = (byte) (value >>> 16);
    bytes[offset + 2] = (byte) (value >>> 8);
    bytes[offset + 3] = (byte) value;
  }

  public static void unpackLongToBigEndian(long value, byte[] bytes, int offset) {
    requireEnoughSpaceToUnpackLong(bytes, offset);
    unpackIntToBigEndian((int) (value >>> 32), bytes, offset);
    unpackIntToBigEndian((int) value, bytes, offset + 4);
  }

  public static byte[] unpackIntToBigEndian(int value) {
    byte[] res = new byte[4];
    unpackIntToBigEndian(value, res, 0);
    return res;
  }

  public static byte[] unpackLongToBigEndian(long value) {
    byte[] res = new byte[8];
    unpackLongToBigEndian(value, res, 0);
    return res;
  }

  public static void unpackIntToLittleEndian(int value, byte[] bytes, int offset) {
    requireEnoughSpaceToUnpackInt(bytes, offset);
    bytes[offset    ] = (byte) value;
    bytes[offset + 1] = (byte) (value >>> 8);
    bytes[offset + 2] = (byte) (value >>> 16);
    bytes[offset + 3] = (byte) (value >>> 24);
  }

  public static void unpackLongToLittleEndian(long value, byte[] bytes, int offset) {
    requireEnoughSpaceToUnpackLong(bytes, offset);
    unpackIntToLittleEndian((int) value, bytes, offset);
    unpackIntToLittleEndian((int) (value >>> 32), bytes, offset + 4);
  }

  public static byte[] unpackIntToLittleEndian(int value) {
    byte[] res = new byte[4];
    unpackIntToLittleEndian(value, res, 0);
    return res;
  }

  public static byte[] unpackLongToLittleEndian(long value) {
    byte[] res = new byte[8];
    unpackLongToLittleEndian(value, res, 0);
    return res;
  }

  // endregion --- UNPACKING int/long -> byte[] ---

  // region --- REPACKING byte[] <-> int[] ---

  public static int[] repackBigEndianToInt(byte[] data) {
    if (data.length % 4 != 0) {
      throw new IllegalArgumentException("data length must be multiple of 4");
    }
    int[] res = new int[data.length / 4];
    IntStream.range(0, res.length).forEach(i -> res[i] = packBigEndianToInt(data, 4*i));
    return res;
  }

  public static byte[] repackIntToBigEndian(int[] data) {
    byte[] res = new byte[data.length * 4];
    IntStream.range(0, data.length).forEach(i -> unpackIntToBigEndian(data[i], res, 4*i));
    return res;
  }

  public static int[] repackLittleEndianToInt(byte[] data) {
    if (data.length % 4 != 0) {
      throw new IllegalArgumentException("data length must be multiple of 4");
    }
    int[] res = new int[data.length / 4];
    IntStream.range(0, res.length).forEach(i -> res[i] = packLittleEndianToInt(data, 4*i));
    return res;
  }

  public static byte[] repackIntToLittleEndian(int[] data) {
    byte[] res = new byte[data.length * 4];
    IntStream.range(0, data.length).forEach(i -> unpackIntToLittleEndian(data[i], res, 4*i));
    return res;
  }

  // endregion --- REPACKING byte[] <-> int[] ---

  // region --- Validators ---

  private static void requireEqualLength(byte[] lhs, byte[] rhs) {
    if (lhs.length != rhs.length) {
      throw new IllegalArgumentException("Arguments must have the same length");
    }
  }

  private static void requireEqualLength(int[] lhs, int[] rhs) {
    if (lhs.length != rhs.length) {
      throw new IllegalArgumentException("Arguments must have the same length");
    }
  }

  private static void requireFromNotGreaterThanTo(long from, long to) {
    if (from > to) {
      throw new IllegalArgumentException("FROM (= %d) must be not greater than TO (= %d)"
          .formatted(from, to));
    }
  }

  private static void requireValidBitIndex(long bitIndex, String parameterName) {
    if ((bitIndex + Byte.SIZE - 1) / Byte.SIZE > Integer.MAX_VALUE) {
      throw new IllegalArgumentException("%s (= %d) must be not greater than Byte.SIZE * Integer.MAX_VALUE (= %d)"
          .formatted(parameterName, bitIndex, (long) Byte.SIZE * Integer.MAX_VALUE));
    }
  }

  private static void requireEnoughLengthToExtractBit(byte[] bytes, long bitIndex,
                                                      String arrayParameterName, String indexParameterName) {
    int byteIndex = (int) (bitIndex / Byte.SIZE);
    if (byteIndex >= bytes.length) {
      throw new ArrayIndexOutOfBoundsException("%s does not contain bit at index %s = %d"
          .formatted(arrayParameterName, indexParameterName, bitIndex));
    }
  }

  private static void requireEnoughSpaceToUnpackInt(byte[] bytes, int offset) {
    if (offset + (Integer.SIZE / Byte.SIZE - 1) >= bytes.length) {
      throw new ArrayIndexOutOfBoundsException("Not enough space to unpack integer");
    }
  }

  private static void requireEnoughSpaceToUnpackLong(byte[] bytes, int offset) {
    if (offset + (Integer.SIZE / Byte.SIZE - 1) >= bytes.length) {
      throw new ArrayIndexOutOfBoundsException("Not enough space to unpack long");
    }
  }

  // endregion --- Validators ---
}
